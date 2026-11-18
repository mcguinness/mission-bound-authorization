package kernel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strings"
	"sync"
	"testing"

	"mission-bound-authorization/core"
)

func reviewHostConfig(t *testing.T) recordModelConfig {
	t.Helper()
	// An explicitly host-defined contextual contract, not a reference vocabulary.
	schema := `{"type":"object","required":["entry","target_resources"],"additionalProperties":false,"properties":{"entry":` + grantArtifact(t, "code_review", ".schema.json") + `,"target_resources":{"type":"array","items":{"type":"string"}}}}`
	role := recordRoleConfig{schema, `input.entry.repo in input.target_resources && input.entry.revision != "" && input.entry.operations.all(op, op != "approve" || "tests" in input.entry.required_checks)`}
	return recordModelConfig{Type: "code_review", Recorded: role, Proposal: role, MaxInputBytes: authorityCELInputLimit}
}

func TestConfiguredRecordAdmission(t *testing.T) {
	config := reviewHostConfig(t)
	configs := []recordModelConfig{config, paymentStoredConfig()}
	a, err := newRecordAdmission(configs)
	if err != nil {
		t.Fatal(err)
	}
	configs[0].Recorded.Policy = "false"
	repo := consistentRecord(t).Intent.TargetResources[0]
	entry := `{"type":"code_review","repo":"` + repo + `","pr":1,"revision":"abc","paths":["src/"],"operations":["approve"],"required_checks":["tests"],"opaque":1e-1}`
	data := rawRecordFixture(t, entry, entry)
	before := string(data)
	if err := a.ValidateJSON(context.Background(), data); err != nil {
		t.Fatal(err)
	}
	if err := validateRecordJSON(data); err == nil || !strings.Contains(err.Error(), `unsupported authority entry type "code_review"`) {
		t.Fatal("default trusted unregistered model")
	}
	for i, bad := range []string{strings.Replace(entry, repo, "urn:other", 1), strings.Replace(entry, `"tests"`, `"lint"`, 1), strings.Replace(entry, `"pr":1`, `"pr":null`, 1)} {
		stage := "artifact denied"
		if i == 2 {
			stage = "input schema"
		}
		for role, pair := range [][2]string{{bad, entry}, {entry, bad}} {
			label := [2]string{"authority_set[0]", "proposed_authority[0]"}[role]
			if err := a.ValidateJSON(context.Background(), rawRecordFixture(t, pair[0], pair[1])); err == nil || !strings.Contains(err.Error(), label) || !strings.Contains(err.Error(), stage) {
				t.Fatalf("%s: %v; want %s", label, err, stage)
			}
		}
	}
	var raw admissionRecord
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw.AuthoritySet = append(raw.AuthoritySet, jsontext.Value(encodeIntent(t, consistentRecord(t).AuthoritySet[0])))
	h, err := core.ComputeAnchor(core.TypeAuthoritySet, raw.Issuer, raw.AuthoritySet)
	if err != nil {
		t.Fatal(err)
	}
	raw.AuthorityHash, raw.ApprovalBasis.RootCommitment = string(h), string(h)
	if err := a.ValidateJSON(context.Background(), encodeIntent(t, raw)); err != nil {
		t.Fatal(err)
	}
	paymentProposal := ProposedAuthorityEntry{ResourceAccess: consistentRecord(t).AuthoritySet[0].ResourceAccess}
	*raw.ProposedAuthority = append(*raw.ProposedAuthority, jsontext.Value(encodeIntent(t, paymentProposal)))
	ph, err := core.ComputeAnchor(core.TypeProposedAuthority, raw.Issuer, *raw.ProposedAuthority)
	if err != nil {
		t.Fatal(err)
	}
	raw.ProposalHash = new(string(ph))
	if err := a.ValidateJSON(context.Background(), encodeIntent(t, raw)); err != nil {
		t.Fatal(err)
	}
	paymentProposal.Resource = "urn:outside"
	(*raw.ProposedAuthority)[1] = jsontext.Value(encodeIntent(t, paymentProposal))
	ph, err = core.ComputeAnchor(core.TypeProposedAuthority, raw.Issuer, *raw.ProposedAuthority)
	if err != nil {
		t.Fatal(err)
	}
	raw.ProposalHash = new(string(ph))
	if err := a.ValidateJSON(context.Background(), encodeIntent(t, raw)); err == nil || !strings.Contains(err.Error(), "proposed_authority[1] artifact denied") {
		t.Fatal("mixed record skipped payment target validation", err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if err := a.ValidateJSON(context.Background(), data); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if string(data) != before {
		t.Fatal("original mutated")
	}
	roles := a.models[config.Type]
	calls := 0
	sentinel := errors.New("policy failure")
	roles.roles[0].decision = decisionFake(func(_ context.Context, original string) (bool, error) {
		calls++
		if !strings.Contains(original, `1e-1`) {
			t.Error("lost original numeric token")
		}
		return true, sentinel
	})
	a.models[config.Type] = roles
	if err := a.ValidateJSON(context.Background(), []byte(strings.Replace(before, `1e-1`, `2e-1`, 1))); err == nil || !strings.Contains(err.Error(), "mission-authority-set commitment mismatch") || calls != 0 {
		t.Fatal("commitment did not precede policy", err)
	}
	if err := a.ValidateJSON(context.Background(), data); !errors.Is(err, sentinel) || calls != 1 {
		t.Fatal("true plus error accepted", err)
	}
	roles.roles[0].decision, err = compileAuthorityCEL(`input.missing == true`)
	if err != nil {
		t.Fatal(err)
	}
	a.models[config.Type] = roles
	if err := a.ValidateJSON(context.Background(), data); err == nil {
		t.Fatal("CEL error fell back")
	}
	// Separate role policies are selected, not silently substituted.
	config.Proposal.Policy = "false"
	b, err := newRecordAdmission([]recordModelConfig{config})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ValidateJSON(context.Background(), rawRecordFixture(t, entry, "")); err != nil {
		t.Fatal(err)
	}
	if err := b.ValidateJSON(context.Background(), data); err == nil || !strings.Contains(err.Error(), "proposed_authority[0] artifact denied") {
		t.Fatal("ignored proposal role", err)
	}
}

func TestRecordAdmissionConfiguration(t *testing.T) {
	config := reviewHostConfig(t)
	missing := config
	missing.Proposal = recordRoleConfig{}
	invalid := config
	invalid.Recorded.Policy = "input."
	invalidSchema := config
	invalidSchema.Recorded.Schema = `{"type":"invalid"}`
	unbounded := config
	unbounded.MaxInputBytes = 0
	for _, configs := range [][]recordModelConfig{{config, config}, {missing}, {invalid}, {invalidSchema}, {unbounded}, {{}}} {
		if _, err := newRecordAdmission(configs); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	empty, err := newRecordAdmission(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []*recordAdmission{nil, {}, empty} {
		if err := a.ValidateJSON(context.Background(), encodeIntent(t, consistentRecord(t))); err == nil {
			t.Fatal("unconfigured model accepted")
		}
	}
}

func TestRecordArtifactBoundsAndZeroHandle(t *testing.T) {
	config := reviewHostConfig(t)
	config.MaxInputBytes = 1
	a, err := newRecordAdmission([]recordModelConfig{config})
	if err != nil {
		t.Fatal(err)
	}
	data := rawRecordFixture(t, `{"type":"code_review"}`, "")
	if err := a.ValidateJSON(context.Background(), data); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatal("artifact byte bound", err)
	}
	a.models[config.Type] = recordModel{limit: authorityCELInputLimit}
	if err := a.ValidateJSON(context.Background(), data); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatal("zero role handle", err)
	}
}
