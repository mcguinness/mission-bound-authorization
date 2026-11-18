package kernel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestPaymentRecordAdmission(t *testing.T) {
	if paymentRecordSchema != grantArtifact(t, "payment", ".schema.json") || paymentRecordPolicy != grantArtifact(t, "payment", ".cel") {
		t.Fatal("production bundle drifted from the recorded-entry proof")
	}
	for _, tc := range []struct {
		name, stage string
		change      func(*MissionRecord)
	}{
		{"valid", "", func(*MissionRecord) {}},
		{"invalid_authority", "input schema", func(r *MissionRecord) { r.AuthoritySet[0].Actions = []string{""} }},
		{"approval_false", "", func(r *MissionRecord) { r.AuthoritySet[0].Constraints.RequiresActionApproval = new(false) }},
		{"delegation_zero", "", func(r *MissionRecord) { r.AuthoritySet[0].Delegation = &AuthorityDelegation{MaxDepth: 0} }},
		{"bindings_empty", "", func(r *MissionRecord) { r.AuthoritySet[0].CapabilitySources = new([]CapabilitySourceBinding{}) }},
		{"cel_deny", "authority_set[0] artifact denied", func(r *MissionRecord) { r.AuthoritySet[0].Constraints.MaxAmount.Amount = "NaN" }},
		{"unused_opaque_number", "", func(r *MissionRecord) { r.AuthoritySet[0].Extensions = jsontext.Value(`{"unused":0.1}`) }},
		{"unused_large_tiny", "", func(r *MissionRecord) {
			r.AuthoritySet[0].Extensions = jsontext.Value(`{"unused":[{"large":1e300,"tiny":1e-300,"integer":9223372036854775809}]}`)
		}},
		{"target_check", "authority_set[0] artifact denied", func(r *MissionRecord) { r.AuthoritySet[0].Resource = "https://other.example.com" }},
		{"proposal_check", "proposed_authority[0] artifact: authority model input schema", func(r *MissionRecord) {
			r.ProposedAuthority = new([]ProposedAuthorityEntry{{ResourceAccess: ResourceAccess{Type: MissionResourceAccess, Resource: r.Intent.TargetResources[0], Actions: []string{}}}})
		}},
		{"proposal_not_grant", "", func(r *MissionRecord) {
			p := r.AuthoritySet[0].ResourceAccess
			p.Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{"NaN", "usd"}}
			r.ProposedAuthority = new([]ProposedAuthorityEntry{{ResourceAccess: p}})
		}},
		{"second_entry_denied", "authority_set[1] artifact denied", func(r *MissionRecord) {
			p := r.AuthoritySet[0]
			p.Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{"NaN", "USD"}}
			r.AuthoritySet = append(r.AuthoritySet, p)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := consistentRecord(t)
			r.AuthoritySet[0].Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{"0001.2300", "USD"}, Vendors: new([]string{"zeta", " Acme ", "zeta", "供应商"})}
			r.AuthoritySet[0].Extensions = jsontext.Value(`{"extension":{"nil":null,"empty":[],"ordered":[3,1,3],"number":0.5}}`)
			tc.change(&r)
			bindRecord(t, &r)
			data := encodeIntent(t, r)
			checkPaymentRecord(t, data, "", tc.stage)
		})
	}
}

func TestPaymentRecordOriginalAndEarlyGates(t *testing.T) {
	a, err := newRecordAdmission([]recordModelConfig{paymentStoredConfig()})
	if err != nil {
		t.Fatal(err)
	}
	r := consistentRecord(t)
	r.AuthoritySet[0].Extensions = jsontext.Value(`{"unused":0.1,"nested":[{"large":1e300,"tiny":1e-300}],"model":"caller-cannot-select","pin":"caller-cannot-pin"}`)
	bindRecord(t, &r)
	data := []byte(strings.Replace(string(encodeIntent(t, r)), `"unused":0.1`, `"unused":1e-1`, 1))
	var raw struct {
		AuthoritySet []jsontext.Value `json:"authority_set"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if err := validateRecordJSON(data); err != nil {
		t.Fatalf("default admission rejected opaque numbers: %v", err)
	}
	before, err := parseAuthorityJSON(string(raw.AuthoritySet[0]))
	if err != nil {
		t.Fatal(err)
	}
	model := a.models[MissionResourceAccess]
	policy, calls := model.roles[0].decision, 0
	model.roles[0].decision = decisionFake(func(ctx context.Context, original string) (bool, error) {
		calls++
		var wrapper struct {
			Entry   jsontext.Value `json:"entry"`
			Targets []string       `json:"target_resources"`
		}
		if err := json.Unmarshal([]byte(original), &wrapper); err != nil || string(wrapper.Entry) != string(raw.AuthoritySet[0]) || !strings.Contains(original, `1e-1`) || !slices.Equal(wrapper.Targets, r.Intent.TargetResources) {
			t.Fatalf("policy received wrong contextual input: %s (%v)", original, err)
		}
		return policy.Decide(ctx, original)
	})
	a.models[MissionResourceAccess] = model
	if err := a.ValidateJSON(context.Background(), data); err != nil || calls != 1 {
		t.Fatalf("original input: %v, calls=%d", err, calls)
	}
	after, err := parseAuthorityJSON(string(raw.AuthoritySet[0]))
	if err != nil || before != after {
		t.Fatal("original/JCS commitment changed")
	}
	for _, tc := range []struct{ name, from, to, stage string }{
		{"extension_commitment", `1e-1`, `2e-1`, "mission-authority-set"},
		{"intent_commitment", r.IntentHash, "sha-256:bad", "mission-intent"},
		{"authority_commitment", r.AuthorityHash, "sha-256:bad", "mission-authority-set"},
		{"missing_wire_member", `"grant_id":null,`, "", "shape"},
		{"duplicate", `"id":`, `"id":"duplicate","id":`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(string(data), tc.from) {
				t.Fatal("fixture replacement missing")
			}
			bad := []byte(strings.ReplaceAll(string(data), tc.from, tc.to))
			if err := a.ValidateJSON(context.Background(), bad); err == nil || !strings.Contains(err.Error(), tc.stage) {
				t.Fatalf("early gate = %v; want %q", err, tc.stage)
			}
			if calls != 1 {
				t.Fatal("policy reached before wire/consistency checks")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.ValidateJSON(ctx, data); !errors.Is(err, context.Canceled) {
		t.Fatalf("precancelled admission = %v; want context.Canceled", err)
	}
	t.Run("cancel_during_admission", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		calls := 0
		model.roles[0].decision = decisionFake(func(ctx context.Context, original string) (bool, error) {
			calls++
			cancel()
			allow, err := policy.Decide(ctx, original)
			if allow || !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled CEL = %v, %v; want false, context.Canceled", allow, err)
			}
			return allow, err
		})
		a.models[MissionResourceAccess] = model
		err := a.ValidateJSON(ctx, data)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "authority_set[0] artifact: authority model policy: authority CEL context:") || calls != 1 {
			t.Fatalf("cancelled admission = %v, calls=%d; want wrapped context.Canceled, calls=1", err, calls)
		}
	})
	large := consistentRecord(t)
	large.AuthoritySet[0].Extensions = jsontext.Value(`{"text":"` + strings.Repeat("x", authorityCELInputLimit) + `"}`)
	bindRecord(t, &large)
	if err := a.ValidateJSON(context.Background(), encodeIntent(t, large)); err == nil || !strings.Contains(err.Error(), "authority_set[0] artifact input exceeds") {
		t.Fatalf("byte bound: %v", err)
	}
	if err := (&recordAdmission{}).ValidateJSON(context.Background(), data); err == nil || !strings.Contains(err.Error(), "unconfigured") {
		t.Fatalf("zero admission: %v", err)
	}
	for _, tc := range []struct{ policy, stage string }{
		{`input.missing == true`, "authority CEL evaluate"},
		{`input.entry.unused == 0.1 || true`, "input conversion"},
	} {
		model.roles[0].decision, err = compileAuthorityCEL(tc.policy)
		if err != nil {
			t.Fatal(err)
		}
		a.models[MissionResourceAccess] = model
		if err := a.ValidateJSON(context.Background(), data); err == nil || !strings.Contains(err.Error(), tc.stage) {
			t.Fatalf("policy %s: %v; want %s", tc.policy, err, tc.stage)
		}
	}
}
