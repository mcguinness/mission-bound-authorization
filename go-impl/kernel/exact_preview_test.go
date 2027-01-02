package kernel_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"mission-bound-authorization/kernel"
)

func ExampleSubmissionConfig_WithPreview() {
	resource := kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "false", MaxInputBytes: 4096}
	const schema = `{"type":"object","required":["type","repo","pr"],"additionalProperties":false,
 "properties":{"type":{"const":"code_review"},"repo":{"type":"string"},"pr":{"type":"integer","minimum":1}}}`
	role := kernel.PreviewRoleConfig{Schema: schema, Policy: `input.entry.repo in input.target_resources`}
	review := kernel.SubmissionConfig{Type: "code_review", Schema: schema, Policy: "true", MaxInputBytes: 4096}.
		WithTarget("repo").WithPreview(kernel.PreviewConfig{Operation: kernel.PreviewExact, Ceiling: role, Candidate: role})
	rules, err := kernel.CompileSubmission(resource, review)
	if err != nil {
		fmt.Println(err)
		return
	}
	// Targets and proposal come from one admitted request. Policy supplies the ceiling.
	targets := []string{"https://git.example/project"}
	proposal := []byte(`[{"type":"code_review","repo":"https://git.example/project","pr":17}]`)
	ceiling := kernel.AuthorityCeiling(`[{"pr":17,"repo":"https://git.example/project","type":"code_review"}]`)
	got, err := rules.DeriveCandidate(context.Background(), proposal, targets, ceiling)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(got))
	other := kernel.AuthorityCeiling(`[{"pr":18,"repo":"https://git.example/project","type":"code_review"}]`)
	_, err = rules.DeriveCandidate(context.Background(), proposal, targets, other)
	fmt.Println("different PR refused", errors.Is(err, kernel.ErrNoOverlap))
	// Output:
	// [{"type":"code_review","repo":"https://git.example/project","pr":17}]
	// different PR refused true
}

func TestExactPreview(t *testing.T) {
	const schema = `{"type":"object","required":["type","repo","paths"],"additionalProperties":false,
 "properties":{"type":{"const":"review"},"repo":{"type":"string"},"paths":{"type":"array","items":{"type":"string"}},"limit":{"type":"number"}}}`
	cfg := kernel.SubmissionConfig{Type: "review", Schema: schema, Policy: `input.proposal.repo == "https://ops.example/east"`, MaxInputBytes: 4096}
	role := kernel.PreviewRoleConfig{Schema: schema, Policy: "true"}
	exact := kernel.PreviewConfig{Operation: kernel.PreviewExact, Ceiling: role, Candidate: role}
	resource := derivationConfig()
	for _, bad := range []kernel.SubmissionConfig{
		cfg.WithPreview(exact), cfg.WithTarget("type").WithPreview(exact),
		cfg.WithTarget("repo").WithPreview(kernel.PreviewConfig{}),
		cfg.WithTarget("repo").WithPreview(exact).WithPreview(exact),
		cfg.WithTarget("repo").WithPreview(kernel.PreviewConfig{Operation: kernel.PreviewExact, Ceiling: role}),
	} {
		if _, err := kernel.CompileSubmission(resource, bad); err == nil {
			t.Fatal("incomplete or ambiguous declaration accepted")
		}
	}
	cfg = cfg.WithTarget("repo")
	compile := func(custom kernel.SubmissionConfig) *kernel.SubmissionAdmission {
		t.Helper()
		a, err := kernel.CompileSubmission(resource, custom)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	const entry = `{"type":"review", "repo":"https://ops.example/east","paths":["a","b"]}`
	const reordered = `{"paths":["a","b"],"repo":"https://ops.example/east","type":"review"}`
	proposal := derivationArray(entry)
	check := func(a *kernel.SubmissionAdmission, p, c, want string, wantErr error) {
		t.Helper()
		got, err := a.DeriveCandidate(t.Context(), []byte(p), []string{eastTarget}, kernel.AuthorityCeiling(c))
		if !errors.Is(err, wantErr) || string(got) != want || err != nil && got != nil {
			t.Fatalf("got %s, %v; want %s, %v", got, err, want, wantErr)
		}
	}
	check(compile(cfg), proposal, proposal, "", kernel.ErrDerivationUnsupported)
	a := compile(cfg.WithPreview(exact))
	check(a, proposal, derivationArray(reordered), proposal, nil)
	// An unrelated ceiling need not satisfy the proposal's CEL rule.
	west := strings.Replace(entry, eastTarget, westTarget, 1)
	check(a, proposal, derivationArray(west, entry), proposal, nil)
	check(a, derivationArray(west), proposal, "", kernel.ErrDerivationInvalid)
	check(a, proposal, derivationArray(strings.Replace(entry, `"a","b"`, `"b","a"`, 1)), "", kernel.ErrNoOverlap)
	check(a, proposal, derivationArray(strings.Replace(entry, "}", `,"limit":0}`, 1)), "", kernel.ErrNoOverlap)
	for _, bad := range []string{`{"type":"review","repo":"https://ops.example/east"}`, strings.Replace(entry, "}", `,"limit":9007199254740993}`, 1)} {
		check(a, proposal, derivationArray(entry, bad), "", kernel.ErrDerivationInvalid)
		check(a, derivationArray(entry, bad), proposal, "", kernel.ErrDerivationInvalid)
	}
	check(a, proposal, derivationArray(entry, eastRead), "", kernel.ErrDerivationUnsupported)
	check(a, derivationArray(eastRead, entry), proposal, "", kernel.ErrDerivationUnsupported)
	repeat := func(n int) string { return "[" + strings.Repeat(entry+",", n-1) + entry + "]" }
	check(a, repeat(8), repeat(8), repeat(64), nil)
	check(a, repeat(8), repeat(9), "", kernel.ErrDerivationEvaluation)
	deny := exact
	deny.Ceiling.Policy = "false"
	check(compile(cfg.WithPreview(deny)), proposal, proposal, "", kernel.ErrDerivationInvalid)
	deny = exact
	deny.Candidate.Policy = "false"
	check(compile(cfg.WithPreview(deny)), proposal, proposal, "", kernel.ErrDerivationEvaluation)
	deny.Candidate.Policy = strings.Repeat(`[0,1,2,3,4,5,6,7,8,9].all(x, `, 5) + `input.entry.paths[0] == "a"` + strings.Repeat(")", 5)
	costly := compile(cfg.WithPreview(deny))
	got, err := costly.DeriveCandidate(t.Context(), []byte(proposal), []string{eastTarget}, kernel.AuthorityCeiling(proposal))
	if got != nil || !errors.Is(err, kernel.ErrCELBudgetExhausted) || !errors.Is(err, kernel.ErrDerivationEvaluation) {
		t.Fatalf("candidate evaluation budget: %s %v", got, err)
	}
}
