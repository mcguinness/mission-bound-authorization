package kernel_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"mission-bound-authorization/kernel"
)

const (
	eastTarget = "https://ops.example/east"
	westTarget = "https://ops.example/west"
	eastRead   = `{"type":"mission_resource_access","resource":"` + eastTarget + `","actions":["inspect"]}`
	westRead   = `{"type":"mission_resource_access","resource":"` + westTarget + `","actions":["inspect"]}`
	eastWrite  = `{"type":"mission_resource_access","resource":"` + eastTarget + `","actions":["restart"]}`
	eastBoth   = `{"type":"mission_resource_access","resource":"` + eastTarget + `","actions":["restart","inspect"]}`
)

func derivationArray(entries ...string) string { return "[" + strings.Join(entries, ",") + "]" }

func derivationConfig() kernel.SubmissionConfig {
	return kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: `{}`, Policy: "true", MaxInputBytes: 65536}
}

func compileDerivation(t *testing.T, c kernel.SubmissionConfig) *kernel.SubmissionAdmission {
	t.Helper()
	a, err := kernel.CompileSubmission(c)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestDeriveCandidate(t *testing.T) {
	cfg := derivationConfig()
	identity, narrowing := compileDerivation(t, cfg), compileDerivation(t, cfg.WithResourceActionNarrowing())
	targets := []string{eastTarget, westTarget}
	check := func(a *kernel.SubmissionAdmission, p, c, want string) {
		t.Helper()
		proposal, ceiling := []byte(p), kernel.AuthorityCeiling(c)
		for range 2 {
			got, err := a.DeriveCandidate(t.Context(), proposal, targets, ceiling)
			if err != nil || string(got) != want {
				t.Fatalf("got %s, %v; want %s", got, err, want)
			}
			wire, err := json.Marshal(got)
			if err != nil || string(wire) != want {
				t.Fatalf("candidate JSON = %s, %v", wire, err)
			}
			clear(got)
		}
		if string(proposal) != p || string(ceiling) != c {
			t.Fatal("derivation changed an operand")
		}
	}
	var ceiling kernel.AuthorityCeiling
	wire := []byte(derivationArray(eastRead))
	if err := json.Unmarshal(wire, &ceiling); err != nil {
		t.Fatal(err)
	}
	clear(wire)
	if wire, err := json.Marshal(ceiling); err != nil || string(wire) != derivationArray(eastRead) {
		t.Fatalf("ceiling JSON = %s, %v", wire, err)
	}
	check(identity, derivationArray(westRead, eastRead), string(ceiling), derivationArray(eastRead))
	check(identity, derivationArray(eastRead), derivationArray(eastRead, westRead), derivationArray(eastRead))
	check(identity, derivationArray(westRead, eastRead), derivationArray(`{"actions":["inspect"],"resource":"`+eastTarget+`","type":"mission_resource_access"}`, westRead), derivationArray(westRead, eastRead))
	check(narrowing, derivationArray(westRead, eastBoth), derivationArray(eastRead, eastWrite, eastRead, westRead), derivationArray(westRead, eastRead, eastWrite, eastRead))
	check(narrowing, derivationArray(eastBoth), derivationArray(strings.Repeat(eastBoth+",", 63)+eastBoth), derivationArray(strings.Repeat(eastBoth+",", 63)+eastBoth))
	maxProposal := derivationArray(strings.Repeat(eastRead+",", 63) + eastRead)
	check(identity, maxProposal, derivationArray(eastRead), maxProposal)
	fourActions := strings.Replace(eastRead, `["inspect"]`, `["inspect","restart","start","stop"]`, 1)
	check(narrowing, derivationArray(fourActions)+" \t\r\n", derivationArray(eastRead), derivationArray(eastRead))
}

func TestDeriveCandidateRefusals(t *testing.T) {
	cfg := derivationConfig()
	a := compileDerivation(t, cfg)
	cfg.Policy = `input.proposal.resource != "` + westTarget + `"`
	denyWest := compileDerivation(t, cfg)
	cfg.Policy = `input.proposal.secret == "private-policy"`
	broken := compileDerivation(t, cfg)
	// The default budget is public-path behavior; no test-only configuration.
	cfg.Policy = strings.Repeat(`[0,1,2,3,4,5,6,7,8,9].all(x, `, 5) + `input.proposal.actions[0] == "inspect"` + strings.Repeat(")", 5)
	costly := compileDerivation(t, cfg)
	narrowing := compileDerivation(t, derivationConfig().WithResourceActionNarrowing())
	custom := derivationConfig()
	custom.Type = "code_review"
	if _, err := kernel.CompileSubmission(derivationConfig(), custom.WithResourceActionNarrowing()); err == nil {
		t.Fatal("narrowing accepted for custom type")
	}
	withMember := func(entry, member string) string { return strings.TrimSuffix(entry, "}") + "," + member + "}" }
	unsupported := withMember(westRead, `"constraints":{}`)
	invalid, unsupportedErr := kernel.ErrDerivationInvalid, kernel.ErrDerivationUnsupported
	e := derivationArray(eastRead)
	withActions := func(actions string) string {
		return derivationArray(strings.Replace(eastRead, `["inspect"]`, actions, 1))
	}
	many := func(entry string, n int) string { return derivationArray(strings.Repeat(entry+",", n-1) + entry) }
	atCount := strings.TrimSuffix(many(eastRead, 64), "]")
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("private cancellation cause")
	cancel(cause)
	for _, tc := range []struct {
		name, proposal, ceiling string
		a                       *kernel.SubmissionAdmission
		want                    error
	}{
		{"omitted proposal", "", e, a, unsupportedErr},
		{"empty proposal", "[]", e, a, unsupportedErr},
		{"null proposal", "null", e, a, invalid},
		{"missing ceiling", e, "", a, invalid},
		{"empty ceiling", e, "[]", a, invalid},
		{"disjoint target", derivationArray(westRead), e, a, kernel.ErrNoOverlap},
		{"no implicit narrowing", derivationArray(eastBoth), e, a, kernel.ErrNoOverlap},
		{"no implicit widening", e, derivationArray(eastBoth), a, kernel.ErrNoOverlap},
		{"unsupported proposal sibling", derivationArray(eastRead, unsupported), e, a, unsupportedErr},
		{"unsupported ceiling sibling", e, derivationArray(eastRead, unsupported), a, unsupportedErr},
		{"unexpected type", e, derivationArray(eastRead, `{"type":"code_review"}`), a, unsupportedErr},
		{"wildcard action", e, derivationArray(eastRead, strings.Replace(westRead, "inspect", "inspect.*", 1)), a, unsupportedErr},
		{"duplicate member", e, derivationArray(eastRead, `{"type":"x","type":"y"}`), a, invalid},
		{"explicit exact", derivationArray(withMember(eastRead, `"resource_match":"exact"`)), e, narrowing, unsupportedErr},
		{"explicit prefix", e, derivationArray(withMember(eastRead, `"resource_match":"prefix"`)), narrowing, unsupportedErr},
		{"delegation", e, derivationArray(withMember(eastRead, `"delegation":{"max_depth":0}`)), narrowing, unsupportedErr},
		{"duplicate actions", withActions(`["inspect","inspect"]`), e, a, invalid},
		{"no actions", withActions(`[]`), e, a, invalid},
		{"too many actions", e, withActions(`["inspect","restart","stop","start","read"]`), a, invalid},
		{"malformed ceiling sibling", e, derivationArray(eastRead, `{"type":"mission_resource_access","resource":"not-a-uri","actions":["inspect"]}`), a, invalid},
		{"target boundary", derivationArray(eastRead, strings.Replace(westRead, westTarget, westTarget+"/child", 1)), e, a, invalid},
		{"admission denies unmatched proposal", derivationArray(eastRead, westRead), e, denyWest, invalid},
		{"CEL evaluation", e, e, broken, kernel.ErrDerivationEvaluation},
		{"CEL budget exhaustion", e, e, costly, kernel.ErrCELBudgetExhausted},
		{"proposal count", many(eastRead, 65), e, a, invalid},
		{"pair budget includes unrelated entries", e, derivationArray(strings.Repeat(westRead+",", 64) + eastRead), a, kernel.ErrDerivationEvaluation},
		{"remaining ceiling budget", many(eastRead, 3), many(westRead, 22), a, kernel.ErrDerivationEvaluation},
		{"missing close at count limit", atCount, e, a, invalid},
		{"trailing comma at count limit", atCount + ",]", e, a, invalid},
		{"trailing proposal value", e + ` []`, e, a, invalid},
		{"trailing ceiling garbage", e, e + " x", a, invalid},
		{"trailing empty proposal value", `[] null`, e, a, invalid},
		{"non-JSON trailing whitespace", e, e + "\v", a, invalid},
		{"wire size includes whitespace", e, e + strings.Repeat(" ", 65536), a, invalid},
		{"entry size", derivationArray(strings.Replace(eastRead, "{", "{"+strings.Repeat(" ", 1024), 1)), e, a, invalid},
		{"unconfigured", e, e, nil, kernel.ErrDerivationEvaluation},
		{"cancellation", e, e, a, cause},
	} {
		t.Run(tc.name, func(t *testing.T) {
			callCtx := t.Context()
			if tc.want == cause {
				callCtx = ctx
			}
			got, err := tc.a.DeriveCandidate(callCtx, []byte(tc.proposal), []string{eastTarget, westTarget}, kernel.AuthorityCeiling(tc.ceiling))
			if got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %s, %v; want nil, %v", got, err, tc.want)
			}
			if strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), westTarget) {
				t.Fatalf("diagnostic exposed input: %v", err)
			}
			if tc.want == cause && (!errors.Is(err, context.Canceled) || !errors.Is(err, kernel.ErrDerivationEvaluation)) {
				t.Fatalf("lost cancellation category: %v", err)
			}
			if tc.want == kernel.ErrCELBudgetExhausted && !errors.Is(err, kernel.ErrDerivationEvaluation) {
				t.Fatalf("lost CEL evaluation category: %v", err)
			}
		})
	}
}
