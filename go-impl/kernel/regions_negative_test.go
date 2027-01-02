package kernel_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"mission-bound-authorization/kernel"
)

func TestRegionalDerivationRefusesInvalidInputs(t *testing.T) {
	intent, proposal := regionalRequest(t)
	policy := []string{eastInspect, westInspect}
	const outside = "https://ops.example/infrastructure/north"
	outsideProposal := bytes.Replace(proposal, []byte(westURI), []byte(outside), 1)
	malformed := strings.ReplaceAll(westInspect, westURI, outside)
	malformed = strings.Replace(malformed, `"inspect"`, `"inspect","inspect"`, 1)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	for _, tc := range []struct {
		name     string
		ctx      context.Context
		proposal []byte
		policy   []string
	}{
		{"proposal outside intent", t.Context(), outsideProposal, policy},
		{"invalid late policy outside intent", t.Context(), proposal, append(slices.Clone(policy), malformed)},
		{"canceled", canceled, proposal, policy},
		{"present null", t.Context(), []byte("null"), policy},
		{"present zero bytes", t.Context(), []byte{}, policy},
		{"missing policy", t.Context(), proposal, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidates, missing, err := kernel.DeriveRegions(tc.ctx, intent, tc.proposal, tc.policy)
			if err == nil || candidates != nil || missing != nil {
				t.Fatalf("want refusal without output, got %v, %v, %v", candidates, missing, err)
			}
			if tc.ctx == canceled && !errors.Is(err, context.Canceled) {
				t.Fatalf("want cancellation cause, got %v", err)
			}
		})
	}
	westUSD := strings.TrimSuffix(westInspect, "}") + `,"constraints":{"max_amount":{"amount":"10","currency":"USD"}}}`
	westEUR := strings.Replace(westUSD, `"USD"`, `"EUR"`, 1)
	conflict := []byte("[" + eastInspect + "," + westUSD + "]")
	candidates, missing, err := kernel.DeriveRegions(t.Context(), intent, conflict, []string{eastInspect, westEUR})
	if err == nil || !strings.Contains(err.Error(), "currencies differ") || candidates != nil || missing != nil {
		t.Fatalf("want second-target conflict without east output, got %v, %v, %v", candidates, missing, err)
	}
}

func TestRegionalDerivationBudgetsAcrossTargets(t *testing.T) {
	intent, proposal := regionalRequest(t)
	// The pair limit is 64. One proposal against 33 policy entries fits;
	// two proposals against the same snapshot need 66 pair slots.
	policy := slices.Repeat([]string{eastInspect, westInspect}, 16)
	if got, missing, err := kernel.DeriveRegions(t.Context(), intent, proposal, policy); err != nil || len(got) != len(policy) || len(missing) != 0 {
		t.Fatalf("want both targets at the pair budget, got %v, %v, %v", got, missing, err)
	}
	policy = append(policy, eastInspect)
	for _, entry := range []string{eastInspect, westInspect} {
		got, _, err := kernel.DeriveRegions(t.Context(), intent, []byte("["+entry+"]"), policy)
		if err != nil || len(got) == 0 {
			t.Fatalf("want candidates for a single proposal, got %v, %v", got, err)
		}
	}
	got, missing, err := kernel.DeriveRegions(t.Context(), intent, proposal, policy)
	if err == nil || !strings.Contains(err.Error(), "budget") || got != nil || missing != nil {
		t.Fatalf("want budget refusal without output, got %v, %v, %v", got, missing, err)
	}
}
