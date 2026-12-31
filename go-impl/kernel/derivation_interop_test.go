package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

// Compare the same operands as the two TS helpers. This private host has no
// configured mapping. An omitted or empty proposal is outside its contract.
func TestDerivationInterop(t *testing.T) {
	data, err := os.ReadFile("../interop/derivation.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Entries map[string]jsontext.Value `json:"entries"`
		Cases   []struct {
			Name     string   `json:"name"`
			Proposal []string `json:"proposal"`
			Ceiling  []string `json:"ceiling"`
			Go       []string `json:"go"`
			GoError  string   `json:"goError"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil || len(fixture.Cases) != 36 {
		t.Fatalf("derivation fixtures: %d cases, %v", len(fixture.Cases), err)
	}
	h := pairHost{MissionResourceAccess, resourcePairRules{targets: [2]string{pairBilling, "https://api.acme.example/archive"}}}
	refusals := map[string]error{"noOverlap": errNoOverlap, "invalid": errPairInvalid, "unsupported": errPairUnsupported}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			entry := func(name string) jsontext.Value {
				t.Helper()
				raw, ok := fixture.Entries[name]
				if !ok {
					t.Fatalf("unknown entry %q", name)
				}
				return raw
			}
			var submitted proposalSet
			if tc.Proposal != nil {
				submitted = make(proposalSet, len(tc.Proposal))
				for i, key := range tc.Proposal {
					submitted[i] = submittedJSON(entry(key))
				}
			}
			policy := make(ceilingSet, len(tc.Ceiling))
			for i, key := range tc.Ceiling {
				policy[i] = policyJSON(entry(key))
			}
			got, err := h.deriveSet(t.Context(), pairBilling, submitted, policy)
			if tc.GoError != "" {
				want := refusals[tc.GoError]
				if want == nil || tc.Go != nil || !errors.Is(err, want) || got != nil {
					t.Fatalf("want %s without output, got %#v, %v", tc.GoError, got, err)
				}
				return
			}
			if err != nil || len(tc.Go) == 0 || len(got) != len(tc.Go) {
				t.Fatalf("want %v, got %#v, %v", tc.Go, got, err)
			}
			for i, key := range tc.Go {
				want, err := core.CanonicalizeJSON(entry(key))
				if err != nil || got[i].canonical != want {
					t.Fatalf("fragment %d: want %s, got %s, %v", i, want, got[i].canonical, err)
				}
			}
		})
	}
}

// A later transform must not borrow a valid earlier proposal's higher cap.
// Both fragments satisfy the ceiling, but the second exceeds its own proposal.
func TestDerivationRejectsBorrowedProposalCap(t *testing.T) {
	h := resourceTestHost()
	rules := h.rules.(resourcePairRules)
	bare := pairWire(pairBilling, `"pay"`)
	cap := func(amount string) string {
		return pairConstraints(bare, `"max_amount":{"amount":"`+amount+`","currency":"EUR"}`)
	}
	high, low := cap("500"), cap("100")
	h.rules = pairProbeRules{rules, func(proposalEntry, ceilingEntry) (string, error) { return high, nil }}
	got, err := h.deriveSet(t.Context(), pairBilling, proposalSet{submittedJSON(high), submittedJSON(low)}, ceilingSet{policyJSON(bare)})
	if got != nil || !errors.Is(err, errPairEvaluation) || !strings.Contains(err.Error(), "outside proposal") {
		t.Fatalf("want proposal containment failure without partial output, got %#v, %v", got, err)
	}
}
