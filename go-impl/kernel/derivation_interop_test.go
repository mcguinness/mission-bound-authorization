package kernel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

// Compare the same operands as the two TS helpers. The fixture selects
// native narrowing and a trusted ceiling independent of the proposal.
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
	refusals := map[string]error{
		"noOverlap": errNoOverlap, "invalid": errPairInvalid, "unsupported": errPairUnsupported,
		"mappingDenied": errMappingDenied, "currencyConflict": errPairCurrencyConflict,
	}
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
			got, err := h.deriveWithPolicy(t.Context(), pairBilling, submitted, policy, nativeNarrowing)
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

func TestUndeclaredNarrowing(t *testing.T) {
	h := resourceTestHost()
	h.rules = pairProbeRules{h.rules.(resourcePairRules), func(proposalEntry, ceilingEntry) (string, error) {
		t.Fatal("undeclared narrowing called a transform")
		return "", nil
	}}
	a := pairWire(pairBilling, `"read","pay"`)
	reordered := `{"actions":["read","pay"], "resource":"` + pairBilling + `","type":"mission_resource_access"}`
	submitted := proposalSet{submittedJSON(reordered)}
	got, err := h.deriveWithPolicy(t.Context(), pairBilling, submitted, ceilingSet{policyJSON(a)}, identityOnly)
	if err != nil || len(got) != 1 || got[0].originalJSON != reordered {
		t.Fatalf("want unchanged proposal, got %#v, %v", got, err)
	}
	for _, different := range []string{
		pairWire(pairBilling, `"pay","read"`), pairWire(pairBilling, `"pay"`),
		strings.TrimSuffix(a, "}") + `,"constraints":{}}`,
		pairConstraints(a, `"max_amount":{"amount":"100","currency":"EUR"}`),
	} {
		got, err := h.deriveWithPolicy(t.Context(), pairBilling, submitted, ceilingSet{policyJSON(different)}, identityOnly)
		if got != nil || !errors.Is(err, errNoOverlap) {
			t.Fatalf("nonidentical bound %s: %#v, %v", different, got, err)
		}
	}
}

func TestIdentityStillValidatesAndChecksBothBounds(t *testing.T) {
	h := resourceTestHost()
	bad := pairWire(pairBilling, `"pay","pay"`)
	good := pairWire(pairBilling, `"pay"`)
	for _, raw := range []string{bad, good} {
		got, err := h.deriveWithPolicy(t.Context(), pairBilling, proposalSet{submittedJSON(raw)}, ceilingSet{policyJSON(raw), policyJSON(bad)}, identityOnly)
		if got != nil || !errors.Is(err, errPairInvalid) {
			t.Fatalf("invalid entry escaped validation: %#v, %v", got, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	checks := 0
	h.rules = cancelOnContainment{h.rules.(resourcePairRules), func() {
		checks++
		if checks == 4 {
			cancel()
		}
	}}
	got, err := h.deriveWithPolicy(ctx, pairBilling, nil, ceilingSet{policyJSON(good), policyJSON(good)}, identityOnly)
	if checks != 4 || got != nil || !errors.Is(err, context.Canceled) || !errors.Is(err, errPairEvaluation) {
		t.Fatalf("canceled after %d checks: %#v, %v", checks, got, err)
	}
}

func TestMappingGuards(t *testing.T) {
	h := resourceTestHost()
	a := policyJSON(pairWire(pairBilling, `"pay"`))
	other := policyJSON(pairWire(pairRepo, `"read"`))
	many := make(ceilingSet, maxPairEvaluations)
	for i := range many {
		many[i] = a
	}
	for _, mode := range []narrowingMode{nativeNarrowing, identityOnly} {
		got, err := h.deriveWithPolicy(t.Context(), pairBilling, nil, many, mode)
		if err != nil || len(got) != len(many) {
			t.Fatalf("mapping at limit: %d, %v", len(got), err)
		}
		got, err = h.deriveWithPolicy(t.Context(), pairBilling, nil, ceilingSet{other, a, other}, mode)
		if err != nil || len(got) != 1 || got[0].originalJSON != string(a) {
			t.Fatalf("target selection: %#v, %v", got, err)
		}
	}
	for _, tc := range []struct {
		policy ceilingSet
		mode   narrowingMode
		want   error
	}{
		{nil, identityOnly, errPairEvaluation},
		{ceilingSet{a}, narrowingMode(99), errPairEvaluation},
		{append(many, other), nativeNarrowing, errPairEvaluation},
		{ceilingSet{a, policyJSON(pairWire(pairRepo, `"bad","bad"`))}, identityOnly, errPairInvalid},
	} {
		got, err := h.deriveWithPolicy(t.Context(), pairBilling, nil, tc.policy, tc.mode)
		if got != nil || !errors.Is(err, tc.want) {
			t.Fatalf("want %v without output, got %#v, %v", tc.want, got, err)
		}
	}
}

func TestReviewPolicyDerivation(t *testing.T) {
	h := pairHost{reviewPairType, reviewPairRules{}}
	other := policyJSON(strings.Replace(reviewComment, reviewRepo, "other-repo", 1))
	for _, mode := range []narrowingMode{identityOnly, nativeNarrowing} {
		got, err := h.deriveWithPolicy(t.Context(), reviewRepo, nil, ceilingSet{other, reviewComment}, mode)
		if err != nil || len(got) != 1 || got[0].originalJSON != reviewComment {
			t.Fatalf("review mapping: %#v, %v", got, err)
		}
	}
	got, err := h.deriveWithPolicy(t.Context(), reviewRepo, proposalSet{reviewTests}, ceilingSet{reviewLint}, identityOnly)
	if got != nil || !errors.Is(err, errNoOverlap) {
		t.Fatalf("undeclared review transform: %#v, %v", got, err)
	}
}
