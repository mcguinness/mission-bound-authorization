package kernel

import (
	"context"
	"errors"
	"testing"
)

func TestResourceSet(t *testing.T) {
	h := resourceTestHost()
	a, b := pairWire(pairBilling, `"a"`), pairWire(pairBilling, `"b"`)
	ab := pairWire(pairBilling, `"a","b"`)
	other := policyJSON(pairWire(pairRepo, `"a"`))
	p := proposalSet{submittedJSON(ab), submittedJSON(a)}
	c := ceilingSet{other, policyJSON(b), policyJSON(a)}
	got, err := h.deriveSet(t.Context(), pairBilling, p, c)
	if err != nil || len(got) != 3 || got[0].originalJSON != b || got[1].originalJSON != a || got[2].originalJSON != a {
		t.Fatalf("want separate ordered fragments b,a,a; got %#v, %v", got, err)
	}
	if got, err := h.deriveSet(t.Context(), pairBilling, p, c[:1]); got != nil || !errors.Is(err, errNoOverlap) {
		t.Fatalf("disjoint: %#v, %v", got, err)
	}
	many := make(ceilingSet, maxPairEvaluations/len(p))
	for i := range many {
		many[i] = policyJSON(a)
	}
	if got, err := h.deriveSet(t.Context(), pairBilling, p, many); err != nil || len(got) != maxPairEvaluations {
		t.Fatalf("at budget: %d, %v", len(got), err)
	}
	r := h.rules.(resourcePairRules)
	h.rules = pairProbeRules{r, func(proposalEntry, ceilingEntry) (string, error) {
		t.Fatal("intersection before both sets validated")
		return "", nil
	}}
	for _, tc := range []struct {
		p    proposalSet
		c    ceilingSet
		want error
	}{
		{nil, c, errPairInvalid}, {p, nil, errPairInvalid},
		{append(p, "{"), c, errPairInvalid},
		{p, append(c, policyJSON(pairWire(pairRepo, `"a","a"`))), errPairInvalid},
		{p, append(c, policyJSON(pairWire(pairRepo, `"a.*"`))), errPairUnsupported},
		{p, append(many, other), errPairEvaluation},
	} {
		if got, err := h.deriveSet(t.Context(), pairBilling, tc.p, tc.c); got != nil || !errors.Is(err, tc.want) {
			t.Fatalf("want nil, %v; got %#v, %v", tc.want, got, err)
		}
	}
	late := errors.New("second transform failed")
	h.rules = pairProbeRules{r, func(_ proposalEntry, ceiling ceilingEntry) (string, error) {
		if ceiling.originalJSON == a {
			return "", late
		}
		return b, nil
	}}
	if got, err := h.deriveSet(t.Context(), pairBilling, p[:1], c[1:]); got != nil || !errors.Is(err, errPairEvaluation) || !errors.Is(err, late) {
		t.Fatalf("late failure must discard earlier match: %#v, %v", got, err)
	}
	// The second ceiling cannot borrow b from the first, even though the proposal permits it.
	h.rules = pairProbeRules{r, func(proposalEntry, ceilingEntry) (string, error) { return b, nil }}
	if got, err := h.deriveSet(t.Context(), pairBilling, p[:1], c[1:]); got != nil || !errors.Is(err, errPairEvaluation) {
		t.Fatalf("late widening must discard earlier match: %#v, %v", got, err)
	}
}

type cancelOnContainment struct {
	resourcePairRules
	cancel func()
}

func (r cancelOnContainment) contains(ref authorityJSON, candidate candidateEntry) (bool, error) {
	r.cancel()
	return r.resourcePairRules.contains(ref, candidate)
}

func TestResourceSetCancellation(t *testing.T) {
	h := resourceTestHost()
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("interrupted during final containment")
	checks := 0
	h.rules = cancelOnContainment{h.rules.(resourcePairRules), func() {
		checks++
		if checks == 4 {
			cancel(cause)
		}
	}}
	a := pairWire(pairBilling, `"a"`)
	for _, host := range []pairHost{h, {}} {
		got, err := host.deriveSet(ctx, pairBilling, proposalSet{submittedJSON(a)}, ceilingSet{policyJSON(a), policyJSON(a)})
		if got != nil || !errors.Is(err, cause) || !errors.Is(err, errPairEvaluation) {
			t.Fatalf("expected cancellation with no authority: %#v, %v", got, err)
		}
	}
}
