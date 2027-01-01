package kernel

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestResourceTargets(t *testing.T) {
	const east = "https://ops.example/infrastructure/east"
	const west = "https://ops.example/infrastructure/west"
	targets := []string{east, west}
	r := resourcePairRules{targets: [2]string{east, west}}
	h := pairHost{MissionResourceAccess, r}
	d := pairDomain{target: regionalTarget, narrow: true}
	e, w := pairWire(east, `"inspect"`), pairWire(west, `"inspect"`)
	both, restart := pairWire(east, `"inspect","restart"`), pairWire(east, `"restart"`)
	p := proposalSet{submittedJSON(e), submittedJSON(w)}
	c := ceilingSet{policyJSON(e), policyJSON(w)}
	wide := submittedJSON(both)
	check := func(p proposalSet, c ceilingSet, want ...string) {
		t.Helper()
		got, err := h.deriveTargets(t.Context(), targets, d, p, c)
		if err != nil || len(got) != len(want) {
			t.Fatalf("want %v, got %v, %v", want, got, err)
		}
		for i := range got {
			if got[i].originalJSON != want[i] {
				t.Fatalf("entry %d: want %s, got %s", i, want[i], got[i].originalJSON)
			}
		}
	}
	refuse := func(p proposalSet, c ceilingSet, want error) {
		t.Helper()
		got, err := h.deriveTargets(t.Context(), targets, d, p, c)
		if got != nil || !errors.Is(err, want) {
			t.Fatalf("want nil, %v; got %v, %v", want, got, err)
		}
	}
	// An explicit preview never inherits the private policy mapping fallback.
	for _, absent := range []proposalSet{nil, {}} {
		refuse(absent, c, errPairInvalid)
		mapped, err := h.deriveWithPolicy(t.Context(), east, absent, c, identityOnly)
		if err != nil || len(mapped) != 1 || mapped[0].originalJSON != e {
			t.Fatalf("private mapping lost: %v, %v", mapped, err)
		}
	}
	// A mismatched domain and rule configuration must fail before pairing.
	d.target = func(authorityJSON) (string, error) { return east, nil }
	refuse(p[:1], c, errPairEvaluation)
	d.target = regionalTarget
	check(p, c[:1], e)
	check(p, c[1:], w)
	check(proposalSet{p[1], p[0]}, c[:1], e)
	check(proposalSet{p[1], p[0]}, c, w, e)
	check(proposalSet{wide, p[1]}, ceilingSet{c[0], policyJSON(restart), c[0]}, e, restart, e)
	refuse(p[1:], c[:1], errNoOverlap)
	d.narrow = false
	check(p, ceilingSet{`{"actions":["inspect"],"resource":"` + east + `","type":"mission_resource_access"}`}, e)
	refuse(proposalSet{wide}, c, errNoOverlap)
	refuse(p, ceilingSet{policyJSON(both)}, errNoOverlap)
	d.narrow = true
	targets = targets[:1]
	check(p[:1], c, e)
	refuse(p, c, errPairInvalid)
	targets = targets[:2]

	// No transform may run until both complete sets pass preflight.
	h.rules = pairProbeRules{r, func(proposalEntry, ceilingEntry) (string, error) {
		t.Fatal("intersection before preflight")
		return "", nil
	}}
	refuse(proposalSet{p[0], "{"}, c[:1], errPairInvalid)
	bad := strings.TrimSuffix(w, "}") + `,"constraints":{"max_amount":{"amount":"1","currency":"USD"}}}`
	refuse(proposalSet{p[0], submittedJSON(bad)}, c[:1], errPairUnsupported)
	refuse(p[:1], ceilingSet{c[0], policyJSON(bad)}, errPairUnsupported)
	refuse(p[:1], ceilingSet{c[0], "{"}, errPairInvalid)
	refuse(slices.Repeat(p[:1], 5), slices.Repeat(c[1:], 13), errPairEvaluation)
	padded := e + strings.Repeat(" ", pairLimit-len(e))
	refuse(slices.Repeat(proposalSet{submittedJSON(padded)}, 64), c[:1], errPairInvalid)
	refuse(p[:1], slices.Repeat(ceilingSet{policyJSON(padded)}, 64), errPairInvalid)

	// Force a result allowed by just one operand at a time.
	h.rules = pairProbeRules{r, func(proposalEntry, ceilingEntry) (string, error) { return restart, nil }}
	refuse(p[:1], ceilingSet{policyJSON(both)}, errPairEvaluation)
	refuse(proposalSet{wide}, c[:1], errPairEvaluation)
	h.rules = pairProbeRules{r, func(proposalEntry, ceilingEntry) (string, error) { return padded, nil }}
	refuse(slices.Repeat(p[:1], 8), slices.Repeat(c[:1], 8), errPairEvaluation)
	h.rules = r
	check(slices.Repeat(p, 4), slices.Repeat(c, 4), slices.Repeat([]string{e, e, e, e, w, w, w, w}, 4)...)

	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("last containment")
	checks := 0
	h.rules = cancelOnContainment{r, func() {
		checks++
		if checks == 4 {
			cancel(cause)
		}
	}}
	got, err := h.deriveTargets(ctx, targets, d, p, c)
	if got != nil || !errors.Is(err, cause) || !errors.Is(err, errPairEvaluation) {
		t.Fatalf("late cancellation: %v, %v", got, err)
	}
}
