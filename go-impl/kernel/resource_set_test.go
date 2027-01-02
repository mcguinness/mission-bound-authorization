package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

func TestResourceAmounts(t *testing.T) {
	h := resourceTestHost()
	bare := pairWire(pairBilling, `"pay"`)
	withCap := func(raw string) string {
		return bare[:len(bare)-1] + `,"constraints":{"max_amount":` + raw + `}}`
	}
	eur := func(amount string) string {
		return withCap(`{"amount":"` + amount + `","currency":"EUR"}`)
	}
	low, high := eur("100.00"), eur("500")
	usd := withCap(`{"amount":"500","currency":"USD"}`)
	for _, tc := range []struct{ p, c, want string }{
		{low, high, low}, {high, low, low}, {bare, low, low}, {low, bare, low},
		{eur("00100.0"), low, eur("00100.0")}, {low, eur("0"), eur("0")},
		{eur("9007199254740993"), eur("9007199254740992"), eur("9007199254740992")},
		{eur("1.000000000000000002"), eur("1.000000000000000001"), eur("1.000000000000000001")},
	} {
		got, err := h.derive(t.Context(), pairBilling, submittedJSON(tc.p), policyJSON(tc.c))
		if err != nil || got.originalJSON != tc.want {
			t.Fatalf("got %s, %v; want %s", got.originalJSON, err, tc.want)
		}
	}
	for _, bounds := range [][2]string{{low, high}, {high, low}, {low, eur("100")}} {
		got, err := h.derive(t.Context(), pairBilling, submittedJSON(bounds[0]), policyJSON(bounds[1]))
		const golden = `{"actions":["pay"],"constraints":{"max_amount":{"amount":"100.00","currency":"EUR"}},"resource":"https://api.acme.example/billing","type":"mission_resource_access"}`
		if err != nil || got.originalJSON != low || got.canonical != golden {
			t.Fatalf("unexpected monetary commitment input: %#v, %v", got, err)
		}
	}
	p := proposalSet{submittedJSON(high)}
	c := ceilingSet{policyJSON(low)}
	if got, err := h.deriveSet(t.Context(), pairBilling, p, ceilingSet{c[0], policyJSON(usd)}); got != nil ||
		!errors.Is(err, errPairCurrencyConflict) || errors.Is(err, errNoOverlap) || errors.Is(err, errPairEvaluation) {
		t.Fatalf("want currency conflict with no candidates: %#v, %v", got, err)
	}
	for _, disjoint := range []string{
		strings.Replace(usd, pairBilling, pairRepo, 1),
		strings.Replace(usd, `"pay"`, `"read"`, 1),
	} {
		if got, err := h.deriveSet(t.Context(), pairBilling, p, ceilingSet{policyJSON(disjoint)}); got != nil || !errors.Is(err, errNoOverlap) {
			t.Fatalf("disjoint currencies: %#v, %v", got, err)
		}
		got, err := h.deriveSet(t.Context(), pairBilling, p, ceilingSet{policyJSON(disjoint), c[0]})
		if err != nil || len(got) != 1 || got[0].originalJSON != low {
			t.Fatalf("want only matching sibling: %#v, %v", got, err)
		}
	}
	for _, raw := range []string{`null`, `{}`, `{"amount":1,"currency":"EUR"}`, `{"amount":"1","currency":"eur"}`,
		`{"amount":"1","currency":"EUR\n"}`, `{"amount":"1","currency":"EUR","extra":true}`,
		`{"amount":"-1","currency":"EUR"}`, `{"amount":"1e2","currency":"EUR"}`, `{"amount":"1.1234567890123456789","currency":"EUR"}`} {
		bad := withCap(raw)
		if got, err := h.deriveSet(t.Context(), pairBilling, append(p, submittedJSON(bad)), c); got != nil || !errors.Is(err, errPairInvalid) {
			t.Fatalf("bad proposal %s: %#v, %v", raw, got, err)
		}
		if got, err := h.deriveSet(t.Context(), pairBilling, p, append(c, policyJSON(bad))); got != nil || !errors.Is(err, errPairInvalid) {
			t.Fatalf("bad ceiling %s: %#v, %v", raw, got, err)
		}
	}
	r := h.rules.(resourcePairRules)
	for _, wrong := range []string{bare, high, usd} {
		h.rules = pairProbeRules{r, func(proposalEntry, ceilingEntry) (string, error) { return wrong, nil }}
		for _, bounds := range [][2]string{{low, bare}, {bare, low}} {
			got, err := h.derive(t.Context(), pairBilling, submittedJSON(bounds[0]), policyJSON(bounds[1]))
			if got != (candidateEntry{}) || !errors.Is(err, errPairEvaluation) {
				t.Fatalf("widened candidate %s: %#v, %v", wrong, got, err)
			}
		}
	}
}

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

func TestResourceSetCommitments(t *testing.T) {
	h := pairSetTestHost(pairBilling, "pay", "vendors")
	const issuer = "https://as.example.com"
	const low = `{"type":"mission_resource_access","resource":"https://api.acme.example/billing","actions":["pay"],"constraints":{"max_amount":{"amount":"100","currency":"USD"},"vendors":["Acme"]}}`
	const high = `{"type":"mission_resource_access","resource":"https://api.acme.example/billing","actions":["pay"],"constraints":{"max_amount":{"amount":"500","currency":"USD"},"vendors":["Acme"]}}`
	const canonicalLow = `{"actions":["pay"],"constraints":{"max_amount":{"amount":"100","currency":"USD"},"vendors":["Acme"]},"resource":"https://api.acme.example/billing","type":"mission_resource_access"}`
	const canonicalHigh = `{"actions":["pay"],"constraints":{"max_amount":{"amount":"500","currency":"USD"},"vendors":["Acme"]},"resource":"https://api.acme.example/billing","type":"mission_resource_access"}`
	check := func(t *testing.T, typ, goldenType, raw, canonical string) {
		t.Helper()
		got, err := core.ComputeAnchor(typ, issuer, []jsontext.Value{jsontext.Value(raw)})
		digest := sha256.Sum256([]byte(`{"iss":"` + issuer + `","typ":"` + goldenType + `","value":[` + canonical + `]}`))
		want := "sha-256:" + base64.RawURLEncoding.EncodeToString(digest[:])
		if err != nil || string(got) != want {
			t.Fatalf("%s commitment = %q, %v; want %q", typ, got, err, want)
		}
	}
	for _, tc := range []struct{ name, proposal, ceiling, canonicalProposal string }{
		{"100-under-500", low, high, canonicalLow},
		{"500-under-100", high, low, canonicalHigh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, c := proposalSet{submittedJSON(tc.proposal)}, ceilingSet{policyJSON(tc.ceiling)}
			beforeP, beforeC := slices.Clone(p), slices.Clone(c)
			check(t, core.TypeProposedAuthority, "mission-proposed-authority", string(p[0]), tc.canonicalProposal)
			got, err := h.deriveSet(t.Context(), pairBilling, p, c)
			if !slices.Equal(p, beforeP) || !slices.Equal(c, beforeC) {
				t.Fatalf("deriveSet changed its inputs: proposal %q, ceiling %q", p, c)
			}
			if err != nil || len(got) != 1 || got[0].originalJSON != low || got[0].canonical != canonicalLow {
				t.Fatalf("want one exact Acme USD 100 pay entry; got %#v, %v", got, err)
			}
			check(t, core.TypeAuthoritySet, "mission-authority-set", got[0].originalJSON, canonicalLow)
		})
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
