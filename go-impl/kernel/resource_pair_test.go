package kernel

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Exact test targets: the Acme billing API and a repository API.
const pairBilling = `https://api.acme.example/billing`
const pairRepo = `https://code.example/repos/acme/demo`

func resourceTestHost() pairHost {
	return pairHost{MissionResourceAccess, resourcePairRules{targets: [2]string{pairBilling, pairRepo}}}
}

func pairWire(resource, actions string) string {
	return `{"type":"mission_resource_access","resource":"` + resource + `","actions":[` + actions + `]}`
}

type pairProbeRules struct {
	resourcePairRules
	transform func(proposalEntry, ceilingEntry) (string, error)
}

func (r pairProbeRules) intersect(p proposalEntry, c ceilingEntry) (string, error) {
	return r.transform(p, c)
}

func TestResourcePair(t *testing.T) {
	h := resourceTestHost()
	invoice, both := pairWire(pairBilling, `"invoices.read"`), pairWire(pairBilling, `"invoices.read","vendors.read"`)
	for _, tc := range []struct{ name, target, p, c, want string }{
		{"invoice", pairBilling, both, invoice, invoice},
		{"invoice reverse", pairBilling, invoice, both, invoice},
		{"invoice reordered", pairBilling, pairWire(pairBilling, `"vendors.read","invoices.read"`), invoice, invoice},
		{"partial overlap", pairBilling, pairWire(pairBilling, `"a","b","c"`), pairWire(pairBilling, `"c","b","d"`), pairWire(pairBilling, `"b","c"`)},
		{"partial reverse", pairBilling, pairWire(pairBilling, `"c","b","d"`), pairWire(pairBilling, `"a","b","c"`), pairWire(pairBilling, `"c","b"`)},
		{"repository", pairRepo, pairWire(pairRepo, `"pull_requests.comment","pull_requests.read"`), pairWire(pairRepo, `"pull_requests.read","pull_requests.comment"`), pairWire(pairRepo, `"pull_requests.comment","pull_requests.read"`)},
		{"repository denial", pairRepo, pairWire(pairRepo, `"pull_requests.comment"`), pairWire(pairRepo, `"pull_requests.read"`), ""},
		{"cross resource denial", pairBilling, invoice, pairWire(pairRepo, `"invoices.read"`), ""},
		{"max input bytes", pairBilling, invoice + strings.Repeat(" ", pairLimit-len(invoice)), both, invoice},
		{"max literal bounds", pairBilling, pairWire(pairBilling, `"`+strings.Repeat("x", 64)+`","b","c","d"`), pairWire(pairBilling, `"d"`), pairWire(pairBilling, `"d"`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := h.derive(t.Context(), tc.target, submittedJSON(tc.p), policyJSON(tc.c)); err != nil || got.originalJSON != tc.want || tc.want == "" && got != (candidateEntry{}) {
				t.Fatalf("got %#v, %v; want %s", got, err, tc.want)
			}
		})
	}
	p := ` {"actions" : ["invoices.read", "vendors.read"], "type":"mission_resource_access", "resource":"` + pairBilling + `"} `
	c := ` { "resource":"` + pairBilling + `", "actions":["invoices.read"],"type":"mission_resource_access" } `
	jcs := `"resource":"` + pairBilling + `","type":"mission_resource_access"}`
	wantJCS := `{"actions":["invoices.read"],` + jcs
	r := h.rules.(resourcePairRules)
	h.rules = pairProbeRules{r, func(a proposalEntry, b ceilingEntry) (string, error) {
		got, err := r.intersect(a, b)
		if a.authorityJSON != (authorityJSON{p, `{"actions":["invoices.read","vendors.read"],` + jcs}) || b.authorityJSON != (authorityJSON{c, wantJCS}) {
			t.Fatalf("operand bytes or JCS changed: %#v %#v", a, b)
		}
		return got, err
	}}
	if got, err := h.derive(t.Context(), pairBilling, submittedJSON(p), policyJSON(c)); err != nil || got.authorityJSON != (authorityJSON{invoice, wantJCS}) {
		t.Fatalf("candidate bytes or JCS: %#v, %v", got, err)
	}
}

func TestResourcePairRefusals(t *testing.T) {
	h := resourceTestHost()
	p, c := pairWire(pairBilling, `"a"`), pairWire(pairRepo, `"b"`)
	refuse := func(h pairHost, target, p, c string, want error) {
		t.Helper()
		if got, err := h.derive(t.Context(), target, submittedJSON(p), policyJSON(c)); got != (candidateEntry{}) || !errors.Is(err, want) {
			t.Fatalf("got %#v, %v; want zero and %v (target=%q p=%q c=%q)", got, err, want, target, p, c)
		}
	}
	for _, base := range []string{p, c} {
		reject := func(raw string, want error) {
			if base == p {
				refuse(h, pairBilling, raw, c, want)
			} else {
				refuse(h, pairBilling, p, raw, want)
			}
		}
		for _, raw := range []string{"{", "[]", "null", `{}`, base + ` {}`, base + strings.Repeat(" ", pairLimit+1-len(base)),
			strings.Replace(base, `"mission_resource_access"`, `null`, 1), strings.Replace(base, `"actions"`, `"Actions"`, 1),
			strings.Replace(base, `"actions"`, `"action"`, 1), base[:len(base)-1] + `,"\u0074ype":"mission_resource_access"}`,
			base[:len(base)-1] + `,"extra":null}`, base[:len(base)-1] + `,"resource_match":5}`} {
			reject(raw, errPairInvalid)
		}
		for _, actions := range []string{``, `null`, `17`, `""`, `"é"`, `"a*"`, `"a","a"`, `"a","b","c","d","e"`, `"x` + strings.Repeat("x", 64) + `"`, `"a.*",null`} {
			reject(base[:strings.Index(base, `"actions"`)]+`"actions":[`+actions+`]}`, errPairInvalid)
		}
		for _, extra := range []string{`"resource_match":"prefix"`, `"resource_match":"exact"`, `"constraints":{"requires_action_approval":true}`, `"extension":true`,
			`"constraints":{"vendors":["Acme"]}`, `"constraints":{"max_amount":{"amount":"100.00","currency":"USD"},"extension":true}`,
			`"resource_contract":{"id":"https://api.acme.example/contracts/billing","version":"1","digest":"47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"}`, `"delegation":{"max_depth":0}`, `"capability_sources":[]`} {
			reject(base[:len(base)-1]+","+extra+"}", errPairUnsupported)
		}
		reject(base[:strings.Index(base, `"actions"`)]+`"actions":["a.*"]}`, errPairUnsupported)
		reject(strings.Replace(base, MissionResourceAccess, "payment", 1), errPairUnsupported)
	}
	for _, target := range []string{"http://user@example.com", "https://user@example.com"} {
		bad := resourcePairRules{targets: [2]string{pairBilling, target}}
		refuse(pairHost{MissionResourceAccess, bad}, pairBilling, p, p, errPairEvaluation)
	}
	refuse(h, pairBilling, c, p, errPairInvalid)
	refuse(h, strings.ToUpper(pairBilling), p, c, errPairInvalid)
	refuse(h, pairBilling, p, pairWire(pairRepo+"/", `"a"`), errPairInvalid)
	refuse(h, pairBilling+strings.Repeat("x", pairLimit), p, c, errPairInvalid)
	for _, host := range []pairHost{{}, {MissionResourceAccess, (*resourcePairRules)(nil)}, {MissionResourceAccess, resourcePairRules{}}} {
		refuse(host, pairBilling, p, c, errPairEvaluation)
	}
}

func TestResourcePairBounds(t *testing.T) {
	h := resourceTestHost()
	a, errA := h.parse(pairWire(pairBilling, `"a"`))
	ab, errAB := h.parse(pairWire(pairBilling, `"a","b"`))
	if errA != nil || errAB != nil {
		t.Fatalf("invalid bound fixtures: %v, %v", errA, errAB)
	}
	for _, tc := range []struct {
		name string
		p, c authorityJSON
	}{{"proposal", a, ab}, {"ceiling", ab, a}} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := h.checkCandidate(pairBilling, proposalEntry{tc.p}, ceilingEntry{tc.c}, ab.originalJSON); got != (candidateEntry{}) || !errors.Is(err, errPairEvaluation) || !strings.HasSuffix(err.Error(), "outside "+tc.name) {
				t.Fatalf("expected widening outside %s to fail, got %#v, %v", tc.name, got, err)
			}
		})
	}
	r := h.rules.(resourcePairRules)
	for _, raw := range []string{`{`, strings.Replace(a.originalJSON, MissionResourceAccess, "payment", 1), pairWire(pairRepo, `"a"`), a.originalJSON + strings.Repeat(" ", pairLimit)} {
		h.rules = pairProbeRules{r, func(proposalEntry, ceilingEntry) (string, error) { return raw, nil }}
		if got, err := h.derive(t.Context(), pairBilling, submittedJSON(a.originalJSON), policyJSON(ab.originalJSON)); got != (candidateEntry{}) || !errors.Is(err, errPairEvaluation) {
			t.Fatalf("invalid transform output: %#v, %v", got, err)
		}
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("test interruption")
	h.rules = pairProbeRules{r, func(proposalEntry, ceilingEntry) (string, error) { cancel(cause); return a.originalJSON, nil }}
	if got, err := h.derive(ctx, pairBilling, submittedJSON(a.originalJSON), policyJSON(ab.originalJSON)); got != (candidateEntry{}) || !errors.Is(err, cause) || !errors.Is(err, errPairEvaluation) {
		t.Fatalf("canceled evaluation: %#v, %v", got, err)
	}
}
