package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestResolution(t *testing.T) {
	const code = "package demo\nfunc (x *Host) Read() {}\n"
	src, err := resolve("example_test.go", []byte(code), "Host.Read")
	if err != nil || src.Kind != "Test only" || src.Line != 2 || src.Code != "func (x *Host) Read() {}" {
		t.Fatalf("test receiver: %+v %v", src, err)
	}
	for _, bad := range []string{"package demo", code + "func (Host) Read() {}", "package {"} {
		if _, err := resolve("example.go", []byte(bad), "Host.Read"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, bad := range []string{"# Other {#other}\nclause", "# Rule {#rule}\n## Other\nclause", "# Rule {#rule}\nchanged"} {
		if _, err := locate(bad, "rule", "clause"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestEscapedSource(t *testing.T) {
	const raw = "</script><script>alert('x')</script>\nif x < y && y > 0 {}"
	b, err := render(Guide{Go: goPin, Draft: draftPin, Sources: map[string]Source{"example": {Code: raw}}})
	if err != nil {
		t.Fatal(err)
	}
	_, data, ok := strings.Cut(string(b), "const guide = ")
	data, _, end := strings.Cut(data, ";</script>")
	var g Guide
	if !ok || !end || bytes.Contains(b, []byte("<script>alert")) || json.Unmarshal([]byte(data), &g) != nil || g.Sources["example"].Code != raw {
		t.Fatal("source must round trip as inert JSON")
	}
}

func TestEast(t *testing.T) {
	g, err := build()
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Cases) != 10 || g.Cases[0].ID != "east" || !slices.Equal(g.Cases[0].Candidates, []string{"East inspect"}) || !slices.Equal(g.Cases[0].Missing, []string{"West"}) {
		t.Fatal(g.Cases)
	}
	if !strings.Contains(g.Sources["TestRegionalDerivation"].Code, `{"east", both, east, east, []string{westURI}, nil}`) {
		t.Fatal("review east expectation against Go table")
	}
	if g.Sources["DeriveRegions"].Kind != "Test only" || g.Sources["Issuer.Submission"].Kind != "Public API" || g.Sources["pairHost.checkCandidate"].Kind != "Private implementation" {
		t.Fatal("wrong API boundary")
	}
	for _, operand := range []string{"p", "c"} {
		if !strings.Contains(g.Sources["pairHost.checkCandidate"].Code, "h.rules.contains("+operand+".authorityJSON, candidate)") {
			t.Fatalf("missing bound %s", operand)
		}
	}
	core := g.Rules["pairHost.checkCandidate"]
	if core.Anchor != "authority-proposal" || core.Reading != "proposal-derivation" || g.Rules["resourcePairRules.contains"].Anchor != "subset" {
		t.Fatal("wrong draft mapping")
	}
	b, err := render(g)
	if err != nil {
		t.Fatal(err)
	}
	again, err := render(g)
	if err != nil || !bytes.Equal(b, again) {
		t.Fatal("non-reproducible rendering")
	}
}

func TestTable(t *testing.T) {
	g, err := build()
	if err != nil {
		t.Fatal(err)
	}
	c := g.Cases
	for i, id := range strings.Fields("east narrow_actions west both same_candidate omitted empty no_fallback disjoint_action empty_ceiling") {
		if c[i].ID != id {
			t.Fatalf("row %d: %s", i, c[i].ID)
		}
	}
	if c[5].Proposal != nil || c[6].Proposal == nil || len(c[6].Proposal) != 0 || c[9].Policy == nil || len(c[9].Policy) != 0 {
		t.Fatal("lost input presence")
	}
	for _, i := range []int{1, 4, 5, 6} {
		if !slices.Equal(c[i].Candidates, c[0].Candidates) || !slices.Equal(c[i].Missing, c[0].Missing) {
			t.Fatal(c[i])
		}
	}
	if c[1].Policy[0] != "East read + inspect" || c[2].Missing[0] != "East" || len(c[4].Proposal) != 1 {
		t.Fatal("wrong regional inputs")
	}
	if !slices.Equal(c[3].Policy, []string{"West inspect", "East inspect"}) || !slices.Equal(c[3].Candidates, []string{"East inspect", "West inspect"}) || c[3].Missing != nil {
		t.Fatal("lost order or missing list")
	}
	for i, row := range c[7:] {
		refusal := "ErrRegionalNoOverlap"
		if i == 2 {
			refusal = "ErrRegionalMappingDenied"
		}
		if row.Candidates != nil || row.Missing != nil || row.Refusal != refusal {
			t.Fatal(row)
		}
	}
	src := g.Sources["TestRegionalDerivation"]
	src.Code = strings.Replace(src.Code, `{"east", both`, `{"east", unknown`, 1)
	if _, err := cases(src); err == nil {
		t.Fatal("accepted unknown expression")
	}
}

func TestReview(t *testing.T) {
	g, err := build()
	if err != nil {
		t.Fatal(err)
	}
	s := g.Sources["DeriveRegions"]
	s.Line++
	s.End++
	g.Sources["DeriveRegions"] = s
	if err := verify(g); err != nil {
		t.Fatal("line move required review", err)
	}
	s.Code += " changed"
	g.Sources["DeriveRegions"] = s
	if err := verify(g); err == nil {
		t.Fatal("stale function")
	}
	s.Code = strings.TrimSuffix(s.Code, " changed")
	g.Sources["DeriveRegions"] = s
	r := g.Rules["pairHost.checkCandidate"]
	r.Text += " changed"
	g.Rules["pairHost.checkCandidate"] = r
	if err := verify(g); err == nil {
		t.Fatal("stale clause")
	}
	s.Kind = "Public API"
	g.Sources["DeriveRegions"] = s
	if err := g.index(); err == nil {
		t.Fatal("test helper marked public")
	}
	s.Kind = "Test only"
	g.Sources["DeriveRegions"] = s
	g.Journey.Mappings[0].Test = "TestMissing"
	if err := g.index(); err == nil {
		t.Fatal("missing test")
	}
	g.Journey.Mappings[0].Test = "TestRegionalDerivation"
	g.Journey.Edges[0].To = "missing"
	if err := g.index(); err == nil {
		t.Fatal("dangling edge")
	}
}

func TestCallEvidence(t *testing.T) {
	src := Source{Code: `func Submit() { /* admitPending() */ log("admitPending()") }`}
	if calls(src, "admitPending") {
		t.Fatal("comment or string treated as a call")
	}
	src.Code = `func Submit() { i.admitPending() }`
	if !calls(src, "admitPending") {
		t.Fatal("lost direct call")
	}
}

func TestDraftReader(t *testing.T) {
	g, err := build()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]Section{}
	for _, s := range g.Sections {
		if _, ok := seen[s.ID]; ok {
			t.Fatalf("ambiguous section %s", s.ID)
		}
		seen[s.ID] = s
	}
	for id, terms := range map[string][]string{
		"oauth/authority-proposal":  {"mission_intent"},
		"oauth/proposal-validation": {"target_resources", "invalid_request"},
		"oauth/proposal-derivation": {"proposal_hash"},
		"resource/subset":           {"**Actions.**", "**Constraints.**"},
	} {
		for _, term := range terms {
			if !strings.Contains(seen[id].Body, term) {
				t.Errorf("%s missing %s", id, term)
			}
		}
	}
	if seen["oauth/subset"].Spec == seen["resource/subset"].Spec {
		t.Fatal("cross-draft heading collision")
	}
	for _, m := range g.Journey.Mappings {
		if !slices.Contains(g.StepsBySource[m.Symbol], m.Step) {
			t.Fatal(m)
		}
	}
	if g.ByRequirement["core.submission.proposal-checks-before-evidence"] != "submissionAdmission.validateEntry" {
		t.Fatal("missing admission mapping")
	}
	path := []string{"Submissions.admitPending", "SubmissionAdmission.Validate", "submissionAdmission.validate", "submissionAdmission.validateEntry", "checkSubmissionTarget"}
	for i, key := range path[1:] {
		if !slices.ContainsFunc(g.Outgoing[path[i]], func(e Edge) bool { return e.To == key && e.Kind == "direct" }) {
			t.Errorf("missing validation hop to %s", key)
		}
	}
}

func TestSectionBoundaries(t *testing.T) {
	r := Rule{Spec: "draft-mcguinness-oauth-mission.md"}
	ss, err := sections("# First {#one}\n~~~\n# example\n~~~\n## Second {#two}\nBody", r)
	if err != nil || len(ss) != 2 || ss[1].Line != 5 || ss[1].Body != "Body" {
		t.Fatal(ss, err)
	}
	if _, err := sections("# One {#same}\n## Another {#same}", r); err == nil {
		t.Fatal("duplicate anchor")
	}
}

func TestFlows(t *testing.T) {
	g, err := build()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range g.Flows {
		for _, d := range f.Steps {
			for _, k := range []string{d.Symbol, d.Test, d.Reading} {
				if !slices.Contains(g.Links[k], f.ID+"/"+d.ID) {
					t.Fatal(k)
				}
			}
		}
	}
	g.Flows[0].Steps[0].Reading = g.Flows[0].ID
	if g.indexFlows() == nil {
		t.Fatal("flow id accepted as draft reading")
	}
}

func TestLibrary(t *testing.T) {
	g, err := build()
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Books) != 41 || len(g.Requirements) != 3088 || len(g.Files) != 112 {
		t.Fatal("review changed inventory")
	}
	for _, r := range g.Requirements {
		if r.Section == "" || g.Books[r.Spec].Revision == "" || len(r.Applicability) == 0 {
			t.Fatal(r.ID)
		}
	}
}
