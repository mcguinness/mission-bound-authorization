package main

import "testing"

func TestDrift(t *testing.T) {
	g := Guide{Go: goPin, Draft: draftPin, ReviewedTS: draftPin}
	if e := g.drift(goPin, draftPin, draftPin); e != nil {
		t.Fatal(e)
	}
	if len(g.Drift) != 3 {
		t.Fatal(g.Drift)
	}
	for _, c := range g.Drift {
		if len(c.Changes) != 0 || c.Current != c.Reviewed {
			t.Fatal(c)
		}
	}
	if _, e := revision("--help"); e == nil {
		t.Fatal("invalid ref accepted")
	}
	c, e := compare("Go", draftPin, goPin, "go-impl")
	if e != nil || len(c.Changes) == 0 || c.Changes[0].Status != "A" {
		t.Fatal(e, len(c.Changes))
	}
}

func TestImpact(t *testing.T) {
	a, e := units("go-impl/a.go", []byte("package a\nfunc (x *Host) Read() {}"))
	if e != nil || a["Host.Read"].line != 2 {
		t.Fatal(a, e)
	}
	b, e := units("conformance-manifest.json", []byte(`{"requirements":[{"id":"a","text":"read"}]}`))
	if e != nil || b["a"].body == "" {
		t.Fatal(b, e)
	}
	g := Guide{Links: map[string][]string{"Host.Read": {"x/y"}}, Sources: map[string]Source{"Host.Read": {Path: "go-impl/a.go"}}}
	if len(g.targets("go-impl/b.go", "Host.Read")) != 0 || len(g.targets("go-impl/a.go", "Host.Read")) != 1 {
		t.Fatal("incorrect file association")
	}
}

func TestScenarioStages(t *testing.T) {
	g := Guide{Coverage: []Obligation{{ID: "S01", Kind: "Scenario"}}, Progress: Progress{Baseline: "review", Rows: map[string]Assessment{}}, Flows: []Flow{{ID: "a", Steps: []Decision{{ID: "b"}}}}, Sources: map[string]Source{"TestScenario": {Kind: "Test only"}}}
	check := func(r Assessment, want bool) {
		t.Helper()
		g.Progress.Rows["S01"] = r
		if e := g.validateProgress(); (e == nil) != want {
			t.Fatalf("%v: %v", r, e)
		}
	}
	r := Assessment{Stage: "Absent", Scope: "reviewed boundary"}
	check(r, true)
	r.Stage = "Partial"
	check(r, false)
	r.Decision = "a/b"
	check(r, true)
	r.Stage = "Implemented"
	check(r, true)
	r.Stage = "Tested"
	check(r, false)
	r.ScenarioTest = "TestScenario"
	check(r, true)
	r.Stage = "Independently verified"
	check(r, false)
	r.IndependentReview = "review record"
	check(r, true)
	r.Stage = "Unknown"
	check(r, false)
}
