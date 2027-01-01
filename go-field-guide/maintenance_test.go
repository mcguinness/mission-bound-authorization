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
