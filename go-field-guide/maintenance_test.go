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
