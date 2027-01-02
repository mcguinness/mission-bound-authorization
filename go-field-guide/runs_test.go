package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestReceipt(t *testing.T) {
	r := Receipt{Revision: goPin, Tree: "tree", Command: command, Toolchain: "go1.27.0", Started: time.Now().Format(time.RFC3339), Modules: map[string]string{".": "pass", "issuer/sqlite": "pass"}, Tests: map[string]string{}}
	const stream = `{"Action":"run","Test":"TestA"}
 {"Action":"pass","Package":"mission-bound-authorization/kernel","Test":"TestA/x"}
 {"Action":"skip","Package":"mission-bound-authorization/issuer/sqlite","Test":"TestA/x"}
 {"Action":"pass","Package":"mission-bound-authorization/kernel"}`
	if e := r.ingest(strings.NewReader(stream)); e != nil {
		t.Fatal(e)
	}
	if len(r.Tests) != 2 || r.Tests["mission-bound-authorization/kernel::TestA/x"] != "pass" || r.Tests["mission-bound-authorization/issuer/sqlite::TestA/x"] != "skip" {
		t.Fatal(r.Tests)
	}
	if e := r.ingest(strings.NewReader(stream)); e == nil {
		t.Fatal("duplicate")
	}
	if e := r.ingest(strings.NewReader("{")); e == nil {
		t.Fatal("invalid json")
	}
	want := r
	if _, e := r.check(&want); e == nil {
		t.Fatal("missing review module")
	}
	r.Revision = "old"
	if stale, e := r.check(&want); !stale || e != nil {
		t.Fatal("legacy receipt should be stale", e)
	}
	r.Revision = want.Revision
	r.Modules["examples/review"] = "pass"
	if _, e := r.check(&want); e == nil {
		t.Fatal("missing review tests")
	}
	r.Tests["example.org/review::TestStandalonePreview"] = "pass"
	r.Tests["example.org/review/retained::TestRetainedPreview"] = "fail"
	if _, e := r.check(&want); e == nil {
		t.Fatal("masked review failure")
	}
	r.Modules["examples/review"] = "fail"
	if stale, e := r.check(&want); stale || e != nil {
		t.Fatal("review failure misattributed", e)
	}
	r.Tests["example.org/review2::TestOther"] = "pass"
	if _, e := r.check(&want); e == nil {
		t.Fatal("unexpected package")
	}
	delete(r.Tests, "example.org/review2::TestOther")
	if stale, e := r.check(&want); stale || e != nil {
		t.Fatal(e)
	}
	for _, field := range []*string{&r.Tree, &r.Command, &r.Toolchain, &r.Revision} {
		old := *field
		*field = "changed"
		if stale, e := r.check(&want); !stale || e != nil {
			t.Fatal("accepted stale receipt", e)
		}
		*field = old
	}
	r.Tests["mission-bound-authorization/kernel::TestA/x"] = "fail"
	if _, e := r.check(&want); e == nil {
		t.Fatal("masked failure")
	}
	r.Modules["."] = "fail"
	if stale, e := r.check(&want); stale || e != nil {
		t.Fatal(e)
	}
	delete(r.Tests, "mission-bound-authorization/issuer/sqlite::TestA/x")
	if _, e := r.check(&want); e == nil {
		t.Fatal("missing sqlite results")
	}
}

func TestCatalogCounts(t *testing.T) {
	g, e := build()
	if e != nil {
		t.Fatal(e)
	}
	counts := map[string]int{}
	for _, o := range g.Coverage {
		counts[o.Kind]++
	}
	var cmp struct{ Cases []struct{ Name string } }
	if e = json.Unmarshal(g.Comparisons, &cmp); e != nil {
		t.Fatal(e)
	}
	if len(g.Protocol) != 20 || counts["Capability"] != 130 || counts["Scenario"] != 16 || counts["Control"] != 39 || len(cmp.Cases) != 36 {
		t.Fatal(len(g.Protocol), counts, len(cmp.Cases))
	}
}
