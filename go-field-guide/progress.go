package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

//go:embed progress.json
var progressJSON []byte

type Assessment struct {
	Stage, Scope, Decision, ScenarioTest, IndependentReview string
}
type Progress struct {
	Baseline string
	Previous map[string]string
	Rows     map[string]Assessment
}

var stages = []string{"Absent", "Partial", "Implemented", "Tested", "Independently verified"}

func (g *Guide) progress() error {
	dec := json.NewDecoder(bytes.NewReader(progressJSON))
	dec.DisallowUnknownFields()
	if e := dec.Decode(&g.Progress); e != nil {
		return e
	}
	if e := g.validateProgress(); e != nil {
		return e
	}
	pin, e := revision(g.Progress.Baseline)
	if e != nil {
		return e
	}
	const path = "go-field-guide/progress.json"
	exists, e := gitOutput("ls-tree", pin, "--", path)
	if e != nil {
		return e
	}
	expected := map[string]string{}
	if exists != "" {
		data, e := read(pin, path)
		if e != nil {
			return e
		}
		var old Progress
		if e = json.Unmarshal(data, &old); e != nil {
			return e
		}
		for id, r := range old.Rows {
			expected[id] = r.Stage
		}
	}
	if !maps.Equal(expected, g.Progress.Previous) {
		return fmt.Errorf("previous scenario stages differ from %s", pin)
	}
	return nil
}
func (g *Guide) validateProgress() error {
	p := g.Progress
	if p.Baseline == "" {
		return fmt.Errorf("missing comparison baseline")
	}
	ids := map[string]bool{}
	for _, o := range g.Coverage {
		if o.Kind == "Scenario" {
			ids[o.ID] = true
		}
	}
	if len(ids) != len(p.Rows) {
		return fmt.Errorf("review every scenario")
	}
	for id, prev := range p.Previous {
		if !ids[id] || !slices.Contains(stages, prev) {
			return fmt.Errorf("invalid previous assessment %s", id)
		}
	}
	for id, r := range p.Rows {
		rank := slices.Index(stages, r.Stage)
		if !ids[id] || rank < 0 || strings.TrimSpace(r.Scope) == "" {
			return fmt.Errorf("invalid assessment %s", id)
		}
		found := false
		for _, f := range g.Flows {
			for _, d := range f.Steps {
				if f.ID+"/"+d.ID == r.Decision {
					found = true
				}
			}
		}
		if (rank > 0 && !found) || (rank == 0 && r.Decision != "") {
			return fmt.Errorf("check decision for %s", id)
		}
		if rank >= 3 {
			s, ok := g.Sources[r.ScenarioTest]
			if !ok || s.Kind != "Test only" || !strings.HasPrefix(r.ScenarioTest, "Test") {
				return fmt.Errorf("missing whole-scenario test %s", id)
			}
		} else if r.ScenarioTest != "" {
			return fmt.Errorf("unexpected whole-scenario test %s", id)
		}
		if (rank == 4) != (strings.TrimSpace(r.IndependentReview) != "") {
			return fmt.Errorf("check independent review %s", id)
		}
	}
	return nil
}
