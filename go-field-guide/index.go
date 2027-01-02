package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
)

//go:embed journey.json
var journeyJSON []byte

type Step struct {
	Reading string   `json:"reading"`
	ID      int      `json:"id"`
	Title   string   `json:"title"`
	Lane    string   `json:"lane"`
	Path    []string `json:"path"`
	Rule    string   `json:"rule"`
	Learn   string   `json:"learn"`
	Example string   `json:"example"`
}
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}
type Mapping struct {
	Step        int    `json:"step"`
	Symbol      string `json:"symbol"`
	Requirement string `json:"requirement"`
	Anchor      string `json:"anchor"`
	Reading     string `json:"reading"`
	Title       string `json:"title"`
	Test        string `json:"test"`
	Scope       string `json:"scope"`
	Rationale   string `json:"rationale"`
}
type Journey struct {
	ID       string    `json:"id"`
	Steps    []Step    `json:"steps"`
	Edges    []Edge    `json:"edges"`
	Mappings []Mapping `json:"mappings"`
}

// Curated receivers and edge kinds are reviewed separately. Verify that
// the call exists in the body, excluding comments and string literals.
func calls(src Source, target string) bool {
	f, err := parser.ParseFile(token.NewFileSet(), src.Path, "package sample\n"+src.Code, parser.SkipObjectResolution)
	if err != nil {
		return false
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			switch fun := call.Fun.(type) {
			case *ast.SelectorExpr:
				found = fun.Sel.Name == target
			case *ast.Ident:
				found = fun.Name == target
			}
		}
		return !found
	})
	return found
}

func (g *Guide) index() error {
	g.Incoming = map[string][]Edge{}
	g.Outgoing = map[string][]Edge{}
	g.StepsBySource = map[string][]int{}
	g.ByRequirement = map[string]string{}
	j := g.Journey
	if !stableID.MatchString(j.ID) || len(j.Steps) == 0 {
		return fmt.Errorf("invalid journey")
	}
	readings := map[string]bool{}
	for _, sec := range g.Sections {
		readings[sec.ID] = true
	}
	for i, s := range j.Steps {
		if !readings[s.Reading] {
			return fmt.Errorf("unknown reading %s", s.Reading)
		}
		if s.ID != i+1 || len(s.Path) == 0 || g.Sources[s.Example].Code == "" {
			return fmt.Errorf("invalid step %d", i+1)
		}
		for _, key := range s.Path {
			if g.Sources[key].Code == "" {
				return fmt.Errorf("missing step symbol %s", key)
			}
			g.StepsBySource[key] = append(g.StepsBySource[key], s.ID)
		}
	}
	for k, v := range g.Sources {
		if strings.HasSuffix(v.Path, "_test.go") != (v.Kind == "Test only") {
			return fmt.Errorf("test-only classification mismatch for %s", k)
		}
	}
	for _, e := range j.Edges {
		a, b := g.Sources[e.From], g.Sources[e.To]
		if a.Code == "" || b.Code == "" {
			return fmt.Errorf("dangling edge %+v", e)
		}
		switch e.Kind {
		case "direct", "harness", "interface":
			if (e.Kind == "harness") != (a.Kind == "Test only") || (a.Kind != "Test only" && b.Kind == "Test only") {
				return fmt.Errorf("invalid test boundary %+v", e)
			}
			target := e.To[strings.LastIndex(e.To, ".")+1:]
			if !calls(a, target) {
				return fmt.Errorf("missing call %+v", e)
			}
		case "fixture":
			if b.Kind != "Fixture" || !strings.Contains(a.Code, e.To) {
				return fmt.Errorf("invalid fixture %+v", e)
			}
		default:
			return fmt.Errorf("unknown edge kind %s", e.Kind)
		}
		g.Incoming[e.To] = append(g.Incoming[e.To], e)
		g.Outgoing[e.From] = append(g.Outgoing[e.From], e)
	}
	for _, m := range j.Mappings {
		if !slices.Contains(g.StepsBySource[m.Symbol], m.Step) {
			return fmt.Errorf("unlinked step for %s", m.Symbol)
		}
		r := g.Rules[m.Symbol]
		if r.ID == "" || r.ID != m.Requirement || r.Anchor != m.Anchor || r.Reading != m.Reading || g.Sources[m.Symbol].Code == "" || g.Sources[m.Test].Kind != "Test only" || !strings.HasPrefix(m.Test, "Test") || m.Scope == "" || m.Rationale == "" || g.ByRequirement[m.Requirement] != "" {
			return fmt.Errorf("invalid mapping %s", m.Requirement)
		}
		g.ByRequirement[r.ID] = m.Symbol
	}
	if len(g.ByRequirement) != len(g.Rules) {
		return fmt.Errorf("missing rule mapping")
	}
	return nil
}
func (g *Guide) loadJourney() error {
	d := json.NewDecoder(strings.NewReader(string(journeyJSON)))
	d.DisallowUnknownFields()
	if err := d.Decode(&g.Journey); err != nil {
		return err
	}
	return g.index()
}
