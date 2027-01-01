package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
)

type Impact struct {
	Kind, ID, Status string
	Before, After    int
	Targets          []string
}
type unit struct {
	body string
	line int
}

func units(path string, b []byte) (map[string]unit, error) {
	u := map[string]unit{}
	if len(b) == 0 {
		return u, nil
	}
	switch {
	case strings.HasSuffix(path, ".go"):
		fs := token.NewFileSet()
		f, e := parser.ParseFile(fs, path, b, parser.SkipObjectResolution)
		if e != nil {
			return nil, e
		}
		inits := 0
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			id := fn.Name.Name
			if fn.Recv == nil && id == "init" {
				inits++
				id = fmt.Sprintf("init (%d)", inits)
			}
			if fn.Recv != nil {
				t := fn.Recv.List[0].Type
				id = strings.TrimPrefix(string(b[fs.Position(t.Pos()).Offset:fs.Position(t.End()).Offset]), "*") + "." + id
			}
			a, z := fs.Position(fn.Pos()), fs.Position(fn.End())
			u[id] = unit{string(b[a.Offset:z.Offset]), a.Line}
		}
	case path == "conformance-manifest.json":
		var ledger struct{ Requirements []map[string]any }
		if e := json.Unmarshal(b, &ledger); e != nil {
			return nil, e
		}
		if ledger.Requirements == nil {
			return nil, fmt.Errorf("missing requirements")
		}
		for _, row := range ledger.Requirements {
			id, _ := row["id"].(string)
			if _, exists := u[id]; id == "" || exists {
				return nil, fmt.Errorf("invalid requirement %q", id)
			}
			data, e := json.Marshal(row)
			if e != nil {
				return nil, e
			}
			u[id] = unit{string(data), 0}
		}
	case strings.HasPrefix(path, "draft-"):
		ss, e := sections(string(b), Rule{Spec: path})
		if e != nil {
			return nil, e
		}
		for _, s := range ss {
			u[s.ID] = unit{s.Title + "\n" + s.Body, s.Line}
		}
	}
	return u, nil
}
func (g *Guide) targets(path, id string) []string {
	var out []string
	add := func(t string) {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	if strings.HasSuffix(path, ".go") && g.Sources[id].Path != path {
		return nil
	}
	for _, d := range g.Links[id] {
		add("flows:" + d)
	}
	for _, step := range g.Journey.Steps {
		if step.Reading == id || slices.Contains(step.Path, id) || step.Example == id {
			add(fmt.Sprintf("journey:%d", step.ID))
		}
	}
	for _, m := range g.Journey.Mappings {
		if m.Requirement == id || m.Test == id || m.Symbol == id || m.Reading == id {
			add(fmt.Sprintf("journey:%d", m.Step))
		}
	}
	for _, p := range g.Protocol {
		if p.Reading == id {
			add("protocol:" + p.ID)
		}
	}
	for _, o := range g.Coverage {
		if o.Path == path && path != "" {
			add("coverage:" + o.ID)
		}
	}
	slices.Sort(out)
	return out
}
func (g *Guide) analyze(c Comparison, ch *Change) error {
	path := ch.Path
	kind := ""
	switch {
	case strings.HasSuffix(path, ".go"):
		kind = "Go function"
	case path == "conformance-manifest.json":
		kind = "Requirement"
	case strings.HasPrefix(path, "draft-"):
		kind = "Draft section"
	case strings.HasPrefix(path, "src/"):
		for _, o := range g.Coverage {
			if o.Path != path {
				continue
			}
			line := 0
			if ch.Status != "D" {
				b, e := read(c.Current, path)
				if e != nil {
					return e
				}
				line = findLead(b, o.Match)
			}
			status := "Review source"
			if line == 0 {
				status = "Missing lead"
			}
			ch.Impacts = append(ch.Impacts, Impact{"Scenario", o.ID, status, o.Lines[1], line, []string{"coverage:" + o.ID}})
		}
		return nil
	default:
		return nil
	}
	var before, after []byte
	var e error
	if ch.Status != "A" {
		before, e = read(c.Reviewed, path)
		if e != nil {
			return e
		}
	}
	if ch.Status != "D" {
		after, e = read(c.Current, path)
		if e != nil {
			return e
		}
	}
	a, e := units(path, before)
	if e != nil {
		return e
	}
	b, e := units(path, after)
	if e != nil {
		return e
	}
	ids := []string{}
	for id := range a {
		ids = append(ids, id)
	}
	for id := range b {
		if _, ok := a[id]; !ok {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		x, old := a[id]
		y, now := b[id]
		if x == y {
			continue
		}
		status := "Changed"
		switch {
		case !old:
			status = "Added"
		case !now:
			status = "Removed"
		case x.body == y.body:
			status = "Moved"
		}
		targets := g.targets(path, id)
		if old && kind != "Go function" {
			targets = append(targets, "spec:"+id)
		}
		if old && kind == "Go function" && !strings.HasPrefix(id, "init (") {
			targets = append(targets, "architecture:"+path+"#"+id)
		}
		ch.Impacts = append(ch.Impacts, Impact{kind, id, status, x.line, y.line, targets})
	}
	return nil
}
