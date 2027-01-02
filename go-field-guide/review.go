package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
)

//go:embed reviewed.json
var reviewed []byte

// Positions and revision IDs are deliberately excluded. Reordering declarations
// changes navigation, while a changed declaration or evidence claim needs review.
func fingerprints(g Guide) map[string]string {
	out := map[string]string{}
	add := func(id string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		out[id] = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	for key, s := range g.Sources {
		s.Line, s.End = 0, 0
		add("source/"+key, s)
	}
	for _, r := range g.Rules {
		r.Line, r.Revision = 0, ""
		add("clause/"+r.ID, r)
	}
	for _, step := range g.Journey.Steps {
		for _, s := range g.Sections {
			if s.ID == step.Reading {
				s.Line, s.Revision = 0, ""
				add("reading/"+s.ID, s)
			}
		}
	}
	for _, c := range g.Cases {
		add("case/"+c.ID, c)
	}
	add("journey/"+g.Journey.ID, g.Journey)
	add("regional constants", g.Constants)
	add("protocol", g.Protocol)
	add("coverage", g.Coverage)
	add("scenario progress", g.Progress)
	add("comparison", g.Comparisons)
	for _, f := range g.Flows {
		add("flow/"+f.ID, f)
	}
	return out
}

func verify(g Guide) error {
	var refs map[string]string
	if err := json.Unmarshal(reviewed, &refs); err != nil {
		return err
	}
	var changed []string
	for k, v := range fingerprints(g) {
		if refs[k] != v {
			changed = append(changed, k)
		}
		delete(refs, k)
	}
	for k := range refs {
		changed = append(changed, k)
	}
	slices.Sort(changed)
	if len(changed) > 0 {
		return fmt.Errorf("review required before publishing: %s", strings.Join(changed, ", "))
	}
	return nil
}

// The Go table refers to constants outside the test declaration.
func regionalConstants(b []byte) (string, error) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "regions_test.go", b, parser.SkipObjectResolution)
	if err != nil {
		return "", err
	}
	var blocks []string
	for _, d := range f.Decls {
		if gen, ok := d.(*ast.GenDecl); ok && gen.Tok == token.CONST {
			blocks = append(blocks, string(b[fs.Position(d.Pos()).Offset:fs.Position(d.End()).Offset]))
		}
	}
	if len(blocks) == 0 {
		return "", fmt.Errorf("missing regional constants")
	}
	return strings.Join(blocks, "\n"), nil
}
