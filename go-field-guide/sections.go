package main

import (
	"fmt"
	"regexp"
	"strings"
)

type Section struct {
	ID, Draft, Spec, Revision, Title, Body string
	Line                                   int
}

var heading = regexp.MustCompile(`^#+ (.+?)(?: \{#([^}]+)\})?$`)

// Each reading unit ends at the next heading. Keep IDs draft-specific:
// the OAuth binding and Resource Access both define #subset.
func sections(doc string, r Rule) ([]Section, error) {
	draft := bookID(r.Spec)
	lines := strings.Split(doc, "\n")
	var out []Section
	seen := map[string]bool{}
	fenced := false
	for i, line := range lines {
		if strings.HasPrefix(line, "~~~") || strings.HasPrefix(line, "```") {
			fenced = !fenced
		}
		if fenced {
			continue
		}
		m := heading.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if n := len(out); n > 0 {
			prev := &out[n-1]
			prev.Body = strings.TrimSpace(strings.Join(lines[prev.Line:i], "\n"))
		}
		anchor := m[2]
		if anchor == "" {
			anchor = strings.ReplaceAll(strings.ToLower(m[1]), " ", "-")
		}
		id := draft + "/" + anchor
		if m[2] == "" {
			for n := 2; seen[id]; n++ {
				id = fmt.Sprintf("%s/%s-%d", draft, anchor, n)
			}
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate heading %s", id)
		}
		seen[id] = true
		out = append(out, Section{ID: id, Draft: draft, Title: m[1], Line: i + 1, Spec: r.Spec, Revision: r.Revision})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("missing sections in %s", r.Spec)
	}
	last := &out[len(out)-1]
	last.Body = strings.TrimSpace(strings.Join(lines[last.Line:], "\n"))
	return out, nil
}
