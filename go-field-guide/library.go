package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

type Requirement struct {
	ID, Spec, Anchor, Text, Role, Strength string
	Profiles                               []string
	Applicability                          json.RawMessage
	Section, Reading                       string
}
type Book struct{ ID, Title, Revision string }

func bookID(spec string) string {
	switch spec {
	case "draft-mcguinness-oauth-mission.md":
		return "oauth"
	case "draft-mcguinness-oauth-mission-resource-access.md":
		return "resource"
	}
	return strings.TrimSuffix(strings.TrimPrefix(spec, "draft-mcguinness-"), ".md")
}

type SpecPin struct {
	Revision string
	Hash     string `json:"content_sha256"`
}

func (g *Guide) library(pins map[string]SpecPin, rows []Requirement) (map[string]string, error) {
	docs := map[string]string{}
	ids := map[string]bool{}
	var names []string
	for spec := range pins {
		names = append(names, spec)
	}
	slices.Sort(names)
	g.Books = map[string]Book{}
	for _, spec := range names {
		pin := pins[spec]
		doc, err := read(draftPin, spec)
		if err != nil {
			return nil, err
		}
		if fmt.Sprintf("%x", sha256.Sum256(doc)) != pin.Hash || pin.Revision == "" {
			return nil, fmt.Errorf("invalid pin for %s", spec)
		}
		verified, err := read(pin.Revision, spec)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(verified, doc) {
			return nil, fmt.Errorf("review commit differs for %s", spec)
		}
		docs[spec] = string(doc)
		ss, err := sections(string(doc), Rule{Spec: spec, Revision: pin.Revision})
		if err != nil {
			return nil, err
		}
		for _, s := range ss {
			if ids[s.ID] {
				return nil, fmt.Errorf("duplicate section %s", s.ID)
			}
			ids[s.ID] = true
		}
		g.Sections = append(g.Sections, ss...)
		title := bookID(spec)
		for line := range strings.SplitSeq(string(doc), "\n") {
			if strings.HasPrefix(line, "title: ") {
				title = strings.Trim(strings.TrimPrefix(line, "title: "), " \"'")
				break
			}
		}
		g.Books[spec] = Book{bookID(spec), title, pin.Revision}
	}
	bodies := map[string]map[string]string{}
	for _, s := range g.Sections {
		if bodies[s.Spec] == nil {
			bodies[s.Spec] = map[string]string{}
		}
		bodies[s.Spec][s.ID] = strings.Join(strings.Fields(s.Body), " ")
	}
	seen := map[string]bool{}
	for i, r := range rows {
		section := bookID(r.Spec) + "/" + r.Anchor
		if !ids[section] || seen[r.ID] || r.ID == "" {
			return nil, fmt.Errorf("unresolved or repeated %s in %s", r.ID, section)
		}
		seen[r.ID] = true
		rows[i].Section = section
		text := strings.Join(strings.Fields(r.Text), " ")
		for id, body := range bodies[r.Spec] {
			if strings.Contains(body, text) {
				if rows[i].Reading != "" {
					rows[i].Reading = ""
					break
				}
				rows[i].Reading = id
			}
		}
	}
	g.Requirements = rows
	return docs, nil
}
