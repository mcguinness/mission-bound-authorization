package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

//go:embed flows.json
var flowJSON []byte

type Flow struct {
	ID, Title, Question, Gap string
	Steps                    []Decision
}
type Decision struct {
	ID, Title, Actor, Input, Output, Refusal, Reading, Symbol, Test, Lesson string
}
type Catalog struct {
	Files map[string][]string
	Flows []Flow
}

var stableID = regexp.MustCompile("^[a-z][a-z0-9-]*$")

func (g *Guide) loadFlows() error {
	var c Catalog
	dec := json.NewDecoder(bytes.NewReader(flowJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return err
	}
	for path, names := range c.Files {
		file := "go-impl/" + path + ".go"
		b, err := read(goPin, file)
		if err != nil {
			return err
		}
		for _, name := range names {
			if _, exists := g.Sources[name]; exists {
				return fmt.Errorf("ambiguous flow declaration %s", name)
			}
			src, err := resolve(file, b, name)
			if err != nil {
				return err
			}
			g.Sources[name] = src
		}
	}
	g.Flows = c.Flows
	return g.indexFlows()
}
func (g *Guide) indexFlows() error {
	g.Links = map[string][]string{}
	seen := map[string]bool{}
	readings := map[string]bool{}
	for _, s := range g.Sections {
		readings[s.ID] = true
	}
	for _, f := range g.Flows {
		if !stableID.MatchString(f.ID) || seen[f.ID] || len(f.Steps) == 0 || f.Gap == "" || f.Question == "" || f.Title == "" {
			return fmt.Errorf("invalid flow %s", f.ID)
		}
		seen[f.ID] = true
		for _, d := range f.Steps {
			id := f.ID + "/" + d.ID
			if !stableID.MatchString(d.ID) || seen[id] || !readings[d.Reading] || d.Actor == "" || d.Title == "" || d.Input == "" || d.Output == "" || d.Refusal == "" || d.Lesson == "" {
				return fmt.Errorf("invalid decision %s", id)
			}
			seen[id] = true
			if g.Sources[d.Symbol].Code == "" || g.Sources[d.Test].Kind != "Test only" || !strings.HasPrefix(d.Test, "Test") {
				return fmt.Errorf("unresolved evidence %s", id)
			}
			for _, k := range []string{d.Symbol, d.Test, d.Reading} {
				g.Links[k] = append(g.Links[k], id)
			}
		}
	}
	return nil
}

//go:embed protocol.json
var protocolJSON []byte

type Interaction struct {
	ID, From, To, Title, Reading, Rule, Go, Gap, Decision string
	Regional                                              int
}

func (g *Guide) protocol() error {
	if err := json.Unmarshal(protocolJSON, &g.Protocol); err != nil {
		return err
	}
	actors := map[string]bool{"Client": true, "Issuer": true, "Approver": true, "Resource": true}
	valid := map[string]bool{}
	for _, s := range g.Sections {
		valid[s.ID] = true
	}
	decisions := map[string]bool{"": true}
	for _, f := range g.Flows {
		for _, d := range f.Steps {
			decisions[f.ID+"/"+d.ID] = true
		}
	}
	ids := map[string]bool{}
	for _, p := range g.Protocol {
		if !stableID.MatchString(p.ID) || ids[p.ID] || !actors[p.From] || !actors[p.To] || !valid[p.Reading] || !decisions[p.Decision] || p.Regional < 0 || p.Regional > len(g.Journey.Steps) || p.Gap == "" || p.Go == "" || p.Rule == "" {
			return fmt.Errorf("invalid protocol interaction %s", p.ID)
		}
		ids[p.ID] = true
	}
	return nil
}
