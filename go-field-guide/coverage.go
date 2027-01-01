package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

//go:embed coverage.json
var coverageJSON []byte

type Obligation struct {
	ID, Kind, Title, Milestone, Family, Frozen, Reviewed, Flow, Topic, Path, Match string
	Criteria                                                                       []string
	Lines                                                                          []int
}

// PORT_PLAN.md identifies the donor by commit. Its src tree is also
// reachable through 85a5ed2d2 on main, even in clones without the donor.
const frozenSourceTree = "27fb0be7ae9a51d74a3d598a3e77dc5992e1820e"

var planIDs = regexp.MustCompile(`([AKTWESB])([0-9]{2})(?:-([AKTWESB])([0-9]{2}))?`)

func (g *Guide) coverage() error {
	if err := json.Unmarshal(coverageJSON, &g.Coverage); err != nil {
		return err
	}
	b, err := read(goPin, "go-impl/COVERAGE_PLAN.md")
	if err != nil {
		return err
	}
	criteria := map[string][]string{}
	for _, line := range strings.Split(string(b), "\n") {
		cols := strings.Split(line, "|")
		if len(cols) < 4 {
			continue
		}
		label := strings.TrimSpace(cols[1])
		prefix := ""
		if strings.HasPrefix(label, "G") {
			prefix = "control-"
		}
		for _, m := range planIDs.FindAllStringSubmatch(label, -1) {
			first, _ := strconv.Atoi(m[2])
			last := first
			if m[4] != "" {
				last, _ = strconv.Atoi(m[4])
			}
			for i := first; i <= last; i++ {
				key := fmt.Sprintf("%s%s%02d", prefix, m[1], i)
				criteria[key] = append(criteria[key], label+" · "+strings.TrimSpace(cols[2]))
			}
		}
	}
	seen := map[string]bool{}
	for i := range g.Coverage {
		o := &g.Coverage[i]
		o.Criteria = criteria[o.ID]
		if len(o.Criteria) == 0 || seen[o.ID] {
			return fmt.Errorf("review coverage plan for %s", o.ID)
		}
		seen[o.ID] = true
		if o.Flow != "" {
			found := false
			for _, f := range g.Flows {
				for _, d := range f.Steps {
					if f.ID+"/"+d.ID == o.Flow {
						found = true
					}
				}
			}
			if !found {
				return fmt.Errorf("missing flow %s", o.Flow)
			}
		}
		if o.Kind != "Scenario" {
			continue
		}
		found := false
		for _, p := range g.Protocol {
			if p.ID == o.Topic {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("missing protocol topic %s", o.Topic)
		}
		for n, pin := range []string{g.FrozenTS, g.ReviewedTS} {
			if o.ID == "S15" && n == 0 {
				o.Lines = append(o.Lines, 0)
				continue
			}
			path := o.Path
			if n == 0 {
				if !strings.HasPrefix(path, "src/") {
					return fmt.Errorf("outside frozen src tree: %s", path)
				}
				pin, path = frozenSourceTree, strings.TrimPrefix(path, "src/")
			}
			src, err := read(pin, path)
			if err != nil {
				return err
			}
			match := findLead(src, o.Match)
			if match == 0 {
				return fmt.Errorf("no %s trace in %s", o.ID, pin)
			}
			o.Lines = append(o.Lines, match)
		}
	}
	for k := range criteria {
		if !seen[k] {
			return fmt.Errorf("unindexed coverage ID %s", k)
		}
	}
	return nil
}

func findLead(src []byte, needle string) int {
	match := 0
	for i, line := range strings.Split(string(src), "\n") {
		if strings.Contains(strings.ToLower(line), strings.ToLower(needle)) {
			match = i + 1
			if strings.Contains(line, "(") && !strings.HasPrefix(strings.TrimSpace(line), "*") {
				break
			}
		}
	}
	return match
}
