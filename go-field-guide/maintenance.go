package main

import (
	"fmt"
	"os/exec"
	"strings"
)

type Change struct {
	Status, Path string
	Impacts      []Impact
}
type Comparison struct {
	Name, Reviewed, Current string
	Changes                 []Change
}

func gitOutput(args ...string) (string, error) {
	b, e := exec.Command("git", append([]string{"-C", ".."}, args...)...).Output()
	if e != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), e)
	}
	return string(b), nil
}
func revision(ref string) (string, error) {
	s, e := gitOutput("rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if e != nil {
		return "", fmt.Errorf("cannot resolve %q, fetch its history or specify a comparison ref: %w", ref, e)
	}
	return strings.TrimSpace(s), nil
}
func compare(name, pin, current string, paths ...string) (Comparison, error) {
	c := Comparison{Name: name, Reviewed: pin, Current: current, Changes: []Change{}}
	args := []string{"diff", "--no-renames", "--name-status", "-z", pin, current, "--"}
	out, e := gitOutput(append(args, paths...)...)
	if e != nil {
		return c, e
	}
	fields := strings.Split(out, "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		c.Changes = append(c.Changes, Change{Status: fields[i], Path: fields[i+1]})
	}
	return c, nil
}
func (g *Guide) drift(port, reference, drafts string) error {
	for _, s := range []struct {
		name, pin, ref string
		paths          []string
	}{
		{"Go port", g.Go, port, []string{"go-impl"}},
		{"TypeScript reference", g.ReviewedTS, reference, []string{"src"}},
		{"Drafts", g.Draft, drafts, []string{":(top,glob)draft-*.md", "conformance-manifest.json", "family-manifest.json", "candidate-gate.json"}},
	} {
		current, e := revision(s.ref)
		if e != nil {
			return e
		}
		c, e := compare(s.name, s.pin, current, s.paths...)
		if e != nil {
			return e
		}
		for i := range c.Changes {
			if e := g.analyze(c, &c.Changes[i]); e != nil {
				return fmt.Errorf("%s: %w", c.Changes[i].Path, e)
			}
		}
		g.Drift = append(g.Drift, c)
	}
	return nil
}
