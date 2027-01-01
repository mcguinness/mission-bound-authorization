// Package review demonstrates application-owned narrowing for one code review.
package review

import (
	"context"
	"encoding/json/v2"
	"slices"
	"sync"

	"mission-bound-authorization/kernel"
)

// Example inputs and expected result, each containing exactly one entry.
const (
	Repo      = "https://git.example/project"
	prefix    = `[{"type":"code_review","repo":"` + Repo + `","pr":17,"revision":"abc123","paths":["src/b.go","src/a.go"],"operations":`
	suffix    = `,"required_checks":["lint"]}]`
	Proposal  = prefix + `["read","comment"]` + suffix
	Ceiling   = prefix + `["read","annotate"]` + suffix
	Candidate = prefix + `["read"]` + suffix
)

// Schema is the closed entry shape shared with historical record validation.
const Schema = `{"type":"object","additionalProperties":false,
"required":["type","repo","pr","revision","paths","operations","required_checks"],
"properties":{"type":{"const":"code_review"},"repo":{"const":"` + Repo + `"},
"pr":{"type":"integer","minimum":1,"maximum":4294967295},"revision":{"type":"string","minLength":1},
"paths":{"type":"array","minItems":1,"maxItems":16,"items":{"type":"string","minLength":1}},
"operations":{"type":"array","minItems":1,"maxItems":3,"uniqueItems":true,
"items":{"enum":["read","comment","annotate"]}},"required_checks":{"const":["lint"]}}}`

var admission = sync.OnceValues(func() (*kernel.SubmissionAdmission, error) {
	resource := kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "false", MaxInputBytes: 4096}
	review := kernel.SubmissionConfig{Type: "code_review", Schema: Schema, Policy: `input.proposal.repo in input.target_resources`, MaxInputBytes: 4096}
	return kernel.CompileSubmission(resource, review.WithTarget("repo"))
})

type entry struct {
	Type       string   `json:"type"`
	Repo       string   `json:"repo"`
	PR         uint32   `json:"pr"`
	Revision   string   `json:"revision"`
	Paths      []string `json:"paths"`
	Operations []string `json:"operations"`
	Checks     []string `json:"required_checks"`
}

func sameScope(a, b entry) bool {
	return a.Type == b.Type && a.Repo == b.Repo && a.PR == b.PR && a.Revision == b.Revision &&
		slices.Equal(a.Paths, b.Paths) && slices.Equal(a.Checks, b.Checks)
}

func contains(bound, result entry) bool {
	for _, op := range result.Operations {
		if !slices.Contains(bound.Operations, op) {
			return false
		}
	}
	return len(result.Operations) > 0 && sameScope(bound, result)
}

// Preview intersects operations in proposal order. The caller supplies targets
// from an admitted Intent and a separately trusted ceiling. Scope must match
// exactly, including path order. Success grants no authority.
func Preview(ctx context.Context, targets []string, proposal, ceiling []byte) ([]byte, error) {
	if len(targets) != 1 || targets[0] != Repo || len(proposal) > 4096 || len(ceiling) > 4096 {
		return nil, kernel.ErrDerivationInvalid
	}
	rules, err := admission()
	if err != nil {
		return nil, err
	}
	var pair [2][1]entry
	for i, data := range [][]byte{proposal, ceiling} {
		if err := rules.Validate(ctx, data, targets); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &pair[i], json.RejectUnknownMembers(true)); err != nil {
			return nil, err
		}
	}
	p, c := pair[0][0], pair[1][0]
	result := p
	result.Operations = nil
	for _, op := range p.Operations {
		if slices.Contains(c.Operations, op) {
			result.Operations = append(result.Operations, op)
		}
	}
	if len(result.Operations) == 0 || !sameScope(p, c) {
		return nil, kernel.ErrNoOverlap
	}
	if !contains(p, result) || !contains(c, result) {
		return nil, kernel.ErrDerivationInvalid
	}
	wire, err := json.Marshal([]entry{result})
	if err != nil {
		return nil, err
	}
	if err := rules.Validate(ctx, wire, targets); err != nil {
		return nil, err
	}
	return wire, nil
}
