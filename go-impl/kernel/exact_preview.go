package kernel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
)

// PreviewOperation selects trusted custom derivation semantics.
type PreviewOperation uint8

// PreviewExact retains original proposal entries only when the entire
// entry equals a ceiling entry under JSON canonicalization.
const PreviewExact PreviewOperation = 1

// PreviewRoleConfig requires an offline JSON Schema for one entry and a
// boolean CEL policy over input.entry and input.target_resources. Use a
// closed schema. [SubmissionConfig.MaxInputBytes] bounds each CEL input.
type PreviewRoleConfig struct{ Schema, Policy string }

// PreviewConfig declares separate checks on trusted ceilings and results.
// The proposal still needs to pass the original submission rules.
type PreviewConfig struct {
	Operation          PreviewOperation
	Ceiling, Candidate PreviewRoleConfig
}

// WithPreview opts one custom type into [PreviewExact] at construction.
// Declare its exact target member with [SubmissionConfig.WithTarget].
// Both arrays must contain only this type. All entries need an explicit
// absolute URI target. Top-level null members and repeated preview
// declarations are refused. Array order and field presence matter. Numbers must be
// integer tokens in [-(2^53-1), 2^53-1], excluding negative zero.
// This declaration enables no transformations, approval or policy mapping.
func (c SubmissionConfig) WithPreview(config PreviewConfig) SubmissionConfig {
	if c.hasPreview {
		config.Operation = 0
	}
	c.preview, c.hasPreview = config, true
	return c
}

type previewRole struct {
	schema authorityJSONSchema
	policy authorityCEL
}

type exactPreview struct {
	typ, targetField   string
	limit              int
	ceiling, candidate previewRole
}

func compileExactPreview(c SubmissionConfig, budget CELCostLimit) (*exactPreview, error) {
	p := &exactPreview{typ: c.Type, targetField: c.targetMember, limit: c.MaxInputBytes}
	compile := func(role PreviewRoleConfig, dst *previewRole) error {
		if len(role.Schema) > authorityCELInputLimit {
			return fmt.Errorf("schema exceeds limit")
		}
		var err error
		dst.schema, err = compileAuthoritySchema(role.Schema)
		if err == nil {
			dst.policy, err = budget.compile(role.Policy)
		}
		return err
	}
	if err := compile(c.preview.Ceiling, &p.ceiling); err != nil {
		return nil, fmt.Errorf("preview ceiling: %w", err)
	}
	if err := compile(c.preview.Candidate, &p.candidate); err != nil {
		return nil, fmt.Errorf("preview candidate: %w", err)
	}
	return p, nil
}

type exactPairRules struct {
	*exactPreview
	admit   func(proposalEntry) error
	ctx     context.Context
	targets []string
}

func (r exactPairRules) target(e authorityJSON) (string, error) {
	target, err := entryTarget(e, r.targetField)
	if err != nil || !validResourceURI(target, false) || checkScopeNumbers(e) != nil {
		return "", errPairInvalid
	}
	return target, nil
}

func (r exactPairRules) validateProposal(p proposalEntry, _ string) error {
	return r.admit(p)
}

func (r exactPairRules) validate(e authorityJSON, role previewRole) error {
	if role.schema.Validate(e.originalJSON) != nil {
		return errPairInvalid
	}
	input, err := json.Marshal(struct {
		Entry   jsontext.Value `json:"entry"`
		Targets []string       `json:"target_resources"`
	}{jsontext.Value(e.originalJSON), r.targets})
	if err != nil || len(input) > r.limit {
		return errPairEvaluation
	}
	allow, err := role.policy.Decide(r.ctx, string(input))
	if err != nil {
		return err
	}
	if !allow {
		return errPairInvalid
	}
	return nil
}

func (r exactPairRules) validateCeiling(c ceilingEntry) (string, error) {
	target, err := r.target(c.authorityJSON)
	if err != nil {
		return "", err
	}
	return target, r.validate(c.authorityJSON, r.ceiling)
}

func (r exactPairRules) validateCandidate(c candidateEntry, target string) error {
	if key, err := r.target(c.authorityJSON); err != nil || key != target {
		return errPairInvalid
	}
	return r.validate(c.authorityJSON, r.candidate)
}

func (exactPairRules) intersect(proposalEntry, ceilingEntry) (string, error) {
	return "", errPairUnsupported
}

func (exactPairRules) contains(bound authorityJSON, c candidateEntry) (bool, error) {
	return bound.canonical == c.canonical, nil
}
