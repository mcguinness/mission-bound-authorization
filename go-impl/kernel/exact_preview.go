package kernel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"
	"unicode/utf8"
)

// PreviewOperation selects trusted custom derivation semantics.
type PreviewOperation uint8

// PreviewExact retains original proposal entries only when the entire
// entry equals a ceiling entry under JSON canonicalization.
const PreviewExact PreviewOperation = 1

// PreviewIntersectPermissions keeps common literal permissions in proposal
// order when all other fields match under JSON canonicalization. Only use
// this for independent grants where removing one cannot expand authority.
// Required checks, exclusions and constraints do not have this property.
const PreviewIntersectPermissions PreviewOperation = 2

// PreviewRoleConfig requires an offline JSON Schema for one entry and a
// boolean CEL policy over input.entry and input.target_resources. Use a
// closed schema. [SubmissionConfig.MaxInputBytes] bounds each CEL input.
type PreviewRoleConfig struct{ Schema, Policy string }

// PreviewConfig declares separate checks on trusted ceilings and results.
// The proposal still needs to pass the original submission rules.
type PreviewConfig struct {
	Operation          PreviewOperation
	Ceiling, Candidate PreviewRoleConfig

	// PermissionField names one required top-level array for
	// [PreviewIntersectPermissions]. It must differ from type, resource
	// and the target. Each array must have 1 to 4 distinct strings matching
	// [A-Za-z0-9_.:-]{1,64}. Leave empty for [PreviewExact].
	PermissionField string
}

// WithPreview opts one custom type into [PreviewExact] or
// [PreviewIntersectPermissions] at construction.
// Declare its exact target member with [SubmissionConfig.WithTarget].
// Both arrays must contain only this type. All entries need an explicit
// absolute URI target. Top-level null members and repeated preview
// declarations are refused. Outside the permission set, array order and
// field presence matter. Numbers must be
// integer tokens in [-(2^53-1), 2^53-1], excluding negative zero.
// This declaration enables no approval or policy mapping.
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

type customPreview struct {
	typ, targetField   string
	limit              int
	ceiling, candidate previewRole
	permissions        *permissionRules
}

func compileCustomPreview(c SubmissionConfig, budget CELCostLimit) (*customPreview, error) {
	p := &customPreview{typ: c.Type, targetField: c.targetMember, limit: c.MaxInputBytes}
	field := c.preview.PermissionField
	switch c.preview.Operation {
	case PreviewExact:
		if field != "" {
			return nil, fmt.Errorf("exact preview cannot declare a permission field")
		}
	case PreviewIntersectPermissions:
		if !utf8.ValidString(field) || strings.TrimSpace(field) == "" || field == "type" || field == "resource" || field == c.targetMember {
			return nil, fmt.Errorf("invalid permission field %q", field)
		}
		p.permissions = &permissionRules{targetField: c.targetMember, setField: field}
	default:
		return nil, fmt.Errorf("unknown preview operation")
	}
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

type customPairRules struct {
	*customPreview
	admit   func(proposalEntry) error
	ctx     context.Context
	targets []string
}

func (r customPairRules) target(e authorityJSON) (string, error) {
	target, err := entryTarget(e, r.targetField)
	if err != nil || !validResourceURI(target, false) || checkScopeNumbers(e) != nil {
		return "", errPairInvalid
	}
	if r.permissions != nil {
		_, err = r.permissions.split(e)
	}
	return target, err
}

func (r customPairRules) validateProposal(p proposalEntry, _ string) error {
	return r.admit(p)
}

func (r customPairRules) validate(e authorityJSON, role previewRole) error {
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

func (r customPairRules) validateCeiling(c ceilingEntry) (string, error) {
	target, err := r.target(c.authorityJSON)
	if err != nil {
		return "", err
	}
	return target, r.validate(c.authorityJSON, r.ceiling)
}

func (r customPairRules) validateCandidate(c candidateEntry, target string) error {
	if key, err := r.target(c.authorityJSON); err != nil || key != target {
		return errPairInvalid
	}
	return r.validate(c.authorityJSON, r.candidate)
}

func (r customPairRules) intersect(p proposalEntry, c ceilingEntry) (string, error) {
	if r.permissions != nil {
		return r.permissions.intersect(p, c)
	}
	return "", errPairUnsupported
}

func (r customPairRules) contains(bound authorityJSON, c candidateEntry) (bool, error) {
	if r.permissions != nil {
		return r.permissions.contains(bound, c)
	}
	return bound.canonical == c.canonical, nil
}
