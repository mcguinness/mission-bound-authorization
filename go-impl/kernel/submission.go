package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"mission-bound-authorization/core"
)

// The host supplies a standalone schema for one entry. Only the CEL
// predicate sees {proposal,target_resources}.
type submissionConfig struct {
	Type, TargetMember, Schema, Policy string
	MaxInputBytes                      int
}

type submissionModel struct {
	pin          authorityBundleDigest
	schema       authorityJSONSchema
	policy       authorityCEL
	limit        int
	targetMember string
}

type submissionAdmission struct{ models map[string]submissionModel }

var errSubmissionDenied = errors.New("submission policy denied")

func newSubmissionAdmission(configs []submissionConfig, limits ...CELCostLimit) (*submissionAdmission, error) {
	budget, err := resolveCELCostLimit(limits)
	if err != nil {
		return nil, err
	}
	if len(configs) == 0 {
		return nil, fmt.Errorf("empty submission selection")
	}
	a := &submissionAdmission{models: make(map[string]submissionModel, len(configs))}
	for _, c := range configs {
		if _, exists := a.models[c.Type]; exists || strings.TrimSpace(c.Type) == "" {
			return nil, fmt.Errorf("empty or duplicate submission type %q", c.Type)
		}
		if strings.TrimSpace(c.TargetMember) == "" || c.Type == MissionResourceAccess && c.TargetMember != "resource" {
			return nil, fmt.Errorf("invalid target member %q for submission type %q", c.TargetMember, c.Type)
		}
		if c.Schema == "" || c.Policy == "" || c.MaxInputBytes < 1 || c.MaxInputBytes > authorityCELInputLimit {
			return nil, fmt.Errorf("submission type %q requires schema, policy and valid input limit", c.Type)
		}
		schema, err := compileAuthoritySchema(c.Schema)
		if err != nil {
			return nil, fmt.Errorf("submission type %q: %w", c.Type, err)
		}
		policy, err := budget.compile(c.Policy)
		if err != nil {
			return nil, fmt.Errorf("submission type %q: %w", c.Type, err)
		}
		pin := sha256.Sum256(fmt.Appendf(nil, "submission-v2/entry-schema/decide/%s/jsonschema-v6.0.3/adapters-v2 %q %q %d %q %q",
			budget.engineIdentity(), c.Type, c.TargetMember, c.MaxInputBytes, c.Schema, c.Policy))
		a.models[c.Type] = submissionModel{
			pin: pin, schema: schema, policy: policy,
			limit: c.MaxInputBytes, targetMember: c.TargetMember,
		}
	}
	return a, nil
}

// Validate a present proposal against targets from an already validated Intent.
// This neither owns submission bytes nor resolves a ceiling. [] is not authority.
func (a *submissionAdmission) validate(ctx context.Context, data []byte, targets []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a == nil || len(a.models) == 0 {
		return fmt.Errorf("unconfigured submission admission")
	}
	if len(data) > maxIntentBytes {
		return fmt.Errorf("authorization_details exceeds %d bytes", maxIntentBytes)
	}
	if _, err := core.ParseStrict(data); err != nil {
		return fmt.Errorf("authorization_details: %w", err)
	}
	var entries []jsontext.Value
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("authorization_details: %w", err)
	}
	if entries == nil || len(entries) > maxAuthorityProposalEntries {
		return fmt.Errorf("authorization_details must be an array of at most %d entries", maxAuthorityProposalEntries)
	}
	for i, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := a.validateEntry(ctx, entry, targets); err != nil {
			return fmt.Errorf("authorization_details[%d]: %w", i, err)
		}
	}
	return ctx.Err()
}

func (a *submissionAdmission) validateEntry(ctx context.Context, entry jsontext.Value, targets []string) error {
	var fields map[string]jsontext.Value
	var typ, target string
	if json.Unmarshal(entry, &fields) != nil || json.Unmarshal(fields["type"], &typ) != nil || typ == "" {
		return fmt.Errorf("submission entry requires a nonempty string type")
	}
	selected, ok := a.models[typ]
	if !ok {
		return fmt.Errorf("unsupported submission type %q", typ)
	}
	if json.Unmarshal(fields[selected.targetMember], &target) != nil || target == "" || !slices.Contains(targets, target) {
		return fmt.Errorf("%q is not an exact Intent target", selected.targetMember)
	}
	// Use the same compact representation in both adapters. Whitespace in
	// the original request counts against the wire limit, not the CEL limit.
	proposal, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	input, err := json.Marshal(struct {
		Proposal jsontext.Value `json:"proposal"`
		Targets  []string       `json:"target_resources"`
	}{proposal, targets})
	if err != nil {
		return err
	}
	if len(input) > selected.limit {
		return fmt.Errorf("submission artifact input exceeds configured limit")
	}
	// The context limit applies before either adapter runs. Validate the
	// entry directly so local references resolve at the deployment's root.
	if err := selected.schema.Validate(string(proposal)); err != nil {
		return fmt.Errorf("authority model input schema: %w", err)
	}
	allow, err := selected.policy.Decide(ctx, string(input))
	if err != nil {
		return fmt.Errorf("authority model policy: %w", err)
	}
	if !allow {
		return errSubmissionDenied
	}
	return nil
}
