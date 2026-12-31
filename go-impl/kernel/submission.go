package kernel

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"mission-bound-authorization/core"
)

// The host supplies a standalone schema for one entry. Only the CEL
// predicate sees {proposal,target_resources}.
type submissionConfig struct {
	Type, targetMember, Schema, Policy string
	MaxInputBytes                      int
	// Public labels. An additional type's standalone Schema is also public.
	// Resource Access restrictions and every CEL predicate remain private.
	Version, Description string
}

// Exact-match subset. Unsupported Resource Access members fail closed.
// Deployment restrictions are checked separately to preserve local $refs.
//
//go:embed artifacts/submission-resource.schema.json
var submissionResourceSchema string

type submissionModel struct {
	resource                           *authorityJSONSchema
	publicSchema, version, description string
	pin                                authorityBundleDigest
	schema                             authorityJSONSchema
	policy                             authorityCEL
	limit                              int
	targetMember                       string
}

type submissionAdmission struct{ models map[string]submissionModel }

// These categories describe entry refusals only. Evaluation failures and
// cancellation retain their own causes.
var (
	errSubmissionDetails = errors.New("invalid_authorization_details")
	errSubmissionRequest = errors.New("invalid_request")
	errSubmissionDenied  = fmt.Errorf("submission policy denied: %w", errSubmissionDetails)
)

// The host supplies restrictions for the reserved type and a separate
// list of decision-only definitions. No caller-owned slice is retained.
func newSubmissionAdmission(resource submissionConfig, additional []submissionConfig, limits ...CELCostLimit) (*submissionAdmission, error) {
	budget, err := resolveCELCostLimit(limits)
	if err != nil {
		return nil, err
	}
	if resource.Type != MissionResourceAccess {
		return nil, fmt.Errorf("required Resource Access definition")
	}
	base, err := compileAuthoritySchema(submissionResourceSchema)
	if err != nil {
		return nil, err
	}
	a := &submissionAdmission{models: make(map[string]submissionModel, 1+len(additional))}
	for _, c := range append([]submissionConfig{resource}, additional...) {
		if _, exists := a.models[c.Type]; exists || !utf8.ValidString(c.Type) || strings.TrimSpace(c.Type) == "" {
			return nil, fmt.Errorf("empty, invalid or duplicate submission type %q", c.Type)
		}
		model, err := compileSubmissionModel(c, budget)
		if err != nil {
			return nil, err
		}
		if c.Type == MissionResourceAccess {
			model.resource = &base
			model.publicSchema = submissionResourceSchema
			model.pin = sha256.Sum256(fmt.Appendf(nil, "submission-v4/exact-resource/%x/%q", model.pin, submissionResourceSchema))
		} else {
			model.publicSchema = c.Schema
		}
		a.models[c.Type] = model
	}
	return a, nil
}

func compileSubmissionModel(c submissionConfig, budget CELCostLimit) (submissionModel, error) {
	if !utf8.ValidString(c.targetMember) || strings.TrimSpace(c.targetMember) == "" || c.Type == MissionResourceAccess && c.targetMember != "resource" {
		return submissionModel{}, fmt.Errorf("invalid target member %q for submission type %q", c.targetMember, c.Type)
	}
	if c.Schema == "" || len(c.Schema) > authorityCELInputLimit || c.Policy == "" || c.MaxInputBytes < 1 || c.MaxInputBytes > authorityCELInputLimit {
		return submissionModel{}, fmt.Errorf("submission type %q requires schema, policy and valid input limit", c.Type)
	}
	schema, err := compileAuthoritySchema(c.Schema)
	if err != nil {
		return submissionModel{}, fmt.Errorf("submission type %q: %w", c.Type, err)
	}
	policy, err := budget.compile(c.Policy)
	if err != nil {
		return submissionModel{}, fmt.Errorf("submission type %q: %w", c.Type, err)
	}
	if !utf8.ValidString(c.Version) || !utf8.ValidString(c.Description) {
		return submissionModel{}, fmt.Errorf("invalid submission metadata for %q", c.Type)
	}
	if c.Version == "" {
		c.Version = "1"
	}
	if c.Description == "" {
		c.Description = "Submission entry for " + c.Type
	}
	pin := sha256.Sum256(fmt.Appendf(nil, "submission-v3/definition-before-targets/decide/%s/jsonschema-v6.0.3/adapters-v2 %q %q %d %q %q",
		budget.engineIdentity(), c.Type, c.targetMember, c.MaxInputBytes, c.Schema, c.Policy))
	return submissionModel{
		pin: pin, schema: schema, policy: policy,
		version: c.Version, description: c.Description,
		limit: c.MaxInputBytes, targetMember: c.targetMember,
	}, nil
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
	var typ string
	if json.Unmarshal(entry, &fields) != nil || fields == nil {
		return fmt.Errorf("submission entry must be an object: %w", errSubmissionRequest)
	}
	if json.Unmarshal(fields["type"], &typ) != nil || typ == "" {
		return fmt.Errorf("submission entry requires a nonempty string type: %w", errSubmissionDetails)
	}
	selected, ok := a.models[typ]
	if !ok {
		return fmt.Errorf("unsupported submission type %q: %w", typ, errSubmissionDetails)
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
	if selected.resource != nil {
		if err := selected.resource.Validate(string(proposal)); err != nil {
			return fmt.Errorf("Resource Access input schema: %w: %w", errSubmissionDetails, err)
		}
		var resource string
		if err := json.Unmarshal(fields["resource"], &resource); err != nil {
			return errSubmissionDetails
		}
		if !validSubmissionResourceURI(resource) {
			return fmt.Errorf("invalid Resource Access URI: %w", errSubmissionDetails)
		}
	}
	if err := selected.schema.Validate(string(proposal)); err != nil {
		return fmt.Errorf("authority model input schema: %w: %w", errSubmissionDetails, err)
	}
	allow, err := selected.policy.Decide(ctx, string(input))
	if err != nil {
		return fmt.Errorf("authority model policy: %w", err)
	}
	if !allow {
		return errSubmissionDenied
	}

	// A deployment can require another target field, but cannot redirect
	// the independent check on a literal resource supplied by the caller.
	if _, present := fields["resource"]; present && selected.targetMember != "resource" {
		if err := checkSubmissionTarget(fields, "resource", targets); err != nil {
			return err
		}
	}
	return checkSubmissionTarget(fields, selected.targetMember, targets)
}

func checkSubmissionTarget(fields map[string]jsontext.Value, member string, targets []string) error {
	var target string
	if json.Unmarshal(fields[member], &target) != nil || target == "" || !slices.Contains(targets, target) {
		return fmt.Errorf("%q is not an exact Intent target: %w", member, errSubmissionRequest)
	}
	return nil
}

// The schema checks the character set and percent escapes. net/url accepts
// extra raw @ signs in userinfo, so check the original authority separately.
func validSubmissionResourceURI(resource string) bool {
	u, err := url.Parse(resource)
	if err != nil || !u.IsAbs() {
		return false
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		return u.Hostname() != "" && u.User == nil
	}
	if u.User == nil {
		return true
	}
	_, authority, _ := strings.Cut(resource, "://")
	if end := strings.IndexAny(authority, "/?"); end >= 0 {
		authority = authority[:end]
	}
	return strings.Count(authority, "@") == 1
}
