package kernel

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"mission-bound-authorization/core"
)

// SubmissionConfig defines one trusted intake rule for [CompileSubmission].
// A custom type's schema and labels are public. Resource Access restrictions
// and every CEL predicate remain private.
type SubmissionConfig struct {
	// Type selects the authorization_details entry type. Names must be unique.
	Type         string
	targetMember string
	// Schema is an offline JSON Schema for one entry. For [MissionResourceAccess]
	// it adds restrictions to the built-in schema.
	Schema string
	// Policy is a boolean CEL expression over input.proposal (one entry)
	// and input.target_resources (the Intent targets).
	Policy string
	// MaxInputBytes bounds that combined input, from 1 to 65536 bytes.
	MaxInputBytes int
	// Version and Description label the definition.
	Version, Description  string
	narrowResourceActions bool
	preview               PreviewConfig
	hasPreview            bool
}

// WithResourceActionNarrowing opts the Resource Access definition into
// literal action intersection during candidate derivation, not admission.
func (c SubmissionConfig) WithResourceActionNarrowing() SubmissionConfig {
	c.narrowResourceActions = true
	return c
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
	narrowResourceActions              bool
}

type submissionConfig = SubmissionConfig

// WithTarget returns a trusted custom definition requiring this target field
// in addition to any literal resource. Never select it from request data.
func (c SubmissionConfig) WithTarget(member string) SubmissionConfig {
	c.targetMember = member
	return c
}

// SubmissionAdmission is a compiled, immutable set of intake rules.
type SubmissionAdmission struct {
	models  map[string]submissionModel
	preview *customPreview
}
type submissionAdmission = SubmissionAdmission

// CompileSubmission requires the [MissionResourceAccess] definition first.
// Additional types support admission only unless [SubmissionConfig.WithPreview]
// is set. The target defaults to resource for admission. Custom previews
// require [SubmissionConfig.WithTarget]. Compile once from trusted configuration.
func CompileSubmission(resource SubmissionConfig, additional ...SubmissionConfig) (*SubmissionAdmission, error) {
	definitions := slices.Clone(additional)
	for j := range definitions {
		if definitions[j].targetMember == "" && !definitions[j].hasPreview {
			definitions[j].targetMember = "resource"
		}
	}
	if resource.targetMember == "" {
		resource.targetMember = "resource"
	}
	return newSubmissionAdmission(resource, definitions)
}

// Validate checks a present proposal against an already parsed Intent's targets.
// Pass a JSON array of at most 64 entries and 65536 bytes. Skip this call
// for an omitted proposal. An empty array passes but cannot be previewed.
// Use errors.Is with [ErrSubmissionRequest] or [ErrSubmissionDetails] for
// request and entry errors. Other failures also refuse the whole proposal.
// Validate retains no inputs and grants no authority.
func (a *SubmissionAdmission) Validate(ctx context.Context, data []byte, targets []string) error {
	return a.validate(ctx, data, targets)
}

var (
	ErrSubmissionRequest = errSubmissionRequest
	ErrSubmissionDetails = errSubmissionDetails
)

// These categories describe request and entry refusals. Evaluation failures and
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
		if c.hasPreview {
			if a.preview != nil || c.Type == MissionResourceAccess || c.targetMember == "type" {
				return nil, fmt.Errorf("expected one custom preview with a distinct target member")
			}
			a.preview, err = compileCustomPreview(c, budget)
			if err != nil {
				return nil, err
			}
			operation := "preview-exact-v1"
			if a.preview.permissions != nil {
				operation = fmt.Sprintf("preview-intersect-permissions-v1/%q", c.preview.PermissionField)
			}
			model.pin = sha256.Sum256(fmt.Appendf(nil, "%s/%x/%q/%q/%q/%q", operation, model.pin,
				c.preview.Ceiling.Schema, c.preview.Ceiling.Policy, c.preview.Candidate.Schema, c.preview.Candidate.Policy))
		}
		a.models[c.Type] = model
	}
	return a, nil
}

func compileSubmissionModel(c submissionConfig, budget CELCostLimit) (submissionModel, error) {
	if c.narrowResourceActions && c.Type != MissionResourceAccess {
		return submissionModel{}, fmt.Errorf("action narrowing requires the Resource Access definition")
	}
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
	if c.narrowResourceActions {
		pin = sha256.Sum256(fmt.Appendf(nil, "submission/literal-action-narrowing-v1/%x", pin))
	}
	return submissionModel{
		pin: pin, schema: schema, policy: policy,
		version: c.Version, description: c.Description,
		limit: c.MaxInputBytes, targetMember: c.targetMember,
		narrowResourceActions: c.narrowResourceActions,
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
		return fmt.Errorf("authorization_details exceeds %d bytes: %w", maxIntentBytes, errSubmissionRequest)
	}
	if _, err := core.ParseStrict(data); err != nil {
		return fmt.Errorf("authorization_details: %w: %w", errSubmissionRequest, err)
	}
	var entries []jsontext.Value
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("authorization_details: %w: %w", errSubmissionRequest, err)
	}
	if entries == nil || len(entries) > maxAuthorityProposalEntries {
		return fmt.Errorf("authorization_details must be an array of at most %d entries: %w", maxAuthorityProposalEntries, errSubmissionRequest)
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
		if !validResourceURI(resource, true) {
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

// RFC 3986 §§3, 4.3. Never decode or normalize an identifier for comparison.
var (
	resourceSyntax    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:([A-Za-z0-9._~:/?@!$&'()*+,;=\[\]-]|%[0-9A-Fa-f]{2})*$`)
	resourceAuthority = regexp.MustCompile(`^([^@\[\]]*@)?(\[[^\[\]@]+\]|[^:@\[\]]*)(:[0-9]*)?$`)
	resourceIPvFuture = regexp.MustCompile(`^[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$`)
)

// Only Resource Access entries forbid HTTP(S) userinfo, including an empty user.
func validResourceURI(resource string, entry bool) bool {
	if !resourceSyntax.MatchString(resource) {
		return false
	}
	scheme, rest, _ := strings.Cut(resource, ":")
	http := strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")
	rest, authority := strings.CutPrefix(rest, "//")
	if !authority {
		return !http && !strings.ContainsAny(rest, "[]")
	}
	if end := strings.IndexAny(rest, "/?"); end >= 0 {
		if strings.ContainsAny(rest[end:], "[]") {
			return false
		}
		rest = rest[:end]
	}
	parts := resourceAuthority.FindStringSubmatch(rest)
	if parts == nil || http && (parts[2] == "" || entry && parts[1] != "") {
		return false
	}
	host := parts[2]
	if !strings.HasPrefix(host, "[") {
		return true
	}
	literal := host[1 : len(host)-1]
	if resourceIPvFuture.MatchString(literal) {
		return true
	}
	addr, err := netip.ParseAddr(literal)
	return err == nil && addr.Is6() && addr.Zone() == ""
}
