package kernel

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
)

var (
	ErrNoOverlap             = errNoOverlap
	ErrDerivationInvalid     = errors.New("invalid candidate derivation input")
	ErrDerivationUnsupported = errors.New("unsupported candidate derivation semantics")
	ErrDerivationEvaluation  = errors.New("candidate derivation evaluation failed")
)

// AuthorityCeiling holds a JSON array supplied by trusted application policy.
// Its type does not establish provenance. An empty ceiling is not valid for derivation.
type AuthorityCeiling []byte

// AuthorityCandidate holds an owned JSON array preview, not approved authority.
type AuthorityCandidate []byte

func (c AuthorityCeiling) MarshalJSON() ([]byte, error)   { return marshalAuthorityArray(c) }
func (c AuthorityCandidate) MarshalJSON() ([]byte, error) { return marshalAuthorityArray(c) }
func (c *AuthorityCeiling) UnmarshalJSON(b []byte) error {
	return unmarshalAuthorityArray((*[]byte)(c), b)
}
func (c *AuthorityCandidate) UnmarshalJSON(b []byte) error {
	return unmarshalAuthorityArray((*[]byte)(c), b)
}

func marshalAuthorityArray(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return []byte("[]"), nil
	}
	if v := jsontext.Value(b); v.Kind() != '[' || !v.IsValid() {
		return nil, ErrDerivationInvalid
	}
	return b, nil
}

func unmarshalAuthorityArray(dst *[]byte, b []byte) error {
	if v := jsontext.Value(b); v.Kind() != '[' || !v.IsValid() {
		return ErrDerivationInvalid
	}
	*dst = bytes.Clone(b)
	return nil
}

// DeriveCandidate previews an explicit, nonempty proposal. Omission and []
// return ErrDerivationUnsupported. The host cannot request policy mapping
// through this API. Direct callers must use the
// original proposal and exact targets from the same admitted Intent, with its
// trusted admission configuration. Select the ceiling independently from
// trusted policy, never from request data. This method checks neither provenance
// nor issuer ownership.
//
// Each call accepts a single type across both arrays. Resource Access requires
// type, resource and 1 to 4 distinct literal actions. Any resource_match,
// including exact, is refused. For custom types see [SubmissionConfig.WithPreview].
// Each entry is limited to 1024 bytes, each array to 64 KiB, and the call to
// 64 targets, 64 proposal entries and 64 total pairs.
// By default only canonically equal entries survive. Trusted type-level opt-in
// permits intersection of Resource Access actions or custom permissions.
//
// The result is a preview, not approval, a completeness check or evidence of
// delegation. The method retains neither input nor output and returns no
// candidate on error. Use errors.Is to distinguish [ErrNoOverlap] from
// [ErrDerivationInvalid], [ErrDerivationUnsupported], [ErrDerivationEvaluation]
// and context cancellation.
func (a *SubmissionAdmission) DeriveCandidate(ctx context.Context, proposal []byte, targets []string, ceiling AuthorityCeiling) (out AuthorityCandidate, err error) {
	if ctx == nil {
		return nil, ErrDerivationEvaluation
	}
	defer func() {
		if cause := context.Cause(ctx); cause != nil {
			out, err = nil, derivationCancellation{ctx.Err(), cause}
		}
	}()
	if ctx.Err() != nil || a == nil {
		return nil, ErrDerivationEvaluation
	}
	model, ok := a.models[MissionResourceAccess]
	if !ok {
		return nil, ErrDerivationEvaluation
	}
	if len(targets) == 0 || len(targets) > 64 || !fitsPairArray(targets) {
		return nil, ErrDerivationInvalid
	}
	for _, target := range targets {
		if !validResourceURI(target, false) {
			return nil, ErrDerivationInvalid
		}
	}
	p, err := decodeDerivationArray[submittedJSON](proposal, maxAuthorityProposalEntries, ErrDerivationUnsupported, ErrDerivationInvalid)
	if err != nil {
		return nil, err
	}
	c, err := decodeDerivationArray[policyJSON](ceiling, maxPairEvaluations/len(p), ErrDerivationInvalid, ErrDerivationEvaluation)
	if err != nil {
		return nil, err
	}
	rules := literalResourceRules{admit: func(p proposalEntry) error {
		return a.validateEntry(ctx, jsontext.Value(p.originalJSON), targets)
	}}
	host := pairHost{MissionResourceAccess, rules}
	domain := pairDomain{target: regionalTarget, narrow: model.narrowResourceActions}
	if preview := a.preview; preview != nil {
		var header struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(p[0]), &header); err != nil {
			return nil, ErrDerivationInvalid
		}
		if header.Type == preview.typ {
			custom := customPairRules{preview, rules.admit, ctx, targets}
			host = pairHost{preview.typ, custom}
			domain = pairDomain{target: custom.target, narrow: preview.permissions != nil}
		}
	}
	entries, err := host.deriveTargets(ctx, targets, domain, p, c)
	switch {
	case err == nil:
	case errors.Is(err, errNoOverlap):
		return nil, ErrNoOverlap
	case errors.Is(err, errPairInvalid), errors.Is(err, errSubmissionRequest), errors.Is(err, errSubmissionDetails):
		return nil, ErrDerivationInvalid
	case errors.Is(err, errPairUnsupported):
		return nil, ErrDerivationUnsupported
	case errors.Is(err, ErrCELBudgetExhausted):
		return nil, errors.Join(ErrDerivationEvaluation, ErrCELBudgetExhausted)
	default:
		return nil, ErrDerivationEvaluation
	}
	out = append(out, '[')
	for i, entry := range entries {
		if i != 0 {
			out = append(out, ',')
		}
		out = append(out, entry.originalJSON...)
	}
	return append(out, ']'), nil
}

// Preserve cancellation matching without rendering an application-supplied cause.
type derivationCancellation struct{ status, cause error }

func (e derivationCancellation) Error() string { return "candidate derivation canceled" }
func (e derivationCancellation) Unwrap() []error {
	return []error{ErrDerivationEvaluation, e.status, e.cause}
}

func decodeDerivationArray[T ~string](b []byte, limit int, empty, excess error) ([]T, error) {
	if len(b) == 0 {
		return nil, empty
	}
	if len(b) > pairArrayLimit {
		return nil, ErrDerivationInvalid
	}
	d := jsontext.NewDecoder(bytes.NewReader(b))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '[' {
		return nil, ErrDerivationInvalid
	}
	var out []T
	for {
		kind := d.PeekKind()
		if kind == ']' {
			break
		}
		// Stop before decoding an excess entry, but let the decoder report bad delimiters.
		if len(out) == limit && kind != jsontext.KindInvalid && kind != '}' {
			return nil, excess
		}
		entry, err := d.ReadValue()
		if err != nil || len(entry) > pairLimit {
			return nil, ErrDerivationInvalid
		}
		out = append(out, T(entry))
	}
	if _, err := d.ReadToken(); err != nil || len(bytes.Trim(b[d.InputOffset():], " \t\r\n")) != 0 {
		return nil, ErrDerivationInvalid
	}
	if len(out) == 0 {
		return nil, empty
	}
	return out, nil
}

// Reuse the native intersection and containment, with the narrower public
// validator instead of the private payment/scoped-set validators.
type literalResourceRules struct {
	resourcePairRules
	admit func(proposalEntry) error
}

func (r literalResourceRules) validateProposal(p proposalEntry, target string) error {
	if _, err := validateLiteralResource(p.authorityJSON, target); err != nil {
		return err
	}
	return r.admit(p)
}

func (literalResourceRules) validateCeiling(c ceilingEntry) (string, error) {
	return validateLiteralResource(c.authorityJSON, "")
}

func (literalResourceRules) validateCandidate(c candidateEntry, target string) error {
	_, err := validateLiteralResource(c.authorityJSON, target)
	return err
}

func validateLiteralResource(entry authorityJSON, target string) (string, error) {
	var e resourcePairEntry
	if json.Unmarshal([]byte(entry.originalJSON), &e) != nil || !validResourceURI(e.Resource, true) ||
		target != "" && e.Resource != target || len(e.Actions) < 1 || len(e.Actions) > 4 {
		return "", errPairInvalid
	}
	if e.Constraints != nil || len(e.Extra) != 0 {
		return "", errPairUnsupported
	}
	for i, action := range e.Actions {
		if action == "*" || strings.HasSuffix(action, ".*") {
			return "", errPairUnsupported
		}
		if !pairLiteral.MatchString(action) || slices.Contains(e.Actions[:i], action) {
			return "", errPairInvalid
		}
	}
	return e.Resource, nil
}
