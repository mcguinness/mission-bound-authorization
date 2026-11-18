package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"

	"mission-bound-authorization/core"
)

// These strings own the exact input and its JCS commitment representation.
// Neither is a decoded domain model, schema-defaulted value or approval claim.
type authorityJSON struct {
	originalJSON string
	canonical    string
}

func parseAuthorityJSON(original string) (authorityJSON, error) {
	canonical, err := core.CanonicalizeJSON(jsontext.Value(original))
	if err != nil {
		return authorityJSON{}, fmt.Errorf("authority JSON canonicalize: %w", err)
	}
	return authorityJSON{original, canonical}, nil
}

// The pin identifies the deployment's immutable bundle: model, schema, engine
// version/configuration and operation policies. Trusted provisioning must bind
// it to those actual artifacts; a caller-supplied digest authenticates nothing.
// C10d supplies no artifact loader; adapters do not authenticate this pin.
type authorityBundleDigest [sha256.Size]byte

type authorityIdentity struct {
	model string
	pin   authorityBundleDigest
}

// Validation must not default or rewrite committed content.
type authoritySchema interface {
	Validate(originalJSON string) error
}

// Decisions return an explicit boolean allow and cannot carry authority by type.
type authorityDecision interface {
	Decide(ctx context.Context, originalJSON string) (bool, error)
}

// Transform success carries schema-valid authority; denial carries none.
type authorityTransformation interface {
	Transform(originalJSON string) (resultJSON string, err error)
}

// Trusted host provisioning binds adapters to this identity for their lifetime,
// never from request content. Decision-only engines have no transform fallback;
// engine artifacts need not be portable between CEL and Cedar.
type authorityModel struct {
	identity  authorityIdentity
	schema    authoritySchema
	decision  authorityDecision
	transform authorityTransformation
}

type authorityOperation uint8

const (
	authorityDecide authorityOperation = iota + 1
	authorityTransform
)

// evaluate is the private protocol seam used by opt-in record admission. The
// host bounds input sizes before calling: parsing/schema work precedes adapter
// limits and is not interruptible. Only decisions receive the evaluation context;
// the separate transformation seam retains its future resource-control contract.
// Denial returns false/zero/nil; failure false/zero/error; decision success
// true/zero/nil. Only transform success returns true with authority and nil.
func (m authorityModel) evaluate(ctx context.Context, identity authorityIdentity, op authorityOperation, original string) (bool, authorityJSON, error) {
	if err := ctx.Err(); err != nil {
		return false, authorityJSON{}, fmt.Errorf("authority model context: %w", err)
	}
	if m.identity.model == "" || m.identity.pin == (authorityBundleDigest{}) || identity != m.identity {
		return false, authorityJSON{}, fmt.Errorf("unknown authority identity")
	}
	if op != authorityDecide && op != authorityTransform {
		return false, authorityJSON{}, fmt.Errorf("unknown authority operation")
	}
	if m.schema == nil || op == authorityDecide && m.decision == nil || op == authorityTransform && m.transform == nil {
		return false, authorityJSON{}, fmt.Errorf("missing authority schema or policy")
	}
	// Admission order: identity/operation, strict input, schema, policy;
	// transformations additionally require strict output and output schema checks.
	// Stage wrappers preserve causes, not secrecy: library errors may quote content.
	input, err := parseAuthorityJSON(original)
	if err != nil {
		return false, authorityJSON{}, fmt.Errorf("authority model input parse: %w", err)
	}
	if err := m.schema.Validate(input.originalJSON); err != nil {
		return false, authorityJSON{}, fmt.Errorf("authority model input schema: %w", err)
	}
	if op == authorityDecide {
		allow, err := m.decision.Decide(ctx, input.originalJSON)
		if err != nil {
			return false, authorityJSON{}, fmt.Errorf("authority model policy: %w", err)
		}
		return allow, authorityJSON{}, nil
	}
	result, err := m.transform.Transform(input.originalJSON)
	if err != nil {
		return false, authorityJSON{}, fmt.Errorf("authority model policy: %w", err)
	}
	if _, err := core.ParseStrict([]byte(result)); err != nil {
		return false, authorityJSON{}, fmt.Errorf("authority model result parse: %w", err)
	}
	// Pointer allow requires an explicit bool; raw authority preserves even null.
	var response struct {
		Allow     *bool          `json:"allow"`
		Authority jsontext.Value `json:"authority"`
	}
	if err := json.Unmarshal([]byte(result), &response, json.RejectUnknownMembers(true)); err != nil {
		return false, authorityJSON{}, fmt.Errorf("authority model result envelope: %w", err)
	}
	if response.Allow == nil {
		return false, authorityJSON{}, fmt.Errorf("undefined authority decision")
	}
	if !*response.Allow {
		if len(response.Authority) != 0 {
			return false, authorityJSON{}, fmt.Errorf("denial carries authority")
		}
		return *response.Allow, authorityJSON{}, nil
	}
	output, err := parseAuthorityJSON(string(response.Authority))
	if err != nil {
		return false, authorityJSON{}, fmt.Errorf("authority model output parse: %w", err)
	}
	// Valid input does not guarantee that policy-produced authority is model-valid.
	if err := m.schema.Validate(output.originalJSON); err != nil {
		return false, authorityJSON{}, fmt.Errorf("authority model output schema: %w", err)
	}
	return true, output, nil
}
