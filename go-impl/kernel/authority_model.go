package kernel

import (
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
		return authorityJSON{}, err
	}
	return authorityJSON{original, canonical}, nil
}

// The pin identifies the deployment's immutable bundle: model, schema, engine
// version/configuration and operation policies. Trusted provisioning must bind
// it to those actual artifacts; a caller-supplied digest authenticates nothing.
// C10d-1 supplies no artifact loader or production evaluator.
type authorityBundleDigest [sha256.Size]byte

type authorityIdentity struct {
	model string
	pin   authorityBundleDigest
}

// Validation must not default or rewrite committed content.
type authoritySchema interface {
	Validate(originalJSON string) error
}

// Decisions return an explicit boolean allow and no authority.
type authorityDecision interface {
	Decide(originalJSON string) (resultJSON string, err error)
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

// evaluate is a private protocol seam, not integrated record admission. The
// host bounds input sizes before calling; adapter resource limits remain future
// integration work. Only same-model transformations are supported here.
// Denial returns false/zero/nil; failure false/zero/error; decision success
// true/zero/nil. Only transform success returns true with authority and nil.
func (m authorityModel) evaluate(identity authorityIdentity, op authorityOperation, original string) (bool, authorityJSON, error) {
	if m.identity.model == "" || m.identity.pin == (authorityBundleDigest{}) || identity != m.identity {
		return false, authorityJSON{}, fmt.Errorf("unknown authority identity")
	}
	if op != authorityDecide && op != authorityTransform {
		return false, authorityJSON{}, fmt.Errorf("unknown authority operation")
	}
	if m.schema == nil || op == authorityDecide && m.decision == nil || op == authorityTransform && m.transform == nil {
		return false, authorityJSON{}, fmt.Errorf("missing authority schema or policy")
	}
	input, err := parseAuthorityJSON(original)
	if err != nil {
		return false, authorityJSON{}, err
	}
	if err := m.schema.Validate(input.originalJSON); err != nil {
		return false, authorityJSON{}, err
	}
	var result string
	if op == authorityDecide {
		result, err = m.decision.Decide(input.originalJSON)
	} else {
		result, err = m.transform.Transform(input.originalJSON)
	}
	if err != nil {
		return false, authorityJSON{}, err
	}
	if _, err := core.ParseStrict([]byte(result)); err != nil {
		return false, authorityJSON{}, err
	}
	// Pointer allow requires an explicit bool; raw authority preserves even null.
	var response struct {
		Allow     *bool          `json:"allow"`
		Authority jsontext.Value `json:"authority"`
	}
	if err := json.Unmarshal([]byte(result), &response, json.RejectUnknownMembers(true)); err != nil {
		return false, authorityJSON{}, err
	}
	if response.Allow == nil {
		return false, authorityJSON{}, fmt.Errorf("undefined authority decision")
	}
	if op == authorityDecide || !*response.Allow {
		if len(response.Authority) != 0 {
			return false, authorityJSON{}, fmt.Errorf("decision or denial carries authority")
		}
		return *response.Allow, authorityJSON{}, nil
	}
	output, err := parseAuthorityJSON(string(response.Authority))
	if err != nil {
		return false, authorityJSON{}, err
	}
	// Valid input does not guarantee that policy-produced authority is model-valid.
	if err := m.schema.Validate(output.originalJSON); err != nil {
		return false, authorityJSON{}, err
	}
	return true, output, nil
}
