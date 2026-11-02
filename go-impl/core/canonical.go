package core

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
)

// CanonicalizeJSON returns the RFC 8785 (JCS) serialization of value.
// Two parties must hash the same bytes even if their JSON object members arrived
// in different orders. JCS sorts names by UTF-16 units and rounds numbers to
// binary64; it preserves array order and strings (including URI spelling), since
// changing those would change the committed data rather than just its encoding.
//
// Inputs use json/v2.Marshal semantics: struct tags and custom marshalers apply,
// []byte encodes base64 data, and nil maps/slices encode empty objects/arrays.
// Use jsontext.Value or encoding/json.RawMessage for raw JSON, not []byte.
// Float32 uses its marshaled decimal spelling, not prior widening to float64.
// Custom marshalers must preserve their source data; their output is validated
// by ParseStrict like other JSON. Unsupported or non-I-JSON values return errors.
// This function neither hashes the result nor validates a Mission schema.
//
// @spec mission#canonicalization
// @spec RFC 8785 (JCS)
func CanonicalizeJSON(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	// Without prevalidation, Canonicalize turns 1e309 into the largest finite
	// number: we would commit a substituted value instead of refusing overflow.
	if _, err := ParseStrict(raw); err != nil {
		return "", err
	}
	canonical := jsontext.Value(raw)
	if err := canonical.Canonicalize(); err != nil {
		return "", err
	}
	return string(canonical), nil
}
