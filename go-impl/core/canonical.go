package core

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
)

// CanonicalizeJSON returns the RFC 8785 (JCS) serialization of value.
// Object keys sort by UTF-16 code units; array order and string data (including
// URI spelling) are preserved. Numbers round to binary64 before serialization.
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
	// Canonicalize saturates overflowing numbers, so validate before it can do so.
	if _, err := ParseStrict(raw); err != nil {
		return "", err
	}
	canonical := jsontext.Value(raw)
	if err := canonical.Canonicalize(); err != nil {
		return "", err
	}
	return string(canonical), nil
}
