// Package core provides strict JSON, canonicalization and integrity commitments
// for Mission data. It does not validate Mission schemas or establish approval.
//
// Use [ComputeAnchor] with a domain such as [TypeIntent], the issuer and a typed
// value. [VerifyAnchor] compares that value with an expected commitment obtained
// from a trusted source; matching a caller-supplied hash is not authentication.
//
// [ParseStrict] and [CanonicalizeJSON] are lower-level operations for consumers
// that need generic JSON handling. External JSON must pass the strict boundary
// before ordinary decoding can discard duplicate members or other invalid input.
// Callers bound input size; schema validation belongs to the consuming package.
package core

import (
	"encoding/json/v2"
	"fmt"
)

// ParseStrict decodes exactly one JSON value, allowing surrounding whitespace.
// Reject ambiguous input before a map can lose information: {"a":1,"a":2}
// must not become whichever value one decoder happens to retain.
// It rejects duplicate decoded member names, invalid UTF-8, unpaired surrogates,
// Unicode noncharacters and binary64 overflow. Valid U+FFFD is preserved.
// Values are nil, bool, string, float64, []any, or map[string]any. Numbers use
// binary64 precision, including rounding large integers and underflow to zero.
// It does not validate a Mission schema, preserve wire bytes, or grant authority.
// Callers impose their own wire-size bounds before parsing.
// See the OAuth binding's Integrity Anchors and Canonicalization Rules.
//
// @spec mission#canonicalization
// @spec mission#integrity-anchors
func ParseStrict(data []byte) (any, error) {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return nil, err
	}
	if err := rejectNoncharacters(value); err != nil {
		return nil, err
	}
	return value, nil
}

// RFC 7493 section 2.1 excludes noncharacters, which json/v2 accepts.
// Only values decoded by Unmarshal into any reach this helper.
func rejectNoncharacters(value any) error {
	switch v := value.(type) {
	case string:
		for _, r := range v {
			if r >= 0xFDD0 && r <= 0xFDEF || r&0xFFFE == 0xFFFE {
				return fmt.Errorf("JSON string contains Unicode noncharacter U+%04X", r)
			}
		}
	case []any:
		for _, item := range v {
			if err := rejectNoncharacters(item); err != nil {
				return err
			}
		}
	case map[string]any:
		for name, item := range v {
			if err := rejectNoncharacters(name); err != nil {
				return err
			}
			if err := rejectNoncharacters(item); err != nil {
				return err
			}
		}
	}
	return nil
}
