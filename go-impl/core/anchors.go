package core

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

// Anchor is an unkeyed integrity commitment, not a signature or proof of approval.
// Its encoding is sha-256 followed by a colon and unpadded base64url.
type Anchor string

// These domains distinguish semantic Intent, approved authority, the submitted
// proposal and an individual authority entry. A proposal is not an approval.
const (
	TypeIntent            = "mission-intent"
	TypeAuthoritySet      = "mission-authority-set"
	TypeProposedAuthority = "mission-proposed-authority"
	TypeAuthorityEntry    = "mission-authority-entry"
)

const anchorPrefix = "sha-256:"

type anchorEnvelope struct {
	Type   string `json:"typ"`
	Issuer string `json:"iss"`
	Value  any    `json:"value"`
}

// ComputeAnchor hashes the JCS envelope {typ, iss, value} with SHA-256.
// typ prevents reusing an Intent commitment as an authority-entry commitment;
// iss prevents reusing the same digest under a different issuer spelling. These
// fields bind the claimed context but cannot prove who computed or approved it.
// Values use CanonicalizeJSON's Go semantics. External JSON must undergo strict
// parsing before ordinary decoding can lose duplicate members, or be supplied as
// jsontext.Value/json.RawMessage. This validates I-JSON, not a Mission schema.
//
// @spec mission#integrity-anchors
func ComputeAnchor(typ, iss string, value any) (Anchor, error) {
	canonical, err := CanonicalizeJSON(anchorEnvelope{typ, iss, value})
	if err != nil {
		return "", fmt.Errorf("canonicalize anchor: %w", err)
	}
	digest := sha256.Sum256([]byte(canonical))
	return Anchor(anchorPrefix + base64.RawURLEncoding.EncodeToString(digest[:])), nil
}

// VerifyAnchor recomputes a commitment against a trusted expected anchor.
// If a caller can replace both the value and expected hash, matching proves
// nothing about approval: anyone can compute a new pair. Obtain the expected
// anchor from a trusted record/artifact; equality is not authentication or freshness.
// Missing/unknown prefixes are errors, never SHA-256 fallback; a mismatched digest
// returns false without error, as in the reference.
//
// @spec mission#integrity-anchors
func VerifyAnchor(anchor Anchor, typ, iss string, value any) (bool, error) {
	if !strings.HasPrefix(string(anchor), anchorPrefix) {
		return false, fmt.Errorf("unrecognized anchor algorithm prefix")
	}
	computed, err := ComputeAnchor(typ, iss, value)
	if err != nil {
		return false, err
	}
	return computed == anchor, nil
}
