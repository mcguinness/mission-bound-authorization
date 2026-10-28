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
// typ separates object kinds; iss binds the exact supplied issuer spelling,
// but does not authenticate it. Values use CanonicalizeJSON's Go semantics.
// External JSON must undergo strict parsing before ordinary decoding can lose
// duplicate members, or be supplied as jsontext.Value/json.RawMessage.
// This function validates I-JSON, not a Mission schema or approval status.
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

// VerifyAnchor recomputes and compares a commitment against a trusted expected
// anchor. Missing/unknown algorithm prefixes return errors, never fall back to
// SHA-256. A mismatched digest returns false without error, as in the reference.
// Equality establishes integrity, not issuer authentication or replay protection.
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
