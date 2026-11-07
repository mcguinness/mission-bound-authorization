package kernel

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
)

// Capability digests commit to definitions/catalog octets, NOT the anchor
// envelope. Sharing sha-256's prefix does not make those commitments interchangeable.
const capabilityDigestPrefix = "sha-256:"

func (a AuthorityEntry) validateBindings() error {
	if a.CapabilitySources == nil {
		return nil // First-party actions need not have catalog bindings.
	}
	// A tuple avoids collisions between names containing separator characters.
	seen := make(map[[2]string]bool, len(*a.CapabilitySources))
	for _, binding := range *a.CapabilitySources {
		if err := binding.validate(); err != nil {
			return err
		}
		if !slices.Contains(a.Actions, binding.Action) {
			return fmt.Errorf("capability binding action is outside its entry")
		}
		pair := [2]string{binding.Action, binding.ToolID}
		if seen[pair] {
			return fmt.Errorf("duplicate capability binding action/tool_id")
		}
		seen[pair] = true
	}
	// New resolution normalizes ordering. Parsing an existing commitment must
	// neither sort its arrays nor claim the source was fetched/authenticated.
	return nil
}

func (b CapabilitySourceBinding) validate() error {
	if b.Action == "" || b.ToolID == "" || b.SourceURI == "" || b.SourceDigest == "" || b.OperationRef == "" {
		return fmt.Errorf("capability binding members must not be empty")
	}
	if !validCapabilityDigest(b.SourceDigest) {
		return fmt.Errorf("source_digest must be canonical sha-256")
	}
	if b.CatalogDigest != nil && !validCapabilityDigest(*b.CatalogDigest) {
		return fmt.Errorf("catalog_digest must be canonical sha-256")
	}
	return nil
}

func validCapabilityDigest(value string) bool {
	body, ok := strings.CutPrefix(value, capabilityDigestPrefix)
	if !ok || len(body) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return false
	}
	// Strict rejects nonzero trailing pad bits. Length rejects CR/LF that the
	// decoder would otherwise ignore; raw encoding rejects explicit padding.
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(body)
	return err == nil && len(decoded) == sha256.Size
}
