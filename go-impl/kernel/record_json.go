package kernel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"

	"mission-bound-authorization/core"
)

// validateRecordJSON is the private, complete supported-record validation path.
// Original wire facts, record relationships and known authority semantics must
// all pass. It returns no accepted snapshot and establishes no approval trust.
func validateRecordJSON(data []byte) error {
	if defaultRecordAdmissionError != nil {
		return defaultRecordAdmissionError
	}
	return defaultRecordAdmission.ValidateJSON(context.Background(), data)
}

// admissionRecord keeps domain entries raw while reusing the concrete envelope.
// The shallower fields shadow only the record DTO's authority arrays in JSON.
// This is untrusted input, not an accepted snapshot.
type admissionRecord struct {
	MissionRecord     `json:",inline"`
	AuthoritySet      []jsontext.Value  `json:"authority_set"`
	ProposedAuthority *[]jsontext.Value `json:"proposed_authority,omitzero"`
}

// decodeLosslessRecord preserves the selected representation's canonical wire
// shape, including missing versus null members. In admissionRecord, authority
// stays raw for commitment checks and subsequent role-specific validation.
func decodeLosslessRecord(data []byte, dst any) error {
	original, err := core.CanonicalizeJSON(jsontext.Value(data))
	if err != nil {
		return err
	}
	// Only explicitly open structs retain unknown members. Canonical comparison
	// refuses closed members and changes to required/nullable/optional presence.
	if err := json.Unmarshal(data, dst); err != nil {
		return err
	}
	typed, err := core.CanonicalizeJSON(dst)
	if err != nil {
		return err
	}
	if original != typed {
		return fmt.Errorf("record shape changes under typed decoding: missing, null or unsupported member")
	}
	return nil
}

func validateRecordProfile(r MissionRecord) error {
	if r.ApprovalBasis.Type != ApprovalBasisDirect {
		return fmt.Errorf("unsupported approval_basis.type")
	}
	switch r.AuthoritySource.Type {
	case AuthoritySourceUserDelegated, AuthoritySourceServiceOwned, AuthoritySourceOrganizational:
	default:
		return fmt.Errorf("unsupported authority_source.type")
	}
	return nil
}
