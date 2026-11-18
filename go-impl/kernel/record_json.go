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
	return validateRecordJSONWithModel(context.Background(), data, nil)
}

// admissionRecord keeps domain entries raw while reusing the concrete envelope.
// The shallower fields shadow only the legacy DTO's authority arrays in JSON.
// This is untrusted input, not an accepted snapshot.
type admissionRecord struct {
	MissionRecord     `json:",inline"`
	AuthoritySet      []jsontext.Value  `json:"authority_set"`
	ProposedAuthority *[]jsontext.Value `json:"proposed_authority,omitzero"`
}

func validateRecordJSONWithModel(ctx context.Context, data []byte, model *authorityModel) error {
	if defaultRecordAdmissionError != nil {
		return defaultRecordAdmissionError
	}
	return defaultRecordAdmission.validate(ctx, data, model)
}

// decodeLosslessRecord preserves the selected representation's wire shape in
// canonical JSON. Missing grant_id cannot become required null, and optional
// proposal_hash:null cannot become omission. Raw authority stays uninterpreted;
// the legacy adapter additionally refuses lossy domain shapes such as [null]
// becoming [""]. Decoding alone establishes neither consistency nor approval.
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

// decodeRecordJSON returns an untrusted legacy DTO with lossless domain fields.
func decodeRecordJSON(data []byte) (MissionRecord, error) {
	var r MissionRecord
	if err := decodeLosslessRecord(data, &r); err != nil {
		return MissionRecord{}, err
	}
	if err := validateRecordProfile(r); err != nil {
		return MissionRecord{}, err
	}
	for _, entry := range r.AuthoritySet {
		if entry.Type != MissionResourceAccess {
			return MissionRecord{}, fmt.Errorf("unsupported authority_set entry type")
		}
	}
	if r.ProposedAuthority != nil {
		for _, entry := range *r.ProposedAuthority {
			if entry.Type != MissionResourceAccess {
				return MissionRecord{}, fmt.Errorf("unsupported proposed_authority entry type")
			}
		}
	}
	// Shape preservation is NOT record consistency or permission to issue.
	// C10c-1 checks links/anchors; C10c-2 must also check authority semantics.
	return r, nil
}
