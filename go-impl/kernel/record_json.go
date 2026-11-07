package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"

	"mission-bound-authorization/core"
)

// validateRecordJSON is the private, complete supported-record validation path.
// Original wire facts, record relationships and known authority semantics must
// all pass. It returns no accepted snapshot and establishes no approval trust.
func validateRecordJSON(data []byte) error {
	r, err := decodeRecordJSON(data)
	if err != nil {
		return err
	}
	if err := r.validateConsistency(); err != nil {
		return err
	}
	return r.validateAuthority()
}

// decodeRecordJSON returns an UNTRUSTED core/direct DTO, not an accepted record.
// The wire shape must survive typed decoding unchanged in canonical JSON. Thus
// missing grant_id cannot turn into the required null, proposal_hash:null cannot
// turn into omission, and [null] cannot turn into [""]. Existing field tags are
// the schema: no parallel list of JSON names or presence flags can drift from it.
func decodeRecordJSON(data []byte) (MissionRecord, error) {
	original, err := core.CanonicalizeJSON(jsontext.Value(data))
	if err != nil {
		return MissionRecord{}, err
	}
	var r MissionRecord
	// A global RejectUnknownMembers would also reject permitted RAR extensions.
	// Only explicitly open structs capture them. Unmodeled closed members are
	// dropped by this intermediate decode, then refused by the comparison below;
	// no partially decoded value escapes on failure.
	if err := json.Unmarshal(data, &r); err != nil {
		return MissionRecord{}, err
	}
	typed, err := core.CanonicalizeJSON(r)
	if err != nil {
		return MissionRecord{}, err
	}
	if original != typed {
		return MissionRecord{}, fmt.Errorf("record shape changes under typed decoding: missing, null or unsupported member")
	}
	if r.ApprovalBasis.Type != ApprovalBasisDirect {
		return MissionRecord{}, fmt.Errorf("unsupported approval_basis.type")
	}
	switch r.AuthoritySource.Type {
	case AuthoritySourceUserDelegated, AuthoritySourceServiceOwned, AuthoritySourceOrganizational:
	default:
		return MissionRecord{}, fmt.Errorf("unsupported authority_source.type")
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
