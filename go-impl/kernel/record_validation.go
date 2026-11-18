package kernel

import (
	"fmt"
	"math"
	"strings"
	"time"

	"mission-bound-authorization/core"
)

// validateConsistency checks the relationships between typed record fields.
// Its caller must first use decodeRecordJSON to establish the supported wire
// shape and finite numbers; this method cannot recover missing/null facts.
// Authority semantics and authenticated approval are separate gates.
func (r MissionRecord) validateConsistency() error {
	return validateRecordConsistency(r, r.AuthoritySet, r.ProposedAuthority)
}

// Both raw admission and the legacy DTO use the same envelope and commitment
// mechanics. Entry vocabulary belongs to the selected domain adapter only.
func validateRecordConsistency[A, P any](r MissionRecord, authority []A, proposal *[]P) error {
	// Named fields own the schema; no string-keyed field registry is needed.
	if r.ID == "" || r.Issuer == "" || r.State == "" || r.ClientID == "" || r.PolicyVersion == "" || r.ApprovalEventID == "" {
		return fmt.Errorf("record identifiers/state must not be empty")
	}
	if r.Subject.Iss == "" || r.Subject.Sub == "" || r.Approver.Iss == "" || r.Approver.Sub == "" {
		return fmt.Errorf("subject and approver identities must not be empty")
	}
	if len(authority) == 0 || proposal != nil && len(*proposal) == 0 {
		return fmt.Errorf("authority and present proposal must not be empty")
	}
	created, err := recordTime(r.CreatedAt)
	if err != nil {
		return fmt.Errorf("created_at: %w", err)
	}
	expires, err := recordTime(r.ExpiresAt)
	if err != nil {
		return fmt.Errorf("expires_at: %w", err)
	}
	// The original-JSON gate already preserved all Intent fields, including
	// null/omission facts. Reuse Validate at CREATION, not today's intake time.
	// Validate has no transport byte cap and still checks all semantic members.
	if err := r.Intent.Validate(created); err != nil {
		return fmt.Errorf("intent: %w", err)
	}
	requested, err := recordTime(r.Intent.ExpiresAt)
	if err != nil {
		return err
	}
	if !created.Before(expires) || expires.After(requested) {
		return fmt.Errorf("require created_at < expires_at <= intent.expires_at")
	}
	basis := r.ApprovalBasis
	if basis.ConsentPrincipal != r.Approver || basis.ActivationActor != r.Approver ||
		basis.Activation.ApprovalEventID != r.ApprovalEventID || basis.RootCommitment != r.AuthorityHash {
		return fmt.Errorf("inconsistent direct approval_basis")
	}
	// This checks recorded provenance only, never a trusted catalog, approver
	// activation rights, source ceiling, resource-owner status or policy digest.
	source := r.AuthoritySource
	if source.Type == AuthoritySourceOrganizational {
		if source.Policy == nil || source.Policy.ID == "" || source.Policy.Version == "" || source.Policy.Digest == "" {
			return fmt.Errorf("organizational authority_source requires policy id/version/digest")
		}
	} else if source.Policy != nil {
		return fmt.Errorf("authority_source.policy must be absent outside organizational")
	}
	if !recordInteger(r.Version, 1) || !recordInteger(r.DerivationCount, 0) ||
		r.StatusListIndex != nil && !recordInteger(*r.StatusListIndex, 0) {
		return fmt.Errorf("invalid version, derivation_count or status_list_idx integer")
	}
	if r.DerivationLimit != nil && (!recordInteger(*r.DerivationLimit, 1) || r.DerivationCount > *r.DerivationLimit) {
		return fmt.Errorf("invalid derivation_limit or count exceeds it")
	}
	if n := r.Intent.RequestedDerivationLimit; n != nil && (r.DerivationLimit == nil || *r.DerivationLimit > *n) {
		return fmt.Errorf("derivation_limit exceeds requested ceiling")
	}
	if (proposal == nil) != (r.ProposalHash == nil) {
		return fmt.Errorf("proposed_authority and proposal_hash must be paired")
	}
	if err := checkRecordAnchor(r.IntentHash, core.TypeIntent, r.Issuer, r.Intent); err != nil {
		return err
	}
	if err := checkRecordAnchor(r.AuthorityHash, core.TypeAuthoritySet, r.Issuer, authority); err != nil {
		return err
	}
	if r.ProposalHash != nil {
		return checkRecordAnchor(*r.ProposalHash, core.TypeProposedAuthority, r.Issuer, *proposal)
	}
	return nil
}

// The JSON boundary already established finite binary64. Use reference integer
// semantics, not Go int/uint limits; a large representable integer stays valid.
func recordInteger(n, minimum float64) bool { return n >= minimum && math.Trunc(n) == n }

func recordTime(text string) (time.Time, error) {
	if !intentExpiry.MatchString(text) {
		return time.Time{}, fmt.Errorf("must be an RFC3339 date-time")
	}
	return time.Parse(time.RFC3339Nano, strings.ToUpper(text))
}

// The record supplies its own expected hashes: equality establishes consistency,
// never who approved the record. Source trust and issuance gates remain separate.
func checkRecordAnchor(hash, typ, issuer string, value any) error {
	ok, err := core.VerifyAnchor(core.Anchor(hash), typ, issuer, value)
	if err != nil {
		return fmt.Errorf("%s: %w", typ, err)
	}
	if !ok {
		return fmt.Errorf("%s commitment mismatch", typ)
	}
	return nil
}
