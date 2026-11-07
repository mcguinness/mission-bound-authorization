package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

// Retain the earlier slice's partial contract only as a test helper. Production
// has one full orchestration path, validateRecordJSON, never this shortcut.
func validateRecordConsistencyJSON(data []byte) error {
	r, err := decodeRecordJSON(data)
	if err != nil {
		return err
	}
	return r.validateConsistency()
}

func consistentRecord(t *testing.T) MissionRecord {
	t.Helper()
	r := exampleRecord()
	bindRecord(t, &r)
	return r
}

func bindRecord(t *testing.T, r *MissionRecord) {
	t.Helper()
	anchor := func(typ string, value any) string {
		hash, err := core.ComputeAnchor(typ, r.Issuer, value)
		if err != nil {
			t.Fatal(err)
		}
		return string(hash)
	}
	r.IntentHash = anchor(core.TypeIntent, r.Intent)
	r.AuthorityHash = anchor(core.TypeAuthoritySet, r.AuthoritySet)
	r.ApprovalBasis.RootCommitment = r.AuthorityHash
	if r.ProposedAuthority != nil {
		r.ProposalHash = new(anchor(core.TypeProposedAuthority, *r.ProposedAuthority))
	}
}

func TestRecordTypedConsistency(t *testing.T) {
	r := consistentRecord(t)
	if err := r.validateConsistency(); err != nil {
		t.Fatal(err)
	}
	r.ApprovalBasis.ActivationActor.Sub = "other"
	if err := r.validateConsistency(); err == nil || !strings.Contains(err.Error(), "approval_basis") {
		t.Fatalf("typed approval-link validation missing: %v", err)
	}
}

func TestRecordConsistencyHistoricalAndOptional(t *testing.T) {
	r := consistentRecord(t)
	check := func() {
		t.Helper()
		if err := validateRecordConsistencyJSON(encodeIntent(t, r)); err != nil {
			t.Fatal(err)
		}
	}
	check() // Recorded in 2010: present-day expiry is not a consistency failure.
	for _, state := range []MissionState{StateRevoked, StateExpired, "future-state"} {
		r.State = state
		check() // Unknown states remain non-active; this check never issues tokens.
		if r.State.Active() {
			t.Fatal("non-active state became active")
		}
	}
	r.AuthoritySource = AuthoritySource{Type: AuthoritySourceServiceOwned}
	check()
	r.AuthoritySource = AuthoritySource{AuthoritySourceOrganizational, &SourcePolicy{"p", "v1", "asserted-digest"}}
	proposal := []ProposedAuthorityEntry{{ResourceAccess: r.AuthoritySet[0].ResourceAccess}}
	r.ProposedAuthority = &proposal
	r.DerivationLimit, r.DerivationCount, r.StatusListIndex = new(float64(3)), 3, new(float64(0))
	bindRecord(t, &r)
	check() // Count at the ceiling is consistent, not permission to issue again.
	r.Intent.Purpose = new(strings.Repeat("x", maxIntentBytes+1))
	r.Intent.RequestedDerivationLimit, r.Version = new(float64(4)), 1e20
	r.ExpiresAt = r.Intent.ExpiresAt // Equality with the requested ceiling is valid.
	bindRecord(t, &r)
	check() // Neither transport size nor Go integer width limits a stored value.
}

func TestRecordConsistencyRefusals(t *testing.T) {
	// The intended gate must fail, not an incidental downstream hash mismatch.
	for _, tc := range []struct {
		reason string
		change func(*MissionRecord)
	}{
		{"identifiers/state", func(r *MissionRecord) { r.ID = "" }},
		{"identifiers/state", func(r *MissionRecord) { r.Issuer = "" }},
		{"identifiers/state", func(r *MissionRecord) { r.State = "" }},
		{"identifiers/state", func(r *MissionRecord) { r.ClientID = "" }},
		{"identifiers/state", func(r *MissionRecord) { r.PolicyVersion = "" }},
		{"identifiers/state", func(r *MissionRecord) { r.ApprovalEventID = "" }},
		{"identities", func(r *MissionRecord) { r.Subject.Iss = "" }},
		{"identities", func(r *MissionRecord) { r.Subject.Sub = "" }},
		{"identities", func(r *MissionRecord) { r.Approver.Iss = "" }},
		{"identities", func(r *MissionRecord) { r.Approver.Sub = "" }},
		{"must not be empty", func(r *MissionRecord) { r.AuthoritySet = []AuthorityEntry{} }},
		{"must not be empty", func(r *MissionRecord) { r.ProposedAuthority = new([]ProposedAuthorityEntry{}) }},
		{"created_at:", func(r *MissionRecord) { r.CreatedAt = "bad" }},
		{"expires_at:", func(r *MissionRecord) { r.ExpiresAt = "2010-02-30T00:00:00Z" }},
		{"created_at <", func(r *MissionRecord) { r.ExpiresAt = r.CreatedAt }},
		{"created_at <", func(r *MissionRecord) { r.ExpiresAt = "2009-01-01T00:00:00Z" }},
		{"created_at <", func(r *MissionRecord) { r.ExpiresAt = "2010-01-03T00:00:00Z" }},
		{"intent:", func(r *MissionRecord) { r.Intent.ExpiresAt = r.CreatedAt }},
		{"intent:", func(r *MissionRecord) { r.Intent.Goal = "" }},
		{"approval_basis", func(r *MissionRecord) { r.ApprovalBasis.Type = "template" }},
		{"approval_basis", func(r *MissionRecord) { r.ApprovalBasis.ConsentPrincipal.Sub = "alice" }},
		{"approval_basis", func(r *MissionRecord) { r.ApprovalBasis.ActivationActor.Iss = "other" }},
		{"approval_basis", func(r *MissionRecord) { r.ApprovalBasis.Activation.ApprovalEventID = "other" }},
		{"approval_basis", func(r *MissionRecord) { r.ApprovalBasis.RootCommitment = "other" }},
		{"authority_source.type", func(r *MissionRecord) { r.AuthoritySource.Type = "unknown" }},
		{"policy must", func(r *MissionRecord) { r.AuthoritySource.Policy = &SourcePolicy{"p", "v", "d"} }},
		{"requires policy", func(r *MissionRecord) { r.AuthoritySource.Type = AuthoritySourceOrganizational }},
		{"requires policy", func(r *MissionRecord) {
			r.AuthoritySource = AuthoritySource{AuthoritySourceOrganizational, &SourcePolicy{ID: "p"}}
		}},
		{"integer", func(r *MissionRecord) { r.Version = 0 }},
		{"integer", func(r *MissionRecord) { r.Version = 1.5 }},
		{"integer", func(r *MissionRecord) { r.DerivationCount = -1 }},
		{"integer", func(r *MissionRecord) { r.DerivationCount = 0.5 }},
		{"integer", func(r *MissionRecord) { r.StatusListIndex = new(float64(-1)) }},
		{"integer", func(r *MissionRecord) { r.StatusListIndex = new(float64(0.5)) }},
		{"derivation_limit", func(r *MissionRecord) { r.DerivationLimit = new(float64(0)) }},
		{"derivation_limit", func(r *MissionRecord) { r.DerivationLimit = new(float64(1.5)) }},
		{"count exceeds", func(r *MissionRecord) { r.DerivationLimit, r.DerivationCount = new(float64(1)), 2 }},
		{"requested ceiling", func(r *MissionRecord) { r.Intent.RequestedDerivationLimit = new(float64(1)) }},
		{"requested ceiling", func(r *MissionRecord) {
			r.Intent.RequestedDerivationLimit, r.DerivationLimit = new(float64(1)), new(float64(2))
		}},
		{"paired", func(r *MissionRecord) {
			r.ProposedAuthority = new([]ProposedAuthorityEntry{{ResourceAccess: r.AuthoritySet[0].ResourceAccess}})
		}},
		{"paired", func(r *MissionRecord) { r.ProposalHash = new("sha-256:bad") }},
		{core.TypeIntent, func(r *MissionRecord) { r.Issuer = "https://other.example.com" }},
		{core.TypeIntent, func(r *MissionRecord) { r.IntentHash = "other:bad" }},
		{core.TypeIntent, func(r *MissionRecord) { r.Intent.Goal = "Changed task" }},
		{core.TypeAuthoritySet, func(r *MissionRecord) { r.AuthoritySet[0].Actions[0] = "write" }},
		{core.TypeAuthoritySet, func(r *MissionRecord) { r.AuthorityHash, r.ApprovalBasis.RootCommitment = "sha-256:bad", "sha-256:bad" }},
		{core.TypeProposedAuthority, func(r *MissionRecord) {
			r.ProposedAuthority = new([]ProposedAuthorityEntry{{ResourceAccess: r.AuthoritySet[0].ResourceAccess}})
			r.ProposalHash = new("sha-256:bad")
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			r := consistentRecord(t)
			tc.change(&r)
			if err := validateRecordConsistencyJSON(encodeIntent(t, r)); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("refusal = %v; want gate %q", err, tc.reason)
			}
		})
	}
}

func TestRecordConsistencyKeepsOriginalJSONGate(t *testing.T) {
	var obj map[string]jsontext.Value
	if err := json.Unmarshal(encodeIntent(t, consistentRecord(t)), &obj); err != nil {
		t.Fatal(err)
	}
	delete(obj, "grant_id") // Typed decoding alone would manufacture null.
	data := encodeIntent(t, obj)
	var r MissionRecord
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	if err := r.validateConsistency(); err != nil {
		t.Fatalf("typed invariants cannot recover the missing wire member: %v", err)
	}
	if err := validateRecordConsistencyJSON(data); err == nil || !strings.Contains(err.Error(), "shape") {
		t.Fatalf("original presence gate bypassed: %v", err)
	}
}

func TestRecordConsistencyIsNotAuthorityValidation(t *testing.T) {
	r := consistentRecord(t)
	r.AuthoritySet[0].Actions = []string{} // Invalid authority, but hashable JSON.
	r.AuthoritySet[0].Extensions = jsontext.Value(`{"x-assertion":"not trusted"}`)
	bindRecord(t, &r)
	if err := validateRecordConsistencyJSON(encodeIntent(t, r)); err != nil {
		t.Fatal(err) // C10c-2 must reject invalid authority before C11 acceptance.
	}
}
