package kernel

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"reflect"
	"strings"
	"testing"
	"testing/cryptotest"
	"time"
)

func TestNewMissionID(t *testing.T) {
	// The deterministic random source is process-wide, so keep this test serial.
	const seed = 1
	cryptotest.SetGlobalRandom(t, seed)
	var entropy [18]byte
	rand.Read(entropy[:])
	want := "msn_" + base64.RawURLEncoding.EncodeToString(entropy[:])

	cryptotest.SetGlobalRandom(t, seed)
	if got := NewMissionID(); got != want {
		t.Fatalf("NewMissionID() = %q; want %q", got, want)
	}
}

// Fictional asserted record data, not an authenticated approval or valid hashes.
func exampleRecord() MissionRecord {
	approver := Identity{"https://as.example.com", "bob"}
	intent := minimalIntent()
	intent.ExpiresAt = "2010-01-02T00:00:00Z"
	return MissionRecord{
		MissionApproval: MissionApproval{
			ID: "msn_acme_example", Issuer: "https://as.example.com", Intent: intent,
			AuthoritySet: []AuthorityEntry{{ResourceAccess: ResourceAccess{Type: MissionResourceAccess, Resource: "https://erp.example.com", Actions: []string{"payments:invoice.read"}}}},
			IntentHash:   "unverified-intent", AuthorityHash: "unverified-authority",
			Subject: Identity{"https://as.example.com", "alice"}, Approver: approver,
			ApprovalBasis:   DirectApprovalBasis{ApprovalBasisDirect, approver, ApprovalActivation{"apev-acme"}, approver, "unverified-authority"},
			AuthoritySource: AuthoritySource{Type: AuthoritySourceUserDelegated}, ClientID: "ap-agent",
			PolicyVersion: "policy-v1", ApprovalEventID: "apev-acme",
			CreatedAt: "2010-01-01t01:00:00+01:00", ExpiresAt: "2010-01-01T00:00:01.000000001Z",
		},
		MissionOperations: MissionOperations{State: StateActive, Version: 1},
	}
}

func TestRecordDiscriminatorWireValues(t *testing.T) {
	// Literal expectations keep constants from drifting with their consumers.
	got := encodeIntent(t, []string{ApprovalBasisDirect, AuthoritySourceUserDelegated, AuthoritySourceServiceOwned, AuthoritySourceOrganizational, MissionResourceAccess})
	want := `["direct","user_delegated","service_owned","organizational","mission_resource_access"]`
	if string(got) != want {
		t.Fatalf("discriminators = %s; want %s", got, want)
	}
}

// @spec mission#mission-record
func TestRecordDTOFlatWireAndHistoricalDates(t *testing.T) {
	r := exampleRecord()
	wire := encodeIntent(t, r)
	var obj map[string]jsontext.Value
	if err := json.Unmarshal(wire, &obj); err != nil {
		t.Fatal(err)
	}
	keys := strings.Fields("id issuer intent authority_set intent_hash authority_hash subject approver approval_basis authority_source client_id policy_version approval_event_id created_at expires_at derivation_limit state version derivation_count grant_id status_list_idx")
	if len(obj) != len(keys) {
		t.Fatalf("not the flat aggregate: %s", wire)
	}
	for _, key := range keys {
		if _, ok := obj[key]; !ok {
			t.Fatalf("missing %s in %s", key, wire)
		}
	}
	for _, key := range []string{"derivation_limit", "grant_id", "status_list_idx"} {
		if string(obj[key]) != "null" {
			t.Fatalf("%s must emit null, not omission: %s", key, wire)
		}
	}
	var got MissionRecord
	// Standard-library example only: strict field names do not establish
	// required presence, null policy, valid commitments or trusted approval.
	if err := json.Unmarshal(wire, &got, json.RejectUnknownMembers(true)); err != nil || !reflect.DeepEqual(r, got) {
		t.Fatalf("DTO roundtrip = %#v, %v; want %#v", got, err, r)
	}
	if err := got.Intent.Validate(intentNow); err == nil {
		t.Fatal("fixture must be historical, not admissible as a fresh submission")
	}
	if !got.Fresh(time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("historical active-before-expiry predicate failed")
	}
}

func TestRecordDTOPresentOptionalsAndOperations(t *testing.T) {
	r := exampleRecord()
	proposal, hash := []ProposedAuthorityEntry{}, ""
	r.ProposedAuthority, r.ProposalHash = &proposal, &hash
	limit, index, grant := 3.0, 0.0, ""
	r.DerivationLimit, r.StatusListIndex, r.GrantID = &limit, &index, &grant
	r.AuthoritySource = AuthoritySource{AuthoritySourceOrganizational, &SourcePolicy{"policy", "v1", "unverified-digest"}}
	wire := encodeIntent(t, r)
	var got MissionRecord
	if err := json.Unmarshal(wire, &got, json.RejectUnknownMembers(true)); err != nil || !reflect.DeepEqual(r, got) {
		t.Fatalf("present empty/nullable values lost: %#v, %v", got, err)
	}
	var obj map[string]jsontext.Value
	if err := json.Unmarshal(wire, &obj); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"proposed_authority": "[]", "proposal_hash": `""`, "grant_id": `""`, "status_list_idx": "0", "derivation_limit": "3"} {
		if string(obj[key]) != want {
			t.Fatalf("%s = %s; want %s", key, obj[key], want)
		}
	}
	before := r.MissionApproval
	r.State, r.Version, r.DerivationCount = StateSuspended, 2, 1
	if !reflect.DeepEqual(before, r.MissionApproval) {
		t.Fatal("operational update changed approval context")
	}
	// This is a mutable DTO, not a test claiming detached snapshot ownership.
	r.Intent.Goal = "Changed by a caller"
	if r.Intent.Goal == before.Intent.Goal {
		t.Fatal("DTO unexpectedly presented as immutable")
	}
}

func TestRecordDTODecodingIsNotAcceptance(t *testing.T) {
	var obj map[string]jsontext.Value
	if err := json.Unmarshal(encodeIntent(t, exampleRecord()), &obj); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"parent", "template", "predecessor", "projected_from", "containment", "discharged", "submission_evidence", "unexpected"} {
		obj[name] = jsontext.Value(`{}`)
		var r MissionRecord
		if err := json.Unmarshal(encodeIntent(t, obj), &r, json.RejectUnknownMembers(true)); err == nil {
			t.Fatalf("strict field-name example ignored unsupported %s", name)
		}
		delete(obj, name)
	}
	// Omitting a required nullable member is indistinguishable from null AFTER
	// ordinary decoding. C10/C11 must inspect original JSON before acceptance.
	delete(obj, "grant_id")
	var r MissionRecord
	if err := json.Unmarshal(encodeIntent(t, obj), &r, json.RejectUnknownMembers(true)); err != nil || r.GrantID != nil {
		t.Fatalf("unexpected stdlib presence behavior: %#v, %v", r, err)
	}
	// Neither a successful decode nor Fresh validates the record's hashes.
	if !r.Fresh(time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC)) || r.IntentHash != "unverified-intent" {
		t.Fatal("fixture must demonstrate why a DTO predicate is not authorization")
	}
}

// @spec mission#lifecycle
func TestRecordStateAndFreshness(t *testing.T) {
	expiry := time.Date(2010, 1, 1, 0, 0, 1, 1, time.UTC)
	for _, state := range []MissionState{StateActive, StateSuspended, StateRevoked, StateExpired, StateCompleted, StateSuperseded, StateCascaded, "", "future-state", "ACTIVE"} {
		if state.Active() != (state == StateActive) {
			t.Fatalf("state %q did not use exact active whitelist", state)
		}
		for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
			r := exampleRecord()
			r.State = state
			if got := r.Fresh(expiry.Add(delta)); got != (state == StateActive && delta < 0) {
				t.Fatalf("state=%q delta=%v: Fresh=%v", state, delta, got)
			}
			if r.State != state || r.ExpiresAt != exampleRecord().ExpiresAt {
				t.Fatal("predicate persisted an expiry transition or rewrote time")
			}
		}
	}
	for _, spelling := range []string{"2010-01-01t00:00:01.000000001z", "2010-01-01T01:00:01.000000001+01:00"} {
		r := exampleRecord()
		r.ExpiresAt = spelling
		if !r.Fresh(expiry.Add(-time.Nanosecond)) || r.Fresh(expiry) || r.ExpiresAt != spelling {
			t.Fatalf("expiry instant/spelling changed for %q", spelling)
		}
	}
	for _, bad := range []string{"", "not-a-date", "2010-01-01", "2010-02-30T00:00:00Z", "2010-01-01T00:00:01,5Z", "2010-01-01T00:00:01+24:00"} {
		r := exampleRecord()
		r.ExpiresAt = bad
		if r.Fresh(time.Time{}) {
			t.Fatalf("malformed expiry %q passed freshness", bad)
		}
	}
	var zero MissionRecord
	if zero.Fresh(time.Time{}) {
		t.Fatal("zero record passed freshness")
	}
}
