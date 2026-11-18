package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

func rawRecordFixture(t *testing.T, authority, proposal string) []byte {
	t.Helper()
	var r admissionRecord
	if err := json.Unmarshal(encodeIntent(t, consistentRecord(t)), &r); err != nil {
		t.Fatal(err)
	}
	r.AuthoritySet = []jsontext.Value{jsontext.Value(authority)}
	if proposal != "" {
		r.ProposedAuthority = new([]jsontext.Value{jsontext.Value(proposal)})
		hash, err := core.ComputeAnchor(core.TypeProposedAuthority, r.Issuer, *r.ProposedAuthority)
		if err != nil {
			t.Fatal(err)
		}
		r.ProposalHash = new(string(hash))
	}
	hash, err := core.ComputeAnchor(core.TypeAuthoritySet, r.Issuer, r.AuthoritySet)
	if err != nil {
		t.Fatal(err)
	}
	r.AuthorityHash, r.ApprovalBasis.RootCommitment = string(hash), string(hash)
	return encodeIntent(t, r)
}

func TestDefaultRawAdmissionDispatchBeforeDomainDecode(t *testing.T) {
	// Deliberately incompatible with payment's types. Dispatch must refuse the
	// vocabulary, not attempt to decode payment resource/actions/constraints.
	foreign := `{"type":"unregistered","resource":{},"actions":false,"constraints":[1e-1]}`
	legacy := string(encodeIntent(t, consistentRecord(t).AuthoritySet[0]))
	for _, pair := range [][2]string{{foreign, ""}, {legacy, foreign}} {
		data := rawRecordFixture(t, pair[0], pair[1])
		if err := validateRecordJSON(data); err == nil || !strings.Contains(err.Error(), `unsupported authority entry type "unregistered"`) {
			t.Fatalf("default dispatch = %v", err)
		}
		// Common commitments precede dispatch even for non-payment shapes.
		var obj map[string]jsontext.Value
		if err := json.Unmarshal(data, &obj); err != nil {
			t.Fatal(err)
		}
		member, anchor := "authority_set", core.TypeAuthoritySet
		if pair[1] != "" {
			member, anchor = "proposed_authority", core.TypeProposedAuthority
		}
		obj[member] = jsontext.Value(strings.Replace(string(obj[member]), "1e-1", "0.2", 1))
		if err := validateRecordJSON(encodeIntent(t, obj)); err == nil || !strings.Contains(err.Error(), anchor+" commitment mismatch") {
			t.Fatalf("raw commitment = %v; want %s", err, anchor)
		}
	}
}

func TestDefaultRawAdmissionRetainsLegacyShapeGate(t *testing.T) {
	for _, entry := range []string{
		`{"type":"mission_resource_access","resource":{},"actions":false}`,
		`{"type":"mission_resource_access","resource":"urn:acme","actions":[null]}`,
		`{"type":"mission_resource_access","resource":"urn:acme","actions":["read"],"constraints":{"unknown":true}}`,
		`null`, `7`, `{}`, `{"type":null}`,
	} {
		if err := validateRecordJSON(rawRecordFixture(t, entry, "")); err == nil {
			t.Fatalf("default accepted malformed legacy/unknown entry: %s", entry)
		}
	}
}

func TestDefaultRawAdmissionCanonicalEquivalenceAndNoNewLimits(t *testing.T) {
	r := consistentRecord(t)
	// The default path must not inherit the optional CEL size/depth limits.
	r.AuthoritySet[0].Extensions = jsontext.Value(`{"number":0.1,"large":9223372036854775809,"deep":` + strings.Repeat("[", 70) + "0" + strings.Repeat("]", 70) + `,"text":"` + strings.Repeat("x", 65537) + `"}`)
	r.ProposedAuthority = new([]ProposedAuthorityEntry{{ResourceAccess: r.AuthoritySet[0].ResourceAccess, Extensions: r.AuthoritySet[0].Extensions}})
	bindRecord(t, &r)
	data := []byte(strings.ReplaceAll(string(encodeIntent(t, r)), `"number":0.1`, `"number":1e-1`))
	before := string(data)
	if err := validateRecordJSON(data); err != nil {
		t.Fatalf("legacy valid canonical-equivalent raw entries refused: %v", err)
	}
	if string(data) != before {
		t.Fatal("default admission mutated original bytes")
	}
	var raw admissionRecord
	if err := decodeLosslessRecord(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw.MissionRecord.AuthoritySet) != 0 || raw.MissionRecord.ProposedAuthority != nil {
		t.Fatal("raw admission populated shadowed legacy domain fields")
	}
	if !strings.Contains(string(raw.AuthoritySet[0]), `"number":1e-1`) || !strings.Contains(string((*raw.ProposedAuthority)[0]), `"number":1e-1`) {
		t.Fatal("raw admission lost original numeric tokens")
	}
}
