package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

// Raw JSON is used only to build wire fixtures, including inputs no valid Go
// value can express (missing members or null in a string array).
func recordObject(t *testing.T) map[string]jsontext.Value {
	t.Helper()
	var obj map[string]jsontext.Value
	if err := json.Unmarshal(encodeIntent(t, consistentRecord(t)), &obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func refuseRecordShape(t *testing.T, data []byte) {
	t.Helper()
	if err := validateRecordJSON(data); err == nil || strings.Contains(err.Error(), "commitment mismatch") {
		t.Fatalf("expected wire or shape refusal, got %v", err)
	}
}

func TestRecordJSONTypedAuthorityAndLosslessExtensions(t *testing.T) {
	obj := recordObject(t)
	obj["authority_set"] = jsontext.Value(`[{
		"type":"mission_resource_access","resource":"https://erp.example.com","actions":["read"],
		"constraints":{"max_amount":{"amount":"10.00","currency":"USD"},"vendors":[],
			"requires_action_approval":false,"terminal_when":[{"event_type":"paid","discharge_policy":"p"}]},
		"delegation":{"max_depth":0,"allowed_delegates":[{"sub":"bob","sub_profile":"agent","x-matcher":true}],
			"children":{"max_children":0,"max_child_depth":1,"allowed_child_actors":[],
				"child_creation_policy":"policy","x-child":[]},"x-delegation":{}},
		"capability_sources":[{"action":"read","tool_id":"invoice.read","source_uri":"https://catalog.example.com",
			"source_digest":"asserted-definition","operation_ref":"read","catalog_digest":"asserted-octets"}],
		"x-entry":{"retained":null}
	}]`)
	// The proposal can carry an untrusted capability_sources assertion the
	// frozen proposal schema does not interpret. It must NOT become a binding.
	obj["proposed_authority"] = jsontext.Value(`[{
		"type":"mission_resource_access","resource":"https://erp.example.com","actions":["read"],
		"capability_sources":"client-assertion","x-proposal":true
	}]`)
	obj["proposal_hash"], obj["grant_id"] = jsontext.Value(`"unverified-proposal"`), jsontext.Value(`""`)
	obj["derivation_limit"], obj["status_list_idx"] = jsontext.Value(`3`), jsontext.Value(`0`)
	obj["intent_hash"] = jsontext.Value(`"unverified-intent"`) // DTO decoding is not admission.
	wire := encodeIntent(t, obj)
	var got MissionRecord
	if err := decodeLosslessRecord(wire, &got); err != nil {
		t.Fatal(err)
	}
	entry := got.AuthoritySet[0]
	if entry.Constraints.MaxAmount.Amount != "10.00" || entry.Constraints.RequiresActionApproval == nil || *entry.Constraints.RequiresActionApproval || *entry.Delegation.Children.MaxChildren != 0 || (*entry.CapabilitySources)[0].ToolID != "invoice.read" {
		t.Fatalf("authority fields were not materialized with their Go types: %#v", entry)
	}
	before, err := core.CanonicalizeJSON(jsontext.Value(wire))
	if err != nil {
		t.Fatal(err)
	}
	after, err := core.CanonicalizeJSON(got)
	if err != nil || before != after {
		t.Fatalf("committed content changed: %v\nbefore %s\nafter %s", err, before, after)
	}
	if got.IntentHash != "unverified-intent" || got.CreatedAt != exampleRecord().CreatedAt {
		t.Fatal("shape decoding must neither verify hashes nor rewrite historical times")
	}
}

func TestAuthorityExtensionsCannotOverwriteTypedFields(t *testing.T) {
	entry := exampleRecord().AuthoritySet[0]
	entry.Extensions = jsontext.Value(`{"resource":"https://other.example.com"}`)
	if _, err := core.CanonicalizeJSON(entry); err == nil {
		t.Fatal("an extension must not overwrite or duplicate the typed resource")
	}
}

func TestRecordJSONRequiredNullableAndOptional(t *testing.T) {
	obj := recordObject(t)
	obj["version"] = jsontext.Value(`1.0`) // Canonical equality, not raw-byte equality.
	if err := validateRecordJSON(encodeIntent(t, obj)); err != nil {
		t.Fatal(err) // Required nullable fields are present as null in this fixture.
	}
	for name, value := range obj {
		t.Run(name, func(t *testing.T) {
			delete(obj, name)
			refuseRecordShape(t, encodeIntent(t, obj))
			obj[name] = jsontext.Value(`null`)
			if name != "grant_id" && name != "derivation_limit" && name != "status_list_idx" {
				refuseRecordShape(t, encodeIntent(t, obj))
			}
			obj[name] = jsontext.Value(`true`)
			refuseRecordShape(t, encodeIntent(t, obj))
			obj[name] = value
		})
	}
	// Empty-but-present optionals are shape facts; C10c will judge consistency.
	obj["proposed_authority"], obj["proposal_hash"] = jsontext.Value(`[]`), jsontext.Value(`""`)
	var got MissionRecord
	err := decodeLosslessRecord(encodeIntent(t, obj), &got)
	if err != nil || got.ProposedAuthority == nil || got.ProposalHash == nil {
		t.Fatalf("empty optional presence lost: %#v, %v", got, err)
	}
}

func TestRecordJSONRefusesLossyOrUnsupportedShapes(t *testing.T) {
	for _, tc := range []struct {
		// member names the fixture mutation, not a production schema lookup.
		member string
		// value is original wire JSON, including deliberate malformed shapes.
		value string
	}{
		{"parent", `{}`}, {"template", `{}`}, {"predecessor", `"prior"`},
		{"containment", `{}`}, {"discharged", `[]`}, {"projected_from", `"active"`}, {"submission_evidence", `[]`},
		{"proposed_authority", `null`}, {"proposal_hash", `null`},
		{"authority_source", `{"type":"organizational","policy":null}`},
		{"authority_source", `{"type":"future-source"}`},
		{"subject", `{"sub":"alice"}`}, {"subject", `{"iss":"issuer","sub":null}`},
		{"approver", `{"iss":"issuer","sub":"bob","extra":true}`},
		{"Subject", `{"iss":"issuer","sub":"alice"}`},
		{"intent", `{"goal":"x","target_resources":["urn:acme"],"expires_at":"2010-01-02T00:00:00Z","purpose":null}`},
		{"id", `"\ufdd0"`}, {"version", `1e309`},
	} {
		t.Run(tc.member+"="+tc.value, func(t *testing.T) {
			obj := recordObject(t)
			obj[tc.member] = jsontext.Value(tc.value)
			refuseRecordShape(t, encodeIntent(t, obj))
		})
	}
	// Recommit malformed entries so neither stale hashes nor an unrelated
	// empty action list can satisfy a schema or dispatch assertion.
	grant := string(encodeIntent(t, consistentRecord(t).AuthoritySet[0]))
	for _, tc := range []struct{ entry, stage string }{
		{`null`, "type must be nonempty"}, {`7`, "unmarshal JSON number"},
		{`{"type":"future-type","resource":"urn:acme","actions":[]}`, "unsupported authority entry type"},
		{strings.TrimSuffix(grant, "}") + `,"capability_sources":"client-assertion"}`, "/capability_sources"},
		{`{"type":"mission_resource_access","actions":["read"]}`, "missing property 'resource'"},
		{strings.Replace(grant, `"payments:invoice.read"`, `null`, 1), "/actions/0"},
		{strings.TrimSuffix(grant, "}") + `,"constraints":{"tenant":"x"}}`, "'tenant'"},
		{strings.TrimSuffix(grant, "}") + `,"constraints":{"max_amount":{"amount":"10","currency":"USD","extra":true}}}`, "'extra'"},
	} {
		checkPaymentRecord(t, rawRecordFixture(t, tc.entry, ""), "", tc.stage)
	}
	checkPaymentRecord(t, rawRecordFixture(t, grant, `{"type":"future-type","resource":"urn:acme","actions":[]}`), "", "unsupported authority entry type")
	r := consistentRecord(t)
	r.ApprovalBasis.Type = "template" // Still the direct shape: reject its discriminator too.
	refuseRecordShape(t, encodeIntent(t, r))
	for _, raw := range []string{`null`, `[]`, `{}`, `{"id":"a","id":"b"}`, `{} {}`} {
		refuseRecordShape(t, []byte(raw))
	}
}
