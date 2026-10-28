package core

import (
	"encoding/json/jsontext"
	"testing"
)

// Inputs, hashes and authority-set bytes: 0788b4dc mission-core/test/anchors.test.ts.
// Entry/Intent canonical-byte expectations are additional local JCS fixtures.
// @spec mission#integrity-anchors
func TestAnchorRemainingVectors(t *testing.T) {
	for _, tc := range []struct {
		name, typ, raw, canonical string
		anchor                    Anchor
	}{
		{
			"authority set vector 1", TypeAuthoritySet,
			`[{"type":"mission_resource_access","resource":"https://erp.example.com","actions":["invoices.read"]},{"type":"mission_resource_access","resource":"https://erp.example.com","actions":["journal-entries.write"],"constraints":{"max_amount":{"amount":"500.00","currency":"USD"}}}]`,
			`{"iss":"https://as.example.com","typ":"mission-authority-set","value":[{"actions":["invoices.read"],"resource":"https://erp.example.com","type":"mission_resource_access"},{"actions":["journal-entries.write"],"constraints":{"max_amount":{"amount":"500.00","currency":"USD"}},"resource":"https://erp.example.com","type":"mission_resource_access"}]}`,
			"sha-256:vUCCfjGulit9u0qJ0Z6pQSNerZtXMqRlfJNCr4PzLro",
		},
		{
			"intent vector 3", TypeIntent,
			`{"goal":"Reconcile Q3 invoices","target_resources":["https://erp.example.com"],"expires_at":"2026-12-31T23:59:59Z","requested_derivation_limit":20}`,
			`{"iss":"https://as.example.com","typ":"mission-intent","value":{"expires_at":"2026-12-31T23:59:59Z","goal":"Reconcile Q3 invoices","requested_derivation_limit":20,"target_resources":["https://erp.example.com"]}}`,
			"sha-256:r--mF07yZfWRGV6N28A2u_8rUzIG-bNhpvFSS5FhoBk",
		},
		{
			"authority entry vector", TypeAuthorityEntry,
			`{"type":"mission_resource_access","resource":"https://erp.example.com","actions":["invoices.read"],"constraints":{"resource_issued_after":"2026-07-01T00:00:00Z","resource_issued_before":"2026-09-30T23:59:59Z"},"delegation":{"max_depth":2,"allowed_delegates":[{"sub_profile":"ai_agent"}]}}`,
			`{"iss":"https://as.example.com","typ":"mission-authority-entry","value":{"actions":["invoices.read"],"constraints":{"resource_issued_after":"2026-07-01T00:00:00Z","resource_issued_before":"2026-09-30T23:59:59Z"},"delegation":{"allowed_delegates":[{"sub_profile":"ai_agent"}],"max_depth":2},"resource":"https://erp.example.com","type":"mission_resource_access"}}`,
			"sha-256:OUrwTnuirT29YxQmMSyiJce8W1PfGryvrVViQ1lJCqQ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := jsontext.Value(tc.raw)
			canonical, err := CanonicalizeJSON(anchorEnvelope{tc.typ, vectorIssuer, value})
			if err != nil || canonical != tc.canonical {
				t.Fatalf("envelope = %q, %v; want %q", canonical, err, tc.canonical)
			}
			anchor, err := ComputeAnchor(tc.typ, vectorIssuer, value)
			if err != nil || anchor != tc.anchor {
				t.Fatalf("anchor = %q, %v; want %q", anchor, err, tc.anchor)
			}
			ok, err := VerifyAnchor(tc.anchor, tc.typ, vectorIssuer, value)
			if err != nil || !ok {
				t.Fatalf("verification = %v, %v; want true, nil", ok, err)
			}
		})
	}
}

// Frozen TS: Authority Set entry commitment, reordered member insertion order.
func TestAnchorReorderedEntryVector(t *testing.T) {
	value := jsontext.Value(`{"delegation":{"allowed_delegates":[{"sub_profile":"ai_agent"}],"max_depth":2},"actions":["invoices.read"],"constraints":{"resource_issued_before":"2026-09-30T23:59:59Z","resource_issued_after":"2026-07-01T00:00:00Z"},"resource":"https://erp.example.com","type":"mission_resource_access"}`)
	want := Anchor("sha-256:OUrwTnuirT29YxQmMSyiJce8W1PfGryvrVViQ1lJCqQ")
	got, err := ComputeAnchor(TypeAuthorityEntry, vectorIssuer, value)
	if err != nil || got != want {
		t.Fatalf("reordered entry = %q, %v; want %q", got, err, want)
	}
}
