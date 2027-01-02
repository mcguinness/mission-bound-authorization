package core

import (
	"encoding/json/jsontext"
	"testing"
)

const (
	vectorIssuer = "https://as.example.com"
	vectorAnchor = Anchor("sha-256:sE_2V3NaDpGNYM8dH1tLpNJnj-RmaHN3FC6ZcbOLJSw")
)

func intentVector() map[string]any {
	return map[string]any{
		"goal": "Reconcile Q3 invoices", "target_resources": []any{"https://erp.example.com"},
		"expires_at": "2026-12-31T23:59:59Z",
	}
}

// Frozen TS anchors.test.ts: vector 1 canonical envelope and intent_hash.
// @spec mission#integrity-anchors
func TestAnchorIntentVector(t *testing.T) {
	canonical, err := CanonicalizeJSON(anchorEnvelope{TypeIntent, vectorIssuer, intentVector()})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"iss":"https://as.example.com","typ":"mission-intent","value":{"expires_at":"2026-12-31T23:59:59Z","goal":"Reconcile Q3 invoices","target_resources":["https://erp.example.com"]}}`
	if canonical != want {
		t.Fatalf("canonical envelope = %q; want %q", canonical, want)
	}
	got, err := ComputeAnchor(TypeIntent, vectorIssuer, intentVector())
	if err != nil || got != vectorAnchor {
		t.Fatalf("ComputeAnchor = %q, %v; want %q", got, err, vectorAnchor)
	}
	ok, err := VerifyAnchor(vectorAnchor, TypeIntent, vectorIssuer, intentVector())
	if err != nil || !ok {
		t.Fatalf("VerifyAnchor = %v, %v; want true, nil", ok, err)
	}
}

// @spec mission#integrity-anchors
func TestAnchorBindsEveryEnvelopeMember(t *testing.T) {
	original, err := ComputeAnchor(TypeIntent, vectorIssuer, intentVector())
	if err != nil {
		t.Fatal(err)
	}
	changed := intentVector()
	changed["goal"] = "Schedule payments"
	for _, tc := range []struct {
		name, typ, issuer string
		value             any
	}{
		{"type", TypeAuthoritySet, vectorIssuer, intentVector()},
		{"issuer", TypeIntent, "https://other.example.com", intentVector()},
		{"issuer spelling", TypeIntent, "https://as.example.com/", intentVector()},
		{"value", TypeIntent, vectorIssuer, changed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ComputeAnchor(tc.typ, tc.issuer, tc.value)
			if err != nil {
				t.Fatal(err)
			}
			if got == original {
				t.Fatal("changed envelope produced the original anchor")
			}
			ok, err := VerifyAnchor(original, tc.typ, tc.issuer, tc.value)
			if err != nil || ok {
				t.Fatalf("VerifyAnchor = %v, %v; want false, nil", ok, err)
			}
		})
	}
}

// @spec mission#integrity-anchors
func TestVerifyAnchorAlgorithmAndDigest(t *testing.T) {
	for _, anchor := range []Anchor{"", "sha-256", "sha3-256:abc", "SHA-256:abc"} {
		if ok, err := VerifyAnchor(anchor, TypeIntent, vectorIssuer, intentVector()); err == nil || ok {
			t.Fatalf("VerifyAnchor(%q) = %v, %v; want false, error", anchor, ok, err)
		}
	}
	// The reference treats malformed digests under a known prefix as mismatches.
	for _, anchor := range []Anchor{"sha-256:", "sha-256:wrong", vectorAnchor + "="} {
		if ok, err := VerifyAnchor(anchor, TypeIntent, vectorIssuer, intentVector()); err != nil || ok {
			t.Fatalf("VerifyAnchor(%q) = %v, %v; want false, nil", anchor, ok, err)
		}
	}
}

func TestAnchorRejectsInvalidEnvelope(t *testing.T) {
	for _, tc := range []struct {
		typ, issuer string
		value       any
	}{
		{"\ufdd0", vectorIssuer, nil},
		{TypeIntent, "\xff", nil},
		{TypeIntent, vectorIssuer, make(chan int)},
		{TypeIntent, vectorIssuer, jsontext.Value(`{"a":1,"\u0061":2}`)},
		{TypeIntent, vectorIssuer, jsontext.Value(`{"n":1e309}`)},
		{TypeIntent, vectorIssuer, map[string]any{"n": "\ufffe"}},
	} {
		if got, err := ComputeAnchor(tc.typ, tc.issuer, tc.value); err == nil || got != "" {
			t.Fatalf("ComputeAnchor = %q, %v; want empty anchor, error", got, err)
		}
		if ok, err := VerifyAnchor(vectorAnchor, tc.typ, tc.issuer, tc.value); err == nil || ok {
			t.Fatalf("VerifyAnchor = %v, %v; want false, error", ok, err)
		}
	}
}
