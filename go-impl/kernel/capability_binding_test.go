package kernel

import (
	"encoding/json/jsontext"
	"strings"
	"testing"
)

func exampleBinding() CapabilitySourceBinding {
	return CapabilitySourceBinding{
		Action: "payments:invoice.read", ToolID: "invoice-reader", SourceURI: "https://catalog.example.com/tools",
		SourceDigest: "sha-256:" + strings.Repeat("A", 43), OperationRef: "read_invoice",
	}
}

func TestCapabilityDigestEncoding(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"sha-256:" + strings.Repeat("A", 43), true},
		{"sha-256:" + strings.Repeat("_", 42) + "8", true},
		{"", false}, {"sha-512:" + strings.Repeat("A", 43), false},
		{"SHA-256:" + strings.Repeat("A", 43), false},
		{"sha-256:" + strings.Repeat("A", 42), false},
		{"sha-256:" + strings.Repeat("A", 44), false},
		{"sha-256:" + strings.Repeat("A", 42) + "B", false}, // Nonzero pad bits.
		{"sha-256:" + strings.Repeat("A", 43) + "=", false},
		{"sha-256:" + strings.Repeat("A", 42) + "\n", false},
		{"sha-256:" + strings.Repeat("A", 41) + "+/", false},
	} {
		r := consistentRecord(t)
		binding := exampleBinding()
		binding.SourceDigest = tc.value
		r.AuthoritySet[0].CapabilitySources = new([]CapabilitySourceBinding{binding})
		stage := "authority_set[0] artifact denied"
		if tc.value == "" {
			stage = "input schema"
		}
		err := validateAuthorityFixture(t, &r)
		if (err == nil) != tc.valid || err != nil && !strings.Contains(err.Error(), stage) {
			t.Fatalf("digest %q: got %v; valid=%v", tc.value, err, tc.valid)
		}
	}
}

func TestRecordedCapabilityBindingRefusals(t *testing.T) {
	for _, tc := range []struct {
		reason string
		change func(*CapabilitySourceBinding)
	}{
		{"input schema", func(b *CapabilitySourceBinding) { b.Action = "" }},
		{"input schema", func(b *CapabilitySourceBinding) { b.ToolID = "" }},
		{"input schema", func(b *CapabilitySourceBinding) { b.SourceURI = "" }},
		{"input schema", func(b *CapabilitySourceBinding) { b.SourceDigest = "" }},
		{"input schema", func(b *CapabilitySourceBinding) { b.OperationRef = "" }},
		{"artifact denied", func(b *CapabilitySourceBinding) { b.SourceDigest = "sha-256:bad" }},
		{"artifact denied", func(b *CapabilitySourceBinding) { b.SourceDigest = "other:bad" }},
		{"artifact denied", func(b *CapabilitySourceBinding) { b.CatalogDigest = new("") }},
		{"artifact denied", func(b *CapabilitySourceBinding) { b.CatalogDigest = new("other:bad") }},
		{"artifact denied", func(b *CapabilitySourceBinding) { b.Action = "ungranted" }},
	} {
		r := consistentRecord(t)
		binding := exampleBinding()
		tc.change(&binding)
		r.AuthoritySet[0].CapabilitySources = new([]CapabilitySourceBinding{binding})
		if err := validateAuthorityFixture(t, &r); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Fatalf("refusal = %v; want %q", err, tc.reason)
		}
	}
	r := consistentRecord(t)
	first, second := exampleBinding(), exampleBinding()
	second.SourceURI = "https://other-catalog.example.com/tools"
	r.AuthoritySet[0].CapabilitySources = new([]CapabilitySourceBinding{first, second})
	if err := validateAuthorityFixture(t, &r); err == nil || !strings.Contains(err.Error(), "authority_set[0] artifact denied") {
		t.Fatalf("conflicting pair accepted: %v", err)
	}
}

func TestRecordedBindingsPreserveContentAndScope(t *testing.T) {
	r := consistentRecord(t)
	first, second := exampleBinding(), exampleBinding()
	// Deliberately not producer-normalized; UTF-16 and UTF-8 also disagree on
	// these identifiers' order. A parser neither sorts nor recomputes commitments.
	first.ToolID, second.ToolID = "\ue000", "\U00010000"
	first.CatalogDigest = new(first.SourceDigest)
	r.AuthoritySet[0].CapabilitySources = new([]CapabilitySourceBinding{first, second})
	r.AuthoritySet[0].Extensions = jsontext.Value(`{"x-audit":{"retained":true}}`)
	r.ProposedAuthority = new([]ProposedAuthorityEntry{{ResourceAccess: r.AuthoritySet[0].ResourceAccess, Extensions: jsontext.Value(`{"capability_sources":false}`)}})
	bindRecord(t, &r)
	data := encodeIntent(t, r)
	before := string(data)
	if err := validateRecordJSON(data); err != nil {
		t.Fatal(err)
	}
	if string(data) != before {
		t.Fatal("validation normalized or dropped committed content")
	}
	// Pair uniqueness is per entry, not a global constraint across split grants.
	r.AuthoritySet = append(r.AuthoritySet, r.AuthoritySet[0])
	if err := validateAuthorityFixture(t, &r); err != nil {
		t.Fatal(err)
	}
	// Pair identity does not confuse (a:b,c) with (a,b:c).
	r = consistentRecord(t)
	first, second = exampleBinding(), exampleBinding()
	first.Action, first.ToolID, second.Action, second.ToolID = "a:b", "c", "a", "b:c"
	r.AuthoritySet[0].Actions = []string{first.Action, second.Action}
	r.AuthoritySet[0].CapabilitySources = new([]CapabilitySourceBinding{first, second})
	if err := validateAuthorityFixture(t, &r); err != nil {
		t.Fatal(err)
	}
}

func TestAbsentAndEmptyBindingsRemainDistinct(t *testing.T) {
	r := consistentRecord(t)
	absentHash := r.AuthorityHash
	r.AuthoritySet[0].CapabilitySources = new([]CapabilitySourceBinding{})
	if err := validateAuthorityFixture(t, &r); err != nil || r.AuthorityHash == absentHash {
		t.Fatalf("empty binding presence lost: %v", err)
	}
}
