package kernel

import (
	"bytes"
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
)

func TestSubmissionMetadata(t *testing.T) {
	resource := paymentSubmissionTestConfig(t)
	custom := submissionConfig{
		Type: "audit_read", Version: "3", Description: "Audit stream access",
		targetMember: "stream", MaxInputBytes: authorityCELInputLimit,
		Schema: `{"required":["tenant"],"properties":{"sequence":{"maximum":9007199254740993}}}`,
		Policy: `input.proposal.tenant == "private-tenant"`,
	}
	definitions := []submissionConfig{custom}
	host, err := newSubmissionAdmission(resource, definitions)
	if err != nil {
		t.Fatal(err)
	}
	definitions[0] = submissionConfig{}
	keys := host.supportedTypes()
	want := []string{custom.Type, MissionResourceAccess}
	if !slices.Equal(keys, want) {
		t.Fatalf("supported types = %v", keys)
	}
	read := func() map[string]submissionTypeMetadata {
		t.Helper()
		m, err := host.metadata()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := read()
	entry := m[custom.Type]
	if entry.Version != custom.Version || entry.Description != custom.Description {
		t.Fatalf("lost deployment labels: %+v", entry)
	}
	wire, err := json.Marshal(m, json.Deterministic(true))
	if err != nil || !strings.Contains(string(wire), `"maximum":9007199254740993`) {
		t.Fatalf("metadata lost precision: %s (%v)", wire, err)
	}
	var public map[string]map[string]any
	if err := json.Unmarshal(wire, &public); err != nil {
		t.Fatal(err)
	}
	for _, typ := range want {
		fields := public[typ]
		if len(fields) != 3 || fields["version"] == nil || fields["description"] == nil || fields["schema"] == nil {
			t.Fatalf("unexpected public fields for %q", typ)
		}
	}
	for _, private := range []string{"private-tenant", "payments:payment.execute", "input.proposal", "mission_transformation_capabilities", "targetMember", "maxInputBytes"} {
		if strings.Contains(string(wire), private) {
			t.Fatalf("metadata exposes %q", private)
		}
	}
	keys[0] = "unknown"
	entry.Schema["required"].([]any)[0] = "unknown"
	delete(m[MissionResourceAccess].Schema["properties"].(map[string]any), "actions")
	delete(m, custom.Type)
	again, err := json.Marshal(read(), json.Deterministic(true))
	if err != nil || !bytes.Equal(again, wire) || !slices.Equal(host.supportedTypes(), want) {
		t.Fatalf("metadata mutation escaped the returned value: %v", err)
	}
	const valid = `[{"type":"audit_read","stream":"urn:audit","tenant":"private-tenant"}]`
	targets := []string{"urn:audit"}
	checkSubmission(t, host, valid, targets, "")
	checkSubmission(t, host, strings.Replace(valid, "private-tenant", "other", 1), targets, errSubmissionDenied.Error())
	checkSubmission(t, host, strings.Replace(valid, "audit_read", "unknown", 1), targets, "unsupported submission type")
}

func TestSubmissionMetadataBooleanSchema(t *testing.T) {
	c := submissionConfig{Type: "closed", targetMember: "stream", Schema: "false", Policy: "true", MaxInputBytes: authorityCELInputLimit}
	host := compileSubmissionTest(t, c)
	m, err := host.metadata()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m[c.Type].Schema)
	if err != nil || string(raw) != `{"allOf":[false]}` {
		t.Fatalf("boolean schema lost: %s (%v)", raw, err)
	}
	checkSubmission(t, host, `[{"type":"closed","stream":"urn:audit"}]`, []string{"urn:audit"}, "input schema")
}
