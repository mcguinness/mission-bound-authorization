package kernel

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"mission-bound-authorization/core"
)

var intentNow = time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)

func minimalIntent() MissionIntent {
	return MissionIntent{
		Goal: "Pay Acme invoices for Q3", TargetResources: []string{"https://erp.example.com"},
		ExpiresAt: "2027-01-01T00:00:00Z",
	}
}

func encodeIntent(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func rejectIntent(t *testing.T, data []byte) {
	t.Helper()
	got, err := ParseMissionIntent(data, intentNow)
	if err == nil || !reflect.DeepEqual(got, MissionIntent{}) {
		t.Fatalf("ParseMissionIntent = %#v, %v; want zero value, error", got, err)
	}
}

// @spec mission#mission-intent
func TestMissionIntentRoundtrip(t *testing.T) {
	raw := []byte(`{"target_resources":["HTTPS://ERP.example.com:443/a/../b"],"expires_at":"2027-01-01t01:00:00.123456789+01:00","goal":"Pay Acme invoices for Q3"}`)
	intent, err := ParseMissionIntent(raw, intentNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := intent.Validate(intentNow); err != nil {
		t.Fatal(err)
	}
	wire := encodeIntent(t, intent)
	again, err := ParseMissionIntent(wire, intentNow)
	if err != nil || !reflect.DeepEqual(intent, again) {
		t.Fatalf("roundtrip = %#v, %v; want %#v", again, err, intent)
	}
	if intent.ExpiresAt != "2027-01-01t01:00:00.123456789+01:00" || intent.TargetResources[0] != "HTTPS://ERP.example.com:443/a/../b" {
		t.Fatal("committed date/resource spelling changed")
	}
	before, err := core.CanonicalizeJSON(jsontext.Value(raw))
	if err != nil {
		t.Fatal(err)
	}
	after, err := core.CanonicalizeJSON(intent)
	if err != nil || before != after {
		t.Fatalf("canonical roundtrip = %q, %v; want %q", after, err, before)
	}
	hash, err := core.ComputeAnchor(core.TypeIntent, "https://as.example.com", jsontext.Value(raw))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := core.VerifyAnchor(hash, core.TypeIntent, "https://as.example.com", intent)
	if err != nil || !ok {
		t.Fatalf("commitment roundtrip = %v, %v; want true, nil", ok, err)
	}
}

func TestMissionIntentRequiredAndClosedJSON(t *testing.T) {
	for _, field := range []string{"goal", "target_resources", "expires_at"} {
		t.Run(field, func(t *testing.T) {
			var obj map[string]any
			if err := json.Unmarshal(encodeIntent(t, minimalIntent()), &obj); err != nil {
				t.Fatal(err)
			}
			delete(obj, field)
			rejectIntent(t, encodeIntent(t, obj))
			for _, invalid := range []any{nil, true, 7, map[string]any{}, []any{}} {
				obj[field] = invalid
				rejectIntent(t, encodeIntent(t, obj))
			}
		})
	}
	for _, raw := range []string{
		`null`, `[]`, `true`, `7`, `"x"`, `{}`, `{}]`,
		`{"goal":"x","goal":"y"}`, `{"goal":"\ud800"}`, "{\"goal\":\"\xff\"}",
	} {
		rejectIntent(t, []byte(raw))
	}
	for _, field := range []string{"purpose", "task_bounds", "success_criteria", "goal_lang", "requested_derivation_limit", "proposed_authority", "authority_hash", "intent", "evidence", "Goal", "unexpected"} {
		var obj map[string]any
		if err := json.Unmarshal(encodeIntent(t, minimalIntent()), &obj); err != nil {
			t.Fatal(err)
		}
		obj[field] = nil
		rejectIntent(t, encodeIntent(t, obj))
	}
	for _, resources := range []any{"https://erp.example.com", []any{nil}, []any{7}, []any{true}, []any{map[string]any{}}} {
		rejectIntent(t, encodeIntent(t, map[string]any{"goal": "Pay Acme", "target_resources": resources, "expires_at": "2027-01-01T00:00:00Z"}))
	}
}

func TestMissionIntentGoalAndCardinality(t *testing.T) {
	for _, tc := range []struct {
		goal  string
		valid bool
	}{
		{"", false}, {strings.Repeat("x", 4096), true}, {strings.Repeat("x", 4097), false},
		{strings.Repeat("😀", 2048), true}, {strings.Repeat("😀", 2049), false},
	} {
		m := minimalIntent()
		m.Goal = tc.goal
		if err := m.Validate(intentNow); (err == nil) != tc.valid {
			t.Fatalf("goal length %d: %v; valid=%v", len(tc.goal), err, tc.valid)
		}
		if _, err := ParseMissionIntent(encodeIntent(t, m), intentNow); (err == nil) != tc.valid {
			t.Fatalf("wire goal length %d: %v; valid=%v", len(tc.goal), err, tc.valid)
		}
	}
	for _, count := range []int{0, 1, 64, 65} {
		m := minimalIntent()
		m.TargetResources = make([]string, count)
		for i := range m.TargetResources {
			m.TargetResources[i] = "https://erp.example.com"
		}
		if err := m.Validate(intentNow); (err == nil) != (count >= 1 && count <= 64) {
			t.Fatalf("resource count %d: %v", count, err)
		}
	}
}

// Intent targets allow HTTP userinfo. Resource Access entries do not.
func TestMissionIntentResources(t *testing.T) {
	for _, tc := range []struct {
		resource string
		valid    bool
	}{
		{"urn:acme:invoices", true}, {"mailto:accounts@example.com", true}, {"https://erp.example.com/a/../b", true},
		{"HTTPS://ERP.example.com", true}, {"", false}, {"/relative", false}, {"//erp.example.com", false},
		{" https://erp.example.com", false}, {"https://erp.example.com ", false}, {"https://erp.example.com/%zz", false},
		{"http://", false}, {"HTTPS:///path", false}, {"http:opaque", false},
		{"https://user@ops.example/x", true}, {"HTTPS://@[::1]/x", true},
		{"https://ops.example/x#fragment", false}, {"urn:example?x=%zz", false},
		{"https://ops.example/[x]", false}, {"https://ops.example/é", false},
	} {
		m := minimalIntent()
		m.TargetResources = []string{tc.resource}
		if err := m.Validate(intentNow); (err == nil) != tc.valid {
			t.Fatalf("resource %q: %v; valid=%v", tc.resource, err, tc.valid)
		}
	}
}

// D-02: RFC3339 only, preserving spelling and comparing at Go precision.
func TestMissionIntentExpiry(t *testing.T) {
	for _, tc := range []struct {
		expiry string
		valid  bool
	}{
		{"2027-01-01T00:00:00Z", true}, {"2027-01-01t00:00:00z", true},
		{"2027-01-01T01:00:00.123456789+01:00", true}, {"2026-10-28T12:00:00.000000001Z", true},
		{"2026-10-28T12:00:00Z", false}, {"2026-10-28T11:59:59Z", false},
		{"2026-10-28T12:00:00.0000000001Z", false},
		{"", false}, {"not-a-date", false}, {"2027-01-01", false}, {"January 1, 2027", false},
		{"2027-02-30T00:00:00Z", false}, {"2027-01-01T0:00:00Z", false},
		{"2027-01-01T00:00:00,1Z", false}, {"2027-01-01T00:00:00+24:00", false},
		{"2027-01-01T00:00:00+00:60", false}, {"2027-01-01T00:00:60Z", false},
	} {
		m := minimalIntent()
		m.ExpiresAt = tc.expiry
		if err := m.Validate(intentNow); (err == nil) != tc.valid {
			t.Fatalf("expiry %q: %v; valid=%v", tc.expiry, err, tc.valid)
		}
	}
}

func TestMissionIntentProgrammaticIJSON(t *testing.T) {
	for _, bad := range []string{"\xff", "\ufdd0", "\U0010ffff"} {
		m := minimalIntent()
		m.Goal = bad
		if err := m.Validate(intentNow); err == nil {
			t.Fatalf("accepted invalid programmatic goal %q", bad)
		}
	}
}

func TestMissionIntentWireSize(t *testing.T) {
	raw := encodeIntent(t, minimalIntent())
	atLimit := append(raw, bytes.Repeat([]byte(" "), maxIntentBytes-len(raw))...)
	if _, err := ParseMissionIntent(atLimit, intentNow); err != nil {
		t.Fatal(err)
	}
	rejectIntent(t, append(atLimit, ' '))
	m := minimalIntent()
	m.TargetResources = []string{"urn:acme:" + strings.Repeat("x", maxIntentBytes)}
	if err := m.Validate(intentNow); err != nil {
		t.Fatalf("transport cap leaked into semantic validation: %v", err)
	}
	rejectIntent(t, encodeIntent(t, m))
}
