package kernel

import (
	"reflect"
	"strings"
	"testing"
)

// These literals exercise wire distinctions that valid MissionIntent values
// cannot express. Each is attached to the same otherwise-valid Acme task.
func TestIntentTypedDecodingRefusesNullBeforeConversion(t *testing.T) {
	base := strings.TrimSuffix(string(encodeIntent(t, minimalIntent())), "}")
	for _, tc := range []struct {
		// member is original JSON, not a dynamic substitute for the Go model.
		member string
		// reason identifies the wire gate, not an incidental semantic refusal.
		reason string
	}{
		{`"purpose":null`, "omitted rather than null"},
		{`"goal_lang":null`, "omitted rather than null"},
		{`"requested_derivation_limit":null`, "omitted rather than null"},
		{`"task_bounds":null`, "omitted rather than null"},
		{`"success_criteria":null`, "omitted rather than null"},
		{`"task_bounds":[null]`, "string must not be null"},
		{`"success_criteria":["",null]`, "string must not be null"},
	} {
		t.Run(tc.member, func(t *testing.T) {
			got, err := parseMissionIntent([]byte(base+","+tc.member+"}"), intentNow, true)
			if err == nil || !strings.Contains(err.Error(), tc.reason) || !reflect.DeepEqual(got, MissionIntent{}) {
				t.Fatalf("parse = %#v, %v; want zero Intent and %q refusal", got, err, tc.reason)
			}
		})
	}
}

// Empty disclosure is valid content, not missing content. Refusing null must
// not accidentally refuse empty strings/arrays or erase their presence.
func TestIntentTypedDecodingKeepsPresentEmptyContext(t *testing.T) {
	base := strings.TrimSuffix(string(encodeIntent(t, minimalIntent())), "}")
	data := []byte(base + `,"purpose":"","task_bounds":[""],"success_criteria":[]}`)
	got, err := parseMissionIntent(data, intentNow, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Purpose == nil || *got.Purpose != "" ||
		got.TaskBounds == nil || !reflect.DeepEqual(*got.TaskBounds, []string{""}) ||
		got.SuccessCriteria == nil || len(*got.SuccessCriteria) != 0 {
		t.Fatalf("present empty context lost: %#v", got)
	}
	// Existing C06 tests also compare canonical bytes and commitments for all
	// omission/presence combinations. This checks the repaired path roundtrips.
	again, err := parseMissionIntent(encodeIntent(t, got), intentNow, true)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatalf("roundtrip = %#v, %v; want %#v", again, err, got)
	}
}
