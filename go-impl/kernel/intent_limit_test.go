package kernel

import (
	"encoding/json/jsontext"
	"math"
	"reflect"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

func limitIntentJSON(t *testing.T, literal string) []byte {
	t.Helper()
	base := encodeIntent(t, minimalIntent())
	return []byte(string(base[:len(base)-1]) + `,"requested_derivation_limit":` + literal + `}`)
}

// @spec mission#mission-intent
// @spec mission#derivation-issuance-policy
func TestMissionIntentRequestedLimitWire(t *testing.T) {
	for _, tc := range []struct {
		literal string
		want    float64
	}{
		{"1", 1}, {"200", 200}, {"1.0", 1}, {"1e3", 1000}, {"1e20", 1e20},
		{"9007199254740991", 9007199254740991}, {"9007199254740993", 9007199254740992},
		{"1.0000000000000001", 1}, {"18446744073709551616", 0x1p64},
		{"1.7976931348623157e308", math.MaxFloat64},
	} {
		t.Run(tc.literal, func(t *testing.T) {
			raw := limitIntentJSON(t, tc.literal)
			got, err := ParseMissionIntent(raw, intentNow)
			if err != nil {
				t.Fatal(err)
			}
			if got.RequestedDerivationLimit == nil || *got.RequestedDerivationLimit != tc.want {
				t.Fatalf("requested limit = %#v; want %g", got, tc.want)
			}
			if err := got.Validate(intentNow); err != nil {
				t.Fatal(err)
			}
			again, err := ParseMissionIntent(encodeIntent(t, got), intentNow)
			if err != nil || !reflect.DeepEqual(got, again) {
				t.Fatalf("roundtrip = %#v, %v; want %#v", again, err, got)
			}
			before, err := core.CanonicalizeJSON(jsontext.Value(raw))
			if err != nil {
				t.Fatal(err)
			}
			after, err := core.CanonicalizeJSON(got)
			if err != nil || before != after {
				t.Fatalf("canonical roundtrip = %q, %v; want %q", after, err, before)
			}
			hash, err := core.ComputeAnchor(core.TypeIntent, "https://as.example.com", jsontext.Value(raw))
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := core.VerifyAnchor(hash, core.TypeIntent, "https://as.example.com", got); err != nil || !ok {
				t.Fatalf("commitment roundtrip = %v, %v", ok, err)
			}
			// Dropping the request or changing it must not preserve its commitment.
			for _, replacement := range []*float64{nil, new(float64(7))} {
				got.RequestedDerivationLimit = replacement
				if ok, err := core.VerifyAnchor(hash, core.TypeIntent, "https://as.example.com", got); err != nil || ok {
					t.Fatalf("limit tamper = %v, %v; want false, nil", ok, err)
				}
			}
		})
	}
	for _, literal := range []string{
		`null`, `true`, `"1"`, `[]`, `{}`, `0`, `-0`, `-1`, `0.5`, `1.5`,
		`0.9999999999999999`, `1e-9999`, `1e309`, `-1e309`, `NaN`, `Infinity`,
	} {
		t.Run("refuse/"+literal, func(t *testing.T) {
			rejectIntent(t, limitIntentJSON(t, literal))
		})
	}
}

func TestMissionIntentRequestedLimitProgrammatic(t *testing.T) {
	absent := minimalIntent()
	if err := absent.Validate(intentNow); err != nil {
		t.Fatal(err)
	}
	if wire := string(encodeIntent(t, absent)); strings.Contains(wire, "requested_derivation_limit") {
		t.Fatalf("absent limit was serialized: %s", wire)
	}
	for _, tc := range []struct {
		value float64
		valid bool
	}{
		{1, true}, {200, true}, {0x1p53, true}, {0x1p64, true}, {math.MaxFloat64, true},
		{0, false}, {math.Copysign(0, -1), false}, {-1, false}, {1.5, false},
		{math.SmallestNonzeroFloat64, false}, {math.NaN(), false}, {math.Inf(1), false}, {math.Inf(-1), false},
	} {
		m := minimalIntent()
		m.RequestedDerivationLimit = &tc.value
		if err := m.Validate(intentNow); (err == nil) != tc.valid {
			t.Fatalf("programmatic limit %g: %v; valid=%v", tc.value, err, tc.valid)
		}
	}
}

func TestMissionIntentRequestedLimitSerializationExpansion(t *testing.T) {
	base := limitIntentJSON(t, "1e20")
	prefix := string(base[:len(base)-1]) + `,"purpose":"`
	suffix := `"}`
	raw := []byte(prefix + strings.Repeat("x", maxIntentBytes-len(prefix)-len(suffix)) + suffix)
	if len(raw) != maxIntentBytes {
		t.Fatalf("fixture length = %d; want %d", len(raw), maxIntentBytes)
	}
	got, err := ParseMissionIntent(raw, intentNow)
	if err != nil {
		t.Fatal(err)
	}
	// 1e20 expands into decimal digits when marshaled. A valid intake need not
	// fit the wire bound again; semantic validity must not depend on spelling.
	wire := encodeIntent(t, got)
	if len(wire) <= maxIntentBytes {
		t.Fatalf("fixture did not expand: %d bytes", len(wire))
	}
	if err := got.Validate(intentNow); err != nil {
		t.Fatalf("serialization expansion changed semantic validity: %v", err)
	}
	rejectIntent(t, wire)
	before, err := core.CanonicalizeJSON(jsontext.Value(raw))
	if err != nil {
		t.Fatal(err)
	}
	after, err := core.CanonicalizeJSON(got)
	if err != nil || before != after {
		t.Fatalf("expanded canonical roundtrip differs: %v", err)
	}
}
