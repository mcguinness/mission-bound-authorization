package core

import (
	"encoding/json"
	"encoding/json/jsontext"
	"math"
	"testing"
)

type rawMarshaler string

func (r rawMarshaler) MarshalJSON() ([]byte, error) { return []byte(r), nil }

// @spec mission#canonicalization
func TestCanonicalizeJSONValues(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{" \n null\t", `null`},
		{`{"b":[1,2.5,true,null],"a":"x\n"}`, `{"a":"x\n","b":[1,2.5,true,null]}`},
		{`[{"b":1,"a":2},{"d":3,"c":4}]`, `[{"a":2,"b":1},{"c":4,"d":3}]`},
		{`{"\ue000":1,"\ud83d\ude00":2}`, "{\"😀\":2,\"\ue000\":1}"},
		{`[-0,-0.0,1e-999]`, `[0,0,0]`},
		{`9007199254740993`, `9007199254740992`},
		{`333333333.33333329`, `333333333.3333333`},
		{`[1e-7,1e-6,1e20,1e21]`, `[1e-7,0.000001,100000000000000000000,1e+21]`},
		{`1.7976931348623157e308`, `1.7976931348623157e+308`},
		{`5e-324`, `5e-324`},
		{`"<>&/\u2028\n"`, "\"<>&/\u2028\\n\""},
		{`"\ufffd"`, `"�"`},
		{`["é","e\u0301","HTTPS://EXAMPLE.com:443/a/../b"]`, `["é","é","HTTPS://EXAMPLE.com:443/a/../b"]`},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			parsed, err := ParseStrict([]byte(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range []any{parsed, json.RawMessage(tc.raw), jsontext.Value(tc.raw), rawMarshaler(tc.raw)} {
				got, err := CanonicalizeJSON(value)
				if err != nil || got != tc.want {
					t.Fatalf("CanonicalizeJSON(%T) = %q, %v; want %q", value, got, err, tc.want)
				}
				again, err := CanonicalizeJSON(jsontext.Value(got))
				if err != nil || again != got {
					t.Fatalf("canonicalization is not idempotent: %q, %v", again, err)
				}
			}
		})
	}
}

func TestCanonicalizeGoValues(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  string
	}{
		{struct {
			B int `json:"b"`
			A int `json:"a"`
		}{1, 2}, `{"a":2,"b":1}`},
		{json.Number("9007199254740993"), `9007199254740992`},
		{uint64(9007199254740993), `9007199254740992`},
		{float32(0.1), `0.1`},
		{[]byte("abc"), `"YWJj"`},
		{[]any(nil), `[]`}, {map[string]any(nil), `{}`},
		{(*int)(nil), `null`},
	} {
		got, err := CanonicalizeJSON(tc.value)
		if err != nil || got != tc.want {
			t.Fatalf("CanonicalizeJSON(%T) = %q, %v; want %q", tc.value, got, err, tc.want)
		}
	}
}

// @spec mission#integrity-anchors
func TestCanonicalizeRejectsInvalidValues(t *testing.T) {
	for _, raw := range []string{
		`{}]`, `{"a":1,"\u0061":2}`, `"\ud800"`, "\"\xff\"",
		`1e309`, `-1e309`, `{"n":[1e309]}`,
		`"\ufdd0"`, `{"\ufffe":0}`, `[{"n":"\udbff\udfff"}]`,
	} {
		t.Run(raw, func(t *testing.T) {
			for _, value := range []any{json.RawMessage(raw), jsontext.Value(raw), rawMarshaler(raw)} {
				for _, input := range []any{value, map[string]any{"nested": value}} {
					if got, err := CanonicalizeJSON(input); err == nil || got != "" {
						t.Fatalf("accepted %T: %q, %v; want empty result, error", input, got, err)
					}
				}
			}
		})
	}
	for _, value := range []any{
		make(chan int), func() {}, complex(1, 2), math.NaN(), math.Inf(1), math.Inf(-1),
		json.Number("1e309"), json.Number("not-a-number"),
		"\xff", "\ufdd0", map[string]any{"\ufffe": 0}, []any{map[string]any{"n": "\U0010ffff"}},
	} {
		if got, err := CanonicalizeJSON(value); err == nil || got != "" {
			t.Fatalf("accepted %T: %q, %v; want empty result, error", value, got, err)
		}
	}
}
