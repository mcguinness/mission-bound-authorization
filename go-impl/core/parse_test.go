package core

import (
	"fmt"
	"math"
	"reflect"
	"testing"
)

// @spec mission#canonicalization
func TestParseStrictRejectsInvalidJSON(t *testing.T) {
	for _, raw := range []string{
		``, ` `, `null null`, `{}]`, `[]}`, `1,`, `true:`, `{"a":1,}`,
		`[1,]`, `01`, `NaN`, `Infinity`, `"unterminated`, "\"a\nb\"",
		`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`,
		`[{"nested":{"a":1,"\u0061":2}}]`,
		`{"😀":1,"\ud83d\ude00":2}`,
		`"\ud800"`, `"\udc00"`, `"\ud800x"`, `{"\ud800":0}`,
		"\"\xff\"", "{\"\xff\":0}", "\"\xed\xa0\x80\"",
		`1e309`, `-1e309`, `{"n":[1.7976931348623159e308]}`,
		`"\ufdd0"`, `{"\ufffe":0}`, `[{"n":"\udbff\udfff"}]`,
	} {
		t.Run(fmt.Sprintf("%q", raw), func(t *testing.T) {
			value, err := ParseStrict([]byte(raw))
			if err == nil || value != nil {
				t.Fatalf("ParseStrict = %#v, %v; want nil, error", value, err)
			}
		})
	}
}

// RFC 7493 excludes all 66 noncharacters, in both names and string values.
// @spec mission#integrity-anchors
func TestParseStrictRejectsNoncharacters(t *testing.T) {
	var noncharacters []rune
	for r := rune(0xFDD0); r <= 0xFDEF; r++ {
		noncharacters = append(noncharacters, r)
	}
	for plane := rune(0); plane <= 16; plane++ {
		noncharacters = append(noncharacters, plane<<16|0xFFFE, plane<<16|0xFFFF)
	}
	for _, r := range noncharacters {
		t.Run(fmt.Sprintf("U+%04X", r), func(t *testing.T) {
			s := string(r)
			for _, raw := range []string{`"` + s + `"`, `{"` + s + `":0}`, `[{"k":"` + s + `"}]`} {
				value, err := ParseStrict([]byte(raw))
				if err == nil || value != nil {
					t.Fatalf("accepted noncharacter in %q: %#v, %v", raw, value, err)
				}
			}
		})
	}
}

func TestParseStrictValues(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want any
	}{
		{" \n null\t\r", nil},
		{`true`, true}, {`false`, false},
		{`"<>&/\n\u2028"`, "<>&/\n\u2028"},
		{`"\ufffd"`, "�"}, {`"�"`, "�"},
		{`"\ufdcf\ufdf0"`, "\ufdcf\ufdf0"},
		{`"\ud83d\ude00"`, "😀"},
		{`[]`, []any{}}, {`{}`, map[string]any{}},
		{`[{"a":1},{"a":2}]`, []any{map[string]any{"a": float64(1)}, map[string]any{"a": float64(2)}}},
		{`{"b":[1,2.5,true,null],"a":"x\n"}`, map[string]any{"b": []any{float64(1), 2.5, true, nil}, "a": "x\n"}},
		{`{"a":1,"A":2}`, map[string]any{"a": float64(1), "A": float64(2)}},
		{`9007199254740993`, float64(9007199254740992)},
		{`333333333.33333329`, 333333333.3333333},
		{`1.7976931348623157e308`, math.MaxFloat64},
		{`5e-324`, math.SmallestNonzeroFloat64},
		{`1e-999`, float64(0)},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			got, err := ParseStrict([]byte(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v (%T); want %#v (%T)", got, got, tc.want, tc.want)
			}
		})
	}
	value, err := ParseStrict([]byte(`-0`))
	if err != nil {
		t.Fatal(err)
	}
	n, ok := value.(float64)
	if !ok || n != 0 || !math.Signbit(n) {
		t.Fatalf("got %#v (%T); want negative float64 zero", value, value)
	}
}
