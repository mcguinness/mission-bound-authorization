package kernel

import (
	"encoding/json/jsontext"
	"reflect"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

// @spec mission#mission-intent
func TestMissionIntentLanguageRoundtrip(t *testing.T) {
	valid := []string{
		"en", "en-US", "zh-Hant-TW", "de-419", "x-private", "sl-rozaj-biske",
		"en-Latn-US-variant-a-extended-x-private", "EN-latn-us", "zz-QQ",
		"abc-def-ghi-jkl-Latn-419-1901-variant-0-ab-a-cd-x-a-a",
		"abcd-Latn-US", "abcde-abcde", "abcdefgh", "en-0-ab", "en-a-ab-b-cd", "en-USA",
		"en-x-a-a", "x-x-x", "en-a-abcde-abcde", "en-x-1901-1901",
		"en-gb-oed", "i-ami", "i-bnn", "i-default", "i-enochian", "i-hak",
		"i-klingon", "i-lux", "i-mingo", "i-navajo", "i-pwn", "i-tao", "i-tay",
		"i-tsu", "sgn-be-fr", "sgn-be-nl", "sgn-ch-de", "art-lojban", "cel-gaulish",
		"no-bok", "no-nyn", "zh-guoyu", "zh-hakka", "zh-min", "zh-min-nan", "zh-xiang", "I-KLINGON",
	}
	for _, tag := range valid {
		t.Run(tag, func(t *testing.T) {
			obj := intentObject(t)
			obj["goal_lang"] = tag
			// All optional members must survive together, not only in isolation.
			obj["purpose"], obj["task_bounds"] = "urn:acme:pay", []string{}
			obj["success_criteria"], obj["requested_derivation_limit"] = []string{"Invoices reconciled"}, 200
			raw := encodeIntent(t, obj)
			got, err := ParseMissionIntent(raw, intentNow)
			if err != nil || got.GoalLang == nil || *got.GoalLang != tag {
				t.Fatalf("language parse = %#v, %v; want %q", got, err, tag)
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
			upper := strings.ToUpper(tag)
			if upper == tag {
				upper = strings.ToLower(tag)
			}
			// Case-equivalent language tags still differ as committed strings.
			for _, replacement := range []*string{nil, &upper} {
				got.GoalLang = replacement
				if ok, err := core.VerifyAnchor(hash, core.TypeIntent, "https://as.example.com", got); err != nil || ok {
					t.Fatalf("language presence/case tamper = %v, %v", ok, err)
				}
			}
		})
	}
}

func TestMissionIntentLanguageRefusal(t *testing.T) {
	invalid := []string{
		"", "english language", "-en", "en--US", "a1", "en-", "e", "x", "i-foo",
		"de-419-DE", "en-a", "en-x", "ar-a-aaa-b-bbb-a-ccc", "de-DE-1901-1901",
		"sl-rozaj-ROZAJ", "en-a-ab-A-cd", "en-0-ab-0-cd", "en-a-x-private",
		"abcdefghi", "en-abcdefghi", "abcd-abc", "abc-def-ghi-jkl-mno",
		"en-Latn-Cyrl", "en-US-GB", "en-Latn-US-abcd", "en-a-abcdefghi", "x-abcdefghi", "i-klingon-x-extra",
		"en-12", "en-a-a", "en_US", "en-US\n", " en", "en-😀", "en-ſſ", "en-KK", "KK",
		"en-ＡＡ", "en\u200b", "en\u202e", "en-\x00", "en-\ufffd", "en-\ufdd0", "en-\xff",
	}
	for _, tag := range invalid {
		t.Run(tag, func(t *testing.T) {
			m := minimalIntent()
			m.GoalLang = &tag
			if err := m.Validate(intentNow); err == nil {
				t.Fatalf("accepted programmatic goal_lang %q", tag)
			}
			if !strings.Contains(tag, "\xff") {
				rejectIntent(t, encodeIntent(t, m))
			}
		})
	}
	for _, literal := range []string{`"\ud800"`, "\"en-\xff\""} {
		base := encodeIntent(t, minimalIntent())
		rejectIntent(t, []byte(string(base[:len(base)-1])+`,"goal_lang":`+literal+`}`))
	}
	for _, value := range []any{nil, 7, true, []any{}, map[string]any{}} {
		obj := intentObject(t)
		obj["goal_lang"] = value
		rejectIntent(t, encodeIntent(t, obj))
	}
}

func TestMissionIntentLanguageLengthAndAbsence(t *testing.T) {
	m := minimalIntent()
	got, err := ParseMissionIntent(encodeIntent(t, m), intentNow)
	if err != nil || got.GoalLang != nil || strings.Contains(string(encodeIntent(t, got)), "goal_lang") {
		t.Fatalf("absent language lost: %#v, %v", got, err)
	}
	// RFC5646's 35-character support floor is not a maximum length. No extra
	// semantic cap is imposed, but external intake retains its byte bound.
	for _, repeats := range []int{5, 500, 8000} {
		tag := "x" + strings.Repeat("-abcdefgh", repeats)
		m.GoalLang = &tag
		if err := m.Validate(intentNow); err != nil {
			t.Fatalf("valid language length %d: %v", len(tag), err)
		}
		wire := encodeIntent(t, m)
		got, err := ParseMissionIntent(wire, intentNow)
		if len(wire) <= maxIntentBytes {
			if err != nil || got.GoalLang == nil || *got.GoalLang != tag {
				t.Fatalf("wire language length %d: %v", len(tag), err)
			}
		} else {
			rejectIntent(t, wire)
		}
	}
}
