package kernel

import (
	"context"
	"encoding/json/jsontext"
	"testing"

	"mission-bound-authorization/core"
)

func TestAuthoritySchemaCompilation(t *testing.T) {
	for _, source := range []string{
		``, `{`, `[]`, `null`, `{"type":"unknown"}`, `{"required":"x"}`,
		`{"minimum":"1"}`, `{"multipleOf":0}`, `{"pattern":"["}`,
		`{"type":"object","type":"string"}`, `{} true`, `{"title":"\ud800"}`,
		`{"title":"\uffff"}`, `{"maximum":1e309}`,
		`{"$ref":"#/$defs/missing"}`,
		`{"$ref":"https://example.invalid/schema"}`,
		`{"$ref":"http://169.254.169.254/latest/meta-data/"}`,
		`{"$ref":"file:///etc/passwd"}`, `{"$ref":"other.json"}`,
		`{"$ref":"data:application/json,true"}`,
		`{"$schema":"https://example.invalid/dialect"}`,
		`{"properties":{"x":{"$ref":"https://example.invalid/nested"}}}`,
		`{"$id":"https://example.invalid/root","$ref":"relative"}`,
		`{"$dynamicRef":"https://example.invalid/dynamic"}`,
	} {
		t.Run(source, func(t *testing.T) {
			schema, err := compileAuthoritySchema(source)
			if err == nil || schema.schema != nil {
				t.Fatalf("compiled invalid/unavailable schema: %+v, %v", schema, err)
			}
		})
	}
	if err := (authorityJSONSchema{}).Validate(`{}`); err == nil {
		t.Fatal("zero schema accepted")
	}
	for _, source := range []string{
		`true`, `false`,
		`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}`,
		`{"$defs":{"n":{"type":"integer"}},"$ref":"#/$defs/n"}`,
		`{"$id":"https://example.invalid/root","$defs":{"n":{"$id":"child","type":"integer"}},"$ref":"child"}`,
	} {
		if _, err := compileAuthoritySchema(source); err != nil {
			t.Fatalf("offline schema %s: %v", source, err)
		}
	}
}

func TestAuthoritySchemaIndependentValidators(t *testing.T) {
	// Both roots use the adapter's fixed location and the same local ref.
	// Compiling the second document must not replace the first one's rules.
	proposal, err := compileAuthoritySchema(`{"$defs":{"value":{"type":"string"}},"$ref":"#/$defs/value"}`)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := compileAuthoritySchema(`{"$defs":{"value":{"type":"integer"}},"$ref":"#/$defs/value"}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		schema         authorityJSONSchema
		valid, invalid string
	}{
		{"proposal", proposal, `"proposed"`, `1`},
		{"grant", grant, `1`, `"proposed"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.schema.Validate(tc.valid); err != nil {
				t.Fatalf("rejected own instance: %v", err)
			}
			if err := tc.schema.Validate(tc.invalid); err == nil {
				t.Fatal("accepted other schema's instance")
			}
		})
	}
}

func TestAuthoritySchemaValidation(t *testing.T) {
	for _, tc := range []struct {
		name, schema   string
		valid, invalid []string
	}{
		{"local reference", `{"$defs":{"n":{"type":"integer","minimum":1}},"$ref":"#/$defs/n"}`,
			[]string{`1`, `2.0`}, []string{`0`, `1.5`, `"2"`, `null`}},
		{"required and closed", `{"type":"object","required":["x"],"properties":{"x":{"type":"string","minLength":1,"default":"yes"}},"additionalProperties":false}`,
			[]string{`{"x":"yes"}`}, []string{`{}`, `{"x":null}`, `{"x":1}`, `{"x":""}`, `{"x":"yes","y":0}`}},
		{"large integer", `{"type":"integer","minimum":9223372036854775809,"maximum":9223372036854775809}`,
			[]string{`9223372036854775809`}, []string{`9223372036854775808`, `9223372036854775810`}},
		{"exact const", `{"const":9007199254740993}`,
			[]string{`9007199254740993`, `9007199254740993.0`}, []string{`9007199254740992`, `9007199254740994`}},
		{"decimal", `{"type":"number","multipleOf":0.01,"maximum":0.30000000000000001}`,
			[]string{`0.3`, `3e-1`}, []string{`0.301`, `0.30000000000000002`}},
		{"underflow is not zero", `{"exclusiveMinimum":0}`,
			[]string{`1e-400`}, []string{`0`, `-1e-400`}},
		{"false schema", `false`, nil, []string{`null`, `{}`, `true`}},
		{"strict instances", `true`, []string{`null`, `[]`, `true`}, []string{
			``, `{`, `{} false`, `{"x":1,"\u0078":2}`, `"\ud800"`, `"\uffff"`, `1e309`, "\"\xff\"",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			schema, err := compileAuthoritySchema(tc.schema)
			if err != nil {
				t.Fatal(err)
			}
			for _, input := range tc.valid {
				if err := schema.Validate(input); err != nil {
					t.Fatalf("rejected %s: %v", input, err)
				}
			}
			for _, input := range tc.invalid {
				if err := schema.Validate(input); err == nil {
					t.Fatalf("accepted %s", input)
				}
			}
		})
	}
}

func TestAuthoritySchemaContentAndCommitment(t *testing.T) {
	const original = ` {"z":null,"decimal":"001.20","order":[2,1,2],"extension":{"n":1.0,"empty":[],"text":""},"large":9007199254740993} `
	const canonical = `{"decimal":"001.20","extension":{"empty":[],"n":1,"text":""},"large":9007199254740992,"order":[2,1,2],"z":null}`
	schema, err := compileAuthoritySchema(`{
		"type":"object", "required":["z","decimal","order","extension","large"],
		"properties":{
			"z":{"type":"null"}, "decimal":{"const":"001.20"},
			"order":{"const":[2,1,2]}, "extension":{"type":"object"},
			"large":{"const":9007199254740993}, "absent":{"default":"not inserted"}
		}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	m := testAuthorityModel("")
	m.schema = schema
	calls := 0
	m.transform = policyFake(func(input string) (string, error) {
		calls++
		if input != original {
			t.Fatalf("rewrote content: %s", input)
		}
		return `{"allow":true,"authority":` + input + `}`, nil
	})
	allow, output, err := m.evaluate(context.Background(), m.identity, authorityTransform, original)
	if err != nil || !allow || calls != 1 || output.canonical != canonical {
		t.Fatalf("allow=%v calls=%d output=%+v error=%v", allow, calls, output, err)
	}
	// Response extraction strips outer whitespace only; all value bytes survive.
	if output.originalJSON != original[1:len(original)-1] {
		t.Fatalf("rewrote output: %q", output.originalJSON)
	}
	before, err := core.ComputeAnchor(core.TypeAuthorityEntry, "issuer", jsontext.Value(original))
	if err != nil {
		t.Fatal(err)
	}
	after, err := core.ComputeAnchor(core.TypeAuthorityEntry, "issuer", jsontext.Value(output.originalJSON))
	if err != nil || before != after {
		t.Fatalf("commitment changed: %s %s %v", before, after, err)
	}
	allow, output, err = m.evaluate(context.Background(), m.identity, authorityTransform, `{}`)
	if err == nil || allow || output != (authorityJSON{}) || calls != 1 {
		t.Fatal("invalid input reached policy")
	}
	m.transform = policyFake(func(string) (string, error) {
		return `{"allow":true,"authority":{}}`, nil
	})
	allow, output, err = m.evaluate(context.Background(), m.identity, authorityTransform, original)
	if err == nil || allow || output != (authorityJSON{}) {
		t.Fatal("invalid transformed authority accepted")
	}
}
