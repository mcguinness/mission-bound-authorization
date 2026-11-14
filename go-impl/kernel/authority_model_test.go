package kernel

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

// Protocol fakes, not CEL or JSON Schema implementations or reference models.
type schemaFake func(string) error

func (f schemaFake) Validate(s string) error { return f(s) }

type policyFake func(string) (string, error)

type decisionFake func(context.Context, string) (bool, error)

func (f decisionFake) Decide(ctx context.Context, s string) (bool, error) { return f(ctx, s) }

func (f policyFake) Transform(s string) (string, error) { return f(s) }

func testAuthorityModel(result string) authorityModel {
	policy := policyFake(func(string) (string, error) { return result, nil })
	return authorityModel{
		identity: authorityIdentity{"test-model", authorityBundleDigest{1}},
		schema: schemaFake(func(s string) error {
			if strings.TrimSpace(s) == "null" {
				return fmt.Errorf("test schema rejects null")
			}
			return nil
		}),
		decision:  decisionFake(func(context.Context, string) (bool, error) { return true, nil }),
		transform: policy,
	}
}

func TestAuthorityModelDecisions(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		for _, cause := range []error{nil, context.Canceled, context.DeadlineExceeded} {
			m := testAuthorityModel("")
			m.transform = nil
			ctx := context.WithValue(context.Background(), struct{}{}, "original context")
			const original = ` {"n":1.0} `
			m.decision = decisionFake(func(gotCtx context.Context, input string) (bool, error) {
				if gotCtx != ctx || input != original {
					t.Fatal("decision context or original input changed")
				}
				return allowed, cause
			})
			allow, output, err := m.evaluate(ctx, m.identity, authorityDecide, original)
			if allow != (allowed && cause == nil) || output != (authorityJSON{}) || !errors.Is(err, cause) {
				t.Fatalf("decision=%v cause=%v: allow=%v output=%+v error=%v", allowed, cause, allow, output, err)
			}
			if cause != nil && err.Error() != "authority model policy: "+cause.Error() {
				t.Fatalf("lost policy error context: %v", err)
			}
		}
	}
}

func TestAuthorityModelResults(t *testing.T) {
	for _, tc := range []struct {
		name, result string
		op           authorityOperation
		allow, bad   bool
	}{
		{"transform deny", `{"allow":false}`, authorityTransform, false, false},
		{"transform allow", `{"allow":true,"authority":{}}`, authorityTransform, true, false},
		{"missing output", `{"allow":true}`, authorityTransform, false, true},
		{"invalid output schema", `{"allow":true,"authority":null}`, authorityTransform, false, true},
		{"denial output", `{"allow":false,"authority":[]}`, authorityTransform, false, true},
		{"denial null", `{"allow":false,"authority":null}`, authorityTransform, false, true},
		{"undefined", ``, authorityTransform, false, true},
		{"default", `{}`, authorityTransform, false, true},
		{"null allow", `{"allow":null}`, authorityTransform, false, true},
		{"wrong allow", `{"allow":"true"}`, authorityTransform, false, true},
		{"bare bool", `true`, authorityTransform, false, true},
		{"null result", `null`, authorityTransform, false, true},
		{"unknown result", `{"allow":true,"extra":1}`, authorityTransform, false, true},
		{"duplicate result", `{"allow":false,"allow":true}`, authorityTransform, false, true},
		{"malformed output", `{"allow":true,"authority":[}`, authorityTransform, false, true},
		{"overflow output", `{"allow":true,"authority":1e309}`, authorityTransform, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := testAuthorityModel(tc.result)
			m.decision = nil
			allow, output, err := m.evaluate(context.Background(), m.identity, tc.op, `[]`)
			if (err != nil) != tc.bad || allow != tc.allow {
				t.Fatalf("allow=%v error=%v", allow, err)
			}
			wantOutput := authorityJSON{}
			if !tc.bad && allow && tc.op == authorityTransform {
				wantOutput = authorityJSON{`{}`, `{}`}
			}
			if output != wantOutput {
				t.Fatalf("wrong output: %+v", output)
			}
		})
	}
}

func TestAuthorityModelBoundaries(t *testing.T) {
	for _, fault := range []string{"model", "pin", "empty model", "unconfigured", "zero model", "operation", "schema", "decision", "transform", "schema error", "policy error", "transform error", "duplicate", "trailing", "unicode", "overflow"} {
		t.Run(fault, func(t *testing.T) {
			m := testAuthorityModel("")
			id, op, input := m.identity, authorityDecide, `[]`
			schemaCalls, policyCalls := 0, 0
			m.schema = schemaFake(func(string) error { schemaCalls++; return nil })
			m.decision = decisionFake(func(context.Context, string) (bool, error) {
				policyCalls++
				return true, fmt.Errorf("policy failed")
			})
			m.transform = policyFake(func(string) (string, error) {
				policyCalls++
				return `{"allow":true,"authority":{}}`, fmt.Errorf("policy failed")
			})
			switch fault {
			case "model":
				id.model = "caller-installed"
			case "pin":
				id.pin[0]++
			case "empty model":
				m.identity.model = ""
				id = m.identity
			case "unconfigured":
				m.identity.pin = authorityBundleDigest{}
				id = m.identity
			case "zero model":
				m = authorityModel{}
				id = m.identity
			case "transform error":
				op = authorityTransform
			case "operation":
				op = 99
			case "schema":
				m.schema = nil
			case "decision":
				m.decision = nil
			case "transform":
				op = authorityTransform
				m.transform = nil
			case "schema error":
				m.schema = schemaFake(func(string) error { schemaCalls++; return fmt.Errorf("schema failed") })
			case "duplicate":
				input = `{"x":1,"x":2}`
			case "trailing":
				input = `[] true`
			case "unicode":
				input = `"\ud800"`
			case "overflow":
				input = `1e309`
			}
			allow, output, err := m.evaluate(context.Background(), id, op, input)
			wantSchema, wantPolicy := 0, 0
			if fault == "schema error" || fault == "policy error" || fault == "transform error" {
				wantSchema = 1
			}
			if fault == "policy error" || fault == "transform error" {
				wantPolicy = 1
			}
			if err == nil || allow || output != (authorityJSON{}) || schemaCalls != wantSchema || policyCalls != wantPolicy {
				t.Fatalf("allow=%v output=%+v error=%v schema/policy calls=%d/%d", allow, output, err, schemaCalls, policyCalls)
			}
		})
	}
}

func TestAuthorityModelOutputRevalidation(t *testing.T) {
	m := testAuthorityModel(`{"allow":true,"authority":{"invalid":true}}`)
	var inputs []string
	m.schema = schemaFake(func(s string) error {
		inputs = append(inputs, s)
		if s == `{"invalid":true}` {
			return fmt.Errorf("invalid transformed object")
		}
		return nil
	})
	allow, output, err := m.evaluate(context.Background(), m.identity, authorityTransform, ` {"valid":true} `)
	if err == nil || err.Error() != "authority model output schema: invalid transformed object" || allow || output != (authorityJSON{}) || len(inputs) != 2 || inputs[0] != ` {"valid":true} ` || inputs[1] != `{"invalid":true}` {
		t.Fatalf("allow=%v output=%+v error=%v schema inputs=%q", allow, output, err, inputs)
	}
}

func TestAuthorityJSONOwnershipAndCommitment(t *testing.T) {
	const original = ` {"z":null,"a":[],"decimal":"001.20","order":[2,1,2],"extension":{"n":1.0}} `
	const canonical = `{"a":[],"decimal":"001.20","extension":{"n":1},"order":[2,1,2],"z":null}`
	buffer := []byte(original)
	owned, err := parseAuthorityJSON(string(buffer))
	if err != nil {
		t.Fatal(err)
	}
	buffer[2] = 'X'
	if owned.originalJSON != original || owned.canonical != canonical {
		t.Fatalf("lost content: %+v", owned)
	}
	m := testAuthorityModel("")
	checks := 0
	m.schema = schemaFake(func(s string) error {
		checks++
		b := []byte(s)
		b[0] = 'X' // A schema adapter cannot mutate the consumer's string.
		return nil
	})
	m.transform = policyFake(func(s string) (string, error) {
		if s != original {
			t.Fatalf("policy input changed: %s", s)
		}
		return `{"allow":true,"authority":` + s + `}`, nil
	})
	allow, output, err := m.evaluate(context.Background(), m.identity, authorityTransform, owned.originalJSON)
	if err != nil || !allow || checks != 2 || output.canonical != canonical {
		t.Fatalf("allow=%v checks=%d output=%+v error=%v", allow, checks, output, err)
	}
	before, err := core.ComputeAnchor(core.TypeAuthorityEntry, "issuer", jsontext.Value(owned.originalJSON))
	if err != nil {
		t.Fatal(err)
	}
	after, err := core.ComputeAnchor(core.TypeAuthorityEntry, "issuer", jsontext.Value(output.originalJSON))
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatal("commitment changed")
	}
}
