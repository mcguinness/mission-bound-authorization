package kernel

import (
	"context"
	"os"
	"strings"
	"testing"
)

func proposalArtifact(t *testing.T, name, suffix string) string {
	t.Helper()
	if name == "payment" && suffix == ".cel" {
		return paymentIntakePolicy
	}
	b, err := os.ReadFile("testdata/proposals/" + name + suffix)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAuthorityProposalArtifacts(t *testing.T) {
	type fixture struct {
		name, from, to string
		allow          bool
		stage          string
	}
	bundles := []struct {
		name  string
		cases []fixture
	}{
		{"payment", []fixture{
			{"allow", "", "", true, ""},
			{"proposal_not_grant", `"0001.2300", "currency": "USD"`, `"NaN", "currency": "usd"`, true, ""},
			{"numeric_amount", `"0001.2300"`, `1.23`, false, "input schema"},
			{"null_constraints", `{"max_amount": {"amount": "0001.2300", "currency": "USD"}}`, `null`, false, "input schema"},
			{"missing_constraints", `"constraints": {"max_amount": {"amount": "0001.2300", "currency": "USD"}},`, ``, true, ""},
			{"empty_constraints", `{"max_amount": {"amount": "0001.2300", "currency": "USD"}}`, `{}`, true, ""},
			{"non_amount_without_cap", `"actions": ["payments:payment.execute", "payments:remittance.send", "payments:payment.execute"],
    "constraints": {"max_amount": {"amount": "0001.2300", "currency": "USD"}},`, `"actions": ["payments:invoice.list", "payments:vendor.read"],`, true, ""},
			{"unknown_constraint", `"max_amount":`, `"unsupported":`, false, "input schema"},
			{"closed_amount", `"currency": "USD"`, `"currency": "USD", "extra": true`, false, "input schema"},
			{"mixed_amount_binding", `"payments:remittance.send"`, `"payments:vendor.read"`, false, ""},
			{"non_amount_binding", `"payments:remittance.send"`, `"payments:invoice.list"`, false, ""},
			{"undeclared_action", `"payments:remittance.send"`, `"payments:vendor.delete"`, true, ""},
			{"outside_target", `"target_resources": ["https://payments.example/mcp"]`, `"target_resources": ["https://other.example/mcp"]`, false, ""},
		}},
		{"code_review", []fixture{
			{"allow", "", "", true, ""},
			{"unsupported_operation", `"approve"`, `"merge"`, false, "input schema"},
			{"wrong_pr_shape", `"pr": 17`, `"pr": "17"`, false, "input schema"},
			{"invalid_pr", `"pr": 17`, `"pr": 0`, false, "input schema"},
			{"approval_without_tests", `"lint", "tests"`, `"lint"`, false, ""},
			{"comment_without_tests", "\"comment\", \"approve\"],\n    \"required_checks\": [\"lint\", \"tests\"]", "\"comment\"],\n    \"required_checks\": [\"lint\"]", true, ""},
			{"empty_revision", `"abc123"`, `""`, false, ""},
		}},
	}
	var models []authorityModel
	var originals []string
	for i, bundle := range bundles {
		t.Run(bundle.name, func(t *testing.T) {
			schema, err := compileAuthoritySchema(proposalArtifact(t, bundle.name, ".schema.json"))
			if err != nil {
				t.Fatal(err)
			}
			// The real compiler rejects non-bool policies; no model callback or CEL extension.
			policy, err := compileAuthorityCEL(proposalArtifact(t, bundle.name, ".cel"))
			if err != nil {
				t.Fatal(err)
			}
			// Test host composition only. This synthetic pin authenticates nothing.
			m := authorityModel{identity: authorityIdentity{bundle.name, authorityBundleDigest{byte(i + 1)}}, schema: schema, decision: policy}
			original := proposalArtifact(t, bundle.name, ".json")
			models = append(models, m)
			originals = append(originals, original)
			cases := append(bundle.cases,
				fixture{"unused_fractional_extension", `[3, 1, 3]`, `[3, 0.1, 3]`, true, ""},
				fixture{"duplicate_member", `"type":`, `"type": "duplicate", "type":`, false, "input parse"},
				fixture{"unknown_type", `"type": "`, `"type": "unknown_`, false, "input schema"},
			)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					input := original
					if tc.from != "" {
						if strings.Count(input, tc.from) != 1 {
							t.Fatalf("fixture replacement must match once: %q", tc.from)
						}
						input = strings.Replace(input, tc.from, tc.to, 1)
					}
					before, parseErr := parseAuthorityJSON(input)
					if tc.stage != "input parse" && parseErr != nil {
						t.Fatal(parseErr)
					}
					// Distinguish schema-invalid input from schema-valid denial/conversion failure.
					if tc.stage != "input parse" {
						if err := schema.Validate(input); (err != nil) != (tc.stage == "input schema") {
							t.Fatalf("unexpected shape validity: %v", err)
						}
					}
					allow, output, err := m.evaluate(context.Background(), m.identity, authorityDecide, input)
					if allow != tc.allow || (err != nil) != (tc.stage != "") || output != (authorityJSON{}) {
						t.Fatalf("allow=%v output=%+v error=%v", allow, output, err)
					}
					if err != nil && !strings.Contains(err.Error(), tc.stage) {
						t.Fatalf("wrong refusal stage: %v", err)
					}
					if parseErr == nil {
						after, err := parseAuthorityJSON(input)
						if err != nil || before != after || after.originalJSON != input {
							t.Fatal("original/JCS changed, including on refusal")
						}
						if tc.name == "allow" && after.canonical != strings.TrimSpace(proposalArtifact(t, bundle.name, ".jcs.json")) {
							t.Fatalf("JCS lost content: %s", after.canonical)
						}
					}
				})
			}
			for _, tc := range []struct {
				id    authorityIdentity
				op    authorityOperation
				stage string
			}{
				{authorityIdentity{}, authorityDecide, "unknown authority identity"},
				{m.identity, 255, "unknown authority operation"},
				{m.identity, authorityTransform, "missing authority schema or policy"},
			} {
				allow, output, err := m.evaluate(context.Background(), tc.id, tc.op, `not JSON`)
				if allow || output != (authorityJSON{}) || err == nil || !strings.Contains(err.Error(), tc.stage) {
					t.Fatalf("early refusal: %v %+v %v", allow, output, err)
				}
			}
		})
	}
	// Both compiled schemas remain independent, including after the second compilation.
	for i, m := range models {
		for j, original := range originals {
			allow, output, err := m.evaluate(context.Background(), m.identity, authorityDecide, original)
			if allow != (i == j) || (err != nil) != (i != j) || output != (authorityJSON{}) {
				t.Fatalf("schema independence %d/%d: %v %+v %v", i, j, allow, output, err)
			}
		}
	}
}
