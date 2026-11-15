package kernel

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
)

func grantArtifact(t *testing.T, name, suffix string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/grants/" + name + suffix)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAuthorityGrantArtifacts(t *testing.T) {
	type fixture struct {
		name, from, to string
		allow          bool
		stage          string
	}
	type contrast struct {
		name, from, to     string
		proposal, recorded bool
	}
	bundles := []struct {
		name, proposalTail string
		cases              []fixture
		contrasts          []contrast
	}{
		{"payment", `,"target_resources":["https://payments.example/mcp"]`, []fixture{
			{"absent_constraints", `"constraints": {"max_amount": {"amount": "0001.2300", "currency": "USD"}},`, ``, true, ""},
			{"empty_constraints", `{"max_amount": {"amount": "0001.2300", "currency": "USD"}}`, `{}`, true, ""},
			{"null_constraints", `{"max_amount": {"amount": "0001.2300", "currency": "USD"}}`, `null`, false, "input schema"},
			{"null_cap", `{"amount": "0001.2300", "currency": "USD"}`, `null`, false, "input schema"},
			{"missing_amount", `"amount": "0001.2300",`, ``, false, "input schema"},
			{"missing_currency", `, "currency": "USD"`, ``, false, "input schema"},
			{"numeric_amount", `"0001.2300"`, `1`, false, "input schema"},
			{"numeric_currency", `"USD"`, `1`, false, "input schema"},
			{"extra_cap_member", `"currency": "USD"`, `"currency": "USD", "extra": true`, false, "input schema"},
			{"unsupported_constraint", `"max_amount":`, `"unsupported_control":`, false, "input schema"},
			{"empty_resource", `"https://payments.example/mcp"`, `""`, false, "input schema"},
			{"empty_action", `"payments:remittance.send"`, `""`, false, "input schema"},
			{"empty_actions", `["payments:payment.execute", "payments:remittance.send", "payments:payment.execute"]`, `[]`, false, "input schema"},
			{"deferred_delegation", `"extension":`, `"delegation": {"max_depth": 0}, "extension":`, false, "input schema"},
			{"deferred_bindings", `"extension":`, `"capability_sources": [], "extension":`, false, "input schema"},
			{"capped_catalog_non_amount", `"payments:remittance.send"`, `"payments:invoice.list"`, true, ""},
			{"undeclared_action", `"payments:remittance.send"`, `"payments:vendor.delete"`, true, ""},
		}, []contrast{
			{"same_content", "", "", true, true},
			{"amount_text", `"0001.2300"`, `"NaN"`, true, false},
			{"catalog_context", `"payments:remittance.send"`, `"payments:invoice.list"`, false, true},
		}},
		{"code_review", "", []fixture{
			{"unsupported_operation", `"approve"`, `"merge"`, false, "input schema"},
			{"wrong_pr_shape", `"pr": 17`, `"pr": "17"`, false, "input schema"},
			{"invalid_pr", `"pr": 17`, `"pr": 0`, false, "input schema"},
			{"empty_paths", `["src/b.go", "src/a.go", "src/b.go"]`, `[]`, false, "input schema"},
			{"empty_revision", `"abc123"`, `""`, false, ""},
			{"approval_without_tests", `"lint", "tests"`, `"lint"`, false, ""},
			{"comment_only", `"comment", "approve"],
  "required_checks": ["lint", "tests"`, `"comment"],
  "required_checks": ["lint"`, true, ""},
		}, []contrast{
			{"same_content", "", "", true, true},
			{"review_condition", `"abc123"`, `""`, false, false},
		}},
	}
	// Only fixture data differs; model selection never dispatches domain Go policy.
	for _, tc := range []struct {
		from      string
		good, bad []string
	}{
		{`"0001.2300"`, []string{"0", "00.000", "90071992547409931234567890", "1.123456789012345678"},
			[]string{"", "-1", "-0", "+1", ".5", "1.", "1e3", "NaN", "Infinity", "1.1234567890123456789", " 1", "1 ", "1\n", "1,000", "1.2.3"}},
		{`"USD"`, []string{"ZZZ"}, []string{"", "usd", "US", "USDD", "USD\n"}},
	} {
		for _, value := range tc.good {
			bundles[0].cases = append(bundles[0].cases, fixture{tc.from + "=" + strconv.Quote(value), tc.from, strconv.Quote(value), true, ""})
		}
		for _, value := range tc.bad {
			bundles[0].cases = append(bundles[0].cases, fixture{tc.from + "=" + strconv.Quote(value), tc.from, strconv.Quote(value), false, ""})
		}
	}
	for _, tc := range []struct {
		name, vendors string
		allow         bool
	}{
		{"single", `["acme"]`, true},
		{"ordered_duplicates", `["zeta", "acme", "zeta"]`, true},
		{"case", `["Acme", "acme"]`, true},
		{"whitespace", `[" ", " acme ", "\t\n"]`, true},
		{"unicode", `["供应商", "é", "e\u0301", "😀"]`, true},
		{"opaque_not_uri", `["not a URI"]`, true},
		{"empty", `[]`, false},
		{"empty_string", `[""]`, false},
		{"mixed_empty", `["acme", ""]`, false},
		{"null", `null`, false},
		{"string", `"acme"`, false},
		{"number", `1`, false},
		{"boolean", `true`, false},
		{"object", `{}`, false},
		{"null_item", `["acme", null]`, false},
		{"number_item", `["acme", 1]`, false},
		{"boolean_item", `["acme", false]`, false},
		{"object_item", `["acme", {}]`, false},
		{"array_item", `["acme", []]`, false},
	} {
		stage := ""
		if !tc.allow {
			stage = "input schema"
		}
		for _, withCap := range []bool{false, true} {
			constraints := `"vendors": ` + tc.vendors
			if withCap {
				constraints += `, "max_amount": {"amount": "0001.2300", "currency": "USD"}`
			}
			bundles[0].cases = append(bundles[0].cases, fixture{
				"vendors/" + tc.name + "/cap=" + strconv.FormatBool(withCap),
				`"max_amount": {"amount": "0001.2300", "currency": "USD"}`, constraints, tc.allow, stage,
			})
		}
	}
	for _, tc := range []fixture{
		{"vendors_nan_cap", `"max_amount": {"amount": "0001.2300", "currency": "USD"}`, `"vendors": ["acme"], "max_amount": {"amount": "NaN", "currency": "USD"}`, false, ""},
		{"vendors_malformed_cap", `"max_amount": {"amount": "0001.2300", "currency": "USD"}`, `"vendors": ["acme"], "max_amount": {"currency": "USD"}`, false, "input schema"},
		{"vendors_fractional_extension", `"constraints": {`, `"unused": 0.1, "constraints": {"vendors": ["acme"], `, false, "policy: authority CEL input conversion"},
		{"deferred_action_approval", `"max_amount":`, `"requires_action_approval":`, false, "input schema"},
		{"deferred_terminal_when", `"max_amount":`, `"terminal_when":`, false, "input schema"},
	} {
		bundles[0].cases = append(bundles[0].cases, tc)
	}
	var models []authorityModel
	var originals []string
	for i, bundle := range bundles {
		t.Run(bundle.name, func(t *testing.T) {
			schema, err := compileAuthoritySchema(grantArtifact(t, bundle.name, ".schema.json"))
			if err != nil {
				t.Fatal(err)
			}
			policy, err := compileAuthorityCEL(grantArtifact(t, bundle.name, ".cel"))
			if err != nil {
				t.Fatal(err)
			}
			// Synthetic test identities are distinct from proposal identities, not authenticated pins.
			m := authorityModel{identity: authorityIdentity{bundle.name + "-recorded", authorityBundleDigest{byte(i + 11)}}, schema: schema, decision: policy}
			original := grantArtifact(t, bundle.name, ".json")
			if bundle.name == "payment" {
				t.Run("vendors_independent_golden", func(t *testing.T) {
					const input = `{"type":"mission_resource_access", "resource":"opaque", "actions":["pay"], "constraints":{"vendors":["zeta"," Acme ","zeta","供应商"]}, "extension":{"nil":null,"empty":[],"ordered":[3,1,3]}}`
					const canonical = `{"actions":["pay"],"constraints":{"vendors":["zeta"," Acme ","zeta","供应商"]},"extension":{"empty":[],"nil":null,"ordered":[3,1,3]},"resource":"opaque","type":"mission_resource_access"}`
					parsed, err := parseAuthorityJSON(input)
					if err != nil || parsed.originalJSON != input || parsed.canonical != canonical {
						t.Fatalf("vendor original/JCS golden: %+v %v", parsed, err)
					}
					allow, output, err := m.evaluate(context.Background(), m.identity, authorityDecide, input)
					if err != nil || !allow || output != (authorityJSON{}) {
						t.Fatalf("vendor decision: %v %+v %v", allow, output, err)
					}
				})
			}
			models = append(models, m)
			originals = append(originals, original)
			cases := append(bundle.cases,
				fixture{"allow", "", "", true, ""},
				fixture{"fractional_extension", `[3, 1, 3]`, `[3, 0.1, 3]`, false, "policy: authority CEL input conversion"},
				fixture{"duplicate_member", `"type":`, `"type": "duplicate", "type":`, false, "input parse"},
				fixture{"unknown_type", `"type": "`, `"type": "unknown_`, false, "input schema"},
			)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					input := original
					if tc.from != "" {
						if strings.Count(input, tc.from) != 1 {
							t.Fatalf("replacement must match once: %q", tc.from)
						}
						input = strings.Replace(input, tc.from, tc.to, 1)
					}
					before, parseErr := parseAuthorityJSON(input)
					if (parseErr != nil) != (tc.stage == "input parse") {
						t.Fatalf("unexpected parse result: %v", parseErr)
					}
					if parseErr == nil {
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
					// This checks deterministic parsing, not the adapters' internal inputs.
					if parseErr == nil {
						after, err := parseAuthorityJSON(input)
						if err != nil || before != after || after.originalJSON != input {
							t.Fatal("original/JCS parsing is not deterministic")
						}
						if tc.name == "allow" && after.canonical != strings.TrimSpace(grantArtifact(t, bundle.name, ".jcs.json")) {
							t.Fatalf("JCS lost content: %s", after.canonical)
						}
					}
				})
			}
			proposalSchema, err := compileAuthoritySchema(proposalArtifact(t, bundle.name, ".schema.json"))
			if err != nil {
				t.Fatal(err)
			}
			proposalPolicy, err := compileAuthorityCEL(proposalArtifact(t, bundle.name, ".cel"))
			if err != nil {
				t.Fatal(err)
			}
			p := authorityModel{identity: authorityIdentity{bundle.name + "-proposal", authorityBundleDigest{byte(i + 21)}}, schema: proposalSchema, decision: proposalPolicy}
			// Construct counterpart envelopes without dropping or re-encoding entry bytes.
			for _, tc := range bundle.contrasts {
				t.Run(tc.name, func(t *testing.T) {
					entry := original
					if tc.from != "" {
						if strings.Count(entry, tc.from) != 1 {
							t.Fatalf("contrast replacement must match once: %q", tc.from)
						}
						entry = strings.Replace(entry, tc.from, tc.to, 1)
					}
					envelope := `{"proposal":` + entry + bundle.proposalTail + `}`
					for _, check := range []struct {
						model authorityModel
						input string
						allow bool
					}{{p, envelope, tc.proposal}, {m, entry, tc.recorded}} {
						allow, output, err := check.model.evaluate(context.Background(), check.model.identity, authorityDecide, check.input)
						if err != nil || allow != check.allow || output != (authorityJSON{}) {
							t.Fatalf("lifecycle check: allow=%v output=%+v error=%v", allow, output, err)
						}
					}
					if schema.Validate(envelope) == nil || proposalSchema.Validate(entry) == nil {
						t.Fatal("proposal envelope and standalone entry conflated")
					}
				})
			}
		})
	}
	for i, m := range models {
		for j, original := range originals {
			allow, output, err := m.evaluate(context.Background(), m.identity, authorityDecide, original)
			if allow != (i == j) || (err != nil) != (i != j) || output != (authorityJSON{}) {
				t.Fatalf("schema independence %d/%d: %v %+v %v", i, j, allow, output, err)
			}
		}
	}
}
