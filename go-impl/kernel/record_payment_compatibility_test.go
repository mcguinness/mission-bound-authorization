package kernel

import (
	"strings"
	"testing"
)

func TestPaymentFullRecordCompatibility(t *testing.T) {
	const schema = "input schema"
	const deny = "artifact denied"
	target := consistentRecord(t).Intent.TargetResources[0]
	base := `{"type":"mission_resource_access","resource":"` + target + `","actions":["payments:invoice.read"]`
	binding := string(encodeIntent(t, exampleBinding()))
	var manyBindings []string
	for i := range 40 {
		b := exampleBinding()
		b.ToolID += strings.Repeat("x", i)
		manyBindings = append(manyBindings, string(encodeIntent(t, b)))
	}
	checkRoles := func(name, entry, grantWant, proposalWant string) {
		fixture := func(t *testing.T, grant, proposal string) []byte {
			data := rawRecordFixture(t, grant, proposal)
			if name == "opaque_numbers" && !strings.Contains(string(data), `"unused":[1e-1,1e300,1e-300,9223372036854775809]`) {
				t.Fatal("fixture lost original numeric tokens")
			}
			return data
		}
		t.Run(name+"/authority_set[0]", func(t *testing.T) { checkPaymentRecord(t, fixture(t, entry, ""), "authority_set[0]", grantWant) })
		t.Run(name+"/proposed_authority[0]", func(t *testing.T) {
			checkPaymentRecord(t, fixture(t, base+`}`, entry), "proposed_authority[0]", proposalWant)
		})
	}
	for _, tc := range []struct{ name, members, grant, proposal string }{
		{"plain", ``, "", ""},
		{"zero", `,"constraints":{"max_amount":{"amount":"0","currency":"ZZZ"}}`, "", ""},
		{"spelling", `,"constraints":{"max_amount":{"amount":"0001.2300","currency":"USD"}}`, "", ""},
		{"large_decimal", `,"constraints":{"max_amount":{"amount":"999999999999999999999999999999.123456789012345678","currency":"USD"}}`, "", ""},
		{"nan", `,"constraints":{"max_amount":{"amount":"NaN","currency":"USD"}}`, deny, ""},
		{"currency", `,"constraints":{"max_amount":{"amount":"1","currency":"usd"}}`, deny, ""},
		{"exponent", `,"constraints":{"max_amount":{"amount":"1e3","currency":"USD"}}`, deny, ""},
		{"newline", `,"constraints":{"max_amount":{"amount":"1\n","currency":"USD"}}`, deny, ""},
		{"precision", `,"constraints":{"max_amount":{"amount":"1.1234567890123456789","currency":"USD"}}`, deny, ""},
		{"numeric_amount", `,"constraints":{"max_amount":{"amount":1,"currency":"USD"}}`, schema, schema},
		{"vendors", `,"constraints":{"vendors":["zeta"," Acme ","zeta","供应商"]}`, "", ""},
		{"vendors_empty", `,"constraints":{"vendors":[]}`, schema, ""},
		{"vendor_empty_name", `,"constraints":{"vendors":[""]}`, schema, ""},
		{"vendors_null", `,"constraints":{"vendors":null}`, schema, schema},
		{"approval_false", `,"constraints":{"requires_action_approval":false}`, "", ""},
		{"approval_true", `,"constraints":{"requires_action_approval":true}`, "", ""},
		{"approval_invalid", `,"constraints":{"requires_action_approval":"yes"}`, schema, schema},
		{"terminal", `,"constraints":{"terminal_when":[{"event_type":"paid"}]}`, "", ""},
		{"terminal_empty", `,"constraints":{"terminal_when":[]}`, schema, schema},
		{"terminal_duplicate", `,"constraints":{"terminal_when":[{"event_type":"paid"},{"event_type":"paid"}]}`, schema, ""},
		{"selector_empty", `,"constraints":{"terminal_when":[{"event_type":"paid","discharge_policy":""}]}`, deny, ""},
		{"delegation_zero", `,"delegation":{"max_depth":0}`, "", ""},
		{"delegation_negative", `,"delegation":{"max_depth":-1}`, schema, schema},
		{"delegation_fraction", `,"delegation":{"max_depth":0.5}`, schema, schema},
		{"child_depth_zero", `,"delegation":{"max_depth":1,"children":{"max_child_depth":0}}`, "", schema},
		{"child_depth_one", `,"delegation":{"max_depth":1,"children":{"max_child_depth":1}}`, "", ""},
		{"child_depth_negative", `,"delegation":{"max_depth":1,"children":{"max_child_depth":-1}}`, schema, schema},
		{"child_count_fraction", `,"delegation":{"max_depth":1,"children":{"max_children":0.5}}`, schema, schema},
		{"child_policy_empty", `,"delegation":{"max_depth":1,"children":{"child_creation_policy":""}}`, schema, ""},
		{"binding", `,"capability_sources":[` + binding + `]`, "", ""},
		{"bindings_empty", `,"capability_sources":[]`, "", ""},
		{"binding_bad_digest", `,"capability_sources":[` + strings.Replace(binding, exampleBinding().SourceDigest, "sha-256:bad", 1) + `]`, deny, ""},
		{"binding_outside", `,"capability_sources":[` + strings.Replace(binding, "payments:invoice.read", "ungranted", 1) + `]`, deny, ""},
		{"binding_duplicate", `,"capability_sources":[` + binding + `,` + binding + `]`, deny, ""},
		{"selector_valid", `,"constraints":{"terminal_when":[{"event_type":"","discharge_policy":"A_z:0.-"}]}`, "", ""},
		{"selector_invalid", `,"constraints":{"terminal_when":[{"event_type":"","discharge_policy":"A_z:0.!"}]}`, deny, ""},
		{"terminal_distinct", `,"constraints":{"terminal_when":[{"event_type":"paid"},{"event_type":"paid","discharge_policy":"p"}]}`, "", ""},
		{"terminal_reordered_duplicate", `,"constraints":{"terminal_when":[{"event_type":"paid","discharge_policy":"p"},{"discharge_policy":"p","event_type":"paid"}]}`, schema, ""},
		{"recorded_controls", `,"delegation":{"max_depth":1,"allowed_delegates":[{}, {"sub":"","sub_profile":"staff","extra":0.1}],"extra":null,"children":{"max_children":0,"max_child_depth":1,"allowed_child_actors":[{}],"child_creation_policy":"p","extra":1e300}}`, schema, ""},
		{"named_matchers", `,"delegation":{"max_depth":1,"allowed_delegates":[{"sub":"alice"},{"sub_profile":"staff"}],"children":{"allowed_child_actors":[{"sub":"alice","sub_profile":"staff"}]}}`, "", ""},
		{"empty_matcher", `,"delegation":{"max_depth":1,"allowed_delegates":[{}]}`, schema, ""},
		{"empty_named_selector", `,"delegation":{"max_depth":1,"children":{"allowed_child_actors":[{"sub":"alice","sub_profile":""}]}}`, schema, ""},
		{"extra_matcher_field", `,"delegation":{"max_depth":1,"allowed_delegates":[{"sub":"alice","extra":true}]}`, schema, ""},
		{"extra_child_field", `,"delegation":{"max_depth":1,"children":{"extra":true}}`, schema, ""},
		{"extra_delegation_field", `,"delegation":{"max_depth":1,"extra":true}`, schema, ""},
		{"matcher_null", `,"delegation":{"max_depth":1,"allowed_delegates":[{"sub":null}]}`, schema, schema},
		{"child_matcher_type", `,"delegation":{"max_depth":1,"children":{"allowed_child_actors":[{"sub_profile":3}]}}`, schema, schema},
		{"depth_missing", `,"delegation":{}`, schema, schema},
		{"child_count_negative", `,"delegation":{"max_depth":1,"children":{"max_children":-1}}`, schema, schema},
		{"binding_pad_bits", `,"capability_sources":[` + strings.Replace(binding, exampleBinding().SourceDigest, "sha-256:"+strings.Repeat("A", 42)+"B", 1) + `]`, deny, ""},
		{"binding_last_valid", `,"capability_sources":[` + strings.Replace(binding, exampleBinding().SourceDigest, "sha-256:"+strings.Repeat("_", 42)+"8", 1) + `]`, "", ""},
		{"binding_catalog", `,"capability_sources":[` + strings.TrimSuffix(binding, "}") + `,"catalog_digest":"` + exampleBinding().SourceDigest + `"}]`, "", ""},
		{"binding_catalog_bad", `,"capability_sources":[` + strings.TrimSuffix(binding, "}") + `,"catalog_digest":"sha-256:bad"}]`, deny, ""},
		{"binding_missing", `,"capability_sources":[` + strings.Replace(binding, `,"operation_ref":"read_invoice"`, ``, 1) + `]`, schema, ""},
		{"binding_empty_member", `,"capability_sources":[` + strings.Replace(binding, `"read_invoice"`, `""`, 1) + `]`, schema, ""},
		{"binding_pair_conflict", `,"capability_sources":[` + binding + `,` + strings.Replace(binding, "read_invoice", "other", 1) + `]`, deny, ""},
		{"binding_distinct_tool", `,"capability_sources":[` + binding + `,` + strings.Replace(binding, "invoice-reader", "other", 1) + `]`, "", ""},
		{"selector_64", `,"constraints":{"terminal_when":[{"event_type":"paid","discharge_policy":"` + strings.Repeat("a", 64) + `"}]}`, "", ""},
		{"selector_65", `,"constraints":{"terminal_when":[{"event_type":"paid","discharge_policy":"` + strings.Repeat("a", 65) + `"}]}`, deny, ""},
		{"binding_padded", `,"capability_sources":[` + strings.Replace(binding, exampleBinding().SourceDigest, exampleBinding().SourceDigest+"=", 1) + `]`, deny, ""},
		{"binding_extra", `,"capability_sources":[` + strings.TrimSuffix(binding, "}") + `,"extra":true}]`, schema, ""},
		{"binding_cost", `,"capability_sources":[` + strings.Join(manyBindings, ",") + `]`, "", ""},
		{"opaque_numbers", `,"unused":[1e-1,1e300,1e-300,9223372036854775809]`, "", ""},
		{"opaque_depth", `,"unused":` + strings.Repeat("[", 70) + "0" + strings.Repeat("]", 70), "input conversion", "input conversion"},
		{"opaque_size", `,"unused":"` + strings.Repeat("x", authorityCELInputLimit) + `"`, "configured limit", "configured limit"},
	} {
		checkRoles(tc.name, base+tc.members+`}`, tc.grant, tc.proposal)
	}
	t.Run("binding_pair_boundary/authority_set[0]", func(t *testing.T) {
		first, second := exampleBinding(), exampleBinding()
		first.Action, first.ToolID = "a", ":b"
		second.Action, second.ToolID = "a:", "b"
		entry := strings.Replace(base, `"payments:invoice.read"`, `"a","a:"`, 1) + `,"capability_sources":[` + string(encodeIntent(t, first)) + `,` + string(encodeIntent(t, second)) + `]}`
		checkPaymentRecord(t, rawRecordFixture(t, entry, ""), "authority_set[0]", "")
	})
	for _, tc := range []struct{ name, from, to, grant, proposal string }{
		{"outside", target, "https://other.example.com", deny, deny},
		{"empty_actions", `["payments:invoice.read"]`, `[]`, schema, schema},
		{"empty_action", `payments:invoice.read`, ``, schema, ""},
		{"catalog_invoice", `payments:invoice.read`, `payments:invoice.list`, "", ""},
		{"catalog_vendor", `payments:invoice.read`, `payments:vendor.read`, "", ""},
		{"undeclared", `payments:invoice.read`, `payments:vendor.delete`, "", ""},
	} {
		checkRoles(tc.name, strings.Replace(base, tc.from, tc.to, 1)+`,"constraints":{"max_amount":{"amount":"1","currency":"USD"}}}`, tc.grant, tc.proposal)
	}
	for _, role := range []string{"authority_set", "proposed_authority"} {
		t.Run("tampered/"+role, func(t *testing.T) {
			grant, proposal := base+`,"unused":1e-1}`, ""
			anchor := "mission-authority-set"
			if role == "proposed_authority" {
				grant, proposal = base+`}`, grant
				anchor = "mission-proposed-authority"
			}
			data := rawRecordFixture(t, grant, proposal)
			checkPaymentRecord(t, []byte(strings.Replace(string(data), "1e-1", "2e-1", 1)), "", anchor+" commitment mismatch")
		})
	}
}

func checkPaymentRecord(t *testing.T, data []byte, role, want string) error {
	t.Helper()
	before := string(data)
	err := validateRecordJSON(data)
	if (err == nil) != (want == "") || err != nil && (!strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), role)) {
		t.Fatalf("%s: got %v; want %q", role, err, want)
	}
	if string(data) != before {
		t.Fatal("admission mutated committed input")
	}
	return err
}
