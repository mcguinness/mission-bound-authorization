package kernel

import (
	"context"
	"strings"
	"testing"
)

// Compare the actual host candidate, independently of legacy and intake rules.

func TestPaymentFullRecordCompatibility(t *testing.T) {
	legacy, err := newRecordAdmission([]recordModelConfig{{Type: MissionResourceAccess, LegacyPayment: true}})
	if err != nil {
		t.Fatal("legacy construction:", err)
	}
	artifact, err := newRecordAdmission([]recordModelConfig{paymentStoredCandidateConfig()})
	if err != nil {
		t.Fatal("artifact construction, not a compatibility result:", err)
	}
	// Empty expectation means allow. Nonempty expectations identify the refusal
	// stage/reason separately for each validator, not merely two non-nil errors.
	const schema = "input schema"
	const deny = "artifact denied"
	const shape = "shape"
	target := consistentRecord(t).Intent.TargetResources[0]
	base := `{"type":"mission_resource_access","resource":"` + target + `","actions":["payments:invoice.read"]`
	binding := string(encodeIntent(t, exampleBinding()))
	var manyBindings []string
	for i := range 40 {
		b := exampleBinding()
		b.ToolID += strings.Repeat("x", i)
		manyBindings = append(manyBindings, string(encodeIntent(t, b)))
	}
	// Cases reuse authority_validation_test.go, capability_binding_test.go,
	// record_payment_test.go and the proposal artifact regressions. Bindings are
	// opaque client assertions in proposals, not verified recorded bindings.
	for _, tc := range []struct {
		name, members                    string
		grantLegacy, grantArtifact       string
		proposalLegacy, proposalArtifact string
	}{
		{"plain", ``, "", "", "", ""},
		{"zero", `,"constraints":{"max_amount":{"amount":"0","currency":"ZZZ"}}`, "", "", "", ""},
		{"spelling", `,"constraints":{"max_amount":{"amount":"0001.2300","currency":"USD"}}`, "", "", "", ""},
		{"large_decimal", `,"constraints":{"max_amount":{"amount":"999999999999999999999999999999.123456789012345678","currency":"USD"}}`, "", "", "", ""},
		{"nan", `,"constraints":{"max_amount":{"amount":"NaN","currency":"USD"}}`, "max_amount", deny, "", ""},
		{"currency", `,"constraints":{"max_amount":{"amount":"1","currency":"usd"}}`, "max_amount", deny, "", ""},
		{"exponent", `,"constraints":{"max_amount":{"amount":"1e3","currency":"USD"}}`, "max_amount", deny, "", ""},
		{"newline", `,"constraints":{"max_amount":{"amount":"1\n","currency":"USD"}}`, "max_amount", deny, "", ""},
		{"precision", `,"constraints":{"max_amount":{"amount":"1.1234567890123456789","currency":"USD"}}`, "max_amount", deny, "", ""},
		{"numeric_amount", `,"constraints":{"max_amount":{"amount":1,"currency":"USD"}}`, "unmarshal JSON number into Go string", schema, "unmarshal JSON number into Go string", schema},
		{"vendors", `,"constraints":{"vendors":["zeta"," Acme ","zeta","供应商"]}`, "", "", "", ""},
		{"vendors_empty", `,"constraints":{"vendors":[]}`, "vendors", schema, "", ""},
		{"vendor_empty_name", `,"constraints":{"vendors":[""]}`, "vendors", schema, "", ""},
		{"vendors_null", `,"constraints":{"vendors":null}`, shape, schema, shape, schema},
		{"approval_false", `,"constraints":{"requires_action_approval":false}`, "", "", "", ""},
		{"approval_true", `,"constraints":{"requires_action_approval":true}`, "", "", "", ""},
		{"approval_invalid", `,"constraints":{"requires_action_approval":"yes"}`, "unmarshal JSON string into Go bool", schema, "unmarshal JSON string into Go bool", schema},
		{"terminal", `,"constraints":{"terminal_when":[{"event_type":"paid"}]}`, "", "", "", ""},
		{"terminal_empty", `,"constraints":{"terminal_when":[]}`, "terminal_when", schema, "terminal_when", schema},
		{"terminal_duplicate", `,"constraints":{"terminal_when":[{"event_type":"paid"},{"event_type":"paid"}]}`, "duplicate terminal_when", schema, "", ""},
		{"selector_empty", `,"constraints":{"terminal_when":[{"event_type":"paid","discharge_policy":""}]}`, "discharge_policy", deny, "", ""},
		{"delegation_zero", `,"delegation":{"max_depth":0}`, "", "", "", ""},
		{"delegation_negative", `,"delegation":{"max_depth":-1}`, "max_depth", schema, "max_depth", schema},
		{"delegation_fraction", `,"delegation":{"max_depth":0.5}`, "max_depth", schema, "max_depth", schema},
		{"child_depth_zero", `,"delegation":{"max_depth":1,"children":{"max_child_depth":0}}`, "", "", "proposed max_child_depth", schema},
		{"child_depth_one", `,"delegation":{"max_depth":1,"children":{"max_child_depth":1}}`, "", "", "", ""},
		{"child_depth_negative", `,"delegation":{"max_depth":1,"children":{"max_child_depth":-1}}`, "max_child_depth", schema, "max_child_depth", schema},
		{"child_count_fraction", `,"delegation":{"max_depth":1,"children":{"max_children":0.5}}`, "max_children", schema, "max_children", schema},
		{"child_policy_empty", `,"delegation":{"max_depth":1,"children":{"child_creation_policy":""}}`, "child_creation_policy", schema, "", ""},
		{"binding", `,"capability_sources":[` + binding + `]`, "", "", "", ""},
		{"bindings_empty", `,"capability_sources":[]`, "", "", "", ""},
		{"binding_bad_digest", `,"capability_sources":[` + strings.Replace(binding, exampleBinding().SourceDigest, "sha-256:bad", 1) + `]`, "source_digest", deny, "", ""},
		{"binding_outside", `,"capability_sources":[` + strings.Replace(binding, "payments:invoice.read", "ungranted", 1) + `]`, "outside its entry", deny, "", ""},
		{"binding_duplicate", `,"capability_sources":[` + binding + `,` + binding + `]`, "duplicate capability", deny, "", ""},
		{"selector_valid", `,"constraints":{"terminal_when":[{"event_type":"","discharge_policy":"A_z:0.-"}]}`, "", "", "", ""},
		{"selector_invalid", `,"constraints":{"terminal_when":[{"event_type":"","discharge_policy":"A_z:0.!"}]}`, "discharge_policy", deny, "", ""},
		{"terminal_distinct", `,"constraints":{"terminal_when":[{"event_type":"paid"},{"event_type":"paid","discharge_policy":"p"}]}`, "", "", "", ""},
		{"terminal_reordered_duplicate", `,"constraints":{"terminal_when":[{"event_type":"paid","discharge_policy":"p"},{"discharge_policy":"p","event_type":"paid"}]}`, "duplicate terminal_when", schema, "", ""},
		{"recorded_controls", `,"delegation":{"max_depth":1,"allowed_delegates":[{}, {"sub":"","sub_profile":"staff","extra":0.1}],"extra":null,"children":{"max_children":0,"max_child_depth":1,"allowed_child_actors":[{}],"child_creation_policy":"p","extra":1e300}}`, "", schema, "", ""},
		{"named_matchers", `,"delegation":{"max_depth":1,"allowed_delegates":[{"sub":"alice"},{"sub_profile":"staff"}],"children":{"allowed_child_actors":[{"sub":"alice","sub_profile":"staff"}]}}`, "", "", "", ""},
		{"empty_matcher", `,"delegation":{"max_depth":1,"allowed_delegates":[{}]}`, "", schema, "", ""},
		{"empty_named_selector", `,"delegation":{"max_depth":1,"children":{"allowed_child_actors":[{"sub":"alice","sub_profile":""}]}}`, "", schema, "", ""},
		{"extra_matcher_field", `,"delegation":{"max_depth":1,"allowed_delegates":[{"sub":"alice","extra":true}]}`, "", schema, "", ""},
		{"extra_child_field", `,"delegation":{"max_depth":1,"children":{"extra":true}}`, "", schema, "", ""},
		{"extra_delegation_field", `,"delegation":{"max_depth":1,"extra":true}`, "", schema, "", ""},
		{"matcher_null", `,"delegation":{"max_depth":1,"allowed_delegates":[{"sub":null}]}`, shape, schema, shape, schema},
		{"child_matcher_type", `,"delegation":{"max_depth":1,"children":{"allowed_child_actors":[{"sub_profile":3}]}}`, "unmarshal JSON number into Go string", schema, "unmarshal JSON number into Go string", schema},
		{"depth_missing", `,"delegation":{}`, shape, schema, shape, schema},
		{"child_count_negative", `,"delegation":{"max_depth":1,"children":{"max_children":-1}}`, "max_children", schema, "max_children", schema},
		{"binding_pad_bits", `,"capability_sources":[` + strings.Replace(binding, exampleBinding().SourceDigest, "sha-256:"+strings.Repeat("A", 42)+"B", 1) + `]`, "source_digest", deny, "", ""},
		{"binding_last_valid", `,"capability_sources":[` + strings.Replace(binding, exampleBinding().SourceDigest, "sha-256:"+strings.Repeat("_", 42)+"8", 1) + `]`, "", "", "", ""},
		{"binding_catalog", `,"capability_sources":[` + strings.TrimSuffix(binding, "}") + `,"catalog_digest":"` + exampleBinding().SourceDigest + `"}]`, "", "", "", ""},
		{"binding_catalog_bad", `,"capability_sources":[` + strings.TrimSuffix(binding, "}") + `,"catalog_digest":"sha-256:bad"}]`, "catalog_digest", deny, "", ""},
		{"binding_missing", `,"capability_sources":[` + strings.Replace(binding, `,"operation_ref":"read_invoice"`, ``, 1) + `]`, shape, schema, "", ""},
		{"binding_empty_member", `,"capability_sources":[` + strings.Replace(binding, `"read_invoice"`, `""`, 1) + `]`, "members", schema, "", ""},
		{"binding_pair_conflict", `,"capability_sources":[` + binding + `,` + strings.Replace(binding, "read_invoice", "other", 1) + `]`, "duplicate capability", deny, "", ""},
		{"binding_distinct_tool", `,"capability_sources":[` + binding + `,` + strings.Replace(binding, "invoice-reader", "other", 1) + `]`, "", "", "", ""},
		{"selector_64", `,"constraints":{"terminal_when":[{"event_type":"paid","discharge_policy":"` + strings.Repeat("a", 64) + `"}]}`, "", "", "", ""},
		{"selector_65", `,"constraints":{"terminal_when":[{"event_type":"paid","discharge_policy":"` + strings.Repeat("a", 65) + `"}]}`, "discharge_policy", deny, "", ""},
		{"binding_padded", `,"capability_sources":[` + strings.Replace(binding, exampleBinding().SourceDigest, exampleBinding().SourceDigest+"=", 1) + `]`, "source_digest", deny, "", ""},
		{"binding_extra", `,"capability_sources":[` + strings.TrimSuffix(binding, "}") + `,"extra":true}]`, shape, schema, "", ""},
		{"binding_cost", `,"capability_sources":[` + strings.Join(manyBindings, ",") + `]`, "", "", "", ""},
		{"opaque_numbers", `,"unused":[1e-1,1e300,1e-300,9223372036854775809]`, "", "", "", ""},
		{"opaque_depth", `,"unused":` + strings.Repeat("[", 70) + "0" + strings.Repeat("]", 70), "", "input conversion", "", "input conversion"},
		{"opaque_size", `,"unused":"` + strings.Repeat("x", authorityCELInputLimit) + `"`, "", "configured limit", "", "configured limit"},
	} {
		for role, wants := range [][2]string{{tc.grantLegacy, tc.grantArtifact}, {tc.proposalLegacy, tc.proposalArtifact}} {
			label := [2]string{"authority_set[0]", "proposed_authority[0]"}[role]
			t.Run(tc.name+"/"+label, func(t *testing.T) {
				entry := base + tc.members + `}`
				grant, proposal := entry, ""
				if role == 1 {
					grant, proposal = base+`}`, entry
				}
				data := rawRecordFixture(t, grant, proposal) // Both commitments recomputed.
				if tc.name == "opaque_numbers" && !strings.Contains(string(data), tc.members[1:]) {
					t.Fatal("fixture lost original numeric tokens")
				}
				checkPaymentCompatibility(t, legacy, artifact, data, label, wants)
			})
		}
	}
	// A colon join ("a::b") cannot distinguish these component boundaries.
	t.Run("binding_pair_boundary/authority_set[0]", func(t *testing.T) {
		first, second := exampleBinding(), exampleBinding()
		first.Action, first.ToolID = "a", ":b"
		second.Action, second.ToolID = "a:", "b"
		entry := strings.Replace(base, `"payments:invoice.read"`, `"a","a:"`, 1) +
			`,"capability_sources":[` + string(encodeIntent(t, first)) + `,` + string(encodeIntent(t, second)) + `]}`
		checkPaymentCompatibility(t, legacy, artifact, rawRecordFixture(t, entry, ""), "authority_set[0]", [2]string{})
	})
	// Action/target regressions need replacements, not duplicate JSON members.
	for _, tc := range []struct {
		name, from, to  string
		grant, proposal [2]string
	}{
		{"outside", target, "https://other.example.com", [2]string{"outside Intent", deny}, [2]string{"outside Intent", deny}},
		{"empty_actions", `["payments:invoice.read"]`, `[]`, [2]string{"empty resource/action", schema}, [2]string{"empty resource/action", schema}},
		{"empty_action", `payments:invoice.read`, ``, [2]string{"nonempty names", schema}, [2]string{"", ""}},
		{"catalog_invoice", `payments:invoice.read`, `payments:invoice.list`, [2]string{"", ""}, [2]string{"", ""}},
		{"catalog_vendor", `payments:invoice.read`, `payments:vendor.read`, [2]string{"", ""}, [2]string{"", ""}},
		{"undeclared", `payments:invoice.read`, `payments:vendor.delete`, [2]string{"", ""}, [2]string{"", ""}},
	} {
		for role, wants := range [][2]string{tc.grant, tc.proposal} {
			label := [2]string{"authority_set[0]", "proposed_authority[0]"}[role]
			t.Run(tc.name+"/"+label, func(t *testing.T) {
				entry := strings.Replace(base, tc.from, tc.to, 1) + `,"constraints":{"max_amount":{"amount":"1","currency":"USD"}}}`
				grant, proposal := entry, ""
				if role == 1 {
					grant, proposal = base+`}`, entry
				}
				checkPaymentCompatibility(t, legacy, artifact, rawRecordFixture(t, grant, proposal), label, wants)
			})
		}
	}
	for _, role := range []string{"authority_set", "proposed_authority"} {
		t.Run("tampered/"+role, func(t *testing.T) {
			grant, proposal := base+`,"unused":1e-1}`, ""
			if role == "proposed_authority" {
				grant, proposal = base+`}`, grant
			}
			data := rawRecordFixture(t, grant, proposal)
			data = []byte(strings.Replace(string(data), "1e-1", "2e-1", 1))
			anchor := "mission-authority-set"
			if role == "proposed_authority" {
				anchor = "mission-proposed-authority"
			}
			checkPaymentCompatibility(t, legacy, artifact, data, "", [2]string{anchor + " commitment mismatch", anchor + " commitment mismatch"})
		})
	}
}

func checkPaymentCompatibility(t *testing.T, legacy, artifact *recordAdmission, data []byte, role string, wants [2]string) {
	t.Helper()
	before := string(data)
	for i, admission := range []*recordAdmission{legacy, artifact} {
		err := admission.validateJSON(context.Background(), data)
		if (err == nil) != (wants[i] == "") || err != nil && (!strings.Contains(err.Error(), wants[i]) || !strings.Contains(err.Error(), role)) {
			t.Fatalf("%s %s: got %v; want %q", [2]string{"legacy", "artifact"}[i], role, err, wants[i])
		}
		if string(data) != before {
			t.Fatal("admission mutated identical committed input")
		}
	}
	finding := "agreement"
	if wants[0] == "" && wants[1] != "" {
		finding = "narrower artifact"
	} else if wants[0] != "" && wants[1] == "" {
		finding = "artifact over-acceptance"
	}
	t.Logf("%s: legacy=%q artifact=%q (empty means allow)", finding, wants[0], wants[1])
}
