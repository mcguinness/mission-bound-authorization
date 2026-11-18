package kernel

import (
	"context"
	"strings"
	"testing"
)

func TestPaymentStoredProposalContract(t *testing.T) {
	legacy, err := newRecordAdmission([]recordModelConfig{{Type: MissionResourceAccess, LegacyPayment: true}})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := newRecordAdmission([]recordModelConfig{paymentStoredCandidateConfig()})
	if err != nil {
		t.Fatal(err)
	}
	intakeSchema, err := compileAuthoritySchema(proposalArtifact(t, "payment", ".schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	intakePolicy, err := compileAuthorityCEL(proposalArtifact(t, "payment", ".cel"))
	if err != nil {
		t.Fatal(err)
	}
	intake := authorityModel{identity: authorityIdentity{"payment-intake", authorityBundleDigest{1}}, schema: intakeSchema, decision: intakePolicy}
	target := consistentRecord(t).Intent.TargetResources[0]
	base := `{"type":"mission_resource_access","resource":"` + target + `","actions":["payments:invoice.read"]`
	for _, action := range []string{"payments:invoice.list", "payments:vendor.read"} {
		t.Run(action, func(t *testing.T) {
			entry := strings.Replace(base, "payments:invoice.read", action, 1) + `,"constraints":{"max_amount":{"amount":"1","currency":"USD"}}}`
			checkPaymentCompatibility(t, legacy, candidate, rawRecordFixture(t, base+`}`, entry), "proposed_authority[0]", [2]string{})
			input := `{"proposal":` + entry + `,"target_resources":["` + target + `"]}`
			allow, _, err := intake.evaluate(context.Background(), intake.identity, authorityDecide, input)
			if err != nil || allow {
				t.Fatalf("intake must deny at policy, not schema: allow=%v err=%v", allow, err)
			}
		})
	}
	for _, tc := range []struct{ name, members, legacy, reason string }{
		{"controls", `,"delegation":{"max_depth":1,"allowed_delegates":[{}, {"sub":"","sub_profile":"staff","extra":0.1}],"extra":null,"children":{"max_children":0,"max_child_depth":1,"allowed_child_actors":[],"child_creation_policy":"","extra":1e300}}`, "", ""},
		{"negative_depth", `,"delegation":{"max_depth":-1}`, "max_depth", "/max_depth"},
		{"valid_depth", `,"delegation":{"max_depth":1}`, "", ""},
		{"missing_depth", `,"delegation":{}`, "shape", "max_depth"},
		{"null_depth", `,"delegation":{"max_depth":null}`, "shape", "/max_depth"},
		{"string_depth", `,"delegation":{"max_depth":"1"}`, "unmarshal JSON string into Go float64", "/max_depth"},
		{"children_null", `,"delegation":{"max_depth":1,"children":null}`, "shape", "/children"},
		{"child_count_negative", `,"delegation":{"max_depth":1,"children":{"max_children":-1}}`, "max_children", "/max_children"},
		{"child_depth_zero", `,"delegation":{"max_depth":1,"children":{"max_child_depth":0}}`, "proposed max_child_depth", "/max_child_depth"},
		{"child_depth_one", `,"delegation":{"max_depth":1,"children":{"max_child_depth":1}}`, "", ""},
		{"matcher_null", `,"delegation":{"max_depth":1,"allowed_delegates":[null]}`, "shape", "/allowed_delegates/0"},
		{"matcher_sub_null", `,"delegation":{"max_depth":1,"allowed_delegates":[{"sub":null}]}`, "shape", "/sub"},
		{"child_matcher_type", `,"delegation":{"max_depth":1,"children":{"allowed_child_actors":[{"sub_profile":3}]}}`, "unmarshal JSON number into Go string", "/sub_profile"},
		{"terminal_empty_event", `,"constraints":{"terminal_when":[{"event_type":"","discharge_policy":"!"}]}`, "", ""},
		{"terminal_missing_event", `,"constraints":{"terminal_when":[{}]}`, "shape", "event_type"},
		{"terminal_extra", `,"constraints":{"terminal_when":[{"event_type":"paid","extra":true}]}`, "shape", "extra"},
		{"constraint_extra", `,"constraints":{"extra":true}`, "shape", "extra"},
		{"amount_extra", `,"constraints":{"max_amount":{"amount":"","currency":"","extra":true}}`, "shape", "extra"},
		{"opaque_binding", `,"capability_sources":{"not":"a binding","number":0.1},"ordinary":null`, "", ""},
		{"large_integer", `,"delegation":{"max_depth":9007199254740993}`, "", ""},
		{"rounded_fraction", `,"delegation":{"max_depth":9007199254740992.5}`, "", "/max_depth"},
		{"rounded_positive", `,"delegation":{"max_depth":1,"children":{"max_child_depth":0.99999999999999999}}`, "", "/max_child_depth"},
		{"underflow_negative", `,"delegation":{"max_depth":-1e-400}`, "", "/max_depth"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := rawRecordFixture(t, base+`}`, base+tc.members+`}`)
			want := ""
			if tc.reason != "" {
				want = "input schema"
			}
			checkPaymentCompatibility(t, legacy, candidate, data, "proposed_authority[0]", [2]string{tc.legacy, want})
			if tc.reason != "" {
				err := candidate.validateJSON(context.Background(), data)
				if err == nil || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("missing specific schema reason %q: %v", tc.reason, err)
				}
			}
		})
	}
}
