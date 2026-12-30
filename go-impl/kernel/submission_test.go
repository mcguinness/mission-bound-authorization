package kernel

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func compileSubmissionTest(t *testing.T, c submissionConfig, budget ...CELCostLimit) *submissionAdmission {
	t.Helper()
	a, err := newSubmissionAdmission([]submissionConfig{c}, budget...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func paymentSubmissionTestConfig(t *testing.T) submissionConfig {
	return submissionConfig{MissionResourceAccess, "resource", proposalArtifact(t, "payment-submission", ".schema.json"), paymentIntakePolicy, authorityCELInputLimit}
}

func checkSubmission(t *testing.T, a *submissionAdmission, raw string, targets []string, want string) {
	t.Helper()
	err := a.validate(t.Context(), []byte(raw), targets)
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Fatalf("submission error = %v, want %q", err, want)
	}
}

func TestSubmissionPayment(t *testing.T) {
	const target = "http://localhost:4403/mcp"
	const acme = `{"type":"mission_resource_access","resource":"` + target + `","actions":["payments:payment.execute"],"constraints":{"max_amount":{"amount":"100.00","currency":"USD"},"vendors":["acme"]}}`
	const read = `{"type":"mission_resource_access","resource":"` + target + `","actions":["payments:invoice.list","payments:vendor.read"]}`
	const valid = `[` + acme + `]`
	targets := []string{"urn:unrelated", target}
	config := paymentSubmissionTestConfig(t)
	a := compileSubmissionTest(t, config)
	badCap := strings.Replace(acme, `"100.00"`, `"-1.000"`, 1)
	outside := strings.Replace(acme, target, target+"/outside", 1)
	for _, tc := range []struct{ name, raw, want string }{
		{"Acme", valid, ""}, {"empty", `[]`, ""}, {"uncapped reads", `[` + read + `]`, ""},
		{"bad cap text", `[` + badCap + `]`, "input schema"},
		{"bad currency text", strings.Replace(valid, `"USD"`, `"usd"`, 1), "input schema"},
		{"outside target", `[` + outside + `]`, "exact Intent target"},
		{"null", `null`, "must be an array"}, {"object", acme, "authorization_details:"},
		{"missing", ``, "authorization_details:"}, {"null entry", `[null]`, "nonempty string type"},
		{"non-string type", strings.Replace(valid, `"mission_resource_access"`, `1`, 1), "nonempty string type"},
		{"unknown type", strings.Replace(valid, `mission_resource_access`, `unknown`, 1), "unsupported submission type"},
		{"duplicate actions", strings.Replace(valid, `["payments:payment.execute"]`, `["payments:payment.execute","payments:payment.execute"]`, 1), "input schema"},
		{"empty vendors", strings.Replace(valid, `["acme"]`, `[]`, 1), "input schema"},
		{"duplicate vendors", strings.Replace(valid, `["acme"]`, `["acme","acme"]`, 1), "input schema"},
		{"empty vendor name", strings.Replace(valid, `["acme"]`, `[""]`, 1), "input schema"},
		{"unsupported action", strings.Replace(valid, `payment.execute`, `vendor.delete`, 1), "input schema"},
		{"duplicate in sibling", `[` + acme + `,` + strings.Replace(acme, `"type":`, `"type":"unknown","type":`, 1) + `]`, "duplicate"},
		{"valid siblings", `[` + acme + `,` + read + `]`, ""},
		{"bad sibling", `[` + acme + `,` + badCap + `]`, "authorization_details[1]: authority model input schema"},
		{"count boundary", `[` + strings.Repeat(acme+`,`, 63) + acme + `]`, ""},
		{"count exceeded", `[` + strings.Repeat(acme+`,`, 64) + acme + `]`, "at most 64"},
		{"wire size boundary", valid + strings.Repeat(" ", maxIntentBytes-len(valid)), ""},
		{"wire size before decode", strings.Repeat("x", maxIntentBytes+1), "exceeds 65536 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) { checkSubmission(t, a, tc.raw, targets, tc.want) })
	}
	for _, action := range []string{"payments:invoice.list", "payments:vendor.read"} {
		for _, actions := range []string{`"` + action + `"`, `"payments:payment.execute","` + action + `"`} {
			raw := strings.Replace(valid, `"payments:payment.execute"`, actions, 1)
			if err := a.validate(t.Context(), []byte(raw), targets); !errors.Is(err, errSubmissionDenied) {
				t.Errorf("capped %s: got %v, want policy denial", actions, err)
			}
		}
	}

	t.Run("native veto with always allow", func(t *testing.T) {
		// Even a schema and policy that ignore resource and accept repo cannot redirect the check.
		config := config
		config.Schema, config.Policy = `{}`, `true`
		allow := compileSubmissionTest(t, config)
		checkSubmission(t, allow, valid, targets, "")
		for _, resource := range []string{target + "/child", "HTTP://localhost:4403/mcp", "http://localhost:4403/%6dcp"} {
			raw := strings.Replace(valid, `"resource":"`+target+`"`, `"resource":"`+resource+`","repo":"`+target+`"`, 1)
			checkSubmission(t, allow, raw, targets, "exact Intent target")
		}
		checkSubmission(t, allow, `[{"type":"mission_resource_access","repo":"`+target+`"}]`, targets, "exact Intent target")
	})
	t.Run("contextual byte bound before schema", func(t *testing.T) {
		config := config
		config.MaxInputBytes = len(`{"proposal":` + acme + `,"target_resources":["` + target + `"]}`)
		checkSubmission(t, compileSubmissionTest(t, config), valid, []string{target}, "")
		config.MaxInputBytes--
		checkSubmission(t, compileSubmissionTest(t, config), `[`+badCap+`]`, []string{target}, "configured limit")
	})
	t.Run("evaluation failure is not denial", func(t *testing.T) {
		tiny := compileSubmissionTest(t, config, 1)
		if err := tiny.validate(t.Context(), []byte(valid), targets); !errors.Is(err, ErrCELBudgetExhausted) || errors.Is(err, errSubmissionDenied) {
			t.Fatalf("budget failure = %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := a.validate(ctx, []byte(valid), targets); !errors.Is(err, context.Canceled) || errors.Is(err, errSubmissionDenied) {
			t.Fatalf("cancellation = %v", err)
		}
	})
}

func TestSubmissionInfrastructure(t *testing.T) {
	config := submissionConfig{MissionResourceAccess, "resource", `{
	  "properties":{"proposal":{"required":["actions"],"properties":{
	    "resource":{"const":"` + pairInfrastructure + `"},
	    "actions":{"type":"array","minItems":1,"items":{"const":"inspect"}}
	  }}}
	}`, `!has(input.proposal.constraints)`, authorityCELInputLimit}
	targets := []string{pairInfrastructure}
	raw := `[` + pairWire(pairInfrastructure, `"inspect"`) + `]`
	checkSubmission(t, compileSubmissionTest(t, paymentSubmissionTestConfig(t)), raw, targets, "input schema")
	a := compileSubmissionTest(t, config)
	checkSubmission(t, a, raw, targets, "")
	checkSubmission(t, a, strings.Replace(raw, "inspect", "delete", 1), targets, "input schema")
	checkSubmission(t, a, raw, []string{pairBilling}, "exact Intent target")
}

func TestSubmissionConfigurationAndPin(t *testing.T) {
	base := paymentSubmissionTestConfig(t)
	for _, tc := range []struct {
		name   string
		edit   func(*submissionConfig)
		budget []CELCostLimit
	}{
		{"empty type", func(c *submissionConfig) { c.Type = " " }, nil},
		{"missing target member", func(c *submissionConfig) { c.TargetMember = "" }, nil},
		{"blank target member", func(c *submissionConfig) { c.TargetMember = " \t" }, nil},
		{"Resource Access target override", func(c *submissionConfig) { c.TargetMember = "repo" }, nil},
		{"missing schema", func(c *submissionConfig) { c.Schema = "" }, nil},
		{"missing decision", func(c *submissionConfig) { c.Policy = "" }, nil},
		{"bad schema", func(c *submissionConfig) { c.Schema = `{"type":3}` }, nil},
		{"bad decision", func(c *submissionConfig) { c.Policy = `42` }, nil},
		{"zero input limit", func(c *submissionConfig) { c.MaxInputBytes = 0 }, nil},
		{"large input limit", func(c *submissionConfig) { c.MaxInputBytes++ }, nil},
		{"zero budget", nil, []CELCostLimit{0}}, {"large budget", nil, []CELCostLimit{maxCELCostLimit + 1}},
		{"multiple budgets", nil, []CELCostLimit{1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			if tc.edit != nil {
				tc.edit(&c)
			}
			if a, err := newSubmissionAdmission([]submissionConfig{c}, tc.budget...); a != nil || err == nil {
				t.Fatalf("invalid selection compiled: %v", err)
			}
		})
	}
	for _, configs := range [][]submissionConfig{nil, {base, base}} {
		if a, err := newSubmissionAdmission(configs); a != nil || err == nil {
			t.Fatalf("empty or duplicate selection compiled: %v", err)
		}
	}
	pin := func(c submissionConfig, budget ...CELCostLimit) authorityBundleDigest {
		return compileSubmissionTest(t, c, budget...).models[c.Type].model.identity.pin
	}
	want := pin(base)
	if want == (authorityBundleDigest{}) || pin(base, defaultCELCostLimit) != want || pin(base, 1) == want {
		t.Fatal("pin must be stable and bind the budget")
	}
	for _, edit := range []func(*submissionConfig){
		func(c *submissionConfig) { c.Schema += "\n" }, func(c *submissionConfig) { c.Policy += "\n" },
		func(c *submissionConfig) { c.MaxInputBytes-- }, func(c *submissionConfig) { c.Type += "-other" },
	} {
		c := base
		edit(&c)
		if pin(c) == want {
			t.Fatalf("pin did not bind changed source or selection")
		}
	}
	alternate := submissionConfig{"alternate", "repo", `{}`, `true`, authorityCELInputLimit}
	const raw = `[{"type":"alternate","resource":"urn:resource","repo":"urn:repo"}]`
	byRepo := compileSubmissionTest(t, alternate)
	checkSubmission(t, byRepo, raw, []string{"urn:repo"}, "")
	checkSubmission(t, byRepo, raw, []string{"urn:resource"}, "exact Intent target")
	checkSubmission(t, byRepo, `[{"type":"alternate","resource":"urn:resource"}]`, []string{"urn:resource"}, "exact Intent target")
	repoPin := pin(alternate)
	alternate.TargetMember = "resource"
	checkSubmission(t, compileSubmissionTest(t, alternate), raw, []string{"urn:resource"}, "")
	if pin(alternate) == repoPin {
		t.Fatal("pin did not bind target member")
	}
	role := recordRoleConfig{base.Schema, base.Policy}
	record, err := newRecordAdmission([]recordModelConfig{{base.Type, role, role, base.MaxInputBytes}})
	if err != nil || record.models[base.Type].roles[1].identity.pin == want {
		t.Fatalf("submission pin must differ from the stored proposal role: %v", err)
	}
}
