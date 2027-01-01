package kernel

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func compileSubmissionTest(t *testing.T, c submissionConfig, budget ...CELCostLimit) *submissionAdmission {
	t.Helper()
	resource := c
	var additional []submissionConfig
	if c.Type != MissionResourceAccess {
		resource = paymentSubmissionTestConfig(t)
		additional = []submissionConfig{c}
	}
	a, err := newSubmissionAdmission(resource, additional, budget...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func paymentSubmissionTestConfig(t *testing.T) submissionConfig {
	// Native membership follows the definition. The legacy payment helper
	// keeps its own combined predicate.
	const policy = `!has(input.proposal.constraints) || !has(input.proposal.constraints.max_amount) ||
		input.proposal.actions.all(a, !(a in ["payments:invoice.list", "payments:vendor.read"]))`
	return submissionConfig{Type: MissionResourceAccess, targetMember: "resource", Schema: proposalArtifact(t, "payment-submission", ".schema.json"), Policy: policy, MaxInputBytes: authorityCELInputLimit}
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
		{"missing", ``, "authorization_details:"}, {"null entry", `[null]`, "must be an object"},
		{"non-string type", strings.Replace(valid, `"mission_resource_access"`, `1`, 1), "nonempty string type"},
		{"unknown type", strings.Replace(valid, `mission_resource_access`, `unknown`, 1), "unsupported submission type"},
		{"duplicate actions", strings.Replace(valid, `["payments:payment.execute"]`, `["payments:payment.execute","payments:payment.execute"]`, 1), "input schema"},
		{"empty vendors", strings.Replace(valid, `["acme"]`, `[]`, 1), "input schema"},
		{"duplicate vendors", strings.Replace(valid, `["acme"]`, `["acme","acme"]`, 1), "input schema"},
		{"empty vendor name", strings.Replace(valid, `["acme"]`, `[""]`, 1), "input schema"},
		{"unsupported action", strings.Replace(valid, `payment.execute`, `vendor.delete`, 1), "input schema"},
		{"duplicate in sibling", `[` + acme + `,` + strings.Replace(acme, `"type":`, `"type":"unknown","type":`, 1) + `]`, "duplicate"},
		{"valid siblings", `[` + acme + `,` + read + `]`, ""},
		{"bad sibling", `[` + acme + `,` + badCap + `]`, "authorization_details[1]: Resource Access input schema"},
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
		// Foreign resources fail membership. Spoof fields fail the built-in schema first.
		config := config
		config.Schema, config.Policy = `{}`, `true`
		allow := compileSubmissionTest(t, config)
		checkSubmission(t, allow, valid, targets, "")
		for _, resource := range []string{target + "/child", "HTTP://localhost:4403/mcp", "http://localhost:4403/%6dcp"} {
			checkSubmission(t, allow, strings.Replace(valid, target, resource, 1), targets, "exact Intent target")
			raw := strings.Replace(valid, `"resource":"`+target+`"`, `"resource":"`+resource+`","repo":"`+target+`"`, 1)
			checkSubmission(t, allow, raw, targets, "Resource Access input schema")
			spoof := strings.Replace(raw, `"repo":`, `"target_resources":["`+resource+`"],"repo":`, 1)
			checkSubmission(t, allow, spoof, targets, "Resource Access input schema")
		}
		checkSubmission(t, allow, `[{"type":"mission_resource_access","repo":"`+target+`"}]`, targets, "Resource Access input schema")
	})
	t.Run("contextual byte bound before schema", func(t *testing.T) {
		config := config
		config.MaxInputBytes = len(`{"proposal":` + acme + `,"target_resources":["` + target + `"]}`)
		checkSubmission(t, compileSubmissionTest(t, config), valid, []string{target}, "")
		padded := strings.Replace(valid, "{", "{"+strings.Repeat(" ", config.MaxInputBytes), 1)
		checkSubmission(t, compileSubmissionTest(t, config), padded, []string{target}, "")
		config.MaxInputBytes--
		checkSubmission(t, compileSubmissionTest(t, config), `[`+badCap+`]`, []string{target}, "configured limit")
	})
	t.Run("evaluation failure is not denial", func(t *testing.T) {
		tiny := compileSubmissionTest(t, config, 1)
		if err := tiny.validate(t.Context(), []byte("["+outside+"]"), targets); !errors.Is(err, ErrCELBudgetExhausted) || errors.Is(err, errSubmissionDetails) || errors.Is(err, errSubmissionRequest) {
			t.Fatalf("budget failure = %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := a.validate(ctx, []byte(valid), targets); !errors.Is(err, context.Canceled) || errors.Is(err, errSubmissionDetails) || errors.Is(err, errSubmissionRequest) {
			t.Fatalf("cancellation = %v", err)
		}
	})
}

func TestSubmissionRequestErrors(t *testing.T) {
	host := compileSubmissionTest(t, paymentSubmissionTestConfig(t))
	for name, raw := range map[string]string{
		"missing bytes": "", "malformed": `[{`, "null": `null`, "object": `{}`,
		"duplicate member": `[{"type":"a","type":"b"}]`,
		"oversize":         strings.Repeat(" ", maxIntentBytes-1) + `[]`,
		"too many entries": `[` + strings.Repeat(`{},`, maxAuthorityProposalEntries) + `{}]`,
	} {
		t.Run(name, func(t *testing.T) {
			err := host.validate(t.Context(), []byte(raw), []string{"urn:test"})
			if !errors.Is(err, errSubmissionRequest) || errors.Is(err, errSubmissionDetails) {
				t.Fatalf("expected invalid_request only, got %v", err)
			}
		})
	}
}

func TestSubmissionEntrySchema(t *testing.T) {
	config := paymentSubmissionTestConfig(t)
	config.Policy = "true"
	a := compileSubmissionTest(t, config)
	targets := []string{pairBilling}
	const valid = `[{"type":"mission_resource_access","resource":"` + pairBilling + `","actions":["payments:invoice.read"],
		"delegation":{"max_depth":1,"allowed_delegates":[{"sub":"alice"}]}}]`
	checkSubmission(t, a, valid, targets, "")
	checkSubmission(t, a, strings.Replace(valid, `"alice"`, `42`, 1), targets, "input schema")

	// CEL still receives the host's target list beside the validated entry.
	config.Policy = `input.proposal.resource == input.target_resources[0]`
	a = compileSubmissionTest(t, config)
	checkSubmission(t, a, valid, targets, "")
	checkSubmission(t, a, valid, []string{pairInfrastructure, pairBilling}, errSubmissionDenied.Error())
}

func TestSubmissionInfrastructure(t *testing.T) {
	config := submissionConfig{Type: MissionResourceAccess, targetMember: "resource", Schema: `{
	  "type":"object","required":["actions"],"properties":{
	    "resource":{"const":"` + pairInfrastructure + `"},
	    "actions":{"type":"array","minItems":1,"items":{"const":"inspect"}}
	  }
	}`, Policy: `!has(input.proposal.constraints)`, MaxInputBytes: authorityCELInputLimit}
	targets := []string{pairInfrastructure}
	raw := `[` + pairWire(pairInfrastructure, `"inspect"`) + `]`
	checkSubmission(t, compileSubmissionTest(t, paymentSubmissionTestConfig(t)), raw, targets, "input schema")
	a := compileSubmissionTest(t, config)
	checkSubmission(t, a, raw, targets, "")
	checkSubmission(t, a, strings.Replace(raw, "inspect", "delete", 1), targets, "input schema")
	checkSubmission(t, a, raw, []string{pairBilling}, "exact Intent target")
}

// Both resources are Intent targets. The deployment still has to bind each
// action and constraint to its own resource within one Resource Access model.
// constraints.regions is a Go-only experiment. The TypeScript-compatible
// example uses separate exact resource URIs for east and west.
func TestSubmissionSharedResourceAccess(t *testing.T) {
	const schema = `{"type":"object",
	  "required":["actions","constraints"],
	  "properties":{
	    "actions":{"type":"array","minItems":1,"uniqueItems":true,"items":{"type":"string"}},
	    "constraints":{"type":"object","minProperties":1,"maxProperties":1,"additionalProperties":false,
	      "properties":{
	        "regions":{"type":"array","minItems":1,"uniqueItems":true,"items":{"enum":["east","west"]}},
	        "max_amount":{"type":"object","required":["amount","currency"],"additionalProperties":false,
	          "properties":{"amount":{"type":"string","pattern":"^[0-9]+(\\.[0-9]{1,2})?$"},"currency":{"const":"USD"}}}
	      }
	    }
	  }
	}`
	const policy = `(input.proposal.resource == "` + pairBilling + `" &&
	  input.proposal.actions.all(a, a == "payments:payment.execute") && has(input.proposal.constraints.max_amount)) ||
	 (input.proposal.resource == "` + pairInfrastructure + `" &&
	  input.proposal.actions.all(a, a == "inspect") && has(input.proposal.constraints.regions))`
	// Only this isolated experiment runs without the built-in schema.
	config := submissionConfig{Type: MissionResourceAccess, targetMember: "resource", Schema: schema, Policy: policy, MaxInputBytes: authorityCELInputLimit}
	model, err := compileSubmissionModel(config, defaultCELCostLimit)
	if err != nil {
		t.Fatal(err)
	}
	a := &submissionAdmission{models: map[string]submissionModel{config.Type: model}}
	targets := []string{pairBilling, pairInfrastructure}
	const amount = `"max_amount":{"amount":"100.00","currency":"USD"}`
	const regions = `"regions":["east","west"]`
	billing := pairWire(pairBilling, `"payments:payment.execute"`)
	infra := pairWire(pairInfrastructure, `"inspect"`)
	pay := pairConstraints(billing, amount)
	inspect := pairConstraints(infra, regions)
	checkSubmission(t, compileSubmissionTest(t, config), "["+inspect+"]", targets, "Resource Access input schema")
	for _, tc := range []struct{ name, entries, want string }{
		{"payment", pay, ""},
		{"two regions", inspect, ""},
		{"both", pay + "," + inspect, ""},
		{"reverse", inspect + "," + pay, ""},
		{"payment on infrastructure", strings.Replace(inspect, "inspect", "payments:payment.execute", 1), errSubmissionDenied.Error()},
		{"inspect on billing", strings.Replace(pay, "payments:payment.execute", "inspect", 1), errSubmissionDenied.Error()},
		{"billing entry retargeted", strings.Replace(pay, pairBilling, pairInfrastructure, 1), errSubmissionDenied.Error()},
		{"infrastructure entry retargeted", strings.Replace(inspect, pairInfrastructure, pairBilling, 1), errSubmissionDenied.Error()},
		{"regions on billing", pairConstraints(billing, regions), errSubmissionDenied.Error()},
		{"amount on infrastructure", pairConstraints(infra, amount), errSubmissionDenied.Error()},
		{"crossed second action", strings.Replace(inspect, `"inspect"`, `"inspect","payments:payment.execute"`, 1), errSubmissionDenied.Error()},
		{"crossed second billing action", strings.Replace(pay, `"payments:payment.execute"`, `"payments:payment.execute","inspect"`, 1), errSubmissionDenied.Error()},
		{"mixed constraints", pairConstraints(infra, regions+","+amount), "input schema"},
		{"malformed second entry", pay + "," + pairConstraints(infra, `"regions":[]`), "authorization_details[1]: authority model input schema"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkSubmission(t, a, "["+tc.entries+"]", targets, tc.want)
		})
	}
}

func TestSubmissionConfigurationAndPin(t *testing.T) {
	base := paymentSubmissionTestConfig(t)
	for _, tc := range []struct {
		name   string
		edit   func(*submissionConfig)
		budget []CELCostLimit
	}{
		{"empty type", func(c *submissionConfig) { c.Type = " " }, nil},
		{"missing target member", func(c *submissionConfig) { c.targetMember = "" }, nil},
		{"blank target member", func(c *submissionConfig) { c.targetMember = " \t" }, nil},
		{"Resource Access target override", func(c *submissionConfig) { c.targetMember = "repo" }, nil},
		{"invalid version", func(c *submissionConfig) { c.Version = "\xff" }, nil},
		{"invalid description", func(c *submissionConfig) { c.Description = "\xff" }, nil},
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
			if a, err := newSubmissionAdmission(c, nil, tc.budget...); a != nil || err == nil {
				t.Fatalf("invalid selection compiled: %v", err)
			}
		})
	}
	alternateConfig := submissionConfig{Type: "alternate", targetMember: "repo", Schema: `{}`, Policy: `true`, MaxInputBytes: authorityCELInputLimit}
	for _, configs := range [][]submissionConfig{{base}, {alternateConfig, alternateConfig}} {
		if a, err := newSubmissionAdmission(base, configs); a != nil || err == nil {
			t.Fatalf("empty or duplicate selection compiled: %v", err)
		}
	}
	pin := func(c submissionConfig, budget ...CELCostLimit) authorityBundleDigest {
		return compileSubmissionTest(t, c, budget...).models[c.Type].pin
	}
	want := pin(base)
	if want == (authorityBundleDigest{}) || pin(base, defaultCELCostLimit) != want || pin(base, 1) == want {
		t.Fatal("pin must be stable and bind the budget")
	}
	for _, edit := range []func(*submissionConfig){
		func(c *submissionConfig) { c.Schema += "\n" }, func(c *submissionConfig) { c.Policy += "\n" },
		func(c *submissionConfig) { c.MaxInputBytes-- }, func(c *submissionConfig) { c.Type += "-other" },
		func(c *submissionConfig) { *c = c.WithResourceActionNarrowing() },
	} {
		c := base
		edit(&c)
		if pin(c) == want {
			t.Fatalf("pin did not bind changed source or selection")
		}
	}
	alternate := alternateConfig
	const raw = `[{"type":"alternate","resource":"urn:resource","repo":"urn:repo"}]`
	byRepo := compileSubmissionTest(t, alternate)
	checkSubmission(t, byRepo, raw, []string{"urn:repo", "urn:resource"}, "")
	checkSubmission(t, byRepo, raw, []string{"urn:repo"}, `"resource" is not an exact Intent target`)
	checkSubmission(t, byRepo, raw, []string{"urn:resource"}, "exact Intent target")
	checkSubmission(t, byRepo, `[{"type":"alternate","resource":"urn:resource"}]`, []string{"urn:resource"}, "exact Intent target")
	repoPin := pin(alternate)
	alternate.targetMember = "resource"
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

func TestExactPreviewPin(t *testing.T) {
	base := SubmissionConfig{Type: "review", Schema: "{}", Policy: "true", MaxInputBytes: 4096}.WithTarget("repo")
	role := PreviewRoleConfig{Schema: "{}", Policy: "true"}
	exact := PreviewConfig{Operation: PreviewExact, Ceiling: role, Candidate: role}
	pin := func(c SubmissionConfig) authorityBundleDigest { return compileSubmissionTest(t, c).models[c.Type].pin }
	original := pin(base.WithPreview(exact))
	if pin(base) == original || pin(base.WithPreview(exact)) != original {
		t.Fatal("preview declaration pin")
	}
	intersection := exact
	intersection.Operation, intersection.PermissionField = PreviewIntersectPermissions, "operations"
	narrowed := pin(base.WithPreview(intersection))
	intersection.PermissionField = "rights"
	if narrowed == original || narrowed == pin(base.WithPreview(intersection)) {
		t.Fatal("preview operation or field missing from pin")
	}
	change := exact
	change.Ceiling.Policy = "false"
	exact.Candidate.Schema = "false"
	if pin(base.WithPreview(change)) == original || pin(base.WithPreview(exact)) == original {
		t.Fatal("preview role missing from pin")
	}
}
