package kernel

import (
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestSubmissionConstruction(t *testing.T) {
	resource := submissionConfig{Type: MissionResourceAccess, targetMember: "resource", Schema: `{}`, Policy: "true", MaxInputBytes: authorityCELInputLimit}
	custom := submissionConfig{Type: "audit_read", targetMember: "stream", Schema: `{"required":["tenant"]}`, Policy: `input.proposal.tenant == "acme"`, MaxInputBytes: authorityCELInputLimit}
	additional := []submissionConfig{custom}
	budget := []CELCostLimit{defaultCELCostLimit}
	host, err := newSubmissionAdmission(resource, additional, budget...)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := newSubmissionAdmission(submissionConfig{}, additional); a != nil || err == nil {
		t.Fatalf("missing Resource Access definition: %v", err)
	}
	for name, edit := range map[string]func(*submissionConfig){
		"empty":              func(c *submissionConfig) { c.Type = "" },
		"blank":              func(c *submissionConfig) { c.Type = " " },
		"invalid type":       func(c *submissionConfig) { c.Type = "\xff" },
		"reserved":           func(c *submissionConfig) { *c = resource },
		"duplicate":          func(c *submissionConfig) { *c = custom },
		"bad target":         func(c *submissionConfig) { c.targetMember = "" },
		"missing schema":     func(c *submissionConfig) { c.Schema = "" },
		"invalid schema":     func(c *submissionConfig) { c.Schema = `{"type":3}` },
		"large schema":       func(c *submissionConfig) { c.Schema = `{}` + strings.Repeat(" ", authorityCELInputLimit) },
		"external reference": func(c *submissionConfig) { c.Schema = `{"$ref":"https://example.invalid/x"}` },
		"invalid policy":     func(c *submissionConfig) { c.Policy = "42" },
		"zero limit":         func(c *submissionConfig) { c.MaxInputBytes = 0 },
		"excessive limit":    func(c *submissionConfig) { c.MaxInputBytes++ },
	} {
		t.Run(name, func(t *testing.T) {
			last := custom
			last.Type = "another"
			edit(&last)
			if a, err := newSubmissionAdmission(resource, []submissionConfig{custom, last}); a != nil || err == nil {
				t.Fatalf("invalid definition returned %v, %v", a, err)
			}
		})
	}

	// Reuse the caller's storage for a second, incompatible deployment.
	additional[0].Policy = "false"
	resource.Policy = "false"
	other, err := newSubmissionAdmission(resource, additional)
	if err != nil {
		t.Fatal(err)
	}
	additional[0] = submissionConfig{}
	budget[0] = 1
	const east = pairInfrastructure + "/east"
	const west = pairInfrastructure + "/west"
	targets := []string{east, west, "urn:audit"}
	regions := "[" + pairWire(east, `"inspect"`) + "," + pairWire(west, `"inspect"`) + "]"
	const read = `[{"type":"audit_read","stream":"urn:audit","tenant":"acme"}]`
	checkSubmission(t, other, read, targets, errSubmissionDenied.Error())
	checkSubmission(t, other, regions, targets, errSubmissionDenied.Error())
	checkSubmission(t, host, strings.Replace(read, "acme", "other", 1), targets, errSubmissionDenied.Error())
	checkSubmission(t, host, strings.Replace(read, `,"tenant":"acme"`, "", 1), targets, "input schema")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for _, raw := range []string{regions, read} {
				if err := host.validate(t.Context(), []byte(raw), targets); err != nil {
					t.Errorf("original deployment changed: %v", err)
				}
			}
		})
	}
	wg.Wait()
}

func TestSubmissionResourceFloor(t *testing.T) {
	c := submissionConfig{Type: MissionResourceAccess, targetMember: "resource", Schema: `{}`, Policy: "true", MaxInputBytes: authorityCELInputLimit}
	host := compileSubmissionTest(t, c)
	entry := pairWire(pairInfrastructure, `"inspect"`)
	targets := []string{pairInfrastructure}
	checkSubmission(t, host, "["+entry+"]", targets, "")
	for _, bad := range []string{
		pairWire(pairInfrastructure, ""), pairWire(pairInfrastructure, `"*"`),
		pairConstraints(entry, `"regions":["east"]`),
		pairConstraints(entry, `"max_amount":{"amount":"NaN","currency":"USD"}`),
		strings.Replace(entry, "{", `{"locations":[],`, 1),
		strings.Replace(entry, "{", `{"resource_match":"prefix",`, 1),
		strings.Replace(entry, pairInfrastructure, "https://user@ops.example/x", 1),
		strings.Replace(entry, pairInfrastructure, "relative", 1),
		strings.Replace(entry, pairInfrastructure, "https://ops.example/x?q=%zz", 1),
	} {
		err := host.validate(t.Context(), []byte("["+bad+"]"), targets)
		if !errors.Is(err, errSubmissionDetails) {
			t.Errorf("expected built-in refusal before membership for %s, got %v", bad, err)
		}
	}
}

func TestSubmissionResourceURIs(t *testing.T) {
	data, err := os.ReadFile("../interop/submission-uris.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Resource string `json:"resource"`
		Accepted bool   `json:"accepted"`
	}
	if err := json.Unmarshal(data, &cases, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	host := compileSubmissionTest(t, submissionConfig{Type: MissionResourceAccess, targetMember: "resource", Schema: `{}`, Policy: "true", MaxInputBytes: authorityCELInputLimit})
	for resource, target := range map[string]string{
		"https://%65xample.com/": "https://example.com/",
		"https://[::1]/x":        "https://[0:0:0:0:0:0:0:1]/x",
	} {
		raw := "[" + pairWire(resource, `"inspect"`) + "]"
		if err := host.validate(t.Context(), []byte(raw), []string{target}); !errors.Is(err, errSubmissionRequest) {
			t.Errorf("%q must not match %q: %v", resource, target, err)
		}
	}
	for _, tc := range cases {
		targets := []string{tc.Resource}
		if tc.Accepted {
			intent := minimalIntent()
			intent.TargetResources = targets
			parsed, err := ParseMissionIntent(encodeIntent(t, intent), intentNow)
			if err != nil {
				t.Fatalf("Intent rejected %q: %v", tc.Resource, err)
			}
			targets = parsed.TargetResources
		}
		raw := "[" + pairWire(tc.Resource, `"inspect"`) + "]"
		err := host.validate(t.Context(), []byte(raw), targets)
		if tc.Accepted && err != nil || !tc.Accepted && !errors.Is(err, errSubmissionDetails) {
			t.Errorf("%s: accepted=%v, got %v", tc.Resource, tc.Accepted, err)
		}
	}
}
