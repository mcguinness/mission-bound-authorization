package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The same wires exercise the shipped payment helper and the private host.
// Only the test deployment knows how to interpret tenant_id.
func TestSubmissionInterop(t *testing.T) {
	data, err := os.ReadFile("../interop/submissions.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name         string         `json:"name"`
		Frozen       string         `json:"frozen"`
		Current      string         `json:"current"`
		FrozenError  string         `json:"frozenError"`
		CurrentError string         `json:"currentError"`
		Proposal     jsontext.Value `json:"proposal"`
	}
	if err := json.Unmarshal(data, &cases, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	artifact, err := os.ReadFile("../interop/vendor-records.json")
	if err != nil {
		t.Fatal(err)
	}
	var model struct {
		Type   string         `json:"type"`
		Target string         `json:"target"`
		Policy string         `json:"policy"`
		Schema jsontext.Value `json:"schema"`
	}
	if err := json.Unmarshal(artifact, &model, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	// The private definition has no transformation setting. Reject unknown
	// fields at the fixture boundary instead of silently ignoring them.
	t.Run("transformation registration", func(t *testing.T) {
		raw := strings.Replace(string(artifact), "{", `{"mission_transformation_capabilities":{},`, 1)
		copy := model
		if err := json.Unmarshal([]byte(raw), &copy, json.RejectUnknownMembers(true)); !errors.Is(err, json.ErrUnknownName) {
			t.Fatalf("unsupported transformation: %v", err)
		}
	})
	tenant := submissionConfig{
		Type: model.Type, targetMember: model.Target, Policy: model.Policy,
		MaxInputBytes: authorityCELInputLimit,
		Schema:        string(model.Schema),
	}
	// The same standalone schema must enforce its local references even
	// when the deployment removes every semantic restriction.
	permissive := tenant
	permissive.Policy = "true"
	structure := compileSubmissionTest(t, permissive)
	host, err := newSubmissionAdmission(paymentSubmissionTestConfig(t), []submissionConfig{tenant})
	if err != nil {
		t.Fatal(err)
	}
	targets := []string{"http://localhost:4403/mcp"}
	seen := map[string]bool{}
	for _, c := range cases {
		if c.Name == "" || seen[c.Name] || len(c.Proposal) == 0 {
			t.Fatalf("invalid or duplicate case %q", c.Name)
		}
		seen[c.Name] = true
		t.Run(c.Name, func(t *testing.T) {
			original := string(c.Proposal)
			check := func(path, want string, err error) {
				t.Helper()
				if string(c.Proposal) != original {
					t.Fatalf("%s changed the submitted bytes", path)
				}
				var schema *jsonschema.ValidationError
				if err != nil && !errors.As(err, &schema) && !errors.Is(err, errSubmissionDenied) &&
					!strings.Contains(err.Error(), "denied by payment intake policy") &&
					!errors.Is(err, errSubmissionDetails) && !errors.Is(err, errSubmissionRequest) {
					t.Fatalf("%s unexpected failure: %v", path, err)
				}
				if (want != "accept" && want != "reject") || (err == nil) != (want == "accept") {
					t.Errorf("%s want %s, error = %v", path, want, err)
				}
			}
			check("payment", c.Frozen, ValidatePaymentProposal(t.Context(), c.Proposal, targets))
			want := c.Current
			if want == "ts-only" {
				t.Log("known difference: TS accepts, configured Go rejects")
				want = "reject"
			}
			err := host.validate(t.Context(), c.Proposal, targets)
			check("configured", want, err)
			// Frozen TS has no deployment-defined types. Its codes are
			// checked by the TS runner, not inferred from the legacy helper.
			if c.Current == "reject" {
				var got string
				switch {
				case errors.Is(err, errSubmissionDetails):
					got = "invalid_authorization_details"
				case errors.Is(err, errSubmissionRequest):
					got = "invalid_request"
				}
				if got == "" || got != c.CurrentError {
					t.Errorf("configured want %s, got %v", c.CurrentError, err)
				}
			}
			switch c.Name {
			case "tenant-wrong-outside", "cap-read-outside":
				if !errors.Is(err, errSubmissionDenied) {
					t.Fatalf("want policy denial before target check, got %v", err)
				}
			case "tenant", "tenant-wrong":
				check("schema only", "accept", structure.validate(t.Context(), c.Proposal, targets))
				if c.Name == "tenant-wrong" && !errors.Is(err, errSubmissionDenied) {
					t.Fatalf("want tenant policy denial, got %v", err)
				}
			case "tenant-action", "tenant-missing-actions":
				var violation *jsonschema.ValidationError
				if err := structure.validate(t.Context(), c.Proposal, targets); !errors.As(err, &violation) {
					t.Fatalf("want entry schema refusal with permissive CEL, got %v", err)
				}
			}
		})
	}
	for _, name := range []string{"payment", "tenant", "tenant-first", "tenant-last", "tenant-wrong", "tenant-action", "tenant-missing-actions",
		"unknown-last", "malformed-last", "tenant-target", "tenant-wrong-outside", "tenant-action-outside", "cap-read-outside", "unknown-outside", "plain-wrong-target", "wrong-target", "injected-targets"} {
		if !seen[name] {
			t.Errorf("missing required case %q", name)
		}
	}
}
