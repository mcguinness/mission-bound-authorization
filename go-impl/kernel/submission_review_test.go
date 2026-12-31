package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
)

func TestSubmissionReview(t *testing.T) {
	const repo = "https://github.com/golang/go"
	const billing = "http://localhost:4403/mcp"
	const payment = `{"type":"mission_resource_access","resource":"` + billing + `","actions":["payments:payment.execute"],"constraints":{"max_amount":{"amount":"100.00","currency":"USD"},"vendors":["acme"]}}`
	var fixture struct {
		Proposal jsontext.Value `json:"proposal"`
	}
	if err := json.Unmarshal([]byte(proposalArtifact(t, "code_review", ".json")), &fixture); err != nil {
		t.Fatal(err)
	}
	review := strings.Replace(string(fixture.Proposal), `"acme/app"`, `"`+repo+`"`, 1)
	targets := []string{billing, repo}
	paymentConfig := paymentSubmissionTestConfig(t)
	reviewConfig := submissionConfig{
		Type: "code_review", targetMember: "repo", MaxInputBytes: authorityCELInputLimit,
		Schema: proposalArtifact(t, "code_review-submission", ".schema.json"),
		Policy: proposalArtifact(t, "code_review", ".cel"),
	}
	a, err := newSubmissionAdmission([]submissionConfig{paymentConfig, reviewConfig})
	if err != nil {
		t.Fatal(err)
	}
	withoutTests := strings.Replace(review, `["lint", "tests"]`, `["lint"]`, 1)
	wrongRepo := strings.Replace(review, `"repo": "`+repo+`"`, `"repo": "`+repo+`-other", "resource": "`+repo+`"`, 1)
	foreignResource := strings.Replace(review, `"repo":`, `"resource":"urn:outside","repo":`, 1)
	badReview := strings.Replace(review, `"pr": 17`, `"pr": 0`, 1)
	badPayment := strings.Replace(payment, `"100.00"`, `"NaN"`, 1)
	for _, tc := range []struct {
		name, entries, want string
		denied              bool
	}{
		{"review only", review, "", false},
		{"payment then review", payment + ",\n" + review, "", false},
		{"review then payment", review + ",\n" + payment, "", false},
		{"comment without tests", strings.Replace(withoutTests, `["comment", "approve"]`, `["comment"]`, 1), "", false},
		{"wrong repo with resource spoof", payment + ",\n" + wrongRepo, `authorization_details[1]: "repo" is not an exact Intent target`, false},
		{"valid repo with foreign resource", payment + ",\n" + foreignResource, `authorization_details[1]: "resource" is not an exact Intent target`, false},
		{"empty revision", strings.Replace(review, `"abc123"`, `""`, 1), "authorization_details[0]", true},
		{"approval without tests", payment + ",\n" + withoutTests, "authorization_details[1]", true},
		{"invalid review sibling", payment + ",\n" + badReview, "authorization_details[1]: authority model input schema", false},
		{"invalid payment sibling", review + ",\n" + badPayment, "authorization_details[1]: authority model input schema", false},
		{"unknown type", strings.Replace(review, `"code_review"`, `"unknown"`, 1), `unsupported submission type "unknown"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := "[\n" + tc.entries + "\n]\n"
			data := []byte(original)
			err := a.validate(t.Context(), data, targets)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) ||
				errors.Is(err, errSubmissionDenied) != tc.denied {
				t.Fatalf("submission error = %v, want %q (policy denial: %v)", err, tc.want, tc.denied)
			}
			if string(data) != original {
				t.Fatal("validation changed the submitted bytes")
			}
		})
	}
	t.Run("additional target by configuration", func(t *testing.T) {
		// This private deployment requires a dataset target even if a
		// separate resource is present. CEL imposes no restrictions.
		dataset := submissionConfig{
			Type: "dataset_read", targetMember: "dataset", MaxInputBytes: authorityCELInputLimit,
			Schema: `{"required":["dataset"],"properties":{"dataset":{"type":"string"}}}`,
			Policy: "true",
		}
		host, err := newSubmissionAdmission([]submissionConfig{paymentConfig, reviewConfig, dataset})
		if err != nil {
			t.Fatal(err)
		}
		const read = `{"type":"dataset_read","dataset":"urn:data:public"}`
		const both = `{"type":"dataset_read","dataset":"urn:data:public","resource":"` + billing + `"}`
		all := []string{billing, repo, "urn:data:public"}
		checkSubmission(t, a, "["+read+"]", all, "unsupported submission type")
		checkSubmission(t, host, "["+payment+","+review+","+read+"]", all, "")
		checkSubmission(t, host, "["+both+"]", all, "")
		checkSubmission(t, host, "["+read+"]", targets, `"dataset" is not an exact Intent target`)
		checkSubmission(t, host, "["+both+"]", targets, `"dataset" is not an exact Intent target`)
		checkSubmission(t, host, "["+both+"]", []string{"urn:data:public"}, `"resource" is not an exact Intent target`)
		for _, invalid := range []string{`null`, `42`, `""`} {
			raw := strings.Replace(both, `"`+billing+`"`, invalid, 1)
			checkSubmission(t, host, "["+raw+"]", all, `"resource" is not an exact Intent target`)
		}
	})
	t.Run("missing review registration", func(t *testing.T) {
		paymentOnly := compileSubmissionTest(t, paymentConfig)
		checkSubmission(t, paymentOnly, `[`+payment+`]`, targets, "")
		checkSubmission(t, paymentOnly, `[`+payment+`,`+review+`]`, targets, `authorization_details[1]: unsupported submission type "code_review"`)
	})
	t.Run("missing review policy", func(t *testing.T) {
		reviewConfig.Policy = ""
		if got, err := newSubmissionAdmission([]submissionConfig{paymentConfig, reviewConfig}); got != nil || err == nil ||
			!strings.Contains(err.Error(), `submission type "code_review" requires schema, policy and valid input limit`) {
			t.Fatalf("missing review policy must prevent construction, got %v", err)
		}
	})
}
