package issuer

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"

	"mission-bound-authorization/kernel"
)

func submissionFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

const proposalsDir = "../kernel/testdata/proposals/"

func paymentRule(t *testing.T) kernel.SubmissionConfig {
	return kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, MaxInputBytes: 65536, Schema: submissionFile(t, proposalsDir+"payment-submission.schema.json"), Policy: `!has(input.proposal.constraints) || !has(input.proposal.constraints.max_amount) || input.proposal.actions.all(a, !(a in ["payments:invoice.list", "payments:vendor.read"]))`}
}

func TestConfiguredPending(t *testing.T) {
	review := kernel.SubmissionConfig{Type: "code_review", MaxInputBytes: 65536, Schema: submissionFile(t, proposalsDir+"code_review-submission.schema.json"), Policy: submissionFile(t, proposalsDir+"code_review.cel")}.WithTarget("repo")
	host, err := NewWithSubmissions(nil, paymentRule(t), review)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Proposal jsontext.Value `json:"proposal"`
	}
	if err := json.Unmarshal([]byte(submissionFile(t, proposalsDir+"code_review.json")), &fixture); err != nil {
		t.Fatal(err)
	}
	const repo = "https://github.com/golang/go"
	entry := strings.Replace(string(fixture.Proposal), "acme/app", repo, 1)
	envelope := strings.Replace(acmeSubmission, `]`, `,"`+repo+`"]`, 1)
	payment := acmeProposal[1 : len(acmeProposal)-1]
	mixed := "[" + payment + "," + entry + "]"
	reverse := "[" + entry + "," + payment + "]"
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		id, body, proposal string
		ctx                context.Context
	}{
		{"foreign", acmeSubmission, mixed, t.Context()},
		{"malformed", envelope, "[" + payment + ",{}]", t.Context()},
		{"evidence", `{"evidence":{},` + envelope[1:], mixed, t.Context()},
		{"cancel", envelope, mixed, ctx},
	} {
		if err := host.admitPending(tc.ctx, tc.id, []byte(tc.body), []byte(tc.proposal), pendingParameters{}, pendingIntakeTime); err == nil || tc.ctx.Err() != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: %v", tc.id, err)
		}
		if _, err := host.lookupPending(tc.id); !errors.Is(err, errPendingMissing) {
			t.Fatal(tc.id, err)
		}
		if err := host.admitPending(t.Context(), tc.id, []byte(envelope), []byte(mixed), pendingParameters{}, pendingIntakeTime); err != nil {
			t.Fatal(err)
		}
		if err := host.admitPending(t.Context(), tc.id, []byte(envelope), []byte(reverse), pendingParameters{}, pendingIntakeTime); !errors.Is(err, errPendingDuplicate) {
			t.Fatal(err)
		}
		if p, err := host.lookupPending(tc.id); err != nil || p.proposal != mixed {
			t.Fatal("duplicate replaced original")
		}
	}
	if err := host.admitPending(t.Context(), "reverse", []byte(envelope), []byte(reverse), pendingParameters{}, pendingIntakeTime); err != nil {
		t.Fatal(err)
	}
	only, err := NewWithSubmissions(nil, paymentRule(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := only.admitPending(t.Context(), "one", []byte(envelope), []byte(mixed), pendingParameters{}, pendingIntakeTime); !errors.Is(err, kernel.ErrSubmissionDetails) {
		t.Fatal(err)
	}
	if err := only.admitPending(t.Context(), "one", []byte(envelope), []byte(acmeProposal), pendingParameters{}, pendingIntakeTime); err != nil {
		t.Fatal(err)
	}
}

func TestIssuerSubmissionInterop(t *testing.T) {
	var vendor struct {
		Type   string         `json:"type"`
		Policy string         `json:"policy"`
		Schema jsontext.Value `json:"schema"`
		Target string         `json:"target"`
	}
	if err := json.Unmarshal([]byte(submissionFile(t, "../interop/vendor-records.json")), &vendor); err != nil {
		t.Fatal(err)
	}
	rule := kernel.SubmissionConfig{Type: vendor.Type, Policy: vendor.Policy, Schema: string(vendor.Schema), MaxInputBytes: 65536}.WithTarget(vendor.Target)
	host, err := NewWithSubmissions(nil, paymentRule(t), rule)
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name     string         `json:"name"`
		Current  string         `json:"current"`
		Code     string         `json:"currentError"`
		Proposal jsontext.Value `json:"proposal"`
	}
	if err := json.Unmarshal([]byte(submissionFile(t, "../interop/submissions.json")), &cases); err != nil {
		t.Fatal(err)
	}
	intent := strings.Replace(acmeIntent, "2027-", "2099-", 1)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			before := len(host.pending.byID)
			id, err := host.Submit(t.Context(), []byte(`{"intent":`+intent+`}`), c.Proposal)
			if c.Current == "accept" {
				if err != nil {
					t.Fatal(err)
				}
				got, proposal, err := host.Submission(id)
				if err != nil || string(got) != intent || string(proposal) != string(c.Proposal) {
					t.Fatal("retention mismatch", err)
				}
				return
			}
			want := kernel.ErrSubmissionDetails
			if c.Code == "invalid_request" {
				want = kernel.ErrSubmissionRequest
			}
			if !errors.Is(err, want) || id != "" || len(host.pending.byID) != before {
				t.Fatalf("want refusal %v without insertion, got %q %v", want, id, err)
			}
		})
	}
}
