package issuer

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const acmeSubmission = `{"intent":` + acmeIntent + `}`

// Admission is evaluated with a controlled clock before the fixture's deadline.
var pendingIntakeTime = time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)

func TestPendingPaymentOwnershipAndApprovalBoundary(t *testing.T) {
	issuer := New(nil) // This slice never uses Mission persistence.
	issuer.knownSubjects = map[string]struct{}{"bob": {}}
	ctx := t.Context()
	submission, proposal := []byte(acmeSubmission), []byte(acmeProposal)
	if err := issuer.admitPending(ctx, "original", submission, proposal, pendingParameters{}, pendingIntakeTime); err != nil {
		t.Fatal(err)
	}
	clear(submission)
	changed := strings.Replace(acmeProposal, `"100.00"`, `"200.00"`, 1)
	copy(proposal, changed)

	want := pendingInteraction{id: "original", intent: acmeIntent, proposal: acmeProposal}
	view, err := issuer.lookupPending("original")
	if err != nil || view != want {
		t.Fatalf("disclosure must contain the submitted $100 Acme request: %+v, %v", view, err)
	}
	view.id, view.intent, view.proposal = "other", "different task", changed
	if err := issuer.admitPending(ctx, "original", []byte(acmeSubmission), proposal, pendingParameters{}, pendingIntakeTime); !errors.Is(err, errPendingDuplicate) {
		t.Fatalf("replacement must be refused: %v", err)
	}
	if err := issuer.admitPending(ctx, "other", []byte(acmeSubmission), proposal, pendingParameters{}, pendingIntakeTime); err != nil {
		t.Fatal(err)
	}
	if err := issuer.admitPending(ctx, "same-request-new-interaction", []byte(acmeSubmission), []byte(acmeProposal), pendingParameters{}, pendingIntakeTime); err != nil {
		t.Fatal(err)
	}
	if got, err := issuer.lookupPending("other"); err != nil || got.proposal != changed || got.intent != acmeIntent {
		t.Fatalf("other interaction must contain its own $200 request: %+v, %v", got, err)
	}
	if got, err := New(nil).lookupPending("original"); got != (pendingInteraction{}) || !errors.Is(err, errPendingMissing) {
		t.Fatalf("lookup crossed issuer instances: %+v, %v", got, err)
	}

	// A fixture for trusted adapter output, not an authentication mechanism.
	resolution := &approvalResolution{issuer: issuer, interactionID: "original", approver: "bob", decision: "approve"}
	for _, tc := range []struct {
		id         string
		resolution *approvalResolution
		want       error
	}{
		{"original", nil, errApprovalRequired},
		{"other", resolution, errApprovalRequired},
		{"same-request-new-interaction", resolution, errApprovalRequired},
		{"unknown", resolution, errPendingMissing},
	} {
		if got, err := issuer.pendingForApproval(tc.id, tc.resolution, pendingIntakeTime); got != (pendingInteraction{}) || !errors.Is(err, tc.want) {
			t.Errorf("%s: got %+v, %v; want empty result and %v", tc.id, got, err, tc.want)
		}
	}
	if got, err := issuer.pendingForApproval("original", resolution, pendingIntakeTime); err != nil || got != want {
		t.Fatalf("matching prerequisite must return the original $100 request: %+v, %v", got, err)
	}
}

func TestPendingAdmissionRejectsWithoutBinding(t *testing.T) {
	issuer := New(nil)
	for _, tc := range []struct {
		name, submission, proposal string
	}{
		{"bare Intent", acmeIntent, acmeProposal},
		{"missing Intent", `{}`, acmeProposal},
		{"null Intent", `{"intent":null}`, acmeProposal},
		{"duplicate Intent", `{"intent":{},"intent":` + acmeIntent + `}`, acmeProposal},
		{"authority in envelope", `{"intent":` + acmeIntent + `,"authorization_details":` + acmeProposal + `}`, acmeProposal},
		{"authority in Intent", strings.Replace(acmeSubmission, `"goal":`, `"proposed_authority":[],"goal":`, 1), acmeProposal},
		{"empty evidence", `{"intent":` + acmeIntent + `,"evidence":[]}`, acmeProposal},
		{"present evidence", `{"intent":` + acmeIntent + `,"evidence":[{"type":"unknown"}]}`, acmeProposal},
		{"null evidence", `{"intent":` + acmeIntent + `,"evidence":null}`, acmeProposal},
		{"expired Intent", strings.Replace(acmeSubmission, "2027-01-01", "2020-01-01", 1), acmeProposal},
		{"oversize envelope", acmeSubmission + strings.Repeat(" ", 64<<10), acmeProposal},
		{"explicit empty bytes", acmeSubmission, ""},
		{"null proposal", acmeSubmission, `null`},
		{"null entry", acmeSubmission, `[null]`},
		{"proposal object", acmeSubmission, acmeProposal[1 : len(acmeProposal)-1]},
		{"duplicate proposal member", acmeSubmission, strings.Replace(acmeProposal, `"amount":`, `"amount":"200.00","amount":`, 1)},
		{"unsupported type", acmeSubmission, strings.Replace(acmeProposal, "mission_resource_access", "unknown", 1)},
		{"malformed payment cap", acmeSubmission, strings.Replace(acmeProposal, `"100.00"`, `100`, 1)},
		{"malformed vendors", acmeSubmission, strings.Replace(acmeProposal, `["acme"]`, `[1]`, 1)},
		{"cap on non-amount action", acmeSubmission, strings.Replace(acmeProposal, "payments:payment.execute", "payments:invoice.list", 1)},
		{"resource outside Intent", acmeSubmission, strings.Replace(acmeProposal, "localhost:4403", "localhost:4404", 1)},
		{"oversize proposal", acmeSubmission, acmeProposal + strings.Repeat(" ", 64<<10)},
		{"too many entries", acmeSubmission, `[` + strings.Repeat(acmeProposal[1:len(acmeProposal)-1]+`,`, 64) + acmeProposal[1:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := issuer.admitPending(t.Context(), "pending", []byte(tc.submission), []byte(tc.proposal), pendingParameters{}, pendingIntakeTime); err == nil {
				t.Fatal("invalid submission was admitted")
			}
			if got, err := issuer.lookupPending("pending"); got != (pendingInteraction{}) || !errors.Is(err, errPendingMissing) {
				t.Fatalf("failed admission changed pending state: %+v, %v", got, err)
			}
		})
	}
}

func TestPendingProposalOmissionIsNotAnEmptyArray(t *testing.T) {
	issuer := New(nil)
	for _, tc := range []struct {
		id       string
		proposal []byte
	}{
		{"omitted", nil},
		{"empty-array", []byte(`[]`)},
	} {
		if err := issuer.admitPending(t.Context(), tc.id, []byte(acmeSubmission), tc.proposal, pendingParameters{}, pendingIntakeTime); err != nil {
			t.Fatal(err)
		}
		if got, err := issuer.lookupPending(tc.id); err != nil || got.intent != acmeIntent || got.proposal != string(tc.proposal) {
			t.Fatalf("admission changed proposal presence: %+v, %v", got, err)
		}
	}
}
