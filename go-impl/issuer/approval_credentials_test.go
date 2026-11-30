package issuer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestResolvePendingApprovalRefusesUntrustedInput(t *testing.T) {
	const activeID = "acme-active"
	const approve = `{"decision":"approve"}`
	i := New(nil)
	if err := i.admitPending(t.Context(), activeID, []byte(acmeSubmission), []byte(acmeProposal), pendingIntakeTime); err != nil {
		t.Fatal(err)
	}
	if err := i.admitPending(t.Context(), "other", []byte(acmeSubmission), []byte(acmeProposal), pendingIntakeTime); err != nil {
		t.Fatal(err)
	}
	token, otherService := rand.Text(), rand.Text()
	now := pendingIntakeTime
	valid := serviceApproverRegistration{scopes: []string{missionApprovalScope}, approver: "bob", acr: "mfa", authTime: now.Unix()}
	digest := sha256.Sum256([]byte(token))
	if got, err := i.resolvePendingApproval(activeID, activeID, token, []byte(approve), now); got != nil || !errors.Is(err, errApproverUnauthenticated) {
		t.Fatal("headless approval must be disabled by default")
	}
	for _, tc := range []struct {
		name, active, requested, credential, body string
		registration                              serviceApproverRegistration
		want                                      error
	}{
		{"missing credential", activeID, activeID, "", approve, valid, errApproverUnauthenticated},
		{"unknown credential", activeID, activeID, rand.Text(), approve, valid, errApproverUnauthenticated},
		{"agent assertion", activeID, activeID, "agent-client-assertion", approve, valid, errApproverUnauthenticated},
		{"interaction cookie", activeID, activeID, "interaction=" + activeID, approve, valid, errApproverUnauthenticated},
		{"verifier is not a credential", activeID, activeID, hex.EncodeToString(digest[:]), approve, valid, errApproverUnauthenticated},
		{"other service scope", activeID, activeID, otherService, `{"decision":"deny"}`, valid, errApproverUnauthenticated},
		{"oversize credential", activeID, activeID, strings.Repeat("a", 4097), approve, valid, errApproverUnauthenticated},
		{"no achieved identity", activeID, activeID, token, approve, serviceApproverRegistration{scopes: valid.scopes, acr: valid.acr, authTime: valid.authTime}, errApproverUnauthenticated},
		{"no achieved context", activeID, activeID, token, approve, serviceApproverRegistration{scopes: valid.scopes, approver: valid.approver, authTime: valid.authTime}, errApproverUnauthenticated},
		{"future authentication", activeID, activeID, token, approve, serviceApproverRegistration{scopes: valid.scopes, approver: valid.approver, acr: valid.acr, authTime: now.Unix() + 1}, errApproverUnauthenticated},
		{"negative authentication", activeID, activeID, token, approve, serviceApproverRegistration{scopes: valid.scopes, approver: valid.approver, acr: valid.acr, authTime: -1}, errApproverUnauthenticated},
		{"mismatched retained target", activeID, "other", token, approve, valid, errApprovalInteractionMismatch},
		{"no active interaction", "", activeID, token, approve, valid, errApprovalInteractionMismatch},
		{"no retained request", "missing", "missing", token, approve, valid, errPendingMissing},
		{"no unauthenticated lookup", "missing", "missing", "", approve, valid, errApproverUnauthenticated},
		{"malformed decision", activeID, activeID, token, `{"decision":`, valid, errApprovalDecision},
		{"unexpected decision", activeID, activeID, token, `{"decision":"yes"}`, valid, errApprovalDecision},
		{"duplicate decision", activeID, activeID, token, `{"decision":"deny","decision":"approve"}`, valid, errApprovalDecision},
		{"submitted Bob", activeID, activeID, "", `{"decision":"approve","approver":"bob"}`, valid, errApprovalDecision},
		{"asserted approver", activeID, activeID, token, `{"decision":"approve","approver":"bob"}`, valid, errApprovalDecision},
		{"asserted subject", activeID, activeID, token, `{"decision":"approve","subject":"bob"}`, valid, errApprovalDecision},
		{"asserted acr", activeID, activeID, token, `{"decision":"approve","approver_acr":"mfa"}`, valid, errApprovalDecision},
		{"asserted auth time", activeID, activeID, token, `{"decision":"approve","approver_auth_time":0}`, valid, errApprovalDecision},
		{"asserted interaction", activeID, activeID, token, `{"decision":"approve","interaction_id":"other"}`, valid, errApprovalDecision},
		{"replacement proposal", activeID, activeID, token, `{"decision":"approve","authorization_details":[]}`, valid, errApprovalDecision},
		{"oversize decision", activeID, activeID, token, approve + strings.Repeat(" ", 1024), valid, errApprovalDecision},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i.approvalCredentials = approvalCredentials{
				digest:                              tc.registration,
				sha256.Sum256([]byte(otherService)): {scopes: []string{"console"}, approver: valid.approver, acr: valid.acr, authTime: valid.authTime},
			}
			if got, err := i.resolvePendingApproval(tc.active, tc.requested, tc.credential, []byte(tc.body), now); got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("resolution presence = %t, error = %v; want nil, %v", got != nil, err, tc.want)
			}
		})
	}
}

func TestAuthenticatedDecisionIsNotAuthorization(t *testing.T) {
	const original, other = "acme-100", "acme-200"
	i := New(nil) // No Mission store or entitlement backend needed or used.
	now := pendingIntakeTime
	if err := i.admitPending(t.Context(), original, []byte(acmeSubmission), []byte(acmeProposal), now); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(acmeProposal, `"100.00"`, `"200.00"`, 1)
	if err := i.admitPending(t.Context(), other, []byte(acmeSubmission), []byte(changed), now); err != nil {
		t.Fatal(err)
	}
	secondIssuer := New(nil)
	if err := secondIssuer.admitPending(t.Context(), original, []byte(acmeSubmission), []byte(changed), now); err != nil {
		t.Fatal(err)
	}
	token := rand.Text()
	i.approvalCredentials = approvalCredentials{
		sha256.Sum256([]byte(token)): {scopes: []string{missionApprovalScope}, approver: "bob", acr: "mfa", authTime: now.Unix() - 60},
	}
	for _, decision := range []string{"deny", "approve"} {
		got, err := i.resolvePendingApproval(original, original, token, []byte(`{"decision":"`+decision+`"}`), now)
		want := approvalResolution{issuer: i, interactionID: original, approver: "bob", acr: "mfa", authTime: now.Unix() - 60, decision: decision}
		if err != nil || got == nil || *got != want {
			t.Fatalf("%s: expected decision bound to Acme request with identity and context from registration, got error %v", decision, err)
		}
		if pending, err := i.pendingForApproval(other, got); pending != (pendingInteraction{}) || !errors.Is(err, errApprovalRequired) {
			t.Fatalf("%s: a resolution for $100 must not satisfy the $200 prerequisite", decision)
		}
		if pending, err := secondIssuer.pendingForApproval(original, got); pending != (pendingInteraction{}) || !errors.Is(err, errApprovalRequired) {
			t.Fatalf("%s: a resolution must not transfer to another issuer with the same interaction ID", decision)
		}
		pending, err := i.pendingForApproval(original, got)
		if decision == "deny" {
			if pending != (pendingInteraction{}) || !errors.Is(err, errApprovalRequired) {
				t.Fatal("an authenticated denial must not satisfy the explicit approval prerequisite")
			}
			continue
		}
		if err != nil || pending != (pendingInteraction{id: original, intent: acmeIntent, proposal: acmeProposal}) {
			t.Fatal("authenticated approve must satisfy the prerequisite for the original retained $100 proposal only")
		}
	}
}
