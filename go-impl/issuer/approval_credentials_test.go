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
	if err := i.admitPending(t.Context(), activeID, []byte(acmeSubmission), []byte(acmeProposal), pendingParameters{}, pendingIntakeTime); err != nil {
		t.Fatal(err)
	}
	if err := i.admitPending(t.Context(), "other", []byte(acmeSubmission), []byte(acmeProposal), pendingParameters{}, pendingIntakeTime); err != nil {
		t.Fatal(err)
	}
	token, otherService := rand.Text(), rand.Text()
	now := pendingIntakeTime
	valid := serviceApproverRegistration{scopes: []string{missionApprovalScope}, approver: "bob", acr: "mfa", authTime: new(now.Unix())}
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
		{"missing achieved time", activeID, activeID, token, approve, serviceApproverRegistration{scopes: valid.scopes, approver: valid.approver, acr: valid.acr}, errApproverUnauthenticated},
		{"future authentication", activeID, activeID, token, approve, serviceApproverRegistration{scopes: valid.scopes, approver: valid.approver, acr: valid.acr, authTime: new(now.Unix() + 1)}, errApproverUnauthenticated},
		{"negative authentication", activeID, activeID, token, approve, serviceApproverRegistration{scopes: valid.scopes, approver: valid.approver, acr: valid.acr, authTime: new(int64(-1))}, errApproverUnauthenticated},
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
		{"replacement hint", activeID, activeID, token, `{"decision":"approve","login_hint":"bob"}`, valid, errApprovalDecision},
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
	i := New(nil) // No Mission store needed or used.
	i.knownSubjects = map[string]struct{}{"bob": {}}
	now := pendingIntakeTime
	if err := i.admitPending(t.Context(), original, []byte(acmeSubmission), []byte(acmeProposal), pendingParameters{}, now); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(acmeProposal, `"100.00"`, `"200.00"`, 1)
	if err := i.admitPending(t.Context(), other, []byte(acmeSubmission), []byte(changed), pendingParameters{}, now); err != nil {
		t.Fatal(err)
	}
	secondIssuer := New(nil)
	secondIssuer.knownSubjects = i.knownSubjects
	if err := secondIssuer.admitPending(t.Context(), original, []byte(acmeSubmission), []byte(changed), pendingParameters{}, now); err != nil {
		t.Fatal(err)
	}
	token := rand.Text()
	i.approvalCredentials = approvalCredentials{
		sha256.Sum256([]byte(token)): {scopes: []string{missionApprovalScope}, approver: "bob", acr: "mfa", authTime: new(now.Unix() - 60)},
	}
	for _, decision := range []string{"deny", "approve"} {
		got, err := i.resolvePendingApproval(original, original, token, []byte(`{"decision":"`+decision+`"}`), now)
		want := approvalResolution{issuer: i, interactionID: original, approver: "bob", acr: "mfa", authTime: now.Unix() - 60, decision: decision}
		if err != nil || got == nil || *got != want {
			t.Fatalf("%s: expected decision bound to Acme request with identity and context from registration, got error %v", decision, err)
		}
		if pending, err := i.pendingForApproval(other, got, now); pending != (pendingInteraction{}) || !errors.Is(err, errApprovalRequired) {
			t.Fatalf("%s: a resolution for $100 must not satisfy the $200 prerequisite", decision)
		}
		if pending, err := secondIssuer.pendingForApproval(original, got, now); pending != (pendingInteraction{}) || !errors.Is(err, errApprovalRequired) {
			t.Fatalf("%s: a resolution must not transfer to another issuer with the same interaction ID", decision)
		}
		pending, err := i.pendingForApproval(original, got, now)
		if decision == "deny" {
			if pending != (pendingInteraction{}) || !errors.Is(err, errApprovalRequired) {
				t.Fatal("an authenticated denial must not satisfy the explicit approval prerequisite")
			}
			continue
		}
		if err != nil || pending != (pendingInteraction{id: original, intent: acmeIntent, proposal: acmeProposal}) {
			t.Fatal("authenticated approve must satisfy the prerequisites for the original retained $100 proposal only")
		}
	}
}

func TestPendingApprovalSubjectEntitlement(t *testing.T) {
	const id = "acme-100"
	now := pendingIntakeTime
	token := rand.Text()
	bothKnown := map[string]struct{}{"alice": {}, "bob": {}}
	bobToAlice := map[string]map[string]struct{}{"bob": {"alice": {}}}
	aliceToBob := map[string]map[string]struct{}{"alice": {"bob": {}}}
	for _, tc := range []struct {
		name         string
		hint         *string
		known        map[string]struct{}
		entitlements map[string]map[string]struct{}
		decision     string
		wantErr      error
	}{
		{"entitled for Alice", new("alice"), bothKnown, bobToAlice, "approve", nil},
		{"no relationship", new("alice"), bothKnown, nil, "approve", errApprovalForbidden},
		{"reverse relationship", new("alice"), bothKnown, aliceToBob, "approve", errApprovalForbidden},
		{"unknown Alice despite relationship", new("alice"), map[string]struct{}{"bob": {}}, bobToAlice, "approve", errApprovalForbidden},
		{"omitted hint selects known Bob", nil, bothKnown, nil, "approve", nil},
		{"no issuer policy", nil, nil, nil, "approve", errApprovalForbidden},
		{"empty hint does not select known Bob", new(""), bothKnown, nil, "approve", errApprovalForbidden},
		{"entitled denial stays denied", new("alice"), bothKnown, bobToAlice, "deny", errApprovalRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := New(nil) // Passing this gate must not require or write a Mission store.
			i.knownSubjects, i.approverApprovesFor = tc.known, tc.entitlements
			i.approvalCredentials = approvalCredentials{
				sha256.Sum256([]byte(token)): {scopes: []string{missionApprovalScope}, approver: "bob", acr: "mfa", authTime: new(now.Unix())},
			}
			want := pendingInteraction{id: id, intent: acmeIntent, proposal: acmeProposal}
			if tc.hint != nil {
				want.loginHint, want.hasLoginHint = *tc.hint, true
			}
			if err := i.admitPending(t.Context(), id, []byte(acmeSubmission), []byte(acmeProposal), pendingParameters{loginHint: tc.hint}, now); err != nil {
				t.Fatal(err)
			}
			if tc.hint != nil {
				*tc.hint = "bob" // Caller mutation must not change the nominated subject.
			}
			if err := i.admitPending(t.Context(), id, []byte(acmeSubmission), []byte(acmeProposal), pendingParameters{loginHint: new("bob")}, now); !errors.Is(err, errPendingDuplicate) {
				t.Fatalf("replacement hint must be refused: %v", err)
			}
			view, err := i.lookupPending(id)
			if err != nil || view != want {
				t.Fatalf("retained request = %+v, %v; want %+v", view, err, want)
			}
			view.loginHint, view.hasLoginHint = "bob", false
			resolved, err := i.resolvePendingApproval(id, id, token, []byte(`{"decision":"`+tc.decision+`"}`), now)
			if err != nil || resolved == nil || resolved.approver != "bob" || resolved.decision != tc.decision {
				t.Fatalf("expected authenticated Bob's %s decision, got error %v", tc.decision, err)
			}
			if tc.wantErr != nil {
				want = pendingInteraction{}
			}
			if got, err := i.pendingForApproval(id, resolved, now); !errors.Is(err, tc.wantErr) || got != want {
				t.Fatalf("approval prerequisites = %+v, %v; want %+v, %v", got, err, want, tc.wantErr)
			}
		})
	}
}
