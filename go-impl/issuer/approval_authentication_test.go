package issuer

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

func TestAcmeApprovalUsesBobsAuthenticationAtDecision(t *testing.T) {
	const id = "acme-100"
	const approve = `{"decision":"approve"}`
	intake := pendingIntakeTime
	decisionTime := intake.Add(5 * time.Minute)
	i := New(nil)
	i.knownSubjects = map[string]struct{}{"alice": {}, "bob": {}}
	i.approverApprovesFor = map[string]map[string]struct{}{"bob": {"alice": {}}}
	bob, freshBob, alice := rand.Text(), rand.Text(), rand.Text()
	i.approvalCredentials = approvalCredentials{
		sha256.Sum256([]byte(bob)):      {scopes: []string{missionApprovalScope}, approver: "bob", acr: "mfa", authTime: new(decisionTime.Unix() - 600)},
		sha256.Sum256([]byte(freshBob)): {scopes: []string{missionApprovalScope}, approver: "bob", acr: "mfa", authTime: new(decisionTime.Unix() - 300)},
		sha256.Sum256([]byte(alice)):    {scopes: []string{missionApprovalScope}, approver: "alice", acr: "mfa", authTime: new(decisionTime.Unix())},
	}
	params := pendingParameters{loginHint: new("alice"), acrValues: "passkey mfa", maxAge: new("300")}
	if err := i.admitPending(t.Context(), id, []byte(acmeSubmission), []byte(acmeProposal), params, intake); err != nil {
		t.Fatal(err)
	}
	*params.maxAge = "600"
	view, err := i.lookupPending(id)
	if err != nil || view.maxAge != "300" {
		t.Fatalf("retained max_age = %q, %v; want 300", view.maxAge, err)
	}
	view.maxAge = "600"
	if err := i.admitPending(t.Context(), id, []byte(acmeSubmission), []byte(acmeProposal), params, intake); !errors.Is(err, errPendingDuplicate) {
		t.Fatalf("replacement max_age must be refused: %v", err)
	}

	for _, body := range []string{
		`{"decision":"approve","max_age":"600"}`,
		`{"decision":"approve","approver_acr":"passkey"}`,
		`{"decision":"approve","approver_auth_time":1795910700}`,
	} {
		if got, err := i.resolvePendingApproval(id, id, bob, []byte(body), decisionTime); got != nil || !errors.Is(err, errApprovalDecision) {
			t.Fatalf("requester cannot override requested or achieved context: %v", err)
		}
	}
	for _, tc := range []struct {
		name, token string
		want        error
	}{
		{"Bob authenticated 10 minutes ago", bob, errApprovalAuthentication},
		{"Bob authenticated exactly 5 minutes ago", freshBob, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved, err := i.resolvePendingApproval(id, id, tc.token, []byte(approve), decisionTime)
			if err != nil || resolved == nil || resolved.approver != "bob" {
				t.Fatalf("expected independently authenticated Bob, got %v", err)
			}
			got, err := i.pendingForApproval(id, resolved, decisionTime)
			if !errors.Is(err, tc.want) {
				t.Fatalf("approval prerequisites: got %v; want %v", err, tc.want)
			}
			if tc.want != nil && got != (pendingInteraction{}) || tc.want == nil && (got.proposal != acmeProposal || got.loginHint != "alice") {
				t.Fatalf("unexpected retained request: %+v", got)
			}
		})
	}
}

func TestPendingApprovalAuthenticationBoundaries(t *testing.T) {
	const id = "acme-100"
	now := pendingIntakeTime
	for _, tc := range []struct {
		name   string
		params pendingParameters
		acr    string
		age    time.Duration
		shift  time.Duration // Offset from the credential check to the decision gate.
		pass   bool
	}{
		{"omitted", pendingParameters{}, "password", time.Hour, 0, true},
		{"space-only ACR list", pendingParameters{acrValues: "  "}, "password", 0, 0, true},
		{"ACR alternatives and empty list members", pendingParameters{acrValues: " passkey  mfa "}, "mfa", 0, 0, true},
		{"ACR is case sensitive", pendingParameters{acrValues: "mfa"}, "MFA", 0, 0, false},
		{"tabs are not ACR delimiters", pendingParameters{acrValues: "passkey\tmfa"}, "mfa", 0, 0, false},
		{"freshness cannot replace ACR", pendingParameters{acrValues: "passkey", maxAge: new("300")}, "mfa", 0, 0, false},
		{"one second past max_age at decision", pendingParameters{maxAge: new("300")}, "mfa", 5 * time.Minute, time.Second, false},
		{"explicit zero same epoch second", pendingParameters{maxAge: new("0")}, "mfa", 0, 999 * time.Millisecond, true},
		{"explicit zero stale", pendingParameters{maxAge: new("0")}, "mfa", time.Second, 0, false},
		{"normalized login same epoch second", pendingParameters{prompt: " consent  login "}, "mfa", 0, 999 * time.Millisecond, true},
		{"normalized login stale", pendingParameters{prompt: "consent login"}, "mfa", time.Second, 0, false},
		{"prompt matches a whole token", pendingParameters{prompt: "relogin"}, "mfa", time.Second, 0, true},
		{"present max_age takes precedence over login", pendingParameters{prompt: "login", maxAge: new("001")}, "mfa", time.Second, 0, true},
		{"empty max_age is present and invalid", pendingParameters{prompt: "login", maxAge: new("")}, "mfa", 0, 0, false},
		{"negative max_age", pendingParameters{maxAge: new("-1")}, "mfa", 0, 0, false},
		{"fractional max_age", pendingParameters{maxAge: new("0.5")}, "mfa", 0, 0, false},
		{"non-numeric max_age", pendingParameters{maxAge: new("NaN")}, "mfa", 0, 0, false},
		{"max_age outside exact integer range", pendingParameters{maxAge: new("9007199254740992")}, "mfa", 0, 0, false},
		{"decision clock before authentication", pendingParameters{maxAge: new("300")}, "mfa", 0, -time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := New(nil)
			i.knownSubjects = map[string]struct{}{"bob": {}}
			token := rand.Text()
			i.approvalCredentials = approvalCredentials{
				sha256.Sum256([]byte(token)): {scopes: []string{missionApprovalScope}, approver: "bob", acr: tc.acr, authTime: new(now.Add(-tc.age).Unix())},
			}
			if err := i.admitPending(t.Context(), id, []byte(acmeSubmission), []byte(acmeProposal), tc.params, now); err != nil {
				t.Fatal(err)
			}
			resolved, err := i.resolvePendingApproval(id, id, token, []byte(`{"decision":"approve"}`), now)
			if err != nil {
				t.Fatal(err)
			}
			got, err := i.pendingForApproval(id, resolved, now.Add(tc.shift))
			if tc.pass {
				if err != nil || got.proposal != acmeProposal {
					t.Fatalf("expected retained proposal, got %+v, %v", got, err)
				}
			} else if !errors.Is(err, errApprovalAuthentication) || got != (pendingInteraction{}) {
				t.Fatalf("expected authentication refusal, got %+v, %v", got, err)
			}
		})
	}
}
