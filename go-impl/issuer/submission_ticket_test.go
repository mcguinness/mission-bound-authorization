package issuer

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"mission-bound-authorization/kernel"
)

func TestSubmissionTicket(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	makeIssuer := func() *Issuer {
		t.Helper()
		i, err := NewWithSubmissions(nil, kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "true", MaxInputBytes: 4096})
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	i, other := makeIssuer(), makeIssuer()
	identity := submissionIdentity{"operator", "agent", "agent"}
	envelope := func(expiry time.Time) string {
		return fmt.Sprintf(`{"intent":{"goal":"Inspect","target_resources":["https://git.example/project"],"expires_at":%q}}`, expiry.Format(time.RFC3339))
	}
	request := pushedRequest{
		id: "inspect", envelope: envelope(now.Add(time.Hour)),
		proposal: `[{"type":"mission_resource_access","resource":"https://git.example/project","actions":["inspect"]}]`, hasProposal: true,
		hasLoginHint: true, loginHint: "mallory", hasMaxAge: true, maxAge: "60", acrValues: "mfa", prompt: "consent",
	}
	issue := func(r pushedRequest, from, until time.Time) string {
		t.Helper()
		token, err := i.provisionTicket(r, identity, from, until)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	token := issue(request, now, now.Add(time.Minute))
	old := issue(request, now.Add(-time.Minute), now)
	future := issue(request, now.Add(time.Minute), now.Add(time.Hour))
	stale := request
	stale.envelope = envelope(now)
	late := issue(stale, now.Add(-time.Minute), now.Add(time.Minute))
	other.tickets = i.tickets
	params := pendingParameters{loginHint: new("mallory"), maxAge: new("60"), acrValues: "mfa", prompt: "consent"}
	ctx := t.Context()
	admit := func(host *Issuer, key string, r pushedRequest, p pendingParameters) error {
		var proposal []byte
		if r.hasProposal {
			proposal = []byte(r.proposal)
		}
		return host.admitTicket(ctx, key, r.id, []byte(r.envelope), proposal, p)
	}
	refuse := func(err error) {
		t.Helper()
		if !errors.Is(err, errSubmissionIdentity) || len(i.pending.byID)+len(other.pending.byID) != 0 {
			t.Fatalf("unexpected admission outcome: %v", err)
		}
	}
	refuse(admit(other, token, request, params))
	i.verifySubmission = i.tickets[sha256.Sum256([]byte(token))].verify
	refuse(admit(i, token, request, params))
	refuse(i.admitVerified(ctx, request.id, []byte(request.envelope), []byte(request.proposal), params, now))
	i.verifySubmission = nil
	for _, key := range []string{"", rand.Text(), old, future} {
		refuse(admit(i, key, request, params))
	}
	for _, change := range []func(*pushedRequest, *pendingParameters){
		func(r *pushedRequest, _ *pendingParameters) { r.id += "2" },
		func(r *pushedRequest, _ *pendingParameters) { r.envelope += " " },
		func(r *pushedRequest, _ *pendingParameters) { r.proposal += " " },
		func(r *pushedRequest, _ *pendingParameters) { r.hasProposal = false },
		func(_ *pushedRequest, p *pendingParameters) { p.loginHint = nil },
		func(_ *pushedRequest, p *pendingParameters) { p.maxAge = new("061") },
		func(_ *pushedRequest, p *pendingParameters) { p.acrValues = "password" },
		func(_ *pushedRequest, p *pendingParameters) { p.prompt = "login" },
	} {
		r, p := request, params
		change(&r, &p)
		refuse(admit(i, token, r, p))
	}
	// Start at inclusive validity, but reach insertion after ticket or Intent expiry.
	for key, want := range map[string]error{old: errSubmissionIdentity, late: ErrSubmissionMissing} {
		ticket := i.tickets[sha256.Sum256([]byte(key))]
		if !ticket.current(ticket.from) || ticket.current(ticket.until) {
			t.Fatal("wrong validity interval")
		}
		err := i.pending.admitPending(ctx, request.id, []byte(ticket.request.envelope), []byte(request.proposal), params, ticket.from, nil, ticket)
		if !errors.Is(err, want) || ticket.spent || len(i.pending.byID) != 0 {
			t.Fatal("expiry at insertion", err)
		}
	}

	i.pending.maxPending, i.pending.ttl = 1, time.Hour
	full, err := i.Submit(ctx, []byte(request.envelope), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := admit(i, token, request, params); !errors.Is(err, ErrSubmissionsFull) {
		t.Fatal(err)
	}
	delete(i.pending.byID, full)
	results := make(chan error, 8)
	for range cap(results) {
		go func() { results <- admit(i, token, request, params) }()
	}
	wins := 0
	for range cap(results) {
		if err := <-results; err == nil {
			wins++
		} else if !errors.Is(err, errPendingDuplicate) && !errors.Is(err, errSubmissionIdentity) {
			t.Fatal(err)
		}
	}
	if wins != 1 || i.pending.byID[request.id].identity != identity {
		t.Fatal("expected one bound admission", wins)
	}

	reviewer := rand.Text()
	i.knownSubjects = map[string]struct{}{"alice": {}}
	i.approverApprovesFor = map[string]map[string]struct{}{"bob": {"alice": {}}}
	i.approvalCredentials = approvalCredentials{sha256.Sum256([]byte(reviewer)): {scopes: []string{missionApprovalScope}, approver: "bob", acr: "mfa", authTime: new(now.Unix())}}
	policy := reviewPolicy{identity: identity, rules: i.pending.admission, subject: "alice", declarationRevision: "exact-v1", policyRevision: "inspect-v1", ceiling: request.proposal}
	review, err := i.discloseReview(ctx, request.id, reviewer, policy, now)
	if err != nil || review.candidate != request.proposal {
		t.Fatal(err)
	}
	body := fmt.Appendf(nil, `{"review_id":%q,"decision":"approve"}`, review.id)
	if err := i.checkReview(ctx, request.id, reviewer, review, body, policy, now); err != nil {
		t.Fatal(err)
	}
	delete(i.pending.byID, request.id)
	refuse(admit(i, token, request, params))
}
