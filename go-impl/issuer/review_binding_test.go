package issuer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"mission-bound-authorization/kernel"
)

func TestReviewBinding(t *testing.T) {
	const repo = "https://git.example/project"
	const proposal = `[{"type":"code_review","repo":"https://git.example/project","pr":17,"operations":["read","comment"]}]`
	const ceiling = `[{"type":"code_review","repo":"https://git.example/project","pr":17,"operations":["read","annotate"]}]`
	const want = `[{"type":"code_review","repo":"https://git.example/project","pr":17,"operations":["read"]}]`
	const schema = `{"type":"object","additionalProperties":false,"required":["type","repo","pr","operations"],
 "properties":{"type":{"const":"code_review"},"repo":{"type":"string"},"pr":{"type":"integer"},
 "operations":{"type":"array","items":{"enum":["read","comment","annotate"]}}}}`
	role := kernel.PreviewRoleConfig{Schema: schema, Policy: `input.entry.repo in input.target_resources`}
	config := kernel.SubmissionConfig{Type: "code_review", Schema: schema, Policy: `input.proposal.repo in input.target_resources`, MaxInputBytes: 4096}.
		WithTarget("repo").WithPreview(kernel.PreviewConfig{Operation: kernel.PreviewIntersectPermissions, PermissionField: "operations", Ceiling: role, Candidate: role})
	resource := kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "true", MaxInputBytes: 4096}
	now := time.Now().UTC().Truncate(time.Second)
	envelope := fmt.Appendf(nil, `{"intent":{"goal":"Inspect","target_resources":[%q],"expires_at":%q}}`, repo, now.Add(time.Hour).Format(time.RFC3339))
	ctx := t.Context()
	token, other, stranger := rand.Text(), rand.Text(), rand.Text()
	identity := submissionIdentity{requester: "operator", client: "agent", presenterClient: "agent"}
	host := func() *Issuer {
		t.Helper()
		i, err := NewWithSubmissions(nil, resource, config)
		if err != nil {
			t.Fatal(err)
		}
		i.verifySubmission = func(context.Context, pushedRequest, time.Time) (submissionIdentity, error) {
			return identity, nil
		}
		i.knownSubjects = map[string]struct{}{"alice": {}, "carol": {}}
		i.approverApprovesFor = map[string]map[string]struct{}{"bob": {"alice": {}, "carol": {}}, "eve": {"alice": {}}}
		i.approvalCredentials = approvalCredentials{}
		for key, user := range map[string]string{token: "bob", other: "eve", stranger: "mallory"} {
			i.approvalCredentials[sha256.Sum256([]byte(key))] = serviceApproverRegistration{scopes: []string{missionApprovalScope}, approver: user, acr: "mfa", authTime: new(now.Unix())}
		}
		// A requester-supplied hint must not select the Subject.
		params := pendingParameters{loginHint: new("mallory"), maxAge: new("60"), acrValues: "mfa"}
		for _, id := range []string{"active", "other"} {
			if err := i.admitVerified(ctx, id, envelope, []byte(proposal), params, now); err != nil {
				t.Fatal(err)
			}
		}
		return i
	}
	i := host()
	policy := reviewPolicy{identity: identity, rules: i.pending.admission, subject: "alice", declarationRevision: "operations-v1", policyRevision: "repo-v1", ceiling: ceiling}
	for key, wantErr := range map[string]error{"": errApproverUnauthenticated, stranger: errApprovalForbidden} {
		if got, err := i.discloseReview(ctx, "active", key, policy, now); !errors.Is(err, wantErr) || got != nil {
			t.Fatal("unauthorized disclosure")
		}
	}
	disclose := func(p reviewPolicy) *candidateReview {
		t.Helper()
		r, err := i.discloseReview(ctx, "active", token, p, now)
		if err != nil || r == nil || r.candidate != want || r.id == "" {
			t.Fatalf("review: %v %v", r, err)
		}
		return r
	}
	missing := policy
	missing.declarationRevision = ""
	if got, err := i.discloseReview(ctx, "active", token, missing, now); !errors.Is(err, errReviewChanged) || got != nil {
		t.Fatal("missing declaration accepted")
	}
	missing = policy
	missing.policyRevision = ""
	if got, err := i.discloseReview(ctx, "active", token, missing, now); !errors.Is(err, errReviewChanged) || got != nil {
		t.Fatal("missing policy revision accepted")
	}
	missing = policy
	missing.rules = host().pending.admission
	if got, err := i.discloseReview(ctx, "active", token, missing, now); !errors.Is(err, errReviewChanged) || got != nil {
		t.Fatal("unrelated declaration accepted")
	}
	r := disclose(policy)
	approve := func(r *candidateReview) []byte {
		return fmt.Appendf(nil, `{"review_id":%q,"decision":"approve"}`, r.id)
	}
	body := approve(r)
	check := func(r *candidateReview, p reviewPolicy, body []byte) error {
		return i.checkReview(ctx, "active", token, r, body, p, now)
	}
	if err := check(r, policy, body); err != nil {
		t.Fatal(err)
	}
	if r.pending.identity != identity || r.reviewer != "bob" || r.policy.subject != "alice" {
		t.Fatal("review conflated principals")
	}
	unbound, err := i.Submit(ctx, envelope, []byte(proposal))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []submissionIdentity{identity, {}} {
		p := policy
		p.identity = expected
		if got, err := i.discloseReview(ctx, unbound, token, p, now); got != nil || !errors.Is(err, errSubmissionIdentity) {
			t.Fatal("unbound submission reached review")
		}
	}
	for _, replacement := range []submissionIdentity{
		{"other", "agent", "agent"}, {"operator", "other", "agent"},
		{"operator", "agent", "other"}, {"operator", "other", "other"},
	} {
		p := policy
		p.identity = replacement
		if got, err := i.discloseReview(ctx, "active", token, p, now); got != nil || !errors.Is(err, errSubmissionIdentity) {
			t.Fatal("wrong identity at disclosure", replacement)
		}
		if err := check(r, p, body); !errors.Is(err, errReviewChanged) {
			t.Fatal("changed identity at decision", replacement)
		}
		changed := r.pending
		changed.identity = replacement
		i.pending.byID["active"] = changed
		if err := check(r, policy, body); !errors.Is(err, errSubmissionIdentity) {
			t.Fatal("changed retained identity", replacement)
		}
		i.pending.byID["active"] = r.pending
	}
	tampered := *r
	tampered.candidate = proposal
	if err := check(&tampered, policy, body); !errors.Is(err, errReviewChanged) {
		t.Fatal("altered candidate accepted")
	}
	for _, change := range []func(*reviewPolicy){
		func(p *reviewPolicy) { p.policyRevision = "repo-v2" },
		func(p *reviewPolicy) { p.declarationRevision = "operations-v2" },
		func(p *reviewPolicy) { p.subject = "carol" },
		func(p *reviewPolicy) { p.ceiling = want },
	} {
		next := policy
		change(&next)
		if err := check(r, next, body); !errors.Is(err, errReviewChanged) {
			t.Fatalf("unchanged candidate hid drift: %v", err)
		}
		fresh := disclose(next)
		if err := check(fresh, next, body); err == nil {
			t.Fatal("old decision accepted after redisclosure")
		}
		if err := check(fresh, next, approve(fresh)); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{`{"decision":"approve"}`, strings.Replace(string(body), "approve", "deny", 1), strings.Replace(string(body), "}", `,"subject":"alice"}`, 1)} {
		if err := check(r, policy, []byte(bad)); err == nil {
			t.Fatal("invalid decision accepted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := i.checkReview(canceled, "active", token, r, body, policy, now); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	if err := i.checkReview(ctx, "active", token, r, body, policy, now.Add(61*time.Second)); !errors.Is(err, errApprovalAuthentication) {
		t.Fatalf("stale authentication: %v", err)
	}
	for name, err := range map[string]error{
		"different issuer":            host().checkReview(ctx, "active", token, r, body, policy, now),
		"different interaction":       i.checkReview(ctx, "other", token, r, body, policy, now),
		"different entitled reviewer": i.checkReview(ctx, "active", other, r, body, policy, now),
		"missing credential":          i.checkReview(ctx, "active", "", r, body, policy, now),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	const access = `[{"type":"mission_resource_access","resource":"https://git.example/project","actions":["inspect"]}]`
	if err := i.admitVerified(ctx, "resource", envelope, []byte(access), pendingParameters{}, now); err != nil {
		t.Fatal(err)
	}
	region := reviewPolicy{identity: identity, rules: i.pending.admission, subject: "alice", declarationRevision: "exact-v1", policyRevision: "inspect-v1", ceiling: access}
	read, err := i.discloseReview(ctx, "resource", token, region, now)
	if err != nil || read.candidate != access {
		t.Fatalf("resource review: %v", err)
	}
	if err := i.checkReview(ctx, "resource", token, read, approve(read), region, now); err != nil {
		t.Fatal(err)
	}
	if err := i.checkReview(ctx, "resource", token, read, approve(read), region, now.Add(time.Hour)); err == nil {
		t.Fatal("expired Intent accepted")
	}
	// Simulate drift behind the same ID with no change to the narrowed result.
	original := i.pending.byID["active"]
	changed := original
	changed.proposal = want
	i.pending.byID["active"] = changed
	if err := check(r, policy, body); err == nil {
		t.Fatal("changed proposal accepted")
	}
	changed = original
	changed.intent = strings.Replace(original.intent, "Inspect", "Other", 1)
	i.pending.byID["active"] = changed
	if err := check(r, policy, body); !errors.Is(err, errReviewChanged) {
		t.Fatal("changed Intent accepted")
	}
	i.pending.byID["active"] = original
	i.pending.admission = host().pending.admission
	if err := check(r, policy, body); err == nil {
		t.Fatal("replaced rules accepted")
	}
}

func TestVerifiedAdmission(t *testing.T) {
	i, err := NewWithSubmissions(nil, kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "true", MaxInputBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := t.Context(), pendingIntakeTime
	envelope, proposal := []byte(acmeSubmission), []byte(" [ ] ")
	params := pendingParameters{loginHint: new("bob"), acrValues: "mfa", maxAge: new("60"), prompt: "consent"}
	admit := func(id string) error { return i.admitVerified(ctx, id, envelope, proposal, params, now) }
	valid := submissionIdentity{"operator", "agent", "agent"}
	unavailable := errors.New("authentication unavailable")
	for _, tc := range []struct {
		got       submissionIdentity
		err, want error
	}{
		{valid, unavailable, unavailable},
		{submissionIdentity{" ", "agent", "agent"}, nil, errSubmissionIdentity},
		{submissionIdentity{"operator", "", ""}, nil, errSubmissionIdentity},
		{submissionIdentity{"operator", "agent", ""}, nil, errSubmissionIdentity},
		{submissionIdentity{"operator", "agent", "other"}, nil, errSubmissionIdentity},
	} {
		i.verifySubmission = func(context.Context, pushedRequest, time.Time) (submissionIdentity, error) {
			return tc.got, tc.err
		}
		if err := admit("active"); !errors.Is(err, tc.want) || len(i.pending.byID) != 0 {
			t.Fatalf("failed verification: %v", err)
		}
	}
	i.verifySubmission = nil
	if err := admit("active"); !errors.Is(err, errSubmissionIdentity) || len(i.pending.byID) != 0 {
		t.Fatal("missing verifier")
	}

	want := pushedRequest{id: "active", envelope: acmeSubmission, proposal: " [ ] ", hasProposal: true,
		loginHint: "bob", hasLoginHint: true, maxAge: "60", hasMaxAge: true, acrValues: "mfa", prompt: "consent"}
	i.verifySubmission = func(c context.Context, req pushedRequest, at time.Time) (submissionIdentity, error) {
		if c != ctx || at != now || req != want {
			return submissionIdentity{}, errSubmissionIdentity
		}
		clear(envelope)
		clear(proposal)
		*params.loginHint, *params.maxAge = "other", "0"
		return valid, nil
	}
	if err := admit("replayed"); !errors.Is(err, errSubmissionIdentity) || len(i.pending.byID) != 0 {
		t.Fatal("verification reused for another interaction")
	}
	if err := admit("active"); err != nil {
		t.Fatal(err)
	}
	got, err := i.lookupPending("active")
	if err != nil || got.identity != valid || got.intent != acmeIntent || got.proposal != want.proposal ||
		got.loginHint != "bob" || got.maxAge != "60" {
		t.Fatal("verified snapshot changed")
	}
	envelope, proposal, params = []byte(acmeSubmission), nil, pendingParameters{}
	i.verifySubmission = func(_ context.Context, req pushedRequest, _ time.Time) (submissionIdentity, error) {
		if req.hasProposal || req.proposal != "" {
			t.Fatal("omission became a proposal")
		}
		return submissionIdentity{"other", "agent", "agent"}, nil
	}
	if err := admit("omitted"); err != nil {
		t.Fatal(err)
	}
	if err := admit("active"); !errors.Is(err, errPendingDuplicate) || i.pending.byID["active"] != got {
		t.Fatal("duplicate interaction replaced its verified binding")
	}
	i.knownSubjects = map[string]struct{}{"bob": {}}
	legacy := &approvalResolution{issuer: i, interactionID: "active", decision: "approve", approver: "bob", acr: "mfa", authTime: now.Unix()}
	if _, err := i.pendingForApproval("active", legacy, now); !errors.Is(err, errApprovalRequired) {
		t.Fatal("bound request entered legacy approval")
	}
}
