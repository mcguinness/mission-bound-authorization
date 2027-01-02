package issuer

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"mission-bound-authorization/kernel"
)

var (
	ErrSubmissionsFull   = errors.New("pending submission capacity reached")
	ErrSubmissionMissing = errPendingMissing
)

// NewSubmissions shares immutable [kernel.CompileSubmission] rules but owns
// its own IDs and pending data. Both limits must be positive. Retain at most
// maxPending requests, each for the shorter of ttl from intake or the Intent
// lifetime. Expired entries become unreadable immediately and are reclaimed
// on capacity pressure or [Submissions.PurgeExpired]. No worker runs.
func NewSubmissions(rules *kernel.SubmissionAdmission, maxPending int, ttl time.Duration) (*Submissions, error) {
	if maxPending <= 0 || ttl <= 0 {
		return nil, errors.New("positive submission capacity and lifetime required")
	}
	// An empty proposal checks initialization without evaluating any entry.
	if err := rules.Validate(context.Background(), []byte("[]"), nil); err != nil {
		return nil, err
	}
	owned := *rules // A caller replacing its handle cannot switch pending policy.
	return &Submissions{admission: &owned, maxPending: maxPending, ttl: ttl}, nil
}

// PurgeExpired releases expired entries and returns the number removed.
func (p *Submissions) PurgeExpired() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.purgeExpired(time.Now())
}

func (p *Submissions) purgeExpired(now time.Time) int {
	before := len(p.byID)
	for id, item := range p.byID {
		if !item.expires.IsZero() && !now.Before(item.expires) {
			delete(p.byID, id)
		}
	}
	return before - len(p.byID)
}

// NewWithSubmissions compiles trusted admission rules once. Pending requests
// live only in this issuer's memory. Bound the workload for its lifetime.
// With a nil store use only Submit, Submission and DeriveCandidate.
func NewWithSubmissions(store Store, resource kernel.SubmissionConfig, additional ...kernel.SubmissionConfig) (*Issuer, error) {
	a, err := kernel.CompileSubmission(resource, additional...)
	if err != nil {
		return nil, err
	}
	return &Issuer{store: store, pending: Submissions{admission: a}}, nil
}

// Submit accepts a mission_intent envelope and separate authorization_details.
// Wrap the Intent as {"intent": ...}. Each input is limited to 65536 bytes.
// A nil proposal is absent. [] is an explicit empty JSON array.
// Success retains copies under a fresh interaction ID. Failure inserts nothing.
func (i *Issuer) Submit(ctx context.Context, envelope, proposal []byte) (string, error) {
	return i.pending.Submit(ctx, envelope, proposal)
}

// Submit follows [Issuer.Submit]. A full service returns [ErrSubmissionsFull]
// without evicting live submissions. If retention expires during admission,
// the call returns [ErrSubmissionMissing] without inserting the request.
func (p *Submissions) Submit(ctx context.Context, envelope, proposal []byte) (string, error) {
	if p.admission == nil {
		return "", errors.New("submission rules required")
	}
	id := rand.Text()
	if err := p.admitPending(ctx, id, envelope, proposal, pendingParameters{}, time.Now(), nil, nil); err != nil {
		return "", err
	}
	return id, nil
}

// DeriveCandidate previews this issuer's retained, nonempty proposal under a
// trusted ceiling. The type, size and pairing limits of
// [kernel.SubmissionAdmission.DeriveCandidate] apply. Omitted and empty
// proposals return [kernel.ErrDerivationUnsupported].
// The host must authorize disclosure separately. The preview is
// neither stored nor approved, and an expired Intent cannot be previewed.
func (i *Issuer) DeriveCandidate(ctx context.Context, id string, ceiling kernel.AuthorityCeiling) (kernel.AuthorityCandidate, error) {
	return i.pending.DeriveCandidate(ctx, id, ceiling)
}

// DeriveCandidate follows [Issuer.DeriveCandidate]. The host authorizes
// disclosure and supplies trusted policy. Retention is checked at lookup.
func (p *Submissions) DeriveCandidate(ctx context.Context, id string, ceiling kernel.AuthorityCeiling) (kernel.AuthorityCandidate, error) {
	intent, proposal, err := p.Submission(id)
	if err != nil {
		return nil, err
	}
	retained, err := kernel.ParseMissionIntent(intent, time.Now())
	if err != nil {
		return nil, kernel.ErrDerivationInvalid
	}
	return p.admission.DeriveCandidate(ctx, proposal, retained.TargetResources, ceiling)
}

// Submission returns detached copies of the inner Intent and proposal (nil if
// omitted) for a trusted host. The host must authorize disclosure separately.
func (i *Issuer) Submission(id string) (intent, proposal []byte, err error) {
	return i.pending.Submission(id)
}

// Submission returns detached copies as in [Issuer.Submission]. Unknown
// and expired IDs both return [ErrSubmissionMissing]. Reads never extend retention.
func (p *Submissions) Submission(id string) (intent, proposal []byte, err error) {
	if p.admission == nil {
		return nil, nil, errPendingMissing
	}
	item, err := p.lookupPending(id)
	if err != nil {
		return nil, nil, err
	}
	if item.proposal != "" {
		proposal = []byte(item.proposal)
	}
	return []byte(item.intent), proposal, nil
}
