package issuer

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"mission-bound-authorization/kernel"
)

// NewWithSubmissions compiles trusted admission rules once. Pending requests
// live only in this issuer's memory. A nil store is for submission-only use.
func NewWithSubmissions(store Store, resource kernel.SubmissionConfig, additional ...kernel.SubmissionConfig) (*Issuer, error) {
	a, err := kernel.CompileSubmission(resource, additional...)
	if err != nil {
		return nil, err
	}
	return &Issuer{store: store, admission: a}, nil
}

// Submit accepts a mission_intent envelope and separate authorization_details.
// nil omits the proposal; [] is an explicit empty JSON array. The returned
// interaction ID identifies a pending request, not an approval or a Mission ID.
func (i *Issuer) Submit(ctx context.Context, envelope, proposal []byte) (string, error) {
	if i.admission == nil {
		return "", errors.New("submission requires NewWithSubmissions")
	}
	id := rand.Text()
	if err := i.admitPending(ctx, id, envelope, proposal, pendingParameters{}, time.Now()); err != nil {
		return "", err
	}
	return id, nil
}

// DeriveCandidate previews this issuer's retained, nonempty proposal under a
// trusted ceiling. Omitted and empty proposals return kernel.ErrDerivationUnsupported.
// The host must authorize disclosure separately. The preview is
// neither stored nor approved, and an expired Intent cannot be previewed.
func (i *Issuer) DeriveCandidate(ctx context.Context, id string, ceiling kernel.AuthorityCeiling) (kernel.AuthorityCandidate, error) {
	intent, proposal, err := i.Submission(id)
	if err != nil {
		return nil, err
	}
	retained, err := kernel.ParseMissionIntent(intent, time.Now())
	if err != nil {
		return nil, kernel.ErrDerivationInvalid
	}
	return i.admission.DeriveCandidate(ctx, proposal, retained.TargetResources, ceiling)
}

// Submission returns detached copies of the inner Intent and proposal (nil if
// omitted) for a trusted host. The host must authorize disclosure separately.
func (i *Issuer) Submission(id string) (intent, proposal []byte, err error) {
	if i.admission == nil {
		return nil, nil, errPendingMissing
	}
	p, err := i.lookupPending(id)
	if err != nil {
		return nil, nil, err
	}
	if p.proposal != "" {
		proposal = []byte(p.proposal)
	}
	return []byte(p.intent), proposal, nil
}
