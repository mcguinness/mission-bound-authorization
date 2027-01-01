package issuer

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"mission-bound-authorization/kernel"
)

// NewWithSubmissions compiles trusted admission rules once. Pending requests
// live only in this issuer's memory. Bound the workload for its lifetime.
// With a nil store use only Submit, Submission and DeriveCandidate.
func NewWithSubmissions(store Store, resource kernel.SubmissionConfig, additional ...kernel.SubmissionConfig) (*Issuer, error) {
	a, err := kernel.CompileSubmission(resource, additional...)
	if err != nil {
		return nil, err
	}
	return &Issuer{store: store, admission: a}, nil
}

// Submit accepts a mission_intent envelope and separate authorization_details.
// Wrap the Intent as {"intent": ...}. Each input is limited to 65536 bytes.
// A nil proposal is absent. [] is an explicit empty JSON array.
// Success retains copies under a fresh interaction ID. Failure inserts nothing.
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
// trusted ceiling. The type, size and pairing limits of
// [kernel.SubmissionAdmission.DeriveCandidate] apply. Omitted and empty
// proposals return [kernel.ErrDerivationUnsupported].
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
