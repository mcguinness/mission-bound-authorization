package issuer

import (
	"context"
	"errors"
	"strings"
	"time"
)

var errSubmissionIdentity = errors.New("verified submission identity required")

// Issuer-local identifiers. On a pushed request the presenter must be the
// authenticated client. This carrier establishes no separate sender key.
type submissionIdentity struct {
	requester, client, presenterClient string
}

func (s submissionIdentity) valid() bool {
	return strings.TrimSpace(s.requester) != "" && strings.TrimSpace(s.client) != "" && s.presenterClient == s.client
}

// The host must authenticate this exact request using independent transport
// credentials in ctx, enforcing freshness and replay protection. It must
// establish the requester-client relationship for this submission and
// return stable, canonical IDs in this issuer's namespace. Never infer
// identity from the pushed parameters. Verification runs before insertion,
// which can still fail (for example on a duplicate interaction ID).
type submissionVerifier func(ctx context.Context, request pushedRequest, now time.Time) (submissionIdentity, error)

type pushedRequest struct {
	id, envelope, proposal               string
	hasProposal                          bool
	loginHint, maxAge, acrValues, prompt string
	hasLoginHint, hasMaxAge              bool
}

// The issuer assigns a fresh interaction ID. Unverified intake remains
// available for preview but cannot enter candidate review.
func (i *Issuer) admitVerified(ctx context.Context, id string, submission, proposal []byte, params pendingParameters, now time.Time) error {
	if i.verifySubmission == nil || i.pending.admission == nil || i.tickets != nil {
		return errSubmissionIdentity
	}
	return i.pending.admitPending(ctx, id, submission, proposal, params, now, i.verifySubmission, nil)
}
