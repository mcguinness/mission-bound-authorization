package issuer

import (
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"

	"mission-bound-authorization/kernel"
)

var errReviewChanged = errors.New("fresh candidate review required")

// Supply a fresh trusted selection independently at each boundary. Never
// copy identity from pending state as the expected binding, take the
// subject from login_hint, or take revisions from the decision body.
// The revision describes these exact compiled rules. Replacing rules
// requires fresh admission under the replacement configuration.
type reviewPolicy struct {
	identity                                              submissionIdentity
	rules                                                 *kernel.SubmissionAdmission
	subject, declarationRevision, policyRevision, ceiling string
}

// Keep the original value in the issuer. Only the random review ID crosses
// back in a decision. A compiled rules pointer identifies one immutable
// in-process declaration, even if a revision label is accidentally reused.
type candidateReview struct {
	id string
	reviewTerms
}

type reviewTerms struct {
	issuer    *Issuer
	pending   pendingInteraction
	reviewer  string
	policy    reviewPolicy
	candidate string
}

func (i *Issuer) discloseReview(ctx context.Context, id, serviceToken string, policy reviewPolicy, now time.Time) (*candidateReview, error) {
	terms, err := i.deriveReview(ctx, id, serviceToken, policy, now)
	if err != nil {
		return nil, err
	}
	return &candidateReview{id: rand.Text(), reviewTerms: terms}, nil
}

// checkReview is a precondition only. The caller must fence the trusted
// snapshot and recheck lifetime through any eventual atomic consumption.
// No interaction is consumed and no authority is issued here.
func (i *Issuer) checkReview(ctx context.Context, id, serviceToken string, review *candidateReview, body []byte, current reviewPolicy, now time.Time) error {
	var input struct {
		ReviewID string `json:"review_id"`
		Decision string `json:"decision"`
	}
	if len(body) > 1024 || json.Unmarshal(body, &input, json.RejectUnknownMembers(true)) != nil ||
		input.ReviewID == "" || (input.Decision != "approve" && input.Decision != "deny") {
		return errApprovalDecision
	}
	if input.Decision != "approve" {
		return errApprovalRequired
	}
	if review == nil || review.id != input.ReviewID || review.issuer != i || review.pending.id != id || review.policy != current {
		return errReviewChanged
	}
	terms, err := i.deriveReview(ctx, id, serviceToken, current, now)
	if err != nil {
		return err
	}
	if review.reviewTerms != terms {
		return errReviewChanged
	}
	return nil
}

func (i *Issuer) deriveReview(ctx context.Context, id, serviceToken string, policy reviewPolicy, now time.Time) (reviewTerms, error) {
	resolved, err := i.authenticateApprover(serviceToken, now)
	if err != nil {
		return reviewTerms{}, err
	}
	pending, err := i.lookupPending(id)
	if err != nil {
		return reviewTerms{}, err
	}
	if !pending.expires.IsZero() && !now.Before(pending.expires) {
		return reviewTerms{}, errPendingMissing
	}
	if !pending.identity.valid() || pending.identity != policy.identity {
		return reviewTerms{}, errSubmissionIdentity
	}
	if err := i.checkReviewer(policy.subject, pending, resolved, now); err != nil {
		return reviewTerms{}, err
	}
	if policy.rules == nil || policy.rules != i.pending.admission ||
		strings.TrimSpace(policy.declarationRevision) == "" || strings.TrimSpace(policy.policyRevision) == "" {
		return reviewTerms{}, errReviewChanged
	}
	intent, err := kernel.ParseMissionIntent([]byte(pending.intent), now)
	if err != nil {
		return reviewTerms{}, err
	}
	candidate, err := policy.rules.DeriveCandidate(ctx, []byte(pending.proposal), intent.TargetResources, kernel.AuthorityCeiling(policy.ceiling))
	if err != nil {
		return reviewTerms{}, err
	}
	return reviewTerms{issuer: i, pending: pending, reviewer: resolved.approver, policy: policy, candidate: string(candidate)}, nil
}
