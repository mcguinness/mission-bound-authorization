package issuer

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mission-bound-authorization/kernel"
)

var (
	errPendingDuplicate = errors.New("pending interaction ID already bound")
	errPendingMissing   = errors.New("pending interaction not found")
)

// These are requested parameters from admission, never achieved context.
// A nil pointer denotes an omitted parameter.
type pendingParameters struct {
	loginHint, maxAge *string
	acrValues, prompt string
}

// Retain the admitted inner Intent and separate pushed parameters as immutable values.
// Each lookup returns a value, not a mutable alias to issuer state.
type pendingInteraction struct {
	identity         submissionIdentity
	expires          time.Time // Zero for legacy issuer retention.
	id               string
	intent, proposal string // Empty proposal means absent, not an admitted [].
	loginHint        string
	hasLoginHint     bool // A present empty hint must not default to the approver.
	acrValues        string
	maxAge           string
	hasMaxAge        bool
	forceFreshLogin  bool
}

// Submissions retains pending interactions in memory without a Mission store.
// Construct with [NewSubmissions]. Concurrent use is safe. Do not copy after use.
type Submissions struct {
	admission  *kernel.SubmissionAdmission
	maxPending int
	ttl        time.Duration
	mu         sync.RWMutex
	byID       map[string]pendingInteraction
}

// admitPending binds the ID assigned by the issuer's interaction machinery,
// never a client-selected or recycled ID. The parameters are from the same
// admitted request, including prompt after any upstream normalization.
func (i *Issuer) admitPending(ctx context.Context, id string, submission, proposal []byte, params pendingParameters, now time.Time) error {
	return i.pending.admitPending(ctx, id, submission, proposal, params, now, nil, nil)
}

func (p *Submissions) admitPending(ctx context.Context, id string, submission, proposal []byte, params pendingParameters, now time.Time, verify submissionVerifier, ticket *submissionTicket) error {
	if ticket != nil {
		if verify != nil || ticket.owner == nil || &ticket.owner.pending != p {
			return errSubmissionIdentity
		}
		verify = ticket.verify
	}
	if id == "" {
		return errors.New("pending interaction ID required")
	}
	const maxSubmissionBytes = 64 << 10
	if len(submission) > maxSubmissionBytes {
		return fmt.Errorf("mission_intent exceeds %d bytes", maxSubmissionBytes)
	}
	if verify != nil {
		submission = slices.Clone(submission)
	}
	var envelope struct {
		Intent   jsontext.Value `json:"intent"`
		Evidence jsontext.Value `json:"evidence"`
	}
	if err := json.Unmarshal(submission, &envelope, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("mission_intent submission: %w", err)
	}
	if len(envelope.Evidence) != 0 {
		return errors.New("submission evidence is not supported")
	}
	intent, err := kernel.ParseMissionIntent(envelope.Intent, now)
	if err != nil {
		return fmt.Errorf("submitted intent: %w", err)
	}
	if proposal != nil {
		if p.admission != nil {
			if len(proposal) > maxSubmissionBytes {
				return fmt.Errorf("authorization_details exceeds %d bytes: %w", maxSubmissionBytes, kernel.ErrSubmissionRequest)
			}
			proposal = slices.Clone(proposal)
			err = p.admission.Validate(ctx, proposal, intent.TargetResources)
		} else {
			err = kernel.ValidatePaymentProposal(ctx, proposal, intent.TargetResources)
		}
		if err != nil {
			return err
		}
	}

	var expires time.Time
	if p.ttl > 0 || ticket != nil {
		// ParseMissionIntent has checked this timestamp, including lowercase t/z.
		expires, err = time.Parse(time.RFC3339Nano, strings.ToUpper(intent.ExpiresAt))
		if err != nil {
			return err
		}
		if deadline := now.Add(p.ttl); p.ttl > 0 && deadline.Before(expires) {
			expires = deadline
		}
	}
	pending := pendingInteraction{expires: expires, id: id, intent: string(envelope.Intent), proposal: string(proposal), acrValues: params.acrValues}
	if params.loginHint != nil {
		pending.loginHint, pending.hasLoginHint = *params.loginHint, true
	}
	if params.maxAge != nil {
		pending.maxAge, pending.hasMaxAge = *params.maxAge, true
	} else {
		// The reference normalizes max_age=0 to prompt=login with max_age absent.
		pending.forceFreshLogin = slices.Contains(strings.Split(params.prompt, " "), "login")
	}
	if verify != nil {
		request := pushedRequest{
			id: id, envelope: string(submission), proposal: pending.proposal, hasProposal: proposal != nil,
			loginHint: pending.loginHint, hasLoginHint: pending.hasLoginHint,
			maxAge: pending.maxAge, hasMaxAge: pending.hasMaxAge, acrValues: pending.acrValues, prompt: params.prompt,
		}
		pending.identity, err = verify(ctx, request, now)
		if err != nil {
			return err
		}
		if !pending.identity.valid() {
			return errSubmissionIdentity
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, exists := p.byID[id]; exists {
		return errPendingDuplicate
	}
	if p.maxPending > 0 {
		at := time.Now()
		if !at.Before(expires) {
			return ErrSubmissionMissing
		}
		if len(p.byID) >= p.maxPending {
			p.purgeExpired(at)
			if len(p.byID) >= p.maxPending {
				return ErrSubmissionsFull
			}
		}
	}
	// A refused insertion leaves the ticket available for a retry.
	if ticket != nil {
		at := time.Now()
		if !at.Before(expires) {
			return ErrSubmissionMissing
		}
		if ticket.spent || !ticket.current(at) {
			return errSubmissionIdentity
		}
		ticket.spent = true
	}
	if p.byID == nil {
		p.byID = make(map[string]pendingInteraction)
	}
	p.byID[id] = pending
	return nil
}

// lookupPending supplies disclosure data to a trusted internal caller. It is
// not an approver session lookup or permission to disclose over a service API.
func (i *Issuer) lookupPending(id string) (pendingInteraction, error) {
	return i.pending.lookupPending(id)
}

func (p *Submissions) lookupPending(id string) (pendingInteraction, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	pending, ok := p.byID[id]
	if !ok || (!pending.expires.IsZero() && !time.Now().Before(pending.expires)) {
		return pendingInteraction{}, errPendingMissing
	}
	return pending, nil
}

// pendingForApproval checks the interaction-bound decision, subject entitlement,
// and requested authentication context. decisionTime comes from the issuer's
// trusted clock, not the request. Success does not authorize the proposal.
func (i *Issuer) pendingForApproval(id string, resolved *approvalResolution, decisionTime time.Time) (pendingInteraction, error) {
	pending, err := i.lookupPending(id)
	if err != nil {
		return pendingInteraction{}, err
	}
	// The legacy hint-based path cannot adjudicate authenticated submissions.
	if pending.identity != (submissionIdentity{}) || resolved == nil || resolved.issuer != i {
		return pendingInteraction{}, errApprovalRequired
	}
	if err := requireApproval(pending.id, resolved); err != nil {
		return pendingInteraction{}, err
	}
	subject := resolved.approver
	if pending.hasLoginHint {
		subject = pending.loginHint
	}
	if err := i.checkReviewer(subject, pending, resolved, decisionTime); err != nil {
		return pendingInteraction{}, err
	}
	return pending, nil
}

func (i *Issuer) checkReviewer(subject string, pending pendingInteraction, resolved *approvalResolution, decisionTime time.Time) error {
	if _, known := i.knownSubjects[subject]; subject == "" || !known {
		return errApprovalForbidden
	}
	if subject != resolved.approver {
		if _, allowed := i.approverApprovesFor[resolved.approver][subject]; !allowed {
			return errApprovalForbidden
		}
	}
	if !pending.approverAuthenticationSatisfies(resolved, decisionTime) {
		return errApprovalAuthentication
	}
	return nil
}

func (p pendingInteraction) approverAuthenticationSatisfies(resolved *approvalResolution, decisionTime time.Time) bool {
	// The reference splits on ASCII spaces and ignores empty ACR choices.
	if strings.Trim(p.acrValues, " ") != "" &&
		(resolved.acr == "" || !slices.Contains(strings.Split(p.acrValues, " "), resolved.acr)) {
		return false
	}
	if !p.hasMaxAge && !p.forceFreshLogin {
		return true
	}
	var maxAge uint64 // A normalized login prompt alone requires age zero.
	if p.hasMaxAge {
		var err error
		maxAge, err = strconv.ParseUint(p.maxAge, 10, 53)
		if err != nil {
			return false
		}
	}
	now := decisionTime.Unix()
	return resolved.authTime >= 0 && resolved.authTime <= now && uint64(now-resolved.authTime) <= maxAge
}
