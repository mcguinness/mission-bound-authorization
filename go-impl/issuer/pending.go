package issuer

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"sync"
	"time"

	"mission-bound-authorization/kernel"
)

var (
	errPendingDuplicate = errors.New("pending interaction ID already bound")
	errPendingMissing   = errors.New("pending interaction not found")
)

// Retain the admitted inner Intent and separate proposal as immutable bytes.
// Each lookup returns a value, not a mutable alias to issuer state.
type pendingInteraction struct {
	id               string
	intent, proposal string // Empty proposal means absent, not an admitted [].
}

type pendingInteractions struct {
	mu   sync.RWMutex
	byID map[string]pendingInteraction
}

// admitPending binds the ID assigned by the issuer's interaction machinery,
// never a client-selected or recycled ID. The other two arguments are the
// separate pushed parameter values, not an authentication result.
func (i *Issuer) admitPending(ctx context.Context, id string, submission, proposal []byte, now time.Time) error {
	if id == "" {
		return errors.New("pending interaction ID required")
	}
	const maxSubmissionBytes = 64 << 10
	if len(submission) > maxSubmissionBytes {
		return fmt.Errorf("mission_intent exceeds %d bytes", maxSubmissionBytes)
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
		if err := kernel.ValidatePaymentProposal(ctx, proposal, intent.TargetResources); err != nil {
			return err
		}
	}

	p := &i.pending
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, exists := p.byID[id]; exists {
		return errPendingDuplicate
	}
	if p.byID == nil {
		p.byID = make(map[string]pendingInteraction)
	}
	p.byID[id] = pendingInteraction{id: id, intent: string(envelope.Intent), proposal: string(proposal)}
	return nil
}

// lookupPending supplies disclosure data to a trusted internal caller. It is
// not an approver session lookup or permission to disclose over a service API.
func (i *Issuer) lookupPending(id string) (pendingInteraction, error) {
	p := &i.pending
	p.mu.RLock()
	defer p.mu.RUnlock()
	pending, ok := p.byID[id]
	if !ok {
		return pendingInteraction{}, errPendingMissing
	}
	return pending, nil
}

// pendingForApproval checks only the C18 prerequisite over retained context.
// It takes no replacement Intent, proposal, or caller-supplied commitments.
func (i *Issuer) pendingForApproval(id string, resolved *approvalResolution) (pendingInteraction, error) {
	pending, err := i.lookupPending(id)
	if err != nil {
		return pendingInteraction{}, err
	}
	if resolved == nil || resolved.issuer != i {
		return pendingInteraction{}, errApprovalRequired
	}
	if err := requireApproval(pending.id, resolved); err != nil {
		return pendingInteraction{}, err
	}
	return pending, nil
}
