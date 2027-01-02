package issuer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"time"
)

// Provision a bounded set before serving. Only spent changes during use,
// under the owning issuer's pending lock. No recovery across restarts.
type submissionTicket struct {
	owner       *Issuer
	request     pushedRequest
	identity    submissionIdentity
	from, until time.Time
	spent       bool
}

// The trusted host establishes the identities and their relationship before
// issuing this one-request bearer credential. Deliver it confidentially.
func (i *Issuer) provisionTicket(request pushedRequest, identity submissionIdentity, from, until time.Time) (string, error) {
	if i.verifySubmission != nil || i.pending.admission == nil || !identity.valid() || request.id == "" || from.IsZero() || !from.Before(until) ||
		len(request.envelope) > 64<<10 || len(request.proposal) > 64<<10 {
		return "", errSubmissionIdentity
	}
	token := rand.Text()
	key := sha256.Sum256([]byte(token))
	if i.tickets == nil {
		i.tickets = make(map[[sha256.Size]byte]*submissionTicket)
	}
	if i.tickets[key] != nil {
		return "", errSubmissionIdentity
	}
	i.tickets[key] = &submissionTicket{owner: i, request: request, identity: identity, from: from, until: until}
	return token, nil
}

func (i *Issuer) admitTicket(ctx context.Context, token, id string, envelope, proposal []byte, params pendingParameters) error {
	if token == "" || len(token) > 256 || i.pending.admission == nil || i.verifySubmission != nil {
		return errSubmissionIdentity
	}
	ticket := i.tickets[sha256.Sum256([]byte(token))]
	if ticket == nil || ticket.owner != i {
		return errSubmissionIdentity
	}
	return i.pending.admitPending(ctx, id, envelope, proposal, params, time.Now(), nil, ticket)
}

func (t *submissionTicket) current(at time.Time) bool {
	return !at.Before(t.from) && at.Before(t.until)
}

func (t *submissionTicket) verify(_ context.Context, request pushedRequest, at time.Time) (submissionIdentity, error) {
	if !t.current(at) || request != t.request {
		return submissionIdentity{}, errSubmissionIdentity
	}
	return t.identity, nil
}
