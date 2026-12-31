// Package issuer admits and recovers Mission snapshots through caller-owned storage.
package issuer

import (
	"context"
	"errors"
	"fmt"

	"mission-bound-authorization/kernel"
)

var (
	ErrDuplicate   = errors.New("mission ID or approval event ID already exists")
	ErrMissing     = errors.New("mission not found")
	ErrCorrupt     = errors.New("corrupt mission storage")
	ErrUnavailable = errors.New("mission storage unavailable")
)

// Store is the persistence needed by Issuer. Insert must atomically reject either
// duplicate key with ErrDuplicate, without changing existing rows or reserving
// unused keys. Lookup returns the approval key and exact bytes for the requested
// mission ID, or ErrMissing. Implementations classify corrupt and unavailable
// storage with ErrCorrupt and ErrUnavailable and preserve context errors.
// Returned bytes must remain stable while the caller reads them.
// The caller owns the store's lifetime; Issuer never opens or closes it.
type Store interface {
	Insert(ctx context.Context, id, approvalEventID string, snapshot []byte) error
	Lookup(ctx context.Context, id string) (approvalEventID string, snapshot []byte, err error)
}

// Issuer must not be copied after first use.
type Issuer struct {
	store     Store
	pending   pendingInteractions
	admission *kernel.SubmissionAdmission

	approvalCredentials approvalCredentials // nil by default: headless adjudication disabled

	// Trusted issuer policy, configured before use and read-only thereafter.
	knownSubjects       map[string]struct{}
	approverApprovesFor map[string]map[string]struct{} // approver -> subjects
}

// New uses the supplied, non-nil store.
func New(store Store) *Issuer { return &Issuer{store: store} }

type missionKeys struct {
	ID              string `json:"id"`
	ApprovalEventID string `json:"approval_event_id"`
}

// CreateMission stores the exact admitted bytes, deriving both indexes from the
// snapshot. A duplicate does not replace a record or replay approval.
func (i *Issuer) CreateMission(ctx context.Context, snapshot kernel.MissionSnapshot) error {
	wire, err := snapshot.MarshalJSON()
	if err != nil {
		return fmt.Errorf("create mission: %w", err)
	}
	var keys missionKeys
	if err := snapshot.DecodeView(&keys); err != nil {
		return fmt.Errorf("read mission keys: %w", err)
	}
	return i.store.Insert(ctx, keys.ID, keys.ApprovalEventID, wire)
}

// RecoverMission revalidates the stored bytes and checks both indexes.
// A recovered snapshot does not establish liveness or authenticate approval.
func (i *Issuer) RecoverMission(ctx context.Context, id string) (kernel.MissionSnapshot, error) {
	event, wire, err := i.store.Lookup(ctx, id)
	if err != nil {
		return kernel.MissionSnapshot{}, err
	}
	snapshot, err := kernel.ParseMissionSnapshot(wire)
	if err != nil {
		return kernel.MissionSnapshot{}, fmt.Errorf("%w: snapshot failed validation", ErrCorrupt)
	}
	var keys missionKeys
	if err := snapshot.DecodeView(&keys); err != nil || keys.ID != id || keys.ApprovalEventID != event {
		return kernel.MissionSnapshot{}, fmt.Errorf("%w: snapshot keys do not match row", ErrCorrupt)
	}
	return snapshot, nil
}
