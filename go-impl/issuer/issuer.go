// Package issuer retains pending requests and stores Mission snapshots.
//
// # Submit and preview
//
// Use [NewSubmissions] for bounded in-memory intake with precompiled rules.
// [NewWithSubmissions] combines legacy intake and optional persistence.
// The host authorizes disclosure before [Issuer.Submission] or
// [Issuer.DeriveCandidate]. The interaction ID alone proves no entitlement.
// For standalone validation and preview use [kernel.CompileSubmission].
//
// # Archive and recover
//
// Use [NewArchive] for configured records or [New] for legacy payment storage.
// Supply a caller-owned [Store] for [Issuer.CreateMission] and
// [Issuer.RecoverMission]. This path stores admitted snapshots separately
// from pending requests. Neither submission nor storage approves a Mission.
package issuer

import (
	"context"
	"crypto/sha256"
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
	store   Store
	archive *archiveRules
	pending Submissions

	approvalCredentials approvalCredentials // nil by default: headless adjudication disabled

	// Trusted issuer policy, configured before use and read-only thereafter.
	tickets             map[[sha256.Size]byte]*submissionTicket
	verifySubmission    submissionVerifier
	knownSubjects       map[string]struct{}
	approverApprovesFor map[string]map[string]struct{} // approver -> subjects
}

// New uses the supplied store. Without a store CreateMission and RecoverMission
// return [ErrUnavailable] and conditional writes return [ErrConditionalUnsupported].
func New(store Store) *Issuer { return &Issuer{store: store} }

type missionKeys struct {
	ID              string `json:"id"`
	ApprovalEventID string `json:"approval_event_id"`
}

// CreateMission stores the exact admitted bytes, deriving both indexes from the
// snapshot. A duplicate does not replace a record or replay approval.
func (i *Issuer) CreateMission(ctx context.Context, snapshot kernel.MissionSnapshot) error {
	if i.store == nil {
		return ErrUnavailable
	}
	wire, err := snapshot.MarshalJSON()
	if err != nil {
		return fmt.Errorf("create mission: %w", err)
	}
	var keys missionKeys
	if err := snapshot.DecodeView(&keys); err != nil {
		return fmt.Errorf("read mission keys: %w", err)
	}
	if err := i.checkRecord(ctx, snapshot); err != nil {
		return err
	}
	return i.store.Insert(ctx, keys.ID, keys.ApprovalEventID, wire)
}

// RecoverMission revalidates the stored bytes and checks both indexes.
// [New] and [NewWithSubmissions] use payment defaults. [NewArchive] also
// requires provenance and can return [ErrUntrustedRecord].
// A missing ID returns [ErrMissing]. Invalid bytes or mismatched indexes
// return [ErrCorrupt]. Recovery writes nothing and establishes neither
// liveness nor approval authenticity.
func (i *Issuer) RecoverMission(ctx context.Context, id string) (kernel.MissionSnapshot, error) {
	if i.store == nil {
		return kernel.MissionSnapshot{}, ErrUnavailable
	}
	event, wire, err := i.store.Lookup(ctx, id)
	if err != nil {
		return kernel.MissionSnapshot{}, err
	}
	snapshot, err := i.parseRecord(ctx, wire)
	if err != nil {
		if ctx.Err() != nil {
			return kernel.MissionSnapshot{}, ctx.Err()
		}
		return kernel.MissionSnapshot{}, fmt.Errorf("%w: snapshot failed validation", ErrCorrupt)
	}
	var keys missionKeys
	if err := snapshot.DecodeView(&keys); err != nil || keys.ID != id || keys.ApprovalEventID != event {
		return kernel.MissionSnapshot{}, fmt.Errorf("%w: snapshot keys do not match row", ErrCorrupt)
	}
	if err := i.checkRecord(ctx, snapshot); err != nil {
		return kernel.MissionSnapshot{}, err
	}
	return snapshot, nil
}
