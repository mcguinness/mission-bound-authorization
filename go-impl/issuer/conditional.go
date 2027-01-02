package issuer

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strconv"

	"mission-bound-authorization/kernel"
)

var (
	ErrStale                  = errors.New("stale mission revision")
	ErrConditionalUnsupported = errors.New("store does not support conditional writes")
)

// ConditionalStore is optional; existing create/recover stores need not implement it.
// CompareAndSwap atomically replaces only snapshot bytes for id when the stored
// bytes equal prior. It returns ErrMissing for an absent ID, ErrStale for a
// mismatch, and classifies failures like Store. No error may leave a partial
// revision. Both indexes remain unchanged. Implementations must not retain or
// modify the supplied slices. Exact comparison also binds authority and all
// other fields, not just state/version, to the observed revision.
// This is a trusted persistence port, not an admission API.
type ConditionalStore interface {
	Store
	CompareAndSwap(ctx context.Context, id string, prior, successor []byte) error
}

// CompareAndSwapState persists an already-decided state change, not a lifecycle
// operation. It does not authorize, evaluate expiry, project descendants, or
// publish events. Callers must not expose it as revoke/resume/etc. The issuer
// constructs the successor, changing only state and version. The exact observed
// snapshot must still be stored, so a same-version forged snapshot cannot replace
// authority. Unchanged states are refused rather than counted as revisions.
func (i *Issuer) CompareAndSwapState(ctx context.Context, prior kernel.MissionSnapshot, next kernel.MissionState) (kernel.MissionSnapshot, error) {
	fail := func(err error) (kernel.MissionSnapshot, error) { return kernel.MissionSnapshot{}, err }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	store, ok := i.store.(ConditionalStore)
	if !ok {
		return fail(ErrConditionalUnsupported)
	}
	if err := i.checkRecord(ctx, prior); err != nil {
		return fail(err)
	}
	wire, err := prior.MarshalJSON()
	if err != nil {
		return fail(err)
	}
	var view struct {
		ID      string              `json:"id"`
		State   kernel.MissionState `json:"state"`
		Version float64             `json:"version"`
	}
	if err := prior.DecodeView(&view); err != nil {
		return fail(err)
	}
	switch next {
	case kernel.StateActive, kernel.StateSuspended, kernel.StateRevoked, kernel.StateCompleted, kernel.StateExpired, kernel.StateSuperseded, kernel.StateCascaded:
	default:
		return fail(fmt.Errorf("invalid successor state"))
	}
	if next == view.State || view.Version >= 9007199254740991 {
		return fail(fmt.Errorf("state change requires a different state and an exactly incrementable version"))
	}
	// Patch only the two top-level value tokens, retaining every other byte.
	decoder := jsontext.NewDecoder(bytes.NewReader(wire))
	if _, err := decoder.ReadToken(); err != nil {
		return fail(err)
	}
	var successor []byte
	copied := int64(0)
	for decoder.PeekKind() != '}' {
		name, err := decoder.ReadToken()
		if err != nil {
			return fail(err)
		}
		key := name.String()
		value, err := decoder.ReadValue()
		if err != nil {
			return fail(err)
		}
		var replacement string
		switch key {
		case "state":
			replacement = strconv.Quote(string(next))
		case "version":
			replacement = strconv.FormatFloat(view.Version+1, 'f', -1, 64)
		default:
			continue
		}
		end := decoder.InputOffset()
		successor = append(successor, wire[copied:end-int64(len(value))]...)
		successor = append(successor, replacement...)
		copied = end
	}
	successor = append(successor, wire[copied:]...)
	snapshot, err := i.parseRecord(ctx, successor)
	if err != nil {
		return fail(err)
	}
	if err := i.checkRecord(ctx, snapshot); err != nil {
		return fail(err)
	}
	if err := store.CompareAndSwap(ctx, view.ID, wire, successor); err != nil {
		return fail(err)
	}
	return snapshot, nil
}
