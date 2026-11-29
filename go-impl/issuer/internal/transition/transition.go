// Package transition composes lifecycle decisions with issuer persistence.
package transition

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"mission-bound-authorization/internal/lifecycle"
	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

var ErrConflict = errors.New("mission lifecycle conflict")

// Apply persists due expiry before deciding op. A conflict does not undo expiry.
// Storage errors are returned as-is, with no result or automatic retry.
func Apply(ctx context.Context, i *issuer.Issuer, id string, op lifecycle.Operation, now time.Time) (kernel.MissionSnapshot, error) {
	current, err := i.RecoverMission(ctx, id)
	if err != nil {
		return kernel.MissionSnapshot{}, err
	}
	var view struct {
		State     string `json:"state"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := current.DecodeView(&view); err != nil {
		return kernel.MissionSnapshot{}, err
	}
	// Recovery already validated the deadline's syntax. Match admission's
	// normalization of lowercase RFC3339 separators without changing the wire.
	deadline, err := time.Parse(time.RFC3339Nano, strings.ToUpper(view.ExpiresAt))
	if err != nil {
		return kernel.MissionSnapshot{}, err
	}
	state := lifecycle.StateAfterExpiry(view.State, deadline, now)
	if state != view.State {
		current, err = i.CompareAndSwapState(ctx, current, kernel.MissionState(state))
		if err != nil {
			return kernel.MissionSnapshot{}, err
		}
	}

	next, ok := lifecycle.DecideOperation(state, op)
	if !ok {
		return kernel.MissionSnapshot{}, fmt.Errorf("%w: %s is not legal from %s", ErrConflict, op, state)
	}
	if next == state {
		return current, nil
	}
	return i.CompareAndSwapState(ctx, current, kernel.MissionState(next))
}
