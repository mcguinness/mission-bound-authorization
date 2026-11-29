package lifecycle

import "time"

const (
	StateActive     = "active"
	StateSuspended  = "suspended"
	StateRevoked    = "revoked"
	StateExpired    = "expired"
	StateCompleted  = "completed"
	StateSuperseded = "superseded"
	StateCascaded   = "cascaded"
)

type Operation string

const (
	Suspend  Operation = "suspend"
	Resume   Operation = "resume"
	Revoke   Operation = "revoke"
	Complete Operation = "complete"
)

// StateAfterExpiry compares the effective record deadline at millisecond precision.
func StateAfterExpiry(state string, deadline, now time.Time) string {
	if (state == StateActive || state == StateSuspended) && deadline.UnixMilli() <= now.UnixMilli() {
		return StateExpired
	}
	return state
}

// DecideOperation assumes expiry has already been evaluated. An unchanged state
// with ok=true is a no-op; a conflict returns no usable state.
func DecideOperation(state string, op Operation) (next string, ok bool) {
	switch op {
	case Suspend:
		if state == StateActive || state == StateSuspended {
			return StateSuspended, true
		}
	case Resume:
		if state == StateSuspended {
			return StateActive, true
		}
	case Revoke:
		if state == StateActive || state == StateSuspended || state == StateRevoked {
			return StateRevoked, true
		}
	case Complete:
		if state == StateActive || state == StateSuspended || state == StateCompleted {
			return StateCompleted, true
		}
	}
	return "", false
}
