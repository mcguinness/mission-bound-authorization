package kernel

import "time"

type lifecycleOperation string

const (
	operationSuspend  lifecycleOperation = "suspend"
	operationResume   lifecycleOperation = "resume"
	operationRevoke   lifecycleOperation = "revoke"
	operationComplete lifecycleOperation = "complete"
)

// stateAfterExpiry compares the effective record deadline at millisecond precision.
func stateAfterExpiry(state MissionState, deadline, now time.Time) MissionState {
	if (state == StateActive || state == StateSuspended) && deadline.UnixMilli() <= now.UnixMilli() {
		return StateExpired
	}
	return state
}

// decideLifecycleOperation assumes expiry has already been evaluated. An
// unchanged state with ok=true is a no-op; a conflict returns no usable state.
func decideLifecycleOperation(state MissionState, op lifecycleOperation) (next MissionState, ok bool) {
	switch op {
	case operationSuspend:
		if state == StateActive || state == StateSuspended {
			return StateSuspended, true
		}
	case operationResume:
		if state == StateSuspended {
			return StateActive, true
		}
	case operationRevoke:
		if state == StateActive || state == StateSuspended || state == StateRevoked {
			return StateRevoked, true
		}
	case operationComplete:
		if state == StateActive || state == StateSuspended || state == StateCompleted {
			return StateCompleted, true
		}
	}
	return "", false
}
