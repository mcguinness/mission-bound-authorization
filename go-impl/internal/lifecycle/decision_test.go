package lifecycle

import (
	"testing"
	"time"
)

func TestStateAfterExpiry(t *testing.T) {
	deadline := time.Unix(1_700_000_000, 500)
	for _, state := range []string{StateActive, StateSuspended} {
		for _, tc := range []struct {
			name   string
			offset time.Duration
			want   string
		}{
			{"before", -time.Millisecond, state},
			{"equal", 0, StateExpired},
			{"after", time.Millisecond, StateExpired},
			{"same_millisecond_one_nanosecond_before", -time.Nanosecond, StateExpired},
		} {
			t.Run(string(state)+"/"+tc.name, func(t *testing.T) {
				if got := StateAfterExpiry(state, deadline, deadline.Add(tc.offset)); got != tc.want {
					t.Errorf("StateAfterExpiry(%q, deadline, deadline + %s) = %q, want %q", state, tc.offset, got, tc.want)
				}
			})
		}
	}

	for _, state := range []string{
		StateRevoked, StateExpired, StateCompleted, StateSuperseded, StateCascaded, "future", "",
	} {
		if got := StateAfterExpiry(state, deadline, deadline.Add(time.Millisecond)); got != state {
			t.Errorf("StateAfterExpiry(%q, deadline, after deadline) = %q, want unchanged state", state, got)
		}
	}
}

func TestDueSuspendedMissionCannotResume(t *testing.T) {
	deadline := time.Unix(1_700_000_000, 0)
	state := StateAfterExpiry(StateSuspended, deadline, deadline)
	if next, ok := DecideOperation(state, Resume); next != "" || ok {
		t.Errorf("resume after expiry = (%q, %t), want conflict", next, ok)
	}
}

func TestDecideLifecycleOperation(t *testing.T) {
	// Expected cells are transcribed from the frozen reference, independently
	// of the implementation constants and branches. Empty means conflict.
	ops := [...]Operation{"suspend", "resume", "revoke", "complete"}
	matrix := []struct {
		state string
		want  [len(ops)]string
	}{
		{"active", [len(ops)]string{"suspended", "", "revoked", "completed"}},
		{"suspended", [len(ops)]string{"suspended", "active", "revoked", "completed"}},
		{"revoked", [len(ops)]string{"", "", "revoked", ""}},
		{"completed", [len(ops)]string{"", "", "", "completed"}},
		{"expired", [len(ops)]string{}},
		{"superseded", [len(ops)]string{}},
		{"cascaded", [len(ops)]string{}},
	}

	check := func(t *testing.T, state string, op Operation, want string) {
		t.Helper()
		wantOK := want != ""
		if next, ok := DecideOperation(state, op); next != want || ok != wantOK {
			t.Errorf("DecideOperation(%q, %q) = (%q, %t), want (%q, %t)", state, op, next, ok, want, wantOK)
		}
	}

	for _, row := range matrix {
		for i, op := range ops {
			t.Run(string(row.state)+"/"+string(op), func(t *testing.T) {
				check(t, row.state, op, row.want[i])
			})
		}
	}

	for _, tc := range []struct {
		name  string
		state string
		op    Operation
	}{
		{"empty_state", "", "suspend"},
		{"unknown_state", "future", "resume"},
		{"empty_operation", "active", ""},
		{"unknown_operation", "suspended", "toString"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, tc.state, tc.op, "")
		})
	}
}
