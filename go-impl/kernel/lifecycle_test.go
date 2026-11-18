package kernel

import "testing"

func TestDecideLifecycleOperation(t *testing.T) {
	// Expected cells are transcribed from the frozen reference, independently
	// of the implementation constants and branches. Empty means conflict.
	ops := [...]lifecycleOperation{"suspend", "resume", "revoke", "complete"}
	matrix := []struct {
		state MissionState
		want  [len(ops)]MissionState
	}{
		{"active", [len(ops)]MissionState{"suspended", "", "revoked", "completed"}},
		{"suspended", [len(ops)]MissionState{"suspended", "active", "revoked", "completed"}},
		{"revoked", [len(ops)]MissionState{"", "", "revoked", ""}},
		{"completed", [len(ops)]MissionState{"", "", "", "completed"}},
		{"expired", [len(ops)]MissionState{}},
		{"superseded", [len(ops)]MissionState{}},
		{"cascaded", [len(ops)]MissionState{}},
	}

	check := func(t *testing.T, state MissionState, op lifecycleOperation, want MissionState) {
		t.Helper()
		wantOK := want != ""
		if next, ok := decideLifecycleOperation(state, op); next != want || ok != wantOK {
			t.Errorf("decideLifecycleOperation(%q, %q) = (%q, %t), want (%q, %t)", state, op, next, ok, want, wantOK)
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
		state MissionState
		op    lifecycleOperation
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
