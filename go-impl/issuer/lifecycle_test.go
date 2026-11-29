package issuer_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"mission-bound-authorization/internal/lifecycle"
	"mission-bound-authorization/issuer"
	"mission-bound-authorization/issuer/internal/transition"
	"mission-bound-authorization/kernel"
)

// Interpose between issuer recovery and the conditional write without a race.
type observedCAS struct {
	*conditionalMemory
	calls  int
	before func() error
}

func (s *observedCAS) CompareAndSwap(ctx context.Context, id string, prior, successor []byte) error {
	s.calls++
	if s.before != nil {
		if err := s.before(); err != nil {
			return err
		}
	}
	return s.conditionalMemory.CompareAndSwap(ctx, id, prior, successor)
}

func TestLifecycleTransitionAlternativeStore(t *testing.T) {
	deadline := time.Date(2010, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		op       lifecycle.Operation
		offset   time.Duration
		want     string // exact state/version token pair
		writes   int
		conflict bool
	}{
		{"resume before deadline", lifecycle.Resume, -time.Millisecond, `"state":"active","version":8`, 1, false},
		{"suspend no-op before deadline", lifecycle.Suspend, -time.Millisecond, `"state":"suspended","version":7`, 0, false},
		{"expire before refusing resume", lifecycle.Resume, 0, `"state":"expired","version":8`, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s, i, _, wire := seedSuspended(t)
			got, err := transition.Apply(ctx, i, "mission-one", tc.op, deadline.Add(tc.offset))
			if tc.conflict {
				if !errors.Is(err, transition.ErrConflict) || !strings.Contains(err.Error(), "resume is not legal from expired") {
					t.Fatalf("resume refusal: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			want := bytes.Replace(wire, []byte(`"state":"suspended","version":7`), []byte(tc.want), 1)
			if result, err := got.MarshalJSON(); tc.conflict != (err != nil) || (!tc.conflict && !bytes.Equal(result, want)) {
				t.Fatalf("unexpected result snapshot: %s (%v)", result, err)
			}
			if s.calls != tc.writes || !bytes.Equal(s.wire, want) || s.event != "event-one" {
				t.Fatalf("unexpected writes (%d), bytes or approval key", s.calls)
			}
		})
	}
}

func TestLifecycleTransitionFailedExpiry(t *testing.T) {
	deadline := time.Date(2010, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, failure := range []error{issuer.ErrStale, issuer.ErrUnavailable, context.DeadlineExceeded} {
		t.Run(failure.Error(), func(t *testing.T) {
			ctx := t.Context()
			s, i, prior, want := seedSuspended(t)
			if failure == issuer.ErrStale {
				// A different issuer commits revocation from the same revision.
				winner := issuer.New(s.conditionalMemory)
				s.before = func() error {
					_, err := winner.CompareAndSwapState(ctx, prior, kernel.StateRevoked)
					return err
				}
				want = bytes.Replace(want, []byte(`"state":"suspended","version":7`), []byte(`"state":"revoked","version":8`), 1)
			} else {
				s.before = func() error { return failure }
			}
			got, err := transition.Apply(ctx, i, "mission-one", lifecycle.Resume, deadline)
			if _, marshalErr := got.MarshalJSON(); err != failure || marshalErr == nil {
				t.Fatalf("expected only %v and no snapshot, got %v (marshal: %v)", failure, err, marshalErr)
			}
			if s.calls != 1 || !bytes.Equal(s.wire, want) {
				t.Fatalf("expiry retried or overwrote persisted bytes (calls: %d)", s.calls)
			}
		})
	}
}

func seedSuspended(t *testing.T) (*observedCAS, *issuer.Issuer, kernel.MissionSnapshot, []byte) {
	t.Helper()
	wire, _ := fixture(t)
	wire = bytes.Replace(wire, []byte(`"state":"active","version":1`), []byte(`"state":"suspended","version":7`), 1)
	prior, err := kernel.ParseMissionSnapshot(wire)
	if err != nil {
		t.Fatal(err)
	}
	s := &observedCAS{conditionalMemory: &conditionalMemory{testStore: &testStore{}}}
	i := issuer.New(s)
	if err := i.CreateMission(t.Context(), prior); err != nil {
		t.Fatal(err)
	}
	return s, i, prior, wire
}
