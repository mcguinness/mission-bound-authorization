package sqlite

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"mission-bound-authorization/issuer"
	"mission-bound-authorization/issuer/internal/archivetest"
	"mission-bound-authorization/kernel"
)

func TestConditionalTwoHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c15.sqlite")
	a, b := openTestIssuer(t, path), openTestIssuer(t, path)
	wire, snapshot := fixture(t, missionID, eventID, 7)
	if err := a.CreateMission(t.Context(), snapshot); err != nil {
		t.Fatal(err)
	}
	priorA, err := a.RecoverMission(t.Context(), missionID)
	if err != nil {
		t.Fatal(err)
	}
	priorB, err := b.RecoverMission(t.Context(), missionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.CompareAndSwapState(t.Context(), priorA, kernel.StateRevoked); err != nil {
		t.Fatal(err)
	}
	if _, err := b.CompareAndSwapState(t.Context(), priorB, kernel.StateSuspended); !errors.Is(err, issuer.ErrStale) {
		t.Fatalf("loser: %v", err)
	}
	want := bytes.Replace(bytes.Replace(wire, []byte(`"state":"active"`), []byte(`"state":"revoked"`), 1), []byte(`"version":7`), []byte(`"version":8`), 1)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestIssuer(t, path)
	requireExact(t, reopened, missionID, want)
	_, duplicate := fixture(t, "another", eventID, 1)
	if err := reopened.CreateMission(t.Context(), duplicate); !errors.Is(err, issuer.ErrDuplicate) {
		t.Fatalf("approval key lost: %v", err)
	}
	if err := reopened.Store.CompareAndSwap(t.Context(), "absent", wire, want); !errors.Is(err, issuer.ErrMissing) {
		t.Fatalf("missing: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := reopened.Store.CompareAndSwap(ctx, missionID, want, wire); !errors.Is(err, context.Canceled) || !errors.Is(err, issuer.ErrUnavailable) {
		t.Fatalf("context: %v", err)
	}
	// A storage failure during UPDATE cannot leave a changed BLOB or version.
	if _, err := reopened.db.ExecContext(t.Context(), `CREATE TRIGGER refuse_update BEFORE UPDATE ON missions BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	current, err := reopened.RecoverMission(t.Context(), missionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.CompareAndSwapState(t.Context(), current, kernel.StateSuspended); !errors.Is(err, issuer.ErrUnavailable) {
		t.Fatalf("failure: %v", err)
	}
	requireExact(t, reopened, missionID, want)
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Store.CompareAndSwap(t.Context(), missionID, want, wire); !errors.Is(err, issuer.ErrUnavailable) {
		t.Fatalf("closed: %v", err)
	}
}

func TestConcurrentConditionalHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "race.sqlite")
	a, b := openTestIssuer(t, path), openTestIssuer(t, path)
	wire, prior := fixture(t, missionID, eventID, 7)
	if err := a.CreateMission(t.Context(), prior); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for n, i := range []*testIssuer{a, b} {
		go func() {
			<-start
			next := []kernel.MissionState{kernel.StateRevoked, kernel.StateSuspended}[n]
			_, err := i.CompareAndSwapState(t.Context(), prior, next)
			results <- err
		}()
	}
	close(start)
	successes := 0
	for range 2 {
		err := <-results
		if err == nil {
			successes++
		} else if !errors.Is(err, issuer.ErrStale) {
			t.Fatalf("concurrent write: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("winners: %d", successes)
	}
	recovered, err := a.RecoverMission(t.Context(), missionID)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := recovered.MarshalJSON()
	revoked := bytes.Replace(bytes.Replace(wire, []byte(`"state":"active"`), []byte(`"state":"revoked"`), 1), []byte(`"version":7`), []byte(`"version":8`), 1)
	suspended := bytes.Replace(revoked, []byte(`"state":"revoked"`), []byte(`"state":"suspended"`), 1)
	if !bytes.Equal(got, revoked) && !bytes.Equal(got, suspended) {
		t.Fatal("partial or repeated revision")
	}
}

func TestConfiguredArchive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.sqlite")
	var store *Store
	archivetest.Check(t, func() issuer.ConditionalStore {
		if store != nil {
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
		}
		store = openTestIssuer(t, path).Store
		return store
	})
}
