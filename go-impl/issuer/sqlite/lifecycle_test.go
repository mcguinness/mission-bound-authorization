package sqlite

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mission-bound-authorization/internal/lifecycle"
	"mission-bound-authorization/issuer"
	"mission-bound-authorization/issuer/internal/transition"
	"mission-bound-authorization/kernel"
)

func TestLifecycleExpiryBeforeResume(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "expiry.sqlite")
	i := openTestIssuer(t, path)
	wire, _ := fixture(t, missionID, eventID, 7)
	wire = bytes.Replace(wire, []byte(`"state":"active"`), []byte(`"state":"suspended"`), 1)
	wire = bytes.Replace(wire, []byte(`"expires_at":"2010-01-01T12:00:00Z"`), []byte(`"expires_at":"2010-01-01t13:00:00.0005+01:00"`), 1)
	prior, err := kernel.ParseMissionSnapshot(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := i.CreateMission(ctx, prior); err != nil {
		t.Fatal(err)
	}
	// Same Unix millisecond as the admitted deadline, before the requested deadline.
	now := time.Date(2010, 1, 1, 12, 0, 0, 0, time.UTC)
	resume := func(i *testIssuer) error {
		got, err := transition.Apply(ctx, i.Issuer, missionID, lifecycle.Resume, now)
		if _, marshalErr := got.MarshalJSON(); marshalErr == nil {
			t.Fatal("refused resume returned a snapshot")
		}
		return err
	}

	// Force a real UPDATE failure after recovery. Refusal must not claim expiry.
	if _, err := i.db.ExecContext(ctx, `CREATE TRIGGER refuse_expiry BEFORE UPDATE ON missions BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := resume(i); !errors.Is(err, issuer.ErrUnavailable) || errors.Is(err, transition.ErrConflict) {
		t.Fatalf("failed expiry: %v", err)
	}
	requireExact(t, i, missionID, wire)
	if _, err := i.db.ExecContext(ctx, `DROP TRIGGER refuse_expiry`); err != nil {
		t.Fatal(err)
	}
	want := bytes.Replace(wire, []byte(`"state":"suspended","version":7`), []byte(`"state":"expired","version":8`), 1)
	assertExpiredRefusal := func(i *testIssuer) {
		t.Helper()
		if err := resume(i); !errors.Is(err, transition.ErrConflict) || !strings.Contains(err.Error(), "resume is not legal from expired") {
			t.Fatalf("resume refusal: %v", err)
		}
		requireExact(t, i, missionID, want)
	}
	assertExpiredRefusal(i)
	if err := i.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := openTestIssuer(t, path)
	requireExact(t, reopened, missionID, want)
	assertExpiredRefusal(reopened)
	_, duplicate := fixture(t, "another", eventID, 1)
	if err := reopened.CreateMission(ctx, duplicate); !errors.Is(err, issuer.ErrDuplicate) {
		t.Fatalf("approval key lost: %v", err)
	}
}
