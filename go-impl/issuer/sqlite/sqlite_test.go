package sqlite

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"mission-bound-authorization/core"
	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

const (
	missionID = "msn_'quoted"
	eventID   = "event-'one"
)

func fixture(t *testing.T, id, event string, version int) ([]byte, kernel.MissionSnapshot) {
	t.Helper()
	const issuer = "https://as.example.com"
	const intent = `{"goal":"Pay invoices","target_resources":["https://erp.example.com"],"expires_at":"2010-01-02T00:00:00Z"}`
	const authority = `[{"resource":"https://erp.example.com","type":"mission_resource_access","actions":["payments:invoice.read"],"unused":[1e-1,9223372036854775809]}]`
	anchor := func(typ, value string) string {
		t.Helper()
		hash, err := core.ComputeAnchor(typ, issuer, jsontext.Value(value))
		if err != nil {
			t.Fatal(err)
		}
		return string(hash)
	}
	root := anchor(core.TypeAuthoritySet, authority)
	wire := fmt.Appendf(nil, `
{
  "id":%q,"issuer":%q,"intent":%s,"authority_set":%s,"intent_hash":%q,"authority_hash":%q,
  "subject":{"iss":%q,"sub":"alice"},"approver":{"iss":%q,"sub":"bob"},
  "approval_basis":{"type":"direct","consent_principal":{"iss":%q,"sub":"bob"},
    "activation":{"approval_event_id":%q},"activation_actor":{"iss":%q,"sub":"bob"},"root_commitment":%q},
  "authority_source":{"type":"user_delegated"},"client_id":"ap-agent","policy_version":"policy-v1",
  "approval_event_id":%q,"created_at":"2010-01-01T00:00:00Z","expires_at":"2010-01-01T12:00:00Z",
  "state":"active","version":%d,"derivation_limit":null,"derivation_count":0,"grant_id":null,"status_list_idx":null
}
`, id, issuer, intent, authority, anchor(core.TypeIntent, intent), root, issuer, issuer, issuer, event, issuer, root, event, version)
	snapshot, err := kernel.ParseMissionSnapshot(wire)
	if err != nil {
		t.Fatal(err)
	}
	return wire, snapshot
}

type testIssuer struct {
	*issuer.Issuer
	*Store
}

func openTestIssuer(t *testing.T, path string) *testIssuer {
	t.Helper()
	i, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := i.Close(); err != nil {
			t.Error(err)
		}
	})
	return &testIssuer{Issuer: issuer.New(i), Store: i}
}

func requireExact(t *testing.T, i *testIssuer, id string, want []byte) {
	t.Helper()
	snapshot, err := i.RecoverMission(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := snapshot.MarshalJSON()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("recovered bytes differ: %v\ngot  %q\nwant %q", err, got, want)
	}
}

func TestRestart(t *testing.T) {
	const childPath = "C15_TEST_CHILD_DB"
	want, snapshot := fixture(t, missionID, eventID, 1)
	if path := os.Getenv(childPath); path != "" {
		i := openTestIssuer(t, path)
		if err := i.CreateMission(t.Context(), snapshot); err != nil {
			t.Fatal(err)
		}
		return // Test cleanup closes SQLite before the child process exits.
	}
	path := filepath.Join(t.TempDir(), "issuer ?#%.sqlite")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), executable, "-test.run=^TestRestart$")
	child.Env = append(os.Environ(), childPath+"="+path)
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("writer process: %v\n%s", err, out)
	}
	i := openTestIssuer(t, path)
	requireExact(t, i, missionID, want)
	if err := i.CreateMission(t.Context(), snapshot); !errors.Is(err, issuer.ErrDuplicate) {
		t.Fatalf("recreate after restart = %v", err)
	}
	requireExact(t, i, missionID, want)
}

func TestCreateRejectsIndependentConflicts(t *testing.T) {
	i := openTestIssuer(t, filepath.Join(t.TempDir(), "issuer.sqlite"))
	ctx := t.Context()
	if err := i.CreateMission(ctx, kernel.MissionSnapshot{}); err == nil {
		t.Fatal("zero snapshot was accepted")
	}
	original, snapshot := fixture(t, missionID, eventID, 1)
	if err := i.CreateMission(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, id, event string }{
		{"mission ID only", missionID, "unused-event"},
		{"approval event only", "unused-id", eventID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, candidate := fixture(t, tc.id, tc.event, 2)
			if err := i.CreateMission(t.Context(), candidate); !errors.Is(err, issuer.ErrDuplicate) {
				t.Fatalf("duplicate create = %v", err)
			}
			requireExact(t, i, missionID, original)
		})
	}
	_, err := i.RecoverMission(ctx, "unused-id")
	if !errors.Is(err, issuer.ErrMissing) {
		t.Fatalf("failed insert left a row: %v", err)
	}
	wire, bothNew := fixture(t, "unused-id", "unused-event", 1)
	if err := i.CreateMission(ctx, bothNew); err != nil {
		t.Fatalf("failed inserts reserved an unused key: %v", err)
	}
	requireExact(t, i, "unused-id", wire)
}

func TestRecoveryFailures(t *testing.T) {
	wire, _ := fixture(t, missionID, eventID, 1)
	tampered := bytes.Replace(wire, []byte(`"payments:invoice.read"`), []byte(`"payments:invoice.write"`), 1)
	for _, tc := range []struct {
		name, query, lookup string
		value               any
	}{
		{"malformed snapshot", "UPDATE missions SET snapshot = ?", missionID, []byte(`{`)},
		{"commitment mismatch", "UPDATE missions SET snapshot = ?", missionID, tampered},
		{"mission key mismatch", "UPDATE missions SET id = ?", "wrong-id", "wrong-id"},
		{"approval key mismatch", "UPDATE missions SET approval_event_id = ?", missionID, "wrong-event"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := openTestIssuer(t, filepath.Join(t.TempDir(), "issuer.sqlite"))
			ctx := t.Context()
			_, snapshot := fixture(t, missionID, eventID, 1)
			if err := i.CreateMission(ctx, snapshot); err != nil {
				t.Fatal(err)
			}
			if _, err := i.db.ExecContext(ctx, tc.query, tc.value); err != nil {
				t.Fatal(err)
			}
			got, err := i.RecoverMission(ctx, tc.lookup)
			if _, marshalErr := got.MarshalJSON(); !errors.Is(err, issuer.ErrCorrupt) || marshalErr == nil {
				t.Fatalf("corrupt recovery: %v, snapshot marshal: %v", err, marshalErr)
			}
		})
	}
	i := openTestIssuer(t, filepath.Join(t.TempDir(), "issuer.sqlite"))
	// A failed DB operation is not evidence of a missing row.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := i.RecoverMission(ctx, missionID); !errors.Is(err, issuer.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("unavailable recovery = %v", err)
	}
}

func TestStorageContextAndClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "issuer.sqlite")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if s, err := Open(ctx, path); s != nil || !errors.Is(err, issuer.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled open = %v, %v", s, err)
	}
	i := openTestIssuer(t, path)
	_, snapshot := fixture(t, missionID, eventID, 1)
	if err := i.CreateMission(ctx, snapshot); !errors.Is(err, issuer.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled insert = %v", err)
	}
	if _, err := i.RecoverMission(t.Context(), missionID); !errors.Is(err, issuer.ErrMissing) {
		t.Fatalf("canceled insert left a row: %v", err)
	}
	if err := i.Close(); err != nil {
		t.Fatal(err)
	}
	if err := i.CreateMission(t.Context(), snapshot); !errors.Is(err, issuer.ErrUnavailable) {
		t.Fatalf("closed insert = %v", err)
	}
	if _, err := i.RecoverMission(t.Context(), missionID); !errors.Is(err, issuer.ErrUnavailable) {
		t.Fatalf("closed lookup = %v", err)
	}
}

func TestOpenFailures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "not-a-database.sqlite")
	if err := os.WriteFile(path, []byte("not a SQLite database"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		want error
	}{
		{path, issuer.ErrCorrupt},
		{"", issuer.ErrUnavailable},
		{filepath.Join(dir, "absent-directory", "issuer.sqlite"), issuer.ErrUnavailable},
	} {
		i, err := Open(t.Context(), tc.path)
		if i != nil {
			_ = i.Close()
		}
		if i != nil || !errors.Is(err, tc.want) {
			t.Fatalf("Open(%q) = %v; want %v", tc.path, err, tc.want)
		}
	}
}
