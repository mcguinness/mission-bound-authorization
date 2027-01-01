package issuer_test

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"testing"

	"mission-bound-authorization/core"
	"mission-bound-authorization/issuer"
	"mission-bound-authorization/issuer/internal/archivetest"
	"mission-bound-authorization/kernel"
)

// testStore deliberately knows nothing about Mission validation.
type testStore struct {
	id, event   string
	wire        []byte
	insertCalls int
	err         error
}

func (s *testStore) Insert(_ context.Context, id, event string, wire []byte) error {
	s.insertCalls++
	if s.err != nil {
		return s.err
	}
	s.id, s.event, s.wire = id, event, bytes.Clone(wire)
	return nil
}

func (s *testStore) Lookup(_ context.Context, _ string) (string, []byte, error) {
	return s.event, s.wire, s.err
}

func fixture(t *testing.T) ([]byte, kernel.MissionSnapshot) {
	t.Helper()
	const as = "https://as.example.com"
	const intent = `{"goal":"Pay invoices","target_resources":["https://erp.example.com"],"expires_at":"2010-01-02T00:00:00Z"}`
	const authority = `[{"resource":"https://erp.example.com","type":"mission_resource_access","actions":["payments:invoice.read"],"unused":[1e-1,9223372036854775809]}]`
	anchor := func(typ, value string) string {
		t.Helper()
		hash, err := core.ComputeAnchor(typ, as, jsontext.Value(value))
		if err != nil {
			t.Fatal(err)
		}
		return string(hash)
	}
	root := anchor(core.TypeAuthoritySet, authority)
	wire := fmt.Appendf(nil, `
{
  "id":"mission-one","issuer":%q,"intent":%s,"authority_set":%s,"intent_hash":%q,"authority_hash":%q,
  "subject":{"iss":%q,"sub":"alice"},"approver":{"iss":%q,"sub":"bob"},
  "approval_basis":{"type":"direct","consent_principal":{"iss":%q,"sub":"bob"},
    "activation":{"approval_event_id":"event-one"},"activation_actor":{"iss":%q,"sub":"bob"},"root_commitment":%q},
  "authority_source":{"type":"user_delegated"},"client_id":"ap-agent","policy_version":"policy-v1",
  "approval_event_id":"event-one","created_at":"2010-01-01T00:00:00Z","expires_at":"2010-01-01T12:00:00Z",
  "state":"active","version":1,"derivation_limit":null,"derivation_count":0,"grant_id":null,"status_list_idx":null
}
`, as, intent, authority, anchor(core.TypeIntent, intent), root, as, as, as, as, root)
	snapshot, err := kernel.ParseMissionSnapshot(wire)
	if err != nil {
		t.Fatal(err)
	}
	return wire, snapshot
}

func TestAlternativeStore(t *testing.T) {
	wire, snapshot := fixture(t)
	s := &testStore{}
	i := issuer.New(s)
	if err := i.CreateMission(t.Context(), kernel.MissionSnapshot{}); err == nil || s.insertCalls != 0 {
		t.Fatalf("empty snapshot reached storage: %v, calls %d", err, s.insertCalls)
	}
	if err := i.CreateMission(t.Context(), snapshot); err != nil {
		t.Fatal(err)
	}
	if s.id != "mission-one" || s.event != "event-one" || !bytes.Equal(s.wire, wire) {
		t.Fatal("insert did not derive keys and preserve bytes")
	}
	recovered, err := issuer.New(s).RecoverMission(t.Context(), s.id)
	if err != nil {
		t.Fatal(err)
	}
	s.wire[0] = 'x'
	got, err := recovered.MarshalJSON()
	if err != nil || !bytes.Equal(got, wire) {
		t.Fatal("recovery did not own exact bytes")
	}
	for _, tc := range []struct {
		name, id, event string
		wire            []byte
	}{
		{"malformed", "mission-one", "event-one", []byte(`{`)},
		{"commitment", "mission-one", "event-one", bytes.Replace(wire, []byte("payments:invoice.read"), []byte("payments:invoice.write"), 1)},
		{"mission index", "other", "event-one", wire},
		{"approval index", "mission-one", "other", wire},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.event, s.wire = tc.event, tc.wire
			got, err := i.RecoverMission(t.Context(), tc.id)
			if _, marshalErr := got.MarshalJSON(); !errors.Is(err, issuer.ErrCorrupt) || marshalErr == nil {
				t.Fatalf("invalid recovery: %v, marshal: %v", err, marshalErr)
			}
		})
	}
	for _, want := range []error{issuer.ErrDuplicate, issuer.ErrMissing, issuer.ErrCorrupt, fmt.Errorf("%w: %w", issuer.ErrUnavailable, context.Canceled)} {
		s.err = want
		if err := i.CreateMission(t.Context(), snapshot); err != want {
			t.Fatalf("insert error lost: %v", err)
		}
		got, err := i.RecoverMission(t.Context(), "mission-one")
		if _, marshalErr := got.MarshalJSON(); err != want || marshalErr == nil {
			t.Fatalf("lookup error lost: %v", err)
		}
	}
}

func TestConfiguredArchive(t *testing.T) {
	store := &conditionalMemory{testStore: &testStore{}}
	archivetest.Check(t, func() issuer.ConditionalStore { return store })
}
