package archive_test

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json/jsontext"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"example.org/review"
	"mission-bound-authorization/issuer"
	"mission-bound-authorization/issuer/sqlite"
	"mission-bound-authorization/kernel"
)

// This historical fixture was committed independently of the preview.
//
//go:embed record.json
var original []byte

// A single-Mission store for this example. New archive handles share its one slot.
type slot struct {
	mu        sync.Mutex
	id, event string
	data      []byte
}

func (s *slot) Insert(_ context.Context, id, event string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data != nil {
		return issuer.ErrDuplicate
	}
	s.id, s.event, s.data = id, event, bytes.Clone(data)
	return nil
}

func (s *slot) Lookup(_ context.Context, id string) (string, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil || id != s.id {
		return "", nil, issuer.ErrMissing
	}
	return s.event, bytes.Clone(s.data), nil
}

func (s *slot) CompareAndSwap(_ context.Context, id string, prior, next []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil || id != s.id {
		return issuer.ErrMissing
	}
	if !bytes.Equal(prior, s.data) {
		return issuer.ErrStale
	}
	s.data = bytes.Clone(next)
	return nil
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestArchive(t *testing.T) {
	memory := new(slot)
	t.Run("memory", func(t *testing.T) { exercise(t, func() issuer.ConditionalStore { return memory }) })
	t.Run("sqlite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "reviews.db")
		var db *sqlite.Store
		exercise(t, func() issuer.ConditionalStore {
			if db != nil {
				check(t, db.Close())
			}
			next, err := sqlite.Open(t.Context(), path)
			check(t, err)
			db = next
			t.Cleanup(func() { check(t, next.Close()) })
			return db
		})
	})
}

func exercise(t *testing.T, reopen func() issuer.ConditionalStore) {
	ctx := t.Context()
	const owner = "https://as.example"
	const id = "review-17"
	compile := func(limit int) *kernel.Records {
		role := kernel.RecordRoleConfig{
			Schema: `{"properties":{"entry":` + review.Schema + `}}`,
			Policy: `input.entry.repo in input.target_resources`,
		}
		grant := role
		grant.Policy += ` && input.entry.operations == ["read"]`
		records, err := kernel.CompileRecords([]kernel.RecordModelConfig{{Type: "code_review", Recorded: grant, Proposal: role, MaxInputBytes: limit}})
		check(t, err)
		return records
	}
	records := compile(4096)
	prior, err := records.ParseSnapshot(ctx, original)
	check(t, err)
	var view struct {
		Proposal jsontext.Value `json:"proposed_authority"`
		Grant    jsontext.Value `json:"authority_set"`
	}
	check(t, prior.DecodeView(&view))
	if string(view.Proposal) != review.Proposal || string(view.Grant) != review.Candidate {
		t.Fatal("review terms differ")
	}

	// Simulate an independent journal of two exact preauthorized revisions.
	next := bytes.Replace(original, []byte(`"state":"active"`), []byte(`"state":"revoked"`), 1)
	next = bytes.Replace(next, []byte(`"version":1`), []byte(`"version":2`), 1)
	pin := records.Pin()
	verify := func(_ context.Context, s kernel.MissionSnapshot) ([32]byte, error) {
		raw, err := s.MarshalJSON()
		if err != nil || (!bytes.Equal(raw, original) && !bytes.Equal(raw, next)) {
			return [32]byte{}, issuer.ErrUntrustedRecord
		}
		return pin, nil
	}
	store := reopen()
	open := func(expected string, model *kernel.Records) *issuer.Issuer {
		host, err := issuer.NewArchive(store, expected, model, verify)
		check(t, err)
		return host
	}
	check(t, open(owner, records).CreateMission(ctx, prior))
	store = reopen()
	for _, other := range []*issuer.Issuer{open("https://other.example", records), open(owner, compile(4097))} {
		if _, err := other.RecoverMission(ctx, id); !errors.Is(err, issuer.ErrUntrustedRecord) {
			t.Fatalf("incompatible archive: %v", err)
		}
	}
	recoverExact := func(host *issuer.Issuer, want []byte) {
		s, err := host.RecoverMission(ctx, id)
		check(t, err)
		if raw, err := s.MarshalJSON(); err != nil || !bytes.Equal(raw, want) {
			t.Fatalf("recovery: %s %v", raw, err)
		}
	}
	host := open(owner, compile(4096))
	recoverExact(host, original)
	if _, err := host.CompareAndSwapState(ctx, prior, kernel.StateRevoked); err != nil {
		t.Fatal(err)
	}
	if _, err := host.CompareAndSwapState(ctx, prior, kernel.StateRevoked); !errors.Is(err, issuer.ErrStale) {
		t.Fatalf("stale revision: %v", err)
	}
	store = reopen()
	recoverExact(open(owner, records), next)
}
