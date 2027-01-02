package issuer_test

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"sync"
	"testing"

	"mission-bound-authorization/core"
	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

type conditionalMemory struct {
	*testStore
	mu sync.Mutex
}

func (s *conditionalMemory) CompareAndSwap(ctx context.Context, id string, prior, successor []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.err != nil {
		return s.err
	}
	if id != s.id {
		return issuer.ErrMissing
	}
	if !bytes.Equal(prior, s.wire) {
		return issuer.ErrStale
	}
	s.wire = bytes.Clone(successor)
	return nil
}

func TestConditionalPersistence(t *testing.T) {
	wire, _ := fixture(t)
	wire = bytes.Replace(wire, []byte(`"version":1`), []byte(`"version":7`), 1)
	prior, err := kernel.ParseMissionSnapshot(wire)
	if err != nil {
		t.Fatal(err)
	}
	store := &conditionalMemory{testStore: &testStore{}}
	a, b := issuer.New(store), issuer.New(store)
	if err := a.CreateMission(t.Context(), prior); err != nil {
		t.Fatal(err)
	}
	observed, err := b.RecoverMission(t.Context(), "mission-one")
	if err != nil {
		t.Fatal(err)
	}
	// Recommit forged authority so admission succeeds; it is still not the stored revision.
	var authority struct {
		Authority jsontext.Value `json:"authority_set"`
		Hash      string         `json:"authority_hash"`
	}
	if err := prior.DecodeView(&authority); err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(authority.Authority, []byte("payments:invoice.read"), []byte("payments:invoice.write"), 1)
	hash, err := core.ComputeAnchor(core.TypeAuthoritySet, "https://as.example.com", jsontext.Value(changed))
	if err != nil {
		t.Fatal(err)
	}
	forgedWire := bytes.Replace(wire, authority.Authority, changed, 1)
	forgedWire = bytes.ReplaceAll(forgedWire, []byte(authority.Hash), []byte(hash))
	forged, err := kernel.ParseMissionSnapshot(forgedWire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.CompareAndSwapState(t.Context(), forged, kernel.StateRevoked); !errors.Is(err, issuer.ErrStale) {
		t.Fatalf("forged: %v", err)
	}
	for _, mismatch := range [][]byte{
		bytes.Replace(wire, []byte(`"state":"active"`), []byte(`"state":"suspended"`), 1),
		bytes.Replace(wire, []byte(`"version":7`), []byte(`"version":6`), 1),
		append(bytes.Clone(wire), '\n'),
	} {
		candidate, err := kernel.ParseMissionSnapshot(mismatch)
		if err != nil { t.Fatal(err) }
		if _, err := a.CompareAndSwapState(t.Context(), candidate, kernel.StateRevoked); !errors.Is(err, issuer.ErrStale) { t.Fatalf("mismatch: %v", err) }
	}
	for _, failure := range []error{issuer.ErrUnavailable, issuer.ErrCorrupt, context.DeadlineExceeded} {
		store.err = failure
		got, err := a.CompareAndSwapState(t.Context(), prior, kernel.StateRevoked)
		if _, e := got.MarshalJSON(); !errors.Is(err, failure) || e == nil {
			t.Fatalf("failure: %v", err)
		}
		if !bytes.Equal(store.wire, wire) {
			t.Fatal("failed write changed record")
		}
	}
	store.err = nil
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.CompareAndSwapState(ctx, prior, kernel.StateRevoked); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, state := range []kernel.MissionState{kernel.StateActive, "invalid"} {
		if _, err := a.CompareAndSwapState(t.Context(), prior, state); err == nil {
			t.Fatal("invalid change accepted")
		}
	}
	if !bytes.Equal(store.wire, wire) {
		t.Fatal("refusal changed record")
	}
	winner, err := a.CompareAndSwapState(t.Context(), prior, kernel.StateRevoked)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Replace(bytes.Replace(wire, []byte(`"state":"active"`), []byte(`"state":"revoked"`), 1), []byte(`"version":7`), []byte(`"version":8`), 1)
	got, _ := winner.MarshalJSON()
	if !bytes.Equal(got, want) || !bytes.Equal(store.wire, want) {
		t.Fatal("successor changed other bytes")
	}
	if _, err := b.CompareAndSwapState(t.Context(), observed, kernel.StateSuspended); !errors.Is(err, issuer.ErrStale) {
		t.Fatalf("loser: %v", err)
	}
	store.id = "absent"
	if _, err := a.CompareAndSwapState(t.Context(), prior, kernel.StateRevoked); !errors.Is(err, issuer.ErrMissing) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := issuer.New(&testStore{}).CompareAndSwapState(t.Context(), prior, kernel.StateRevoked); !errors.Is(err, issuer.ErrConditionalUnsupported) {
		t.Fatalf("old store: %v", err)
	}
	if _, err := a.CompareAndSwapState(t.Context(), kernel.MissionSnapshot{}, kernel.StateRevoked); err == nil {
		t.Fatal("zero accepted")
	}
	huge, err := kernel.ParseMissionSnapshot(bytes.Replace(wire, []byte(`"version":7`), []byte(`"version":9007199254740992`), 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.CompareAndSwapState(t.Context(), huge, kernel.StateRevoked); err == nil {
		t.Fatal("inexact increment accepted")
	}
}
