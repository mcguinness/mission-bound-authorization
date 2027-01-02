// Package archivetest checks the public archive contract against both stores.
package archivetest

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"testing"

	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

//go:embed mixed.json
var wire []byte

// Check exercises payment and review entries with distinct stored roles.
// Reopen returns a new view of the same data, closing any old database handle.
func Check(t *testing.T, reopen func() issuer.ConditionalStore) {
	ctx := t.Context()
	const owner = "https://as.example.com"
	if _, err := kernel.ParseMissionSnapshot(wire); err == nil {
		t.Fatal("payment default admitted review")
	}
	cfg := kernel.RecordModelConfig{Type: "code_review", MaxInputBytes: 4096,
		Recorded: kernel.RecordRoleConfig{Schema: "{}", Policy: `input.entry.repo in input.target_resources && input.entry.operations == ["read"]`},
		Proposal: kernel.RecordRoleConfig{Schema: "{}", Policy: `input.entry.operations == ["read","comment"]`}}
	compile := func() *kernel.Records {
		records, err := kernel.CompileRecords([]kernel.RecordModelConfig{cfg, kernel.PaymentRecordConfig()})
		if err != nil {
			t.Fatal(err)
		}
		return records
	}
	records := compile()
	prior, err := records.ParseSnapshot(ctx, wire)
	if err != nil {
		t.Fatal(err)
	}
	next := bytes.Replace(wire, []byte(`"state":"active"`), []byte(`"state":"revoked"`), 1)
	next = bytes.Replace(next, []byte(`"version":1`), []byte(`"version":2`), 1)
	// Simulate an independent journal authorizing exact revisions, never record claims.
	trusted := map[string][32]byte{}
	verify := func(_ context.Context, s kernel.MissionSnapshot) ([32]byte, error) {
		raw, err := s.MarshalJSON()
		if err != nil {
			return [32]byte{}, err
		}
		pin, ok := trusted[string(raw)]
		if !ok {
			return pin, errors.New("unknown revision")
		}
		return pin, nil
	}
	store := reopen()
	open := func(expected string, model *kernel.Records) *issuer.Issuer {
		host, err := issuer.NewArchive(store, expected, model, verify)
		if err != nil {
			t.Fatal(err)
		}
		return host
	}
	refuse := func(err error) {
		t.Helper()
		if !errors.Is(err, issuer.ErrUntrustedRecord) {
			t.Fatalf("expected untrusted record, got %v", err)
		}
	}
	host := open(owner, records)
	refuse(host.CreateMission(ctx, prior))
	trusted[string(wire)] = records.Pin()
	refuse(issuer.New(store).CreateMission(ctx, prior))
	refuse(open("https://other.example", records).CreateMission(ctx, prior))
	if err := host.CreateMission(ctx, prior); err != nil {
		t.Fatal(err)
	}
	store = reopen()
	host = open(owner, compile())
	const id = "mission-one"
	cfg.MaxInputBytes++ // Still validates the bytes but changes the trusted model.
	changed := open(owner, compile())
	refuse(changed.CreateMission(ctx, prior))
	got, err := changed.RecoverMission(ctx, id)
	refuse(err)
	if _, err := got.MarshalJSON(); err == nil {
		t.Fatal("returned bytes under different model")
	}
	_, err = open("https://other.example", records).RecoverMission(ctx, id)
	refuse(err)
	_, err = host.CompareAndSwapState(ctx, prior, kernel.StateRevoked)
	refuse(err) // Successor lacks provenance.
	trusted[string(next)] = records.Pin()
	delete(trusted, string(wire))
	_, err = host.CompareAndSwapState(ctx, prior, kernel.StateRevoked)
	refuse(err) // Prior lacks provenance.
	trusted[string(wire)] = records.Pin()
	check := func(want []byte) {
		t.Helper()
		got, err := host.RecoverMission(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if raw, err := got.MarshalJSON(); err != nil || !bytes.Equal(raw, want) {
			t.Fatalf("recovered %s, %v", raw, err)
		}
	}
	check(wire)
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := host.CompareAndSwapState(ctx, prior, kernel.StateRevoked); results <- err }()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, issuer.ErrStale) {
		t.Fatalf("race: %v, %v", a, b)
	}
	store = reopen()
	host = open(owner, records)
	check(next)
}
