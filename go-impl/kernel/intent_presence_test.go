package kernel

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

type presenceFixture struct {
	Issuer            string `json:"issuer"`
	EmptyProposalHash string `json:"emptyProposalHash"`
	Cases             []struct {
		Name   string         `json:"name"`
		Intent jsontext.Value `json:"intent"`
		Hash   string         `json:"hash"`
	} `json:"cases"`
}

func readPresenceFixture(t *testing.T) presenceFixture {
	t.Helper()
	var f presenceFixture
	data, err := os.ReadFile("../interop/intent-presence.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &f, json.RejectUnknownMembers(true)); err != nil || len(f.Cases) != 4 {
		t.Fatalf("presence fixture: %d cases, %v", len(f.Cases), err)
	}
	for i, want := range []string{"omitted", "empty", "populated", "null"} {
		if f.Cases[i].Name != want {
			t.Fatalf("case %d: want %s", i, want)
		}
	}
	return f
}

// The two TS revisions agree on hashes even where they disagree on intake.
func TestIntentPresence(t *testing.T) {
	f := readPresenceFixture(t)
	for _, tc := range f.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			ok, err := core.VerifyAnchor(core.Anchor(tc.Hash), core.TypeIntent, f.Issuer, tc.Intent)
			if err != nil || !ok {
				t.Fatalf("original Intent commitment: %v, %v", ok, err)
			}
			if tc.Name != "omitted" {
				rejectIntent(t, tc.Intent)
				return
			}
			intent, err := ParseMissionIntent(tc.Intent, intentNow)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := core.VerifyAnchor(core.Anchor(tc.Hash), core.TypeIntent, f.Issuer, intent); err != nil || !ok {
				t.Fatalf("parsed Intent commitment: %v, %v", ok, err)
			}
		})
	}
}

func TestStoredIntentPresence(t *testing.T) {
	f := readPresenceFixture(t)
	// Construct a previously committed direct record without calling today's
	// intake parser. Keep its noncanonical spelling through load and readback.
	r := exampleRecord()
	r.Issuer = f.Issuer
	r.AuthoritySet[0].Resource = "https://api.acme.example/billing"
	bindRecord(t, &r)
	var record map[string]jsontext.Value
	if err := json.Unmarshal(encodeIntent(t, r), &record); err != nil {
		t.Fatal(err)
	}
	refuse := func(reason string) {
		t.Helper()
		s, err := ParseMissionSnapshot(encodeIntent(t, record))
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("want %q refusal, got %v", reason, err)
		}
		if _, err := s.MarshalJSON(); err == nil {
			t.Fatal("refusal returned a usable snapshot")
		}
	}
	for _, tc := range f.Cases {
		if tc.Name == "null" {
			continue
		}
		record["intent"], record["intent_hash"] = tc.Intent, encodeIntent(t, tc.Hash)
		wire := bytes.Replace(encodeIntent(t, record), []byte("Compare invoices"), []byte(`Compare\u0020invoices`), 1)
		s, err := ParseMissionSnapshot(wire)
		if err != nil || !bytes.Equal(snapshotJSON(t, s), wire) {
			t.Fatalf("%s: historical bytes changed or refused: %v", tc.Name, err)
		}
		if tc.Name != "omitted" {
			record["intent"] = f.Cases[0].Intent
			refuse("mission-intent commitment mismatch")
		}
	}
	// Unlike current TS, Go requires both recorded anchors.
	record["intent"], record["intent_hash"] = f.Cases[0].Intent, encodeIntent(t, f.Cases[0].Hash)
	for _, key := range []string{"intent_hash", "authority_hash"} {
		value := record[key]
		delete(record, key)
		refuse("record shape")
		record[key] = value
	}

	// A pending [] is hashable, but a stored proposal must be nonempty.
	if ok, err := core.VerifyAnchor(core.Anchor(f.EmptyProposalHash), core.TypeProposedAuthority, f.Issuer, jsontext.Value(" [ ] ")); err != nil || !ok {
		t.Fatalf("empty proposal commitment: %v, %v", ok, err)
	}
	record["proposal_hash"] = encodeIntent(t, f.EmptyProposalHash)
	refuse("must be paired")
	record["proposed_authority"] = jsontext.Value("[]")
	refuse("present proposal must not be empty")
}
