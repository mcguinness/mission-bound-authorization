package kernel

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"testing"
)

func snapshotJSON(t *testing.T, s MissionSnapshot) []byte {
	t.Helper()
	data, err := s.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestMissionSnapshotOwnsExactJSON(t *testing.T) {
	const opaque = `1e-1,9223372036854775809,1e-300`
	target := consistentRecord(t).Intent.TargetResources[0]
	base := `{"type":"mission_resource_access","resource":"` + target + `","actions":["payments:invoice.read"]`
	grant := base + `,"unused":[` + opaque + `]}`
	// The stored-proposal schema accepts open delegation extensions and an
	// opaque client assertion unlike the recorded binding DTO.
	proposal := base + `,"delegation":{"max_depth":9007199254740993,"unused":1e-1},"capability_sources":{"hint":9223372036854775809}}`
	wire := append([]byte(" \n"), rawRecordFixture(t, grant, proposal)...)
	wire = append(wire, '\n')
	for _, entry := range []string{grant, proposal} {
		if !bytes.Contains(wire, []byte(entry)) {
			t.Fatalf("fixture lost original entry %s", entry)
		}
	}
	want := bytes.Clone(wire)
	s, err := ParseMissionSnapshot(wire)
	if err != nil {
		t.Fatal(err)
	}
	clear(wire)
	clear(snapshotJSON(t, s))
	if got := snapshotJSON(t, s); !bytes.Equal(got, want) {
		t.Fatalf("snapshot lost or aliased original bytes:\ngot  %s\nwant %s", got, want)
	}

	type projection struct {
		Intent            MissionIntent    `json:"intent"`
		AuthoritySet      []jsontext.Value `json:"authority_set"`
		ProposedAuthority []jsontext.Value `json:"proposed_authority"`
		ProposalHash      *string          `json:"proposal_hash"`
	}
	readView := func() projection {
		t.Helper()
		var v projection
		if err := s.DecodeView(&v); err != nil {
			t.Fatal(err)
		}
		if len(v.AuthoritySet) != 1 || string(v.AuthoritySet[0]) != grant ||
			len(v.ProposedAuthority) != 1 || string(v.ProposedAuthority[0]) != proposal {
			t.Fatalf("view lost original authority entries: %s, %s", v.AuthoritySet, v.ProposedAuthority)
		}
		if len(v.Intent.TargetResources) != 1 || v.Intent.TargetResources[0] != target ||
			v.ProposalHash == nil || !strings.HasPrefix(*v.ProposalHash, "sha-256:") {
			t.Fatalf("incorrect typed view: %+v", v)
		}
		return v
	}
	v := readView()
	v.Intent.TargetResources[0] = "urn:changed"
	*v.ProposalHash = "changed"
	clear(v.AuthoritySet[0])
	clear(v.ProposedAuthority[0])
	readView()
	if got := snapshotJSON(t, s); !bytes.Equal(got, want) {
		t.Fatalf("mutating the projection changed the snapshot: %s", got)
	}
}

func TestMissionSnapshotReplacement(t *testing.T) {
	r := consistentRecord(t) // A historical record, not a liveness claim.
	before := encodeIntent(t, r)
	var s MissionSnapshot
	if err := json.Unmarshal(before, &s); err != nil {
		t.Fatal(err)
	}
	if got := snapshotJSON(t, s); !bytes.Equal(got, before) {
		t.Fatalf("JSON decode changed original value: %s", got)
	}
	previous := s

	target := r.Intent.TargetResources[0]
	base := `{"type":"mission_resource_access","resource":"` + target + `","actions":["payments:invoice.read"]`
	badGrant := base + `,"constraints":{"max_amount":{"amount":"NaN","currency":"USD"}}}`
	badProposal := base + `,"delegation":{"max_depth":-1}}`
	tampered := bytes.Replace(before, []byte(`"payments:invoice.read"`), []byte(`"payments:invoice.write"`), 1)
	if bytes.Equal(tampered, before) {
		t.Fatal("tamper fixture did not change authority")
	}
	// Whole-document replacement validates trailing bytes too. A JSON v2
	// decoder can report trailing input after it has called UnmarshalJSON.
	trailing := append(bytes.Replace(before, []byte(r.ID), []byte(r.ID+"-trailing"), 1), ' ', '{')
	if err := s.UnmarshalJSON(trailing); err == nil {
		t.Fatal("accepted trailing input")
	}
	if got := snapshotJSON(t, s); !bytes.Equal(got, before) {
		t.Fatalf("trailing input changed original bytes: %s", got)
	}

	var candidate MissionSnapshot
	if err := json.Unmarshal(trailing, &candidate); err == nil {
		s = candidate
		t.Fatal("decoder accepted trailing input")
	}
	if got := snapshotJSON(t, s); !bytes.Equal(got, before) {
		t.Fatal("failed temporary decode replaced the destination")
	}

	for _, tc := range []struct {
		name, diagnostic string
		data             []byte
	}{
		{"syntax", "", []byte(`{`)},
		{"null", "", []byte(`null`)},
		{"commitment", "commitment mismatch", tampered},
		{"recorded policy", "authority_set[0] artifact denied", rawRecordFixture(t, badGrant, "")},
		{"proposal schema", "input schema", rawRecordFixture(t, base+`}`, badProposal)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseMissionSnapshot(tc.data)
			if err == nil || !strings.Contains(err.Error(), tc.diagnostic) {
				t.Fatalf("parse error = %v, want refusal containing %q", err, tc.diagnostic)
			}
			if _, err := parsed.MarshalJSON(); err == nil {
				t.Fatal("refused input returned usable snapshot")
			}
			if err := json.Unmarshal(tc.data, &s); err == nil || !strings.Contains(err.Error(), tc.diagnostic) {
				t.Fatalf("replacement error = %v, want refusal containing %q", err, tc.diagnostic)
			}
			if got := snapshotJSON(t, s); !bytes.Equal(got, before) {
				t.Fatalf("failed replacement changed original bytes: %s", got)
			}
		})
	}

	r.ID += "-different"
	next := encodeIntent(t, r)
	if err := json.Unmarshal(next, &s); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, next) {
		t.Fatalf("JSON codec did not emit the replacement: %s", got)
	}
	if got := snapshotJSON(t, previous); !bytes.Equal(got, before) {
		t.Fatalf("replacement changed a prior value copy: %s", got)
	}
}

func TestMissionSnapshotZeroValueRefuses(t *testing.T) {
	var s MissionSnapshot
	var view struct{ ID string }
	if err := s.DecodeView(&view); err == nil {
		t.Fatal("zero value provided a view")
	}
	if _, err := json.Marshal(s); err == nil {
		t.Fatal("zero value encoded as JSON")
	}
	if err := s.UnmarshalJSON([]byte(`{}`)); err == nil {
		t.Fatal("empty object accepted")
	}
	if _, err := s.MarshalJSON(); err == nil {
		t.Fatal("failed replacement initialized the zero value")
	}
}
