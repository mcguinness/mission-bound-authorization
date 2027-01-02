package kernel_test

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"mission-bound-authorization/core"
	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

// The host supplies these entries independently of the submitted fixture.
const (
	eastURI     = "https://ops.example/infrastructure/east"
	westURI     = "https://ops.example/infrastructure/west"
	eastInspect = `{"type":"mission_resource_access","resource":"` + eastURI + `","actions":["inspect"]}`
	westInspect = `{"type":"mission_resource_access","resource":"` + westURI + `","actions":["inspect"]}`
)

func regionalRequest(t *testing.T) (intent, proposal []byte) {
	t.Helper()
	raw, err := os.ReadFile("../interop/regions.json")
	if err != nil {
		t.Fatal(err)
	}
	var request struct {
		Intent   jsontext.Value `json:"intent"`
		Proposal jsontext.Value `json:"proposal"`
	}
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	return request.Intent, request.Proposal
}

// Independent check for this exact-resource, unconstrained inspect fixture.
// Reject extra fields, other actions and candidates outside either bound.
func regionalBound(t *testing.T, raw string, bound []string) {
	t.Helper()
	type entry struct {
		Type     string   `json:"type"`
		Resource string   `json:"resource"`
		Actions  []string `json:"actions"`
	}
	decode := func(s string) (e entry) {
		if err := json.Unmarshal([]byte(s), &e, json.RejectUnknownMembers(true)); err != nil {
			t.Fatal(err)
		}
		return e
	}
	c := decode(raw)
	if c.Type != kernel.MissionResourceAccess || !slices.Equal(c.Actions, []string{"inspect"}) {
		t.Fatalf("unexpected candidate %s", raw)
	}
	for _, s := range bound {
		b := decode(s)
		if b.Type == c.Type && b.Resource == c.Resource && slices.Contains(b.Actions, "inspect") {
			return
		}
	}
	t.Fatalf("candidate %s exceeds %v", raw, bound)
}

func TestRegionalDerivation(t *testing.T) {
	host, err := issuer.NewWithSubmissions(nil, kernel.SubmissionConfig{
		Type: kernel.MissionResourceAccess, MaxInputBytes: 65536,
		Schema: `{"type":"object","properties":{"actions":{"const":["inspect"]}}}`,
		Policy: `input.proposal.resource in ["` + eastURI + `", "` + westURI + `"]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	intent, both := regionalRequest(t)
	onlyEast := []byte("[" + eastInspect + "]")
	anchor := func(typ string, raw []byte) core.Anchor {
		if raw == nil {
			return ""
		}
		a, err := core.ComputeAnchor(typ, "https://issuer.example", jsontext.Value(raw))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if anchor(core.TypeProposedAuthority, both) == anchor(core.TypeProposedAuthority, onlyEast) {
		t.Fatal("distinct proposals share a commitment")
	}
	east, west := []string{eastInspect}, []string{westInspect}
	for _, tc := range []struct {
		name                  string
		proposal              []byte
		policy, want, missing []string
		refusal               error
	}{
		{"east", both, east, east, []string{westURI}, nil},
		{"narrow actions", both, []string{strings.Replace(eastInspect, `"inspect"`, `"read","inspect"`, 1)}, east, []string{westURI}, nil},
		{"west", both, west, west, []string{eastURI}, nil},
		{"both", both, []string{westInspect, eastInspect}, []string{eastInspect, westInspect}, nil, nil},
		{"same candidate", onlyEast, east, east, []string{westURI}, nil},
		{"omitted", nil, east, east, []string{westURI}, nil},
		{"empty", []byte("[]"), east, east, []string{westURI}, nil},
		{"no fallback", onlyEast, west, nil, nil, kernel.ErrRegionalNoOverlap},
		{"disjoint action", both, []string{strings.Replace(eastInspect, "inspect", "read", 1)}, nil, nil, kernel.ErrRegionalNoOverlap},
		{"empty ceiling", nil, []string{}, nil, nil, kernel.ErrRegionalMappingDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := host.Submit(t.Context(), []byte(`{"intent":`+string(intent)+"}"), bytes.Clone(tc.proposal))
			if err != nil || id == "" {
				t.Fatalf("submit: %q, %v", id, err)
			}
			read := func() ([]byte, []byte) {
				i, p, err := host.Submission(id)
				if err != nil || !bytes.Equal(i, intent) || !bytes.Equal(p, tc.proposal) || (p == nil) != (tc.proposal == nil) ||
					anchor(core.TypeIntent, i) != anchor(core.TypeIntent, intent) ||
					anchor(core.TypeProposedAuthority, p) != anchor(core.TypeProposedAuthority, tc.proposal) {
					t.Fatalf("pending input or commitment changed: %s %s %v", i, p, err)
				}
				return i, p
			}
			i, p := read()
			got, missing, err := kernel.DeriveRegions(t.Context(), i, p, slices.Clone(tc.policy))
			read()
			if !errors.Is(err, tc.refusal) || len(got) != len(tc.want) || !slices.Equal(missing, tc.missing) {
				t.Fatalf("candidates %v, missing %v, error %v", got, missing, err)
			}
			if err != nil && (got != nil || missing != nil) {
				t.Fatal("partial result on refusal")
			}
			var submitted []jsontext.Value
			if tc.proposal != nil {
				if err := json.Unmarshal(tc.proposal, &submitted); err != nil {
					t.Fatal(err)
				}
			}
			var bounds []string
			for _, entry := range submitted {
				bounds = append(bounds, string(entry))
			}
			for n, candidate := range got {
				regionalBound(t, candidate, tc.want[n:n+1])
				regionalBound(t, candidate, tc.policy)
				if len(bounds) > 0 {
					regionalBound(t, candidate, bounds)
				}
			}
		})
	}
}
