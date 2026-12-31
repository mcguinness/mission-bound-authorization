package issuer_test

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"testing"

	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

func TestRegionalSubmission(t *testing.T) {
	config := kernel.SubmissionConfig{
		Type: kernel.MissionResourceAccess, MaxInputBytes: 65536,
		Schema: `{"type":"object","properties":{"actions":{"const":["inspect"]}}}`,
		Policy: `input.proposal.resource in ["https://ops.example/infrastructure/east", "https://ops.example/infrastructure/west"]`,
	}
	host, err := issuer.NewWithSubmissions(nil, config)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../interop/regions.json")
	if err != nil {
		t.Fatal(err)
	}
	var request struct {
		Intent   jsontext.Value `json:"intent"`
		Proposal jsontext.Value `json:"proposal"`
	}
	if err := json.Unmarshal(data, &request); err != nil {
		t.Fatal(err)
	}
	envelope := []byte(`{"intent":` + string(request.Intent) + `}`)
	for _, raw := range [][]byte{request.Proposal, nil, []byte("[]")} {
		body, proposal := bytes.Clone(envelope), bytes.Clone(raw)
		id, err := host.Submit(t.Context(), body, proposal)
		if err != nil || id == "" {
			t.Fatalf("submit: %v", err)
		}
		clear(body)
		clear(proposal)
		for range 2 {
			intent, got, err := host.Submission(id)
			if err != nil || !bytes.Equal(intent, request.Intent) || !bytes.Equal(got, raw) || (got == nil) != (raw == nil) {
				t.Fatalf("readback: %s %s %v", intent, got, err)
			}
			clear(intent)
			clear(got)
		}
		other, err := issuer.NewWithSubmissions(nil, config)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := other.Submission(id); err == nil {
			t.Fatal("cross-issuer lookup")
		}
	}
	for _, bad := range [][]byte{{}, bytes.Replace(request.Proposal, []byte("inspect"), []byte("delete"), 1)} {
		if id, err := host.Submit(t.Context(), envelope, bad); err == nil || id != "" {
			t.Fatal("receipt on refusal")
		}
	}
	for _, legacy := range []*issuer.Issuer{issuer.New(nil), {}} {
		if id, err := legacy.Submit(t.Context(), envelope, nil); err == nil || id != "" {
			t.Fatal("unconfigured submission")
		}
	}
}
