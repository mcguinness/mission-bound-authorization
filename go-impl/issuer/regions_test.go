package issuer_test

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

// Task requirements belong to the application, not the issuer or the goal text.
func checkInspectionTask(t *testing.T, candidate kernel.AuthorityCandidate) {
	t.Helper()
	var entries []struct {
		Type     string   `json:"type"`
		Resource string   `json:"resource"`
		Actions  []string `json:"actions"`
	}
	if err := json.Unmarshal(candidate, &entries, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	inspections := make(map[string]bool)
	for _, entry := range entries {
		for _, action := range entry.Actions {
			if entry.Type == kernel.MissionResourceAccess && action == "inspect" {
				inspections[entry.Resource] = true
			}
		}
	}
	const east = "https://ops.example/infrastructure/east"
	const west = "https://ops.example/infrastructure/west"
	for _, task := range []struct {
		name        string
		regions     []string
		wantMissing string
	}{
		{"Inspect east", []string{east}, ""},
		{"Inspect west", []string{west}, west},
		{"Compare east and west", []string{east, west}, west},
	} {
		missing := ""
		for _, region := range task.regions {
			if !inspections[region] {
				missing = region
				break
			}
		}
		if missing != task.wantMissing {
			t.Fatalf("%s: missing %q, want %q", task.name, missing, task.wantMissing)
		}
		if missing != "" {
			t.Logf("%s: stop, missing inspect(%s)", task.name, missing)
			continue
		}
		t.Logf("%s: covered by the preview, not authorized", task.name)
	}
}

func checkRegionalPreview(t *testing.T, host *issuer.Issuer, id string, config kernel.SubmissionConfig) {
	t.Helper()
	const east = `[{"type":"mission_resource_access","resource":"https://ops.example/infrastructure/east","actions":["inspect"]}]`
	const west = `[{"type":"mission_resource_access","resource":"https://ops.example/infrastructure/west","actions":["inspect"]}]`
	for i, want := range []string{east, west, east} {
		ceiling := kernel.AuthorityCeiling(want)
		got, err := host.DeriveCandidate(t.Context(), id, ceiling)
		clear(ceiling)
		if err != nil || string(got) != want {
			t.Fatalf("preview: got %s, %v; want %s", got, err, want)
		}
		if i == 0 {
			checkInspectionTask(t, got)
		}
		clear(got)
	}
	other, err := issuer.NewWithSubmissions(nil, config)
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []*issuer.Issuer{other, issuer.New(nil), {}} {
		if got, err := wrong.DeriveCandidate(t.Context(), id, kernel.AuthorityCeiling(east)); err == nil || got != nil {
			t.Fatal("preview outside the configured issuer")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := host.DeriveCandidate(ctx, id, kernel.AuthorityCeiling(east)); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("canceled preview: %s, %v", got, err)
	}
}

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
		if bytes.Equal(raw, request.Proposal) {
			checkRegionalPreview(t, host, id, config)
		} else if got, err := host.DeriveCandidate(t.Context(), id, kernel.AuthorityCeiling(request.Proposal)); got != nil || !errors.Is(err, kernel.ErrDerivationUnsupported) {
			t.Fatalf("unexpected mapping for %q: %s, %v", raw, got, err)
		}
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

func TestRegionalPreviewExpires(t *testing.T) {
	host, err := issuer.NewWithSubmissions(nil, kernel.SubmissionConfig{
		Type: kernel.MissionResourceAccess, MaxInputBytes: 65536, Schema: `{}`, Policy: "true",
	})
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		const proposal = `[{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["inspect"]}]`
		expiry := time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
		envelope := `{"intent":{"goal":"Inspect east","target_resources":["https://ops.example/east"],"expires_at":"` + expiry + `"}}`
		id, err := host.Submit(t.Context(), []byte(envelope), []byte(proposal))
		if err != nil {
			t.Fatal(err)
		}
		preview := func() (kernel.AuthorityCandidate, error) {
			return host.DeriveCandidate(t.Context(), id, kernel.AuthorityCeiling(proposal))
		}
		if got, err := preview(); err != nil || string(got) != proposal {
			t.Fatalf("before expiry: %s, %v", got, err)
		}
		time.Sleep(time.Minute)
		if got, err := preview(); got != nil || !errors.Is(err, kernel.ErrDerivationInvalid) {
			t.Fatalf("at expiry: %s, %v", got, err)
		}
	})
}
