package interop_test

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"testing"

	"mission-bound-authorization/kernel"
)

func TestRegionalDerivation(t *testing.T) {
	var vectors struct {
		Entries map[string]jsontext.Value `json:"entries"`
		Cases   []struct {
			Name     string  `json:"name"`
			Proposal *string `json:"proposal"`
			Ceiling  string  `json:"ceiling"`
			Want     string  `json:"want"`
			GoError  string  `json:"goError"`
		} `json:"cases"`
	}
	var region struct {
		Intent struct {
			Targets []string `json:"target_resources"`
		} `json:"intent"`
	}
	for file, dest := range map[string]any{"regions.json": &region, "regional-derivation.json": &vectors} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, dest); err != nil {
			t.Fatal(err)
		}
	}
	if len(vectors.Cases) != 13 {
		t.Fatalf("got %d regional derivation cases, want 13", len(vectors.Cases))
	}
	config := kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: `{}`, Policy: "true", MaxInputBytes: 65536}
	a, err := kernel.CompileSubmission(config.WithResourceActionNarrowing())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			expand := func(keys string) jsontext.Value {
				entries := []jsontext.Value{}
				for _, key := range keys {
					e, ok := vectors.Entries[string(key)]
					if !ok {
						t.Fatalf("unknown entry %q", key)
					}
					entries = append(entries, e)
				}
				b, err := json.Marshal(entries)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			var p []byte
			if c.Proposal != nil {
				p = expand(*c.Proposal)
			}
			got, err := a.DeriveCandidate(t.Context(), p, region.Intent.Targets, kernel.AuthorityCeiling(expand(c.Ceiling)))
			var wantErr error
			switch {
			case c.GoError == "unsupported":
				wantErr = kernel.ErrDerivationUnsupported
			case c.GoError != "":
				t.Fatalf("unknown Go error %q", c.GoError)
			case c.Want == "no-overlap":
				wantErr = kernel.ErrNoOverlap
			}
			if !errors.Is(err, wantErr) || (wantErr != nil && got != nil) {
				t.Fatalf("derive: got %s, %v; want error %v", got, err, wantErr)
			}
			if wantErr == nil {
				actual, want := jsontext.Value(got), expand(c.Want)
				if actual.Canonicalize() != nil || want.Canonicalize() != nil || string(actual) != string(want) {
					t.Fatalf("derive: got %s, want %s", actual, want)
				}
			}
		})
	}
}
