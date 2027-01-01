package retained_test

import (
	"testing"
	"time"

	"example.org/review"
	"example.org/review/internal/previewtest"
	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

func TestRetainedPreview(t *testing.T) {
	pending, err := issuer.NewSubmissions(previewtest.Rules(t), 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	intent := previewtest.Intent()
	envelope := []byte(`{"intent":` + string(intent) + "}")
	proposal := []byte(review.Proposal)
	id, err := pending.Submit(t.Context(), envelope, proposal)
	if err != nil {
		t.Fatal(err)
	}
	clear(proposal)
	for _, test := range previewtest.Cases() {
		t.Run(test.Name, func(t *testing.T) {
			ceiling := kernel.AuthorityCeiling(test.Ceiling)
			got, err := pending.DeriveCandidate(t.Context(), id, ceiling)
			test.Compare(t, []string{review.Repo}, got, err)
			clear(got)
			body, original, err := pending.Submission(id)
			if err != nil || string(body) != string(intent) || string(original) != review.Proposal || string(ceiling) != test.Ceiling {
				t.Fatalf("preview changed retained inputs or ceiling: %s %s %s %v", body, original, ceiling, err)
			}
		})
	}
}
