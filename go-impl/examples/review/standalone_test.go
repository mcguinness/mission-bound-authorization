package review_test

import (
	"testing"
	"time"

	"example.org/review"
	"example.org/review/internal/previewtest"
	"mission-bound-authorization/kernel"
)

func TestStandalonePreview(t *testing.T) {
	rules := previewtest.Rules(t)
	intent, err := kernel.ParseMissionIntent(previewtest.Intent(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	targets := intent.TargetResources
	if err := rules.Validate(t.Context(), []byte(review.Proposal), targets); err != nil {
		t.Fatal(err)
	}
	for _, test := range previewtest.Cases() {
		t.Run(test.Name, func(t *testing.T) {
			proposal, ceiling := []byte(review.Proposal), kernel.AuthorityCeiling(test.Ceiling)
			got, err := rules.DeriveCandidate(t.Context(), proposal, targets, ceiling)
			test.Compare(t, targets, got, err)
			clear(got)
			if string(proposal) != review.Proposal || string(ceiling) != test.Ceiling {
				t.Fatal("preview mutated or aliased an operand")
			}
		})
	}
}
