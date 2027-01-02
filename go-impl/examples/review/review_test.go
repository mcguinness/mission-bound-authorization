package review

import (
	"errors"
	"strings"
	"testing"
	"time"

	"mission-bound-authorization/kernel"
)

func TestPreview(t *testing.T) {
	ctx := t.Context()
	intent, err := kernel.ParseMissionIntent([]byte(`{"goal":"Review PR","target_resources":["`+Repo+`"],"expires_at":"2010-01-01T00:00:00Z"}`), time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	targets := intent.TargetResources
	rules, err := admission()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rules.DeriveCandidate(ctx, []byte(Proposal), targets, kernel.AuthorityCeiling(Ceiling)); !errors.Is(err, kernel.ErrDerivationUnsupported) {
		t.Fatal("unexpected kernel preview", err)
	}
	got, err := Preview(ctx, targets, []byte(Proposal), []byte(Ceiling))
	if err != nil || string(got) != Candidate {
		t.Fatalf("preview %s: %v", got, err)
	}
	for _, bad := range []string{
		"[]", Ceiling[:len(Ceiling)-1] + "," + Ceiling[1:],
		strings.Replace(Ceiling, `"pr":17`, `"pr":18`, 1), strings.Replace(Ceiling, "src/b.go", "*", 1),
		strings.Replace(Ceiling, `"type"`, `"extra":1,"type"`, 1),
	} {
		if result, err := Preview(ctx, targets, []byte(Proposal), []byte(bad)); err == nil || result != nil {
			t.Errorf("accepted %s", bad)
		}
	}
	p := entry{Operations: []string{"read", "comment"}}
	c := entry{Operations: []string{"read", "annotate"}}
	if contains(p, c) || contains(c, p) {
		t.Fatal("accepted a widening against one bound")
	}
}
