package kernel

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

const (
	reviewRepo    = "https://git.example/org/repo"
	reviewTests   = `{"type":"code_review","repo":"https://git.example/org/repo","revision":"abc","operations":["comment","approve"],"required_checks":["tests"]}`
	reviewLint    = `{"type":"code_review","repo":"https://git.example/org/repo","revision":"abc","operations":["approve"],"required_checks":["lint"]}`
	reviewComment = `{"type":"code_review","repo":"https://git.example/org/repo","revision":"abc","operations":["comment"],"required_checks":[]}`
	reviewBoth    = `{"type":"code_review","repo":"https://git.example/org/repo","revision":"abc","operations":["approve"],"required_checks":["tests","lint"]}`
)

func TestReviewPairDeriveSet(t *testing.T) {
	h := pairHost{reviewPairType, reviewPairRules{}}
	const canonical = `{"operations":["approve"],"repo":"https://git.example/org/repo","required_checks":["tests","lint"],"revision":"abc","type":"code_review"}`
	const issuer = "https://as.example.com"
	digest := sha256.Sum256([]byte(`{"iss":"https://as.example.com","typ":"mission-authority-set","value":[` + canonical + `]}`))
	wantAnchor := "sha-256:" + base64.RawURLEncoding.EncodeToString(digest[:])
	for _, tc := range []struct{ name, proposal, ceiling string }{
		{"tests-under-lint", reviewTests, reviewLint},
		{"lint-under-tests", reviewLint, reviewTests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, c := proposalSet{submittedJSON(tc.proposal)}, ceilingSet{policyJSON(tc.ceiling)}
			beforeP, beforeC := slices.Clone(p), slices.Clone(c)
			got, err := h.deriveSet(t.Context(), reviewRepo, p, c)
			if !slices.Equal(p, beforeP) || !slices.Equal(c, beforeC) {
				t.Fatal("deriveSet changed its inputs")
			}
			if err != nil || len(got) != 1 || got[0].originalJSON != reviewBoth || got[0].canonical != canonical {
				t.Fatalf("expected exact singleton review authority, got %#v, %v", got, err)
			}
			anchor, err := core.ComputeAnchor(core.TypeAuthoritySet, issuer, []jsontext.Value{jsontext.Value(got[0].originalJSON)})
			if err != nil || string(anchor) != wantAnchor {
				t.Fatalf("commitment = %q, %v; want %q", anchor, err, wantAnchor)
			}
		})
	}
	got, err := h.deriveSet(t.Context(), reviewRepo, proposalSet{reviewComment}, ceilingSet{reviewComment})
	if err != nil || len(got) != 1 || got[0].originalJSON != reviewComment {
		t.Fatalf("expected comment with no obligations, got %#v, %v", got, err)
	}
}

func TestReviewPairRefusals(t *testing.T) {
	h := pairHost{reviewPairType, reviewPairRules{}}
	otherRepo := strings.Replace(reviewLint, reviewRepo, reviewRepo+"-other", 1)
	otherRevision := strings.Replace(reviewLint, `"abc"`, `"def"`, 1)
	oversizeRevision := strings.Replace(reviewLint, "abc", strings.Repeat("a", 65), 1)
	badUnrelated := strings.Replace(otherRepo, `["lint"]`, `["lint","lint"]`, 1)
	unsupported := strings.TrimSuffix(reviewLint, "}") + `,"paths":["src/"]}`
	for _, tc := range []struct {
		name string
		host pairHost
		p    proposalSet
		c    ceilingSet
		want error
	}{
		{"other-repo", h, proposalSet{reviewTests}, ceilingSet{policyJSON(otherRepo)}, errNoOverlap},
		{"other-revision", h, proposalSet{reviewTests}, ceilingSet{policyJSON(otherRevision)}, errNoOverlap},
		{"disjoint-operations", h, proposalSet{reviewComment}, ceilingSet{reviewLint}, errNoOverlap},
		{"wrong-target", h, proposalSet{submittedJSON(otherRepo)}, ceilingSet{reviewLint}, errPairInvalid},
		{"late-proposal", h, proposalSet{reviewTests, submittedJSON(oversizeRevision)}, ceilingSet{reviewLint}, errPairInvalid},
		{"late-unrelated-ceiling", h, proposalSet{reviewTests}, ceilingSet{reviewLint, policyJSON(badUnrelated)}, errPairInvalid},
		{"late-unsupported-member", h, proposalSet{reviewTests}, ceilingSet{reviewLint, policyJSON(unsupported)}, errPairUnsupported},
		{"no-registration", resourceTestHost(), proposalSet{reviewTests}, ceilingSet{reviewLint}, errPairUnsupported},
		{"missing-rules", pairHost{entryType: reviewPairType}, proposalSet{reviewTests}, ceilingSet{reviewLint}, errPairEvaluation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.host.deriveSet(t.Context(), reviewRepo, tc.p, tc.c); got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("expected no authority and %v, got %#v, %v", tc.want, got, err)
			}
		})
	}
	for _, tc := range []struct {
		name, raw string
		want      error
	}{
		{"approval-without-checks", strings.Replace(reviewLint, `["lint"]`, `[]`, 1), errPairInvalid},
		{"missing-checks", strings.Replace(reviewComment, `,"required_checks":[]`, "", 1), errPairInvalid},
		{"duplicate-operation", strings.Replace(reviewLint, `["approve"]`, `["approve","approve"]`, 1), errPairInvalid},
		{"unsupported-operation", strings.Replace(reviewLint, `"approve"`, `"merge"`, 1), errPairUnsupported},
		{"unsupported-check", strings.Replace(reviewLint, `"lint"`, `"build"`, 1), errPairUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := h.deriveSet(t.Context(), reviewRepo, proposalSet{submittedJSON(tc.raw)}, ceilingSet{reviewLint})
			if got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("expected no authority and %v, got %#v, %v", tc.want, got, err)
			}
		})
	}
}

type reviewForcedResult struct {
	reviewPairRules
	raw string
}

func (r reviewForcedResult) intersect(proposalEntry, ceilingEntry) (string, error) {
	return r.raw, nil
}

func TestReviewPairTargets(t *testing.T) {
	const other = "https://git.example/org/tools"
	targets := []string{reviewRepo, other}
	h := pairHost{reviewPairType, reviewPairRules{}}
	d := pairDomain{narrow: true, target: func(entry authorityJSON) (string, error) {
		e, err := decodeReviewPair(entry)
		return e.Repo, err
	}}
	second := strings.Replace(reviewComment, reviewRepo, other, 1)
	p := proposalSet{reviewTests, submittedJSON(second)}
	c := ceilingSet{policyJSON(second), reviewLint}
	check := func(p proposalSet, c ceilingSet, want ...string) {
		t.Helper()
		got, err := h.deriveTargets(t.Context(), targets, d, p, c)
		if err != nil || len(got) != len(want) {
			t.Fatalf("want %v, got %v, %v", want, got, err)
		}
		for i, entry := range got {
			if entry.originalJSON != want[i] {
				t.Fatalf("entry %d: want %s, got %s", i, want[i], entry.originalJSON)
			}
		}
	}
	refuse := func(p proposalSet, c ceilingSet, want error) {
		t.Helper()
		if got, err := h.deriveTargets(t.Context(), targets, d, p, c); got != nil || !errors.Is(err, want) {
			t.Fatalf("want no candidate and %v, got %v, %v", want, got, err)
		}
	}
	check(p, c[1:], reviewBoth)
	check(p, c, reviewBoth, second)
	// The ceiling cannot relax a stricter proposal, or vice versa.
	check(proposalSet{reviewBoth}, ceilingSet{reviewTests}, reviewBoth)
	check(proposalSet{reviewTests}, ceilingSet{reviewBoth}, reviewBoth)
	refuse(p[:1], c[:1], errNoOverlap)
	refuse(p[:1], ceilingSet{policyJSON(strings.Replace(reviewLint, `"abc"`, `"def"`, 1))}, errNoOverlap)
	targets = targets[:1]
	refuse(p, c, errPairInvalid)
	targets = targets[:2]
	d.narrow = false
	check(p, c, second)
	d.narrow = true
	missing := strings.Replace(second, `"operations":["comment"],`, "", 1)
	refuse(proposalSet{p[0], submittedJSON(missing)}, c[1:], errPairInvalid)
	refuse(p[:1], ceilingSet{reviewLint, policyJSON(missing)}, errPairInvalid)
	for _, field := range []string{`,"pr":17`, `,"paths":["src/"]`} {
		extra := strings.TrimSuffix(second, "}") + field + "}"
		refuse(proposalSet{p[0], submittedJSON(extra)}, c[1:], errPairUnsupported)
		refuse(p[:1], ceilingSet{reviewLint, policyJSON(extra)}, errPairUnsupported)
	}
	for _, raw := range []string{reviewLint, strings.Replace(reviewBoth, `,"lint"`, "", 1)} {
		h.rules = reviewForcedResult{raw: raw}
		refuse(p[:1], c[1:], errPairEvaluation)
	}
	h.rules = nil
	refuse(p, c, errPairEvaluation)
	h.rules = reviewPairRules{}
	d.target = nil
	refuse(p, c, errPairEvaluation)
}

func TestReviewPairContainment(t *testing.T) {
	h := pairHost{reviewPairType, reviewPairRules{}}
	parse := func(raw string) authorityJSON {
		t.Helper()
		e, err := h.parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	widened := strings.Replace(reviewBoth, `["approve"]`, `["comment","approve"]`, 1)
	changed := strings.Replace(reviewBoth, `"abc"`, `"def"`, 1)
	for _, tc := range []struct{ name, proposal, ceiling, candidate, outside string }{
		{"drop-tests", reviewTests, reviewLint, reviewLint, "proposal"},
		{"drop-lint", reviewTests, reviewLint, strings.Replace(reviewBoth, `,"lint"`, "", 1), "ceiling"},
		{"widen-ceiling-ops", reviewTests, reviewLint, widened, "ceiling"},
		{"widen-proposal-ops", reviewLint, reviewTests, widened, "proposal"},
		{"change-proposal-revision", reviewTests, changed, changed, "proposal"},
		{"change-ceiling-revision", changed, reviewLint, changed, "ceiling"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := h.checkCandidate(reviewRepo, proposalEntry{parse(tc.proposal)}, ceilingEntry{parse(tc.ceiling)}, tc.candidate)
			if got != (candidateEntry{}) || !errors.Is(err, errPairEvaluation) || !strings.Contains(err.Error(), "candidate outside "+tc.outside) {
				t.Fatalf("expected refusal outside %s, got %#v, %v", tc.outside, got, err)
			}
		})
	}
}
