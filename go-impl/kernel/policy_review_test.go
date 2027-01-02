package kernel

import (
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
)

const policyReviewProposal = `{"type":"code_review","repo":"` + reviewRepo + `","pr":17,"revision":"abc123","paths":["src/b.go","src/a.go","src/b.go"],"operations":["comment","approve"],"required_checks":["lint","tests"]}`

// The closed review shape uses exact equality and a bounded PR number.
type policyReviewRules struct{ schema authorityJSONSchema }

func (r policyReviewRules) repo(entry authorityJSON) (string, error) {
	var review struct {
		Type           string   `json:"type"`
		Repo           string   `json:"repo"`
		PR             uint32   `json:"pr"`
		Revision       string   `json:"revision"`
		Paths          []string `json:"paths"`
		Operations     []string `json:"operations"`
		RequiredChecks []string `json:"required_checks"`
	}
	if r.schema.Validate(entry.originalJSON) != nil ||
		json.Unmarshal([]byte(entry.originalJSON), &review, json.RejectUnknownMembers(true)) != nil {
		return "", errPairInvalid
	}
	return review.Repo, nil
}

func (r policyReviewRules) validateProposal(p proposalEntry, target string) error {
	if repo, err := r.repo(p.authorityJSON); err != nil || repo != target {
		return errPairInvalid
	}
	return nil
}

func (r policyReviewRules) validateCeiling(c ceilingEntry) (string, error) {
	return r.repo(c.authorityJSON)
}

func (r policyReviewRules) validateCandidate(c candidateEntry, target string) error {
	return r.validateProposal(proposalEntry{c.authorityJSON}, target)
}

func (policyReviewRules) intersect(proposalEntry, ceilingEntry) (string, error) {
	return "", errPairUnsupported
}

func (policyReviewRules) contains(bound authorityJSON, candidate candidateEntry) (bool, error) {
	return bound.canonical == candidate.canonical, nil
}

func TestPolicyReviewSubmissionDerivation(t *testing.T) {
	config := (SubmissionConfig{Type: reviewPairType, MaxInputBytes: authorityCELInputLimit,
		Schema: proposalArtifact(t, "code_review-submission", ".schema.json"),
		Policy: proposalArtifact(t, "code_review", ".cel")}).WithTarget("repo")
	admission, err := CompileSubmission(paymentSubmissionTestConfig(t), config)
	if err != nil {
		t.Fatal(err)
	}
	intent := minimalIntent()
	intent.Goal = "Review the proposed changes"
	intent.TargetResources = []string{reviewRepo}
	intent, err = ParseMissionIntent(encodeIntent(t, intent), intentNow)
	if err != nil {
		t.Fatal(err)
	}
	key := policyKey{subject: "reviewer", client: "review-app", purpose: "review"}
	pin := policyPin{id: "review-policy", version: "1"}
	rules := policyReviewRules{schema: admission.models[reviewPairType].schema}
	binding := policyBinding{key: key, pin: pin, mode: nativeNarrowing,
		host: pairHost{entryType: reviewPairType, rules: rules}, ceiling: ceilingSet{policyReviewProposal}}
	if _, err := newPolicyCatalog(binding); !errors.Is(err, errPairUnsupported) {
		t.Fatalf("unsupported narrowing declaration accepted: %v", err)
	}
	binding.mode = identityOnly
	withoutTests := strings.Replace(policyReviewProposal, `"lint","tests"`, `"lint"`, 1)
	for _, tc := range []struct {
		name, submitted, ceiling string
		want                     error
	}{
		{"exact", policyReviewProposal, " " + policyReviewProposal, nil},
		{"different PR", strings.Replace(policyReviewProposal, `"pr":17`, `"pr":18`, 1), policyReviewProposal, errNoOverlap},
		{"different paths", strings.Replace(policyReviewProposal, "src/a.go", "src/c.go", 1), policyReviewProposal, errNoOverlap},
		{"reordered paths", strings.Replace(policyReviewProposal, `"src/b.go","src/a.go"`, `"src/a.go","src/b.go"`, 1), policyReviewProposal, errNoOverlap},
		{"unknown member", strings.TrimSuffix(policyReviewProposal, "}") + `,"unknown":true}`, policyReviewProposal, errPairInvalid},
		{"wrong repo", strings.Replace(policyReviewProposal, reviewRepo, reviewRepo+"-other", 1), policyReviewProposal, errSubmissionRequest},
		{"CEL denial", withoutTests, withoutTests, errSubmissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding.ceiling = ceilingSet{policyJSON(tc.ceiling)}
			catalog, err := newPolicyCatalog(binding)
			if err != nil {
				t.Fatal(err)
			}
			var got policyResult
			err = admission.Validate(t.Context(), []byte("["+tc.submitted+"]"), intent.TargetResources)
			if err == nil {
				got, err = catalog.derive(t.Context(), key, pin, intent.TargetResources, proposalSet{submittedJSON(tc.submitted)})
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("admission and derivation error = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				if got.entries != nil || got.pin != (policyPin{}) || got.revision != "" {
					t.Fatalf("failure returned authority or pin: %#v", got)
				}
			} else if got.pin != pin || len(got.entries) != 1 || got.entries[0].originalJSON != tc.submitted {
				t.Fatalf("expected the pinned, unchanged review entry, got %#v", got)
			}
		})
	}
}
