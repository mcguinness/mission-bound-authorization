package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"
)

const reviewPairType = "code_review"
const reviewRevisionLimit = 64

// This closed illustrative contract is private to the pair proof. The host
// supplies the trusted target; ceilings may name other exact repositories.
type reviewPairRules struct{}

type reviewPairEntry struct {
	Type           string                    `json:"type"`
	Repo           string                    `json:"repo"`
	Revision       string                    `json:"revision"`
	Operations     []string                  `json:"operations"`
	RequiredChecks []string                  `json:"required_checks"`
	Extra          map[string]jsontext.Value `json:",embed"`
}

func decodeReviewPair(entry authorityJSON) (e reviewPairEntry, err error) {
	if json.Unmarshal([]byte(entry.originalJSON), &e) != nil || e.Type != reviewPairType ||
		e.Repo == "" || len(e.Revision) == 0 || len(e.Revision) > reviewRevisionLimit ||
		len(e.Operations) == 0 || e.RequiredChecks == nil ||
		slices.Contains(e.Operations, "approve") && len(e.RequiredChecks) == 0 {
		return e, errPairInvalid
	}
	if len(e.Extra) != 0 {
		return e, errPairUnsupported
	}
	if err := validateReviewSet(e.Operations, "comment", "approve"); err != nil {
		return e, err
	}
	return e, validateReviewSet(e.RequiredChecks, "tests", "lint")
}

func validateReviewSet(values []string, first, second string) error {
	for i, v := range values {
		if v == "" || slices.Contains(values[:i], v) {
			return errPairInvalid
		}
		if v != first && v != second {
			return errPairUnsupported
		}
	}
	return nil
}

func validateReviewTarget(entry authorityJSON, target string) error {
	e, err := decodeReviewPair(entry)
	if err == nil && e.Repo != target {
		return errPairInvalid
	}
	return err
}

func (reviewPairRules) validateProposal(p proposalEntry, target string) error {
	return validateReviewTarget(p.authorityJSON, target)
}

func (reviewPairRules) validateCeiling(c ceilingEntry) (string, error) {
	e, err := decodeReviewPair(c.authorityJSON)
	return e.Repo, err
}

func (reviewPairRules) validateCandidate(c candidateEntry, target string) error {
	return validateReviewTarget(c.authorityJSON, target)
}

func (reviewPairRules) intersect(p proposalEntry, c ceilingEntry) (string, error) {
	a, err := decodeReviewPair(p.authorityJSON)
	if err != nil {
		return "", err
	}
	b, err := decodeReviewPair(c.authorityJSON)
	if err != nil || a.Repo != b.Repo || a.Revision != b.Revision {
		return "", err
	}
	out := reviewPairEntry{Type: a.Type, Repo: a.Repo, Revision: a.Revision, RequiredChecks: []string{}}
	for _, op := range a.Operations {
		if slices.Contains(b.Operations, op) {
			out.Operations = append(out.Operations, op)
		}
	}
	if len(out.Operations) == 0 {
		return "", nil
	}
	for _, check := range [...]string{"tests", "lint"} {
		if slices.Contains(a.RequiredChecks, check) || slices.Contains(b.RequiredChecks, check) {
			out.RequiredChecks = append(out.RequiredChecks, check)
		}
	}
	raw, err := json.Marshal(out)
	return string(raw), err
}

func (reviewPairRules) contains(ref authorityJSON, candidate candidateEntry) (bool, error) {
	a, err := decodeReviewPair(ref)
	if err != nil {
		return false, err
	}
	b, err := decodeReviewPair(candidate.authorityJSON)
	if err != nil || a.Repo != b.Repo || a.Revision != b.Revision {
		return false, err
	}
	for _, op := range b.Operations {
		if !slices.Contains(a.Operations, op) {
			return false, nil
		}
	}
	// Adding obligations narrows authority; dropping even one widens it.
	for _, check := range a.RequiredChecks {
		if !slices.Contains(b.RequiredChecks, check) {
			return false, nil
		}
	}
	return true, nil
}
