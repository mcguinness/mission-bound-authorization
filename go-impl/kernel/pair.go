package kernel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

const pairLimit = 1024

var (
	errPairInvalid     = errors.New("invalid authority pair input")
	errPairUnsupported = errors.New("unsupported authority pair semantics")
	errPairEvaluation  = errors.New("authority pair evaluation failed")
)

type submittedJSON string
type policyJSON string

type proposalEntry struct{ authorityJSON }
type ceilingEntry struct{ authorityJSON }
type candidateEntry struct{ authorityJSON }

type pairRules interface {
	validateProposal(proposalEntry, string) error
	validateCeiling(ceilingEntry) error
	intersect(proposalEntry, ceilingEntry) (string, error)
	validateCandidate(candidateEntry, string) error
	contains(authorityJSON, candidateEntry) (bool, error)
}

// The host selects the type and rules independently of both operands.
type pairHost struct {
	entryType string
	rules     pairRules
}

func (h pairHost) configured() bool {
	switch v := reflect.ValueOf(h.rules); v.Kind() {
	case reflect.Invalid:
		return false
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice, reflect.UnsafePointer:
		return !v.IsZero() && h.entryType != ""
	}
	return h.entryType != ""
}

func (h pairHost) parse(raw string) (authorityJSON, error) {
	if len(raw) > pairLimit {
		return authorityJSON{}, fmt.Errorf("%w: entry exceeds byte limit", errPairInvalid)
	}
	entry, err := parseAuthorityJSON(raw)
	var fields map[string]jsontext.Value
	if err != nil || json.Unmarshal([]byte(raw), &fields) != nil {
		return authorityJSON{}, fmt.Errorf("%w: expected strict JSON object", errPairInvalid)
	}
	for _, v := range fields {
		if strings.TrimSpace(string(v)) == "null" {
			return authorityJSON{}, fmt.Errorf("%w: null member", errPairInvalid)
		}
	}
	var typ string
	if json.Unmarshal(fields["type"], &typ) != nil || typ == "" {
		return authorityJSON{}, fmt.Errorf("%w: missing or invalid type", errPairInvalid)
	}
	if typ != h.entryType {
		return authorityJSON{}, fmt.Errorf("%w: unexpected type", errPairUnsupported)
	}
	return entry, nil
}

// An empty result without error means no overlap. Bounded synchronous rule
// calls are not preemptible; cancellation discards any result.
func (h pairHost) derive(ctx context.Context, target string, submitted submittedJSON, policy policyJSON) (out candidateEntry, err error) {
	entries, err := h.deriveSet(ctx, target, proposalSet{submitted}, ceilingSet{policy})
	if err == errNoOverlap {
		return candidateEntry{}, nil
	}
	if err != nil {
		return candidateEntry{}, err
	}
	return entries[0], nil
}

type proposalSet []submittedJSON
type ceilingSet []policyJSON

var errNoOverlap = errors.New("no authority overlap")

// Private single-target proof. Nonempty inputs only, no configured mapping.
// Bound the Cartesian product before allocating or executing rules.
const maxPairEvaluations = 64

func (h pairHost) deriveSet(ctx context.Context, target string, submitted proposalSet, policy ceilingSet) (out []candidateEntry, err error) {
	if ctx == nil {
		return nil, errPairEvaluation
	}
	defer func() {
		if cause := context.Cause(ctx); cause != nil {
			out, err = nil, fmt.Errorf("%w: %w", errPairEvaluation, cause)
		}
	}()
	if context.Cause(ctx) != nil || !h.configured() {
		return nil, errPairEvaluation
	}
	if target == "" || len(target) > pairLimit || len(submitted) == 0 || len(policy) == 0 || len(submitted) > maxAuthorityProposalEntries {
		return nil, errPairInvalid
	}
	if len(policy) > maxPairEvaluations/len(submitted) {
		return nil, fmt.Errorf("%w: pair budget exceeded", errPairEvaluation)
	}
	proposals := make([]proposalEntry, len(submitted))
	for i, raw := range submitted {
		if proposals[i].authorityJSON, err = h.parse(string(raw)); err == nil {
			err = h.rules.validateProposal(proposals[i], target)
		}
		if err != nil || context.Cause(ctx) != nil {
			return nil, err
		}
	}
	ceilings := make([]ceilingEntry, len(policy))
	for i, raw := range policy {
		if ceilings[i].authorityJSON, err = h.parse(string(raw)); err == nil {
			err = h.rules.validateCeiling(ceilings[i])
		}
		if err != nil || context.Cause(ctx) != nil {
			return nil, err
		}
	}
	for _, p := range proposals {
		for _, c := range ceilings {
			candidate, err := h.derivePair(ctx, target, p, c)
			if err != nil || context.Cause(ctx) != nil {
				return nil, err
			}
			if candidate != (candidateEntry{}) {
				out = append(out, candidate)
			}
		}
	}
	if len(out) == 0 {
		return nil, errNoOverlap
	}
	return out, nil
}

func (h pairHost) derivePair(ctx context.Context, target string, p proposalEntry, c ceilingEntry) (candidateEntry, error) {
	raw, err := h.rules.intersect(p, c)
	if err != nil {
		return candidateEntry{}, fmt.Errorf("%w: %w", errPairEvaluation, err)
	}
	if raw == "" || context.Cause(ctx) != nil {
		return candidateEntry{}, nil
	}
	return h.checkCandidate(target, p, c, raw)
}

func (h pairHost) checkCandidate(target string, p proposalEntry, c ceilingEntry, raw string) (candidateEntry, error) {
	if !h.configured() {
		return candidateEntry{}, errPairEvaluation
	}
	entry, err := h.parse(raw)
	candidate := candidateEntry{entry}
	if err != nil || h.rules.validateCandidate(candidate, target) != nil {
		return candidateEntry{}, fmt.Errorf("%w: invalid candidate", errPairEvaluation)
	}
	if ok, err := h.rules.contains(p.authorityJSON, candidate); err != nil || !ok {
		return candidateEntry{}, fmt.Errorf("%w: candidate outside proposal", errPairEvaluation)
	}
	if ok, err := h.rules.contains(c.authorityJSON, candidate); err != nil || !ok {
		return candidateEntry{}, fmt.Errorf("%w: candidate outside ceiling", errPairEvaluation)
	}
	return candidate, nil
}
