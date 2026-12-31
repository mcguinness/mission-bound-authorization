package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"fmt"
	"slices"

	"mission-bound-authorization/core"
)

// Private proof. The issuer supplies the selection context and expected pin
// independently of the submitted JSON. This does not authenticate a Subject.
type policyKey struct{ subject, client, purpose string }
type policyPin struct{ id, version string }

type policyBinding struct {
	key     policyKey
	pin     policyPin
	host    pairHost
	ceiling ceilingSet
	mode    narrowingMode
}

type selectedPolicy struct {
	policyBinding
	revision string
	targets  []string
}

type policyCatalog struct{ bindings map[policyKey]selectedPolicy }

type policyResult struct {
	pin      policyPin
	revision string
	entries  []candidateEntry
}

// Build once from trusted, immutable model rules. No default policy or
// in-place updates. A replacement catalog has its own content revisions.
func newPolicyCatalog(bindings ...policyBinding) (policyCatalog, error) {
	out := policyCatalog{bindings: make(map[policyKey]selectedPolicy)}
	seen := make(map[policyPin]bool)
	for _, b := range bindings {
		_, duplicate := out.bindings[b.key]
		if duplicate || seen[b.pin] || b.key.subject == "" || b.key.client == "" ||
			b.pin.id == "" || b.pin.version == "" || !b.host.configured() ||
			b.ceiling == nil || len(b.ceiling) > maxPairEvaluations {
			return policyCatalog{}, errPairEvaluation
		}
		// Commit to the ordered ceiling and the concrete declaration. This
		// local revision is separate from governed authority-source metadata.
		r, native := b.host.rules.(resourcePairRules)
		if b.mode != identityOnly && !(b.mode == nativeNarrowing && native && b.host.entryType == MissionResourceAccess) {
			return policyCatalog{}, errPairUnsupported
		}
		b.ceiling = slices.Clone(b.ceiling)
		p := selectedPolicy{policyBinding: b}
		raw := make([]jsontext.Value, len(b.ceiling))
		for i, wire := range b.ceiling {
			target, err := b.target(string(wire), nil)
			if err != nil {
				return policyCatalog{}, err
			}
			p.targets = append(p.targets, target)
			raw[i] = jsontext.Value(wire)
		}
		doc, err := core.CanonicalizeJSON([]any{"go-policy-v1", b.key.subject, b.key.client, b.key.purpose,
			b.pin.id, b.pin.version, b.host.entryType, b.mode, r.targets, r.set.resource, r.set.action, r.set.key, raw})
		if err != nil {
			return policyCatalog{}, err
		}
		p.revision = fmt.Sprintf("%x", sha256.Sum256([]byte(doc)))
		out.bindings[b.key], seen[b.pin] = p, true
	}
	return out, nil
}

// Both proof models use a common entry shape on the two sides. Proposal
// validation against its own Intent target still runs independently.
func (b policyBinding) target(raw string, requested []string) (string, error) {
	e, err := b.host.parse(raw)
	if err != nil {
		return "", err
	}
	target, err := b.host.rules.validateCeiling(ceilingEntry{e})
	if err != nil || requested == nil {
		return target, err
	}
	if !slices.Contains(requested, target) {
		return "", errPairInvalid
	}
	return target, b.host.rules.validateProposal(proposalEntry{e}, target)
}

func (c policyCatalog) derive(ctx context.Context, key policyKey, pin policyPin, targets []string, submitted proposalSet) (out policyResult, err error) {
	p, ok := c.bindings[key]
	if !ok || p.pin != pin || ctx == nil {
		return policyResult{}, errPairEvaluation
	}
	defer func() {
		if cause := context.Cause(ctx); cause != nil {
			out, err = policyResult{}, fmt.Errorf("%w: %w", errPairEvaluation, cause)
		}
	}()
	if ctx.Err() != nil || len(p.ceiling) > maxPairEvaluations/max(1, len(submitted)) {
		return policyResult{}, errPairEvaluation
	}
	if len(targets) == 0 || len(targets) > 64 || len(submitted) > maxAuthorityProposalEntries {
		return policyResult{}, errPairInvalid
	}
	// Check the entire request before any transform. Preserve submission
	// order across targets. Mapping instead visits each policy entry once.
	keys := p.targets
	if len(submitted) != 0 {
		keys = make([]string, len(submitted))
		for i, raw := range submitted {
			target, err := p.target(string(raw), targets)
			if err != nil {
				return policyResult{}, err
			}
			keys[i] = target
		}
	}
	for i, target := range keys {
		var proposal proposalSet
		bounds := p.ceiling
		if len(submitted) == 0 {
			if !slices.Contains(targets, target) {
				continue
			}
			bounds = bounds[i : i+1]
		} else {
			proposal = submitted[i : i+1]
		}
		entries, err := p.host.deriveWithPolicy(ctx, target, proposal, bounds, p.mode)
		if err == errNoOverlap || err == errMappingDenied {
			continue
		}
		if err != nil {
			return policyResult{}, err
		}
		out.entries = append(out.entries, entries...)
	}
	if len(out.entries) == 0 {
		if len(submitted) == 0 {
			return policyResult{}, errMappingDenied
		}
		return policyResult{}, errNoOverlap
	}
	out.pin, out.revision = pin, p.revision
	return out, nil
}

// A caller retaining a candidate across catalog replacement must check
// content as well as the version label before relying on its policy.
func (c policyCatalog) current(key policyKey, result policyResult) bool {
	p, ok := c.bindings[key]
	return ok && p.pin == result.pin && p.revision == result.revision
}
