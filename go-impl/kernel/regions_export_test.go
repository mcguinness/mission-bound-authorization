package kernel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
	"time"

	"mission-bound-authorization/core"
)

var (
	ErrRegionalNoOverlap     = errNoOverlap
	ErrRegionalMappingDenied = errMappingDenied
)

// DeriveRegions exposes the private proof to external kernel tests that use
// issuer readback. The caller supplies the ceiling independently of the request.
func DeriveRegions(ctx context.Context, intent, proposal []byte, policy []string) (candidates, missing []string, err error) {
	targets := [2]string{"https://ops.example/infrastructure/east", "https://ops.example/infrastructure/west"}
	host := pairHost{MissionResourceAccess, resourcePairRules{targets: targets}}
	return deriveRegionalCandidates(ctx, host, targets[:], intent, proposal, policy)
}

func deriveRegionalCandidates(ctx context.Context, host pairHost, allowed []string, intent, proposal []byte, policy []string) (candidates, missing []string, err error) {
	if ctx == nil || policy == nil || !host.configured() {
		return nil, nil, errPairEvaluation
	}
	defer func() {
		if cause := context.Cause(ctx); cause != nil {
			candidates, missing, err = nil, nil, fmt.Errorf("%w: %w", errPairEvaluation, cause)
		}
	}()
	if ctx.Err() != nil {
		return nil, nil, errPairEvaluation
	}
	// The issuer already checked expiry at submission. Use a fixed zero
	// reference here so a pending fixture is independent of test wall time.
	parsed, err := ParseMissionIntent(intent, time.Time{})
	if err != nil {
		return nil, nil, err
	}
	for i, target := range parsed.TargetResources {
		if !slices.Contains(allowed, target) || slices.Contains(parsed.TargetResources[:i], target) {
			return nil, nil, errPairInvalid
		}
	}

	var entries []jsontext.Value
	if proposal != nil {
		if len(proposal) > maxIntentBytes {
			return nil, nil, errPairInvalid
		}
		if _, err := core.ParseStrict(proposal); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", errPairInvalid, err)
		}
		if json.Unmarshal(proposal, &entries) != nil || entries == nil || len(entries) > maxAuthorityProposalEntries {
			return nil, nil, errPairInvalid
		}
	}
	// Every submitted entry tests the full policy. Mapping pairs each policy
	// entry with itself at most once because the exact targets are distinct.
	if len(policy) > maxPairEvaluations/max(1, len(entries)) {
		return nil, nil, fmt.Errorf("%w: pair budget exceeded", errPairEvaluation)
	}
	groups := make(map[string]proposalSet, len(parsed.TargetResources))
	for _, raw := range entries {
		var entry resourcePairEntry
		if json.Unmarshal(raw, &entry) != nil || !slices.Contains(parsed.TargetResources, entry.Resource) {
			return nil, nil, errPairInvalid
		}
		parsedEntry, err := host.parse(string(raw))
		if err != nil {
			return nil, nil, err
		}
		if err := host.rules.validateProposal(proposalEntry{parsedEntry}, entry.Resource); err != nil {
			return nil, nil, err
		}
		groups[entry.Resource] = append(groups[entry.Resource], submittedJSON(raw))
	}
	ceiling := make(ceilingSet, len(policy))
	for i, raw := range policy {
		ceiling[i] = policyJSON(raw)
	}

	for _, target := range parsed.TargetResources {
		group := groups[target]
		if len(entries) != 0 && len(group) == 0 {
			missing = append(missing, target)
			continue
		}
		result, err := host.deriveWithPolicy(ctx, target, group, ceiling, nativeNarrowing)
		if err == errNoOverlap || err == errMappingDenied {
			missing = append(missing, target)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		for _, candidate := range result {
			candidates = append(candidates, candidate.originalJSON)
		}
	}
	if len(candidates) == 0 {
		if len(entries) == 0 {
			return nil, nil, errMappingDenied
		}
		return nil, nil, errNoOverlap
	}
	return candidates, missing, nil
}
