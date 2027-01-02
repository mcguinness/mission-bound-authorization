package kernel

import (
	"errors"
	"strings"
	"testing"
)

// A faulty transform succeeds on east, then widens west past just one bound.
// Neither failure may leak the earlier candidate or a coverage report.
func TestRegionalDerivationChecksBothBounds(t *testing.T) {
	targets := [2]string{"https://ops.example/infrastructure/east", "https://ops.example/infrastructure/west"}
	intent := []byte(`{"goal":"Inspect both","target_resources":["` + targets[0] + `","` + targets[1] + `"],"expires_at":"2099-01-01T00:00:00Z"}`)
	east := pairWire(targets[0], `"inspect"`)
	west := pairWire(targets[1], `"inspect"`)
	wide := pairWire(targets[1], `"inspect","delete"`)
	for _, tc := range []struct{ proposal, ceiling, reason string }{
		{west, wide, "outside proposal"},
		{wide, west, "outside ceiling"},
	} {
		rules := resourcePairRules{targets: targets}
		sawEast := false
		host := pairHost{MissionResourceAccess, pairProbeRules{rules, func(p proposalEntry, c ceilingEntry) (string, error) {
			if p.originalJSON == east && c.originalJSON == east {
				sawEast = true
			}
			if p.originalJSON == tc.proposal && c.originalJSON == tc.ceiling {
				return wide, nil
			}
			return rules.intersect(p, c)
		}}}
		proposal := []byte("[" + east + "," + tc.proposal + "]")
		got, missing, err := deriveRegionalCandidates(t.Context(), host, targets[:], intent, proposal, []string{east, tc.ceiling})
		if !sawEast || got != nil || missing != nil || !errors.Is(err, errPairEvaluation) || !strings.Contains(err.Error(), tc.reason) {
			t.Fatalf("want atomic failure %s, got %v, %v, %v", tc.reason, got, missing, err)
		}
	}
}
