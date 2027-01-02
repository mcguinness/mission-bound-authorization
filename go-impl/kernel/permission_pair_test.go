package kernel

import (
	"errors"
	"strings"
	"testing"
)

type forcedPermission struct {
	permissionRules
	raw string
}

func (r forcedPermission) intersect(proposalEntry, ceilingEntry) (string, error) { return r.raw, nil }

func TestPermissionIntersection(t *testing.T) {
	schema := func(source string) authorityJSONSchema {
		t.Helper()
		s, err := compileAuthoritySchema(source)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	const repo = "https://git.example/project"
	const prefix = `{"type":"code_review","repo":"https://git.example/project","pr":17,"revision":"abc123","paths":["src/b.go","src/a.go"],"operations":`
	const suffix = `,"required_checks":["lint"]}`
	const proposed = prefix + `["read","comment"]` + suffix
	const policy = prefix + `["read","annotate"]` + suffix
	const want = prefix + `["read"]` + suffix
	review := schema(`{"type":"object","additionalProperties":false,
"required":["type","repo","pr","revision","paths","operations","required_checks"],
"properties":{"type":{"const":"code_review"},"repo":{"const":"https://git.example/project"},
"pr":{"type":"integer","minimum":1},"revision":{"type":"string","minLength":1},
"paths":{"type":"array","minItems":1,"items":{"type":"string","minLength":1}},
"operations":{"type":"array","items":{"enum":["read","comment","annotate"]}},
"required_checks":{"const":["lint"]}}}`)
	rules := permissionRules{"repo", "operations", review, review, review}
	h := pairHost{"code_review", rules}
	domain := pairDomain{rules.target, true}
	target := repo
	check := func(p string, c ceilingSet, expected string, wantErr error) {
		t.Helper()
		out, err := h.deriveTargets(t.Context(), []string{target}, domain, proposalSet{submittedJSON(p)}, c)
		if !errors.Is(err, wantErr) || wantErr != nil && out != nil {
			t.Fatalf("got %v, %v; want error %v and no partial result", out, err, wantErr)
		}
		if wantErr == nil && (len(out) != 1 || out[0].originalJSON != expected) {
			t.Fatalf("got %v, want exactly %s", out, expected)
		}
	}
	check(proposed, ceilingSet{policy}, want, nil)
	domain.narrow = false
	check(proposed, ceilingSet{policy}, "", errNoOverlap)
	check(proposed, ceilingSet{proposed}, proposed, nil)
	reordered := strings.Replace(proposed, `"pr":17,"revision":"abc123"`, `"revision":"abc123","pr":17`, 1)
	check(proposed, ceilingSet{policyJSON(reordered)}, proposed, nil)
	// A rounded commitment must never make different PR numbers interchangeable.
	unsafePR := strings.Replace(proposed, `"pr":17`, `"pr":9007199254740992`, 1)
	check(unsafePR, ceilingSet{policyJSON(unsafePR)}, "", errPairInvalid)
	domain.narrow = true
	for _, bad := range []string{
		prefix + `[]` + suffix, prefix + `["read","read"]` + suffix,
		strings.Replace(policy, `"pr":17`, `"pr":17e0`, 1),
		strings.Replace(policy, `"pr":17`, `"pr":9007199254740993`, 1),
		strings.Replace(policy, `"pr":17`, `"pr":17.0000000000000001`, 1),
		strings.Replace(policy, `"pr":17`, `"extra":1,"pr":17`, 1),
		strings.TrimSuffix(policy, suffix) + "}",
	} {
		check(proposed, ceilingSet{policy, policyJSON(bad)}, "", errPairInvalid)
		check(bad, ceilingSet{policy}, "", errPairInvalid)
	}
	for _, other := range []string{
		prefix + `["annotate"]` + suffix,
		strings.Replace(policy, `"pr":17`, `"pr":18`, 1),
		strings.Replace(policy, "abc123", "def456", 1),
		strings.Replace(policy, `"src/b.go","src/a.go"`, `"src/a.go","src/b.go"`, 1),
	} {
		check(proposed, ceilingSet{policyJSON(other)}, "", errNoOverlap)
	}

	// Each forced result is admitted and satisfies only one of the bounds.
	for _, raw := range []string{proposed, policy} {
		h.rules = forcedPermission{rules, raw}
		check(proposed, ceilingSet{policy}, "", errPairEvaluation)
	}
	h.rules = forcedPermission{rules, strings.Replace(want, `"pr":17`, `"pr":18`, 1)}
	check(proposed, ceilingSet{policy}, "", errPairEvaluation)
	rules.candidate = schema("false")
	h.rules = rules
	check(proposed, ceilingSet{policy}, "", errPairEvaluation)

	docs := schema(`{"type":"object","additionalProperties":false,"required":["type","doc","rights"],
"properties":{"type":{"const":"document"},"doc":{"type":"string"},"rights":{"type":"array","items":{"enum":["edit","read","print","sign","share"]}}}}`)
	rules = permissionRules{"doc", "rights", docs, docs, docs}
	h = pairHost{"document", rules}
	domain = pairDomain{rules.target, true}
	target = "urn:doc:1"
	const doc = `{"doc":"urn:doc:1", "type":"document", "rights":`
	check(doc+`["edit","read","print","sign","share"]}`, ceilingSet{doc + `["read"]}`}, "", errPairInvalid)
	check(doc+`["read","edit","print"]}`, ceilingSet{`{"rights":["print","read"],"type":"document","doc":"urn:doc:1"}`}, doc+`["read","print"]}`, nil)
}
