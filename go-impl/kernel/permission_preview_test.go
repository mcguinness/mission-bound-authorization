package kernel_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"mission-bound-authorization/kernel"
)

const reviewRepo = "https://git.example/project"
const reviewEntry = `{"type":"code_review","repo":"https://git.example/project","pr":17, "paths":["b","a"],"operations":["read","comment"],"required_checks":["lint"]}`
const reviewLimit = `{"type":"code_review","repo":"https://git.example/project","pr":17,"paths":["b","a"],"operations":["read","annotate"],"required_checks":["lint"]}`

func reviewPreview() (kernel.SubmissionConfig, kernel.SubmissionConfig, kernel.PreviewConfig) {
	resource := kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "false", MaxInputBytes: 4096}
	const schema = `{"type":"object","additionalProperties":false,
 "required":["type","repo","pr","paths","operations","required_checks"],
 "properties":{"type":{"const":"code_review"},"repo":{"type":"string"},"pr":{"type":"integer","minimum":1},
 "paths":{"type":"array","items":{"type":"string"}},"required_checks":{"type":"array","items":{"type":"string"}},
 "operations":{"type":"array","items":{"enum":["read","comment","annotate"]}}}}`
	review := kernel.SubmissionConfig{Type: "code_review", Schema: schema, Policy: `input.proposal.repo in input.target_resources`, MaxInputBytes: 4096}.WithTarget("repo")
	role := kernel.PreviewRoleConfig{Schema: schema, Policy: `input.entry.repo in input.target_resources`}
	// Removing an operation reduces authority. Removing a required check could expand it.
	return resource, review, kernel.PreviewConfig{Operation: kernel.PreviewIntersectPermissions, PermissionField: "operations", Ceiling: role, Candidate: role}
}

func ExamplePreviewConfig() {
	resource, review, preview := reviewPreview()
	rules, err := kernel.CompileSubmission(resource, review.WithPreview(preview))
	if err != nil {
		fmt.Println(err)
		return
	}
	proposal := []byte("[" + reviewEntry + "]")
	ceiling := kernel.AuthorityCeiling("[" + reviewLimit + "]")
	got, err := rules.DeriveCandidate(context.Background(), proposal, []string{reviewRepo}, ceiling)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(got))
	// Output:
	// [{"type":"code_review","repo":"https://git.example/project","pr":17, "paths":["b","a"],"operations":["read"],"required_checks":["lint"]}]
}

func TestPermissionPreview(t *testing.T) {
	resource, review, preview := reviewPreview()
	for _, field := range []string{"", "type", "repo", "resource"} {
		bad := preview
		bad.PermissionField = field
		if _, err := kernel.CompileSubmission(resource, review.WithPreview(bad)); err == nil {
			t.Fatalf("accepted permission field %q", field)
		}
	}
	exact := preview
	exact.Operation = kernel.PreviewExact
	if _, err := kernel.CompileSubmission(resource, review.WithPreview(exact)); err == nil {
		t.Fatal("exact accepted permission field")
	}
	compile := func(cfg kernel.PreviewConfig) *kernel.SubmissionAdmission {
		t.Helper()
		a, err := kernel.CompileSubmission(resource, review.WithPreview(cfg))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := compile(preview)
	array := func(entries ...string) string { return "[" + strings.Join(entries, ",") + "]" }
	p, c := array(reviewEntry), array(reviewLimit)
	replace := func(s, from, to string) string { return strings.Replace(s, from, to, 1) }
	want := replace(p, `,"comment"`, "")
	check := func(ctx context.Context, rules *kernel.SubmissionAdmission, proposal, ceiling, result string, wantErr error) {
		t.Helper()
		raw, bound := []byte(proposal), kernel.AuthorityCeiling(ceiling)
		got, err := rules.DeriveCandidate(ctx, raw, []string{reviewRepo}, bound)
		if !errors.Is(err, wantErr) || string(got) != result || err != nil && got != nil {
			t.Fatalf("got %s, %v; want %s, %v", got, err, result, wantErr)
		}
		clear(got)
		if string(raw) != proposal || string(bound) != ceiling {
			t.Fatal("input aliased or mutated")
		}
	}
	ctx := t.Context()
	check(ctx, a, p, c, want, nil)
	check(ctx, a, p, replace(c, `"read","annotate"`, `"comment","read"`), p, nil)
	for _, other := range []string{replace(c, "17", "18"), replace(c, `"b","a"`, `"a","b"`), replace(c, `"lint"`, ""), replace(c, `"read",`, "")} {
		check(ctx, a, p, other, "", kernel.ErrNoOverlap)
	}
	const ops = `["read","annotate"]`
	for _, bad := range []string{replace(reviewLimit, ops, "[]"), replace(reviewLimit, ops, `["read","read"]`), replace(reviewLimit, `"operations":`+ops+",", ""), replace(reviewLimit, "{", "{"+strings.Repeat(" ", 1024))} {
		check(ctx, a, p, array(reviewLimit, bad), "", kernel.ErrDerivationInvalid)
		check(ctx, a, array(reviewEntry, bad), c, "", kernel.ErrDerivationInvalid)
	}
	deny := preview
	deny.Ceiling.Policy = "false"
	check(ctx, compile(deny), p, c, "", kernel.ErrDerivationInvalid)
	deny = preview
	deny.Candidate.Policy = `input.entry.operations == ["read"]`
	check(ctx, compile(deny), p, c, want, nil)
	check(ctx, compile(deny), p, array(reviewLimit, reviewEntry), "", kernel.ErrDerivationEvaluation)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	check(canceled, a, p, c, "", context.Canceled)
}
