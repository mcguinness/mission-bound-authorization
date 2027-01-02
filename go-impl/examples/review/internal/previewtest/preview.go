// Package previewtest shares the one-pair review contract across consumers.
package previewtest

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"example.org/review"
	"mission-bound-authorization/kernel"
)

func Rules(t *testing.T) *kernel.SubmissionAdmission {
	t.Helper()
	resource := kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "false", MaxInputBytes: 4096}
	role := kernel.PreviewRoleConfig{Schema: review.Schema, Policy: `input.entry.repo in input.target_resources`}
	config := kernel.SubmissionConfig{Type: "code_review", Schema: review.Schema, Policy: `input.proposal.repo in input.target_resources`, MaxInputBytes: 4096}.
		WithTarget("repo").WithPreview(kernel.PreviewConfig{
		Operation: kernel.PreviewIntersectPermissions, PermissionField: "operations",
		Ceiling: role, Candidate: role,
	})
	rules, err := kernel.CompileSubmission(resource, config)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func Intent() []byte {
	return fmt.Appendf(nil, `{"goal":"Review PR","target_resources":[%q],"expires_at":%q}`, review.Repo, time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
}

type Case struct {
	Name, Ceiling string
	want          string
	wantErr       error
}

func Cases() []Case {
	change := func(from, to string) string { return strings.Replace(review.Ceiling, from, to, 1) }
	return []Case{
		{"narrow", review.Ceiling, review.Candidate, nil},
		{"proposal order", change(`"read","annotate"`, `"comment","read"`), review.Proposal, nil},
		{"disjoint", change(`"read",`, ""), "", kernel.ErrNoOverlap},
		{"other PR", change("17", "18"), "", kernel.ErrNoOverlap},
		{"other revision", change("abc123", "abc124"), "", kernel.ErrNoOverlap},
		{"path order", change(`"src/b.go","src/a.go"`, `"src/a.go","src/b.go"`), "", kernel.ErrNoOverlap},
		{"missing check", change(`["lint"]`, "[]"), "", kernel.ErrDerivationInvalid},
		{"duplicate permission", change("annotate", "read"), "", kernel.ErrDerivationInvalid},
	}
}

func (c Case) Compare(t *testing.T, targets []string, got kernel.AuthorityCandidate, err error) {
	t.Helper()
	app, appErr := review.Preview(t.Context(), targets, []byte(review.Proposal), []byte(c.Ceiling))
	wantAppErr := c.wantErr
	// The application validates both operands at intake. The kernel checks the ceiling during derivation.
	if c.wantErr == kernel.ErrDerivationInvalid {
		wantAppErr = kernel.ErrSubmissionDetails
	}
	if !errors.Is(appErr, wantAppErr) || string(app) != c.want || appErr != nil && app != nil {
		t.Fatalf("application returned %s, %v, want %s, %v", app, appErr, c.want, wantAppErr)
	}
	if !errors.Is(err, c.wantErr) || string(got) != string(app) || err != nil && got != nil {
		t.Fatalf("preview returned %s, %v, want %s, %v", got, err, app, c.wantErr)
	}
}
