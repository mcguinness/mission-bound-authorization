package issuer_test

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

func TestNoStore(t *testing.T) {
	_, snapshot := fixture(t)
	configured, err := issuer.NewWithSubmissions(nil, kernel.SubmissionConfig{
		Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "true", MaxInputBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := configured.Submit(t.Context(), requestUntil(time.Now().Add(time.Hour)), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []*issuer.Issuer{issuer.New(nil), configured} {
		if _, err := host.RecoverMission(t.Context(), "mission-one"); !errors.Is(err, issuer.ErrUnavailable) {
			t.Fatalf("recover: %v", err)
		}
		if err := host.CreateMission(t.Context(), snapshot); !errors.Is(err, issuer.ErrUnavailable) {
			t.Fatalf("create: %v", err)
		}
		if _, err := host.CompareAndSwapState(t.Context(), snapshot, kernel.StateRevoked); !errors.Is(err, issuer.ErrConditionalUnsupported) {
			t.Fatalf("update: %v", err)
		}
	}
	if _, _, err := configured.Submission(id); err != nil {
		t.Fatal(err)
	}
}

func requestUntil(expiry time.Time) []byte {
	return fmt.Appendf(nil, `{"intent":{"goal":"Inspect east","target_resources":["https://ops.example/east"],"expires_at":%q}}`, expiry.UTC().Format(time.RFC3339Nano))
}

func TestSubmissions(t *testing.T) {
	rules, err := kernel.CompileSubmission(kernel.SubmissionConfig{
		Type: kernel.MissionResourceAccess, Schema: "{}", Policy: `input.proposal.actions == ["inspect"]`, MaxInputBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*kernel.SubmissionAdmission{nil, {}} {
		if _, err := issuer.NewSubmissions(bad, 1, time.Minute); err == nil {
			t.Fatal("accepted uncompiled rules")
		}
	}
	if _, err := issuer.NewSubmissions(rules, 0, time.Minute); err == nil {
		t.Fatal("accepted zero capacity")
	}
	if _, err := issuer.NewSubmissions(rules, 1, 0); err == nil {
		t.Fatal("accepted zero lifetime")
	}
	newService := func(t *testing.T) *issuer.Submissions {
		t.Helper()
		s, err := issuer.NewSubmissions(rules, 1, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := newService(t)
	for _, name := range []string{"CreateMission", "RecoverMission", "CompareAndSwapState"} {
		if _, ok := reflect.TypeOf(s).MethodByName(name); ok {
			t.Fatalf("submission service exposes %s", name)
		}
	}
	ctx := t.Context()
	body := requestUntil(time.Now().Add(time.Hour))
	const proposal = `[{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["inspect"]}]`
	bad := []byte(`[{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["restart"]}]`)
	if id, err := s.Submit(ctx, body, bad); id != "" || !errors.Is(err, kernel.ErrSubmissionDetails) {
		t.Fatalf("policy refusal: %q %v", id, err)
	}
	id, err := s.Submit(ctx, body, []byte(proposal))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := newService(t).Submission(id); !errors.Is(err, issuer.ErrSubmissionMissing) {
		t.Fatalf("shared pending data: %v", err)
	}
	ceiling := kernel.AuthorityCeiling(proposal)
	direct, err := rules.DeriveCandidate(ctx, []byte(proposal), []string{"https://ops.example/east"}, ceiling)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.DeriveCandidate(ctx, id, ceiling)
	if err != nil || string(got) != string(direct) {
		t.Fatalf("preview: %s %v", got, err)
	}

	synctest.Test(t, func(t *testing.T) {
		service := newService(t)
		submit := func(lifetime time.Duration) string {
			t.Helper()
			id, err := service.Submit(t.Context(), requestUntil(time.Now().Add(lifetime)), []byte(proposal))
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		first := submit(time.Second)
		time.Sleep(time.Second)
		if _, _, err := service.Submission(first); !errors.Is(err, issuer.ErrSubmissionMissing) {
			t.Fatalf("Intent expiry: %v", err)
		}
		second := submit(time.Hour) // Reclaim the expired slot on demand.
		time.Sleep(59 * time.Second)
		if _, _, err := service.Submission(second); err != nil {
			t.Fatal(err)
		}
		if service.PurgeExpired() != 0 {
			t.Fatal("purged live request")
		}
		time.Sleep(time.Second)
		if got, err := service.DeriveCandidate(t.Context(), second, ceiling); got != nil || !errors.Is(err, issuer.ErrSubmissionMissing) {
			t.Fatalf("retention expiry: %s %v", got, err)
		}
		if service.PurgeExpired() != 1 || service.PurgeExpired() != 0 {
			t.Fatal("unexpected cleanup count")
		}
	})

	// Competing submissions cannot evict the winner or exceed capacity.
	one := newService(t)
	results := make(chan string, 8)
	for range cap(results) {
		go func() {
			id, err := one.Submit(ctx, body, []byte(proposal))
			if (id == "" && !errors.Is(err, issuer.ErrSubmissionsFull)) || (id != "" && err != nil) {
				t.Errorf("submit: %q %v", id, err)
			}
			results <- id
		}()
	}
	wins := 0
	for range cap(results) {
		if id := <-results; id != "" {
			wins++
			if _, p, err := one.Submission(id); err != nil || string(p) != proposal {
				t.Errorf("winner: %s %v", p, err)
			}
		}
	}
	if wins != 1 {
		t.Fatalf("got %d successes for one slot", wins)
	}
}

func TestRetainedExactPreview(t *testing.T) {
	resource := kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "false", MaxInputBytes: 4096}
	role := kernel.PreviewRoleConfig{Schema: "{}", Policy: "true"}
	review := kernel.SubmissionConfig{Type: "review", Schema: "{}", Policy: "true", MaxInputBytes: 4096}.
		WithTarget("repo").WithPreview(kernel.PreviewConfig{Operation: kernel.PreviewExact, Ceiling: role, Candidate: role})
	host, err := issuer.NewWithSubmissions(nil, resource, review)
	if err != nil {
		t.Fatal(err)
	}
	const proposal = `[{"type":"review", "repo":"https://ops.example/east","pr":17}]`
	id, err := host.Submit(t.Context(), requestUntil(time.Now().Add(time.Hour)), []byte(proposal))
	if err != nil {
		t.Fatal(err)
	}
	ceiling := kernel.AuthorityCeiling(`[{"repo":"https://ops.example/east","pr":17,"type":"review"}]`)
	got, err := host.DeriveCandidate(t.Context(), id, ceiling)
	if err != nil || string(got) != proposal {
		t.Fatalf("preview: %s %v", got, err)
	}
	clear(got)
	_, retained, err := host.Submission(id)
	if err != nil || string(retained) != proposal {
		t.Fatalf("readback: %s %v", retained, err)
	}
}

func TestRetainedPermissionPreview(t *testing.T) {
	resource := kernel.SubmissionConfig{Type: kernel.MissionResourceAccess, Schema: "{}", Policy: "false", MaxInputBytes: 4096}
	role := kernel.PreviewRoleConfig{Schema: "{}", Policy: "true"}
	doc := kernel.SubmissionConfig{Type: "document", Schema: "{}", Policy: "true", MaxInputBytes: 4096}.
		WithTarget("uri").WithPreview(kernel.PreviewConfig{Operation: kernel.PreviewIntersectPermissions, PermissionField: "rights", Ceiling: role, Candidate: role})
	host, err := issuer.NewWithSubmissions(nil, resource, doc)
	if err != nil {
		t.Fatal(err)
	}
	const proposal = `[{"type":"document","uri":"https://ops.example/east","rights":["read","print"]}]`
	id, err := host.Submit(t.Context(), requestUntil(time.Now().Add(time.Hour)), []byte(proposal))
	if err != nil {
		t.Fatal(err)
	}
	const want = `[{"type":"document","uri":"https://ops.example/east","rights":["print"]}]`
	got, err := host.DeriveCandidate(t.Context(), id, kernel.AuthorityCeiling(want))
	if err != nil || string(got) != want {
		t.Fatalf("preview: %s %v", got, err)
	}
	clear(got)
	_, retained, err := host.Submission(id)
	if err != nil || string(retained) != proposal {
		t.Fatalf("readback: %s %v", retained, err)
	}
}
