package kernel_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"mission-bound-authorization/core"
	"mission-bound-authorization/kernel"
)

func ExampleParseMissionIntent() {
	// Admission uses the supplied time, not the machine's clock.
	now := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	data := []byte(`{"goal":"Reconcile Q3 invoices","target_resources":["https://erp.example.com"],"expires_at":"2026-12-31T23:59:59Z"}`)
	intent, err := kernel.ParseMissionIntent(data, now)
	if err != nil {
		fmt.Println("Invalid task:", err)
		return
	}

	// A commitment binds the task and claimed issuer, not anyone's approval.
	anchor, err := core.ComputeAnchor(core.TypeIntent, "https://as.example.com", intent)
	if err != nil {
		fmt.Println("Cannot commit task:", err)
		return
	}
	fmt.Println(intent.Goal)
	fmt.Println(anchor)
	// Output:
	// Reconcile Q3 invoices
	// sha-256:sE_2V3NaDpGNYM8dH1tLpNJnj-RmaHN3FC6ZcbOLJSw
}

func ExampleCompileSubmission() {
	// The deployment supplies both the shape and the decision rule.
	rules, err := kernel.CompileSubmission(kernel.SubmissionConfig{
		Type:          kernel.MissionResourceAccess,
		Schema:        `{"properties":{"actions":{"const":["inspect"]}}}`,
		Policy:        `input.proposal.resource == "https://ops.example/east"`,
		MaxInputBytes: 4096,
	})
	if err != nil {
		fmt.Println(err)
		return
	}

	// Both targets occur in the parsed Intent. Only east passes the CEL rule.
	targets := []string{"https://ops.example/east", "https://ops.example/west"}
	ctx := context.Background()
	east := []byte(`[{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["inspect"]}]`)
	west := []byte(`[{"type":"mission_resource_access","resource":"https://ops.example/west","actions":["inspect"]}]`)
	fmt.Println("east admitted", rules.Validate(ctx, east, targets) == nil)
	fmt.Println("west refused", errors.Is(rules.Validate(ctx, west, targets), kernel.ErrSubmissionDetails))
	// Output:
	// east admitted true
	// west refused true
}

func ExampleSubmissionAdmission_DeriveCandidate() {
	config := kernel.SubmissionConfig{
		Type:          kernel.MissionResourceAccess,
		Schema:        `{"properties":{"actions":{"items":{"enum":["inspect","restart"]}}}}`,
		Policy:        `input.proposal.resource == "https://ops.example/east"`,
		MaxInputBytes: 4096,
	}
	// Without this opt-in only canonically equal entries survive.
	rules, err := kernel.CompileSubmission(config.WithResourceActionNarrowing())
	if err != nil {
		fmt.Println(err)
		return
	}
	ctx := context.Background()
	targets := []string{"https://ops.example/east"} // From the admitted Intent.
	proposal := []byte(`[{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["inspect","restart"]}]`)
	// Obtain this ceiling from trusted policy independently of the proposal.
	ceiling := kernel.AuthorityCeiling(`[{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["inspect"]}]`)
	candidate, err := rules.DeriveCandidate(ctx, proposal, targets, ceiling)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(candidate)) // The preview grants no permission.
	restart := []byte(`[{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["restart"]}]`)
	_, err = rules.DeriveCandidate(ctx, restart, targets, ceiling)
	fmt.Println("restart has no overlap", errors.Is(err, kernel.ErrNoOverlap))
	// Output:
	// [{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["inspect"]}]
	// restart has no overlap true
}

func ExampleCompileRecords() {
	role := kernel.RecordRoleConfig{Schema: `{"required":["entry","target_resources"]}`,
		Policy: `input.entry.repo in input.target_resources && input.entry.operations == ["read"]`}
	review := kernel.RecordModelConfig{Type: "code_review", Recorded: role, Proposal: role, MaxInputBytes: 4096}
	records, err := kernel.CompileRecords([]kernel.RecordModelConfig{review})
	if err != nil {
		fmt.Println(err)
		return
	}
	// The host keeps this pin with its independent evidence for each revision.
	fmt.Println("configured", records.Pin() != [32]byte{})
	review.Proposal = kernel.RecordRoleConfig{}
	_, err = kernel.CompileRecords([]kernel.RecordModelConfig{review})
	fmt.Println("missing proposal rules refused", err != nil)
	// Output:
	// configured true
	// missing proposal rules refused true
}
