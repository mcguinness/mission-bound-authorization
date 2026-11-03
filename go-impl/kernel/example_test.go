package kernel_test

import (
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
