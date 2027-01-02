package issuer

import (
	"encoding/json/jsontext"
	"errors"
	"strings"
	"testing"
	"time"

	"mission-bound-authorization/core"
	"mission-bound-authorization/kernel"
)

const (
	acmeIntent   = `{"goal":"Pay Acme invoices, up to $100","target_resources":["http://localhost:4403/mcp"],"expires_at":"2027-01-01T00:00:00Z"}`
	acmeProposal = `[{"type":"mission_resource_access","resource":"http://localhost:4403/mcp","actions":["payments:payment.execute"],"constraints":{"max_amount":{"amount":"100.00","currency":"USD"},"vendors":["acme"]}}]`
)

func TestPaymentProposalNeedsSeparateApproval(t *testing.T) {
	const (
		issuer                   = "https://as.demo"
		intentJSON               = acmeIntent
		proposal                 = acmeProposal
		intentHash   core.Anchor = "sha-256:_S5omhJnctoG5kEt9nc5uipsQ3ifblXuoUNJxA1gfCg"
		proposalHash core.Anchor = "sha-256:hMYBjL65nXnFM5JtKU_1kzjuEYxJQ8X-pZzwx0KsTsA"
	)
	intent, err := kernel.ParseMissionIntent([]byte(intentJSON), time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(hash core.Anchor, typ string, value any, want bool) {
		t.Helper()
		if ok, err := core.VerifyAnchor(hash, typ, issuer, value); err != nil || ok != want {
			t.Fatalf("verify %s: got (%t, %v), want (%t, nil)", typ, ok, err, want)
		}
	}
	verify(intentHash, core.TypeIntent, intent, true)
	verify(proposalHash, core.TypeProposedAuthority, jsontext.Value(proposal), true)
	t.Logf("%s: intent_hash=%s proposal_hash=%s; request only", intent.Goal, intentHash, proposalHash)

	// A requester can change the cap and recompute a matching proposal hash
	// without changing the Intent. That cannot carry approval across contexts.
	changed := jsontext.Value(strings.Replace(proposal, `"100.00"`, `"200.00"`, 1))
	verify(proposalHash, core.TypeProposedAuthority, changed, false)
	changedHash, err := core.ComputeAnchor(core.TypeProposedAuthority, issuer, changed)
	if err != nil {
		t.Fatal(err)
	}
	verify(changedHash, core.TypeProposedAuthority, changed, true)

	// These IDs stand for server-owned contexts. Resolution values below are
	// fixtures for hypothetical trusted adapter output, not test authentication.
	const originalID, changedID = "acme-100", "acme-200"
	approveOriginal := approvalResolution{interactionID: originalID, approver: "bob", decision: "approve"}
	for _, tc := range []struct {
		name, pending string
		resolution    *approvalResolution
		want          error
	}{
		{"correct hashes alone", originalID, nil, errApprovalRequired},
		{"recomputed hash alone", changedID, nil, errApprovalRequired},
		{"no resolved approver", originalID, &approvalResolution{interactionID: originalID, decision: "approve"}, errApprovalRequired},
		{"no explicit decision", originalID, &approvalResolution{interactionID: originalID, approver: "bob"}, errApprovalRequired},
		{"explicit denial", originalID, &approvalResolution{interactionID: originalID, approver: "bob", decision: "deny"}, errApprovalRequired},
		{"approval for different proposal", changedID, &approveOriginal, errApprovalRequired},
		{"no pending interaction", "", &approvalResolution{approver: "bob", decision: "approve"}, errApprovalRequired},
		{"matching explicit approval meets prerequisite only", originalID, &approveOriginal, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := requireApproval(tc.pending, tc.resolution); !errors.Is(err, tc.want) {
				t.Fatalf("requireApproval: got %v, want %v", err, tc.want)
			}
		})
	}
}
