package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"testing"
)

func validateAuthorityFixture(t *testing.T, r *MissionRecord) error {
	t.Helper()
	bindRecord(t, r) // A hash mismatch must not impersonate a semantic refusal.
	return validateRecordJSON(encodeIntent(t, r))
}

func TestRecordedAuthorityRefusals(t *testing.T) {
	for _, tc := range []struct {
		reason string
		change func(*AuthorityEntry)
	}{
		{"unsupported", func(a *AuthorityEntry) { a.Type = "unknown" }},
		{"artifact denied", func(a *AuthorityEntry) { a.Resource = "https://other.example.com" }},
		{"/actions", func(a *AuthorityEntry) { a.Actions = []string{} }},
		{"/actions/0", func(a *AuthorityEntry) { a.Actions = []string{""} }},
		{"artifact denied", func(a *AuthorityEntry) { a.Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{"NaN", "USD"}} }},
		{"artifact denied", func(a *AuthorityEntry) { a.Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{"1", "usd"}} }},
		{"vendors", func(a *AuthorityEntry) { a.Constraints = &AuthorityConstraints{Vendors: new([]string{})} }},
		{"vendors", func(a *AuthorityEntry) { a.Constraints = &AuthorityConstraints{Vendors: new([]string{""})} }},
		{"terminal_when", func(a *AuthorityEntry) {
			a.Constraints = &AuthorityConstraints{TerminalWhen: new([]TerminalWhenCondition{})}
		}},
		{"artifact denied", func(a *AuthorityEntry) {
			a.Constraints = &AuthorityConstraints{TerminalWhen: new([]TerminalWhenCondition{{EventType: "paid", DischargePolicy: new("")}})}
		}},
		{"/terminal_when", func(a *AuthorityEntry) {
			a.Constraints = &AuthorityConstraints{TerminalWhen: new([]TerminalWhenCondition{{EventType: "paid"}, {EventType: "paid"}})}
		}},
		{"max_depth", func(a *AuthorityEntry) { a.Delegation = &AuthorityDelegation{MaxDepth: -1} }},
		{"max_depth", func(a *AuthorityEntry) { a.Delegation = &AuthorityDelegation{MaxDepth: 0.5} }},
		{"max_children", func(a *AuthorityEntry) {
			a.Delegation = &AuthorityDelegation{Children: &ChildFanoutControls{MaxChildren: new(float64(-1))}}
		}},
		{"max_children", func(a *AuthorityEntry) {
			a.Delegation = &AuthorityDelegation{Children: &ChildFanoutControls{MaxChildren: new(float64(0.5))}}
		}},
		{"max_child_depth", func(a *AuthorityEntry) {
			a.Delegation = &AuthorityDelegation{Children: &ChildFanoutControls{MaxChildDepth: new(float64(-1))}}
		}},
		{"max_child_depth", func(a *AuthorityEntry) {
			a.Delegation = &AuthorityDelegation{Children: &ChildFanoutControls{MaxChildDepth: new(float64(0.5))}}
		}},
		{"child_creation_policy", func(a *AuthorityEntry) {
			a.Delegation = &AuthorityDelegation{Children: &ChildFanoutControls{ChildCreationPolicy: new("")}}
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			r := consistentRecord(t)
			tc.change(&r.AuthoritySet[0])
			if err := validateAuthorityFixture(t, &r); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("refusal = %v; want %q", err, tc.reason)
			}
		})
	}
}

func TestProposalAndRecordedAuthorityAreDifferentContracts(t *testing.T) {
	r := consistentRecord(t)
	proposal := ProposedAuthorityEntry{ResourceAccess: ResourceAccess{
		Type: MissionResourceAccess, Resource: r.Intent.TargetResources[0], Actions: []string{""},
		Constraints: &AuthorityConstraints{MaxAmount: &AmountLimit{"not-yet-a-number", "unvalidated"}, Vendors: new([]string{})},
		Delegation:  &AuthorityDelegation{AllowedDelegates: new([]DelegateMatcher{{}}), Children: &ChildFanoutControls{MaxChildDepth: new(float64(1)), ChildCreationPolicy: new("")}},
	}, Extensions: jsontext.Value(`{"capability_sources":"client assertion","x-proposal":true}`)}
	r.ProposedAuthority = new([]ProposedAuthorityEntry{proposal})
	if err := validateAuthorityFixture(t, &r); err != nil {
		t.Fatal(err) // Frozen proposal schema, not a grant or verified binding.
	}
	// Recorded controls are closed; proposals can retain open control members.
	r.AuthoritySet[0].Delegation = &AuthorityDelegation{
		MaxDepth: 0, AllowedDelegates: new([]DelegateMatcher{{Sub: new(""), Extensions: jsontext.Value(`{"x-matcher":true}`)}}),
		Children:   &ChildFanoutControls{MaxChildren: new(float64(0)), MaxChildDepth: new(float64(0)), AllowedChildActors: new([]DelegateMatcher{}), Extensions: jsontext.Value(`{"x-child":false}`)},
		Extensions: jsontext.Value(`{"x-ceiling-control":true}`),
	}
	if err := validateAuthorityFixture(t, &r); err == nil || !strings.Contains(err.Error(), "input schema") {
		t.Fatalf("open recorded controls: %v", err)
	}
	r.AuthoritySet[0].Delegation = &AuthorityDelegation{MaxDepth: 0, Children: &ChildFanoutControls{MaxChildren: new(float64(0)), MaxChildDepth: new(float64(0)), AllowedChildActors: new([]DelegateMatcher{})}}
	if err := validateAuthorityFixture(t, &r); err != nil {
		t.Fatal(err)
	}
	checkPaymentRecord(t, encodeIntent(t, r), "", "")
	(*r.ProposedAuthority)[0].Delegation.Children.MaxChildDepth = new(float64(0))
	if err := validateAuthorityFixture(t, &r); err == nil || !strings.Contains(err.Error(), "/max_child_depth") {
		t.Fatalf("proposal accepted recorded/configured depth zero: %v", err)
	}
}

func TestProposalRulesAndRecordPipeline(t *testing.T) {
	for _, tc := range []struct {
		reason string
		change func(*ProposedAuthorityEntry)
	}{
		{"artifact denied", func(p *ProposedAuthorityEntry) { p.Resource = "https://other.example.com" }},
		{"/actions", func(p *ProposedAuthorityEntry) { p.Actions = []string{} }},
		{"terminal_when", func(p *ProposedAuthorityEntry) {
			p.Constraints = &AuthorityConstraints{TerminalWhen: new([]TerminalWhenCondition{})}
		}},
		{"max_depth", func(p *ProposedAuthorityEntry) { p.Delegation = &AuthorityDelegation{MaxDepth: -1} }},
	} {
		r := consistentRecord(t)
		r.ProposedAuthority = new([]ProposedAuthorityEntry{{ResourceAccess: r.AuthoritySet[0].ResourceAccess}})
		tc.change(&(*r.ProposedAuthority)[0])
		if err := validateAuthorityFixture(t, &r); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Fatalf("proposal refusal = %v; want %q", err, tc.reason)
		}
	}
	r := consistentRecord(t)
	r.ProposedAuthority = new(make([]ProposedAuthorityEntry, maxAuthorityProposalEntries))
	for i := range *r.ProposedAuthority {
		(*r.ProposedAuthority)[i].ResourceAccess = r.AuthoritySet[0].ResourceAccess
	}
	if err := validateAuthorityFixture(t, &r); err != nil {
		t.Fatal(err)
	}
	*r.ProposedAuthority = append(*r.ProposedAuthority, (*r.ProposedAuthority)[0])
	if err := validateAuthorityFixture(t, &r); err == nil || !strings.Contains(err.Error(), "proposal exceeds") {
		t.Fatalf("proposal cardinality ignored: %v", err)
	}
	r = consistentRecord(t)
	r.IntentHash = "sha-256:bad"
	if err := validateRecordJSON(encodeIntent(t, r)); err == nil || !strings.Contains(err.Error(), "mission-intent") {
		t.Fatalf("consistency gate skipped: %v", err)
	}
	var obj map[string]jsontext.Value
	if err := json.Unmarshal(encodeIntent(t, consistentRecord(t)), &obj); err != nil {
		t.Fatal(err)
	}
	delete(obj, "grant_id")
	if err := validateRecordJSON(encodeIntent(t, obj)); err == nil || !strings.Contains(err.Error(), "shape") {
		t.Fatalf("original-JSON gate skipped: %v", err)
	}
}

func TestRecordedMoneyAndConditions(t *testing.T) {
	for _, amount := range []string{"0", "0001.00", "999999999999999999999999999999.123456789012345678"} {
		r := consistentRecord(t)
		r.AuthoritySet[0].Constraints = &AuthorityConstraints{
			MaxAmount: &AmountLimit{amount, "ZZZ"}, Vendors: new([]string{"Acme"}), RequiresActionApproval: new(false),
			TerminalWhen: new([]TerminalWhenCondition{{EventType: "paid"}, {EventType: "paid", DischargePolicy: new(strings.Repeat("p", 64))}}),
		}
		if err := validateAuthorityFixture(t, &r); err != nil {
			t.Fatal(err)
		}
	}
	for _, amount := range []string{"", "-1", "+1", ".5", "1.", "1e3", "Infinity", "1.1234567890123456789", "1\n"} {
		r := consistentRecord(t)
		r.AuthoritySet[0].Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{amount, "USD"}}
		if err := validateAuthorityFixture(t, &r); err == nil || !strings.Contains(err.Error(), "authority_set[0] artifact denied") {
			t.Fatalf("accepted decimal %q", amount)
		}
	}
	for _, selector := range []string{"", "a/b", "é", strings.Repeat("p", 65), "p\n"} {
		r := consistentRecord(t)
		r.AuthoritySet[0].Constraints = &AuthorityConstraints{TerminalWhen: new([]TerminalWhenCondition{{EventType: "paid", DischargePolicy: new(selector)}})}
		if err := validateAuthorityFixture(t, &r); err == nil || !strings.Contains(err.Error(), "authority_set[0] artifact denied") {
			t.Fatalf("accepted selector %q", selector)
		}
	}
}
