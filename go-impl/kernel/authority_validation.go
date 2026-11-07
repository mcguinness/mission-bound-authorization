package kernel

import (
	"fmt"
	"regexp"
	"slices"

	"mission-bound-authorization/core"
)

const maxAuthorityProposalEntries = 64

// validateAuthority checks known, recorded authority vocabulary after decoding.
// It neither derives authority from a proposal nor verifies trusted sources.
// Open extensions stay committed and opaque, never implicitly enforced rules.
func (r MissionRecord) validateAuthority() error {
	for i, entry := range r.AuthoritySet {
		if !slices.Contains(r.Intent.TargetResources, entry.Resource) {
			return fmt.Errorf("authority_set[%d] resource is outside Intent targets", i)
		}
		if err := entry.validate(); err != nil {
			return fmt.Errorf("authority_set[%d]: %w", i, err)
		}
	}
	if r.ProposedAuthority != nil {
		if len(*r.ProposedAuthority) > maxAuthorityProposalEntries {
			return fmt.Errorf("proposal exceeds %d entries", maxAuthorityProposalEntries)
		}
		for i, entry := range *r.ProposedAuthority {
			if !slices.Contains(r.Intent.TargetResources, entry.Resource) {
				return fmt.Errorf("proposed_authority[%d] resource is outside Intent targets", i)
			}
			if err := entry.validate(); err != nil {
				return fmt.Errorf("proposed_authority[%d]: %w", i, err)
			}
		}
	}
	return nil
}

// validate follows proposal intake, not foreign/config grant validation. Amounts
// are strings here; empty vendor/selector values and opaque client assertions
// can be proposed without becoming approved permissions or verified bindings.
func (p ProposedAuthorityEntry) validate() error {
	if err := p.ResourceAccess.validateShape(); err != nil {
		return err
	}
	if d := p.Delegation; d != nil && d.Children != nil && d.Children.MaxChildDepth != nil && *d.Children.MaxChildDepth < 1 {
		return fmt.Errorf("proposed max_child_depth must be positive")
	}
	return nil
}

// validate checks supported grant values without re-running issuer policy.
// Unlike the foreign/config predicate, it preserves open companion members and
// empty actor matchers: the reference runtime treats an empty matcher as DENY,
// never a wildcard. Actual actor matching remains a later enforcement gate.
func (a AuthorityEntry) validate() error {
	if err := a.ResourceAccess.validateShape(); err != nil {
		return err
	}
	if !nonemptyAuthorityStrings(a.Actions) {
		return fmt.Errorf("actions must contain nonempty names")
	}
	if c := a.Constraints; c != nil {
		if c.MaxAmount != nil && (!amountSyntax.MatchString(c.MaxAmount.Amount) || !currencySyntax.MatchString(c.MaxAmount.Currency)) {
			return fmt.Errorf("max_amount requires decimal text and an uppercase three-letter currency")
		}
		if c.Vendors != nil && !nonemptyAuthorityStrings(*c.Vendors) {
			return fmt.Errorf("vendors must contain nonempty names")
		}
		if c.TerminalWhen != nil {
			if err := validateRecordedConditions(*c.TerminalWhen); err != nil {
				return err
			}
		}
	}
	if d := a.Delegation; d != nil && d.Children != nil && d.Children.ChildCreationPolicy != nil && *d.Children.ChildCreationPolicy == "" {
		return fmt.Errorf("recorded child_creation_policy must not be empty")
	}
	return a.validateBindings()
}

// validateShape shares only genuinely common rules. JSON tags/decoding already
// checked types and closed members. Do not add a strict-mode switch that merges
// the intentionally different proposal, grant and foreign/config contracts.
func (a ResourceAccess) validateShape() error {
	if a.Type != MissionResourceAccess || a.Resource == "" || len(a.Actions) == 0 {
		return fmt.Errorf("unsupported or empty resource/action entry")
	}
	if c := a.Constraints; c != nil && c.TerminalWhen != nil && len(*c.TerminalWhen) == 0 {
		return fmt.Errorf("terminal_when must not be empty")
	}
	if d := a.Delegation; d != nil {
		if !recordInteger(d.MaxDepth, 0) {
			return fmt.Errorf("max_depth must be a non-negative integer")
		}
		if c := d.Children; c != nil {
			if c.MaxChildren != nil && !recordInteger(*c.MaxChildren, 0) {
				return fmt.Errorf("max_children must be a non-negative integer")
			}
			// Stored/configured depth zero forbids descendants; proposal intake
			// separately requires a positive depth. Do not normalize either value.
			if c.MaxChildDepth != nil && !recordInteger(*c.MaxChildDepth, 0) {
				return fmt.Errorf("max_child_depth must be a non-negative integer")
			}
		}
	}
	return nil
}

// Decimal spelling is committed: validate it without float conversion, currency
// registry lookups, trimming zeroes or imposing a Go integer-width ceiling.
var amountSyntax = regexp.MustCompile(`^[0-9]+(\.[0-9]{1,18})?$`)
var currencySyntax = regexp.MustCompile(`^[A-Z]{3}$`)
var dischargePolicySyntax = regexp.MustCompile(`^[A-Za-z0-9_:.-]{1,64}$`)

func nonemptyAuthorityStrings(values []string) bool {
	if len(values) == 0 {
		return false
	}
	for _, value := range values {
		if value == "" {
			return false
		}
	}
	return true
}

func validateRecordedConditions(conditions []TerminalWhenCondition) error {
	seen := make(map[string]bool, len(conditions))
	for _, condition := range conditions {
		if condition.DischargePolicy != nil && !dischargePolicySyntax.MatchString(*condition.DischargePolicy) {
			return fmt.Errorf("malformed discharge_policy selector")
		}
		identity, err := core.CanonicalizeJSON(condition)
		if err != nil {
			return err
		}
		if seen[identity] {
			return fmt.Errorf("duplicate terminal_when condition")
		}
		seen[identity] = true
	}
	// Resolving selectors/event types against issuer-held mappings is a runtime
	// gate, not something a record can prove by supplying its own policy name.
	return nil
}
