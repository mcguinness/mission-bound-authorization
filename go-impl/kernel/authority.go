package kernel

import "encoding/json/jsontext"

// MissionResourceAccess is the sole RAR type advertised by the frozen AS.
const MissionResourceAccess = "mission_resource_access"

// ResourceAccess is the shared, typed shape of a proposal and a derived grant.
// The same fields do not imply the same authority: the client proposes them;
// only the issuer's later derivation/approval can establish an approved ceiling.
type ResourceAccess struct {
	// Type selects this entry's vocabulary, not an integrity-anchor domain.
	Type string `json:"type"`
	// Resource names the service this entry concerns, not the human task text.
	Resource string `json:"resource"`
	// Actions are structured operation names, unlike prose in Intent.TaskBounds.
	Actions []string `json:"actions"`
	// Constraints can narrow operations; representing them does not enforce them.
	Constraints *AuthorityConstraints `json:"constraints,omitzero"`
	// Delegation grants a right to delegate, not merely another restriction.
	Delegation *AuthorityDelegation `json:"delegation,omitzero"`
}

// AuthorityEntry represents issuer-derived authority, still as an untrusted DTO.
// All represented content, including recorded capability bindings, is covered
// by authority_hash. Source verification and policy enforcement are later work.
type AuthorityEntry struct {
	// ResourceAccess carries the entry's operation ceiling at the JSON top level.
	ResourceAccess `json:",embed"`
	// CapabilitySources bind catalog-sourced actions to their resolved definitions.
	CapabilitySources *[]CapabilitySourceBinding `json:"capability_sources,omitzero"`
	// Extensions retain additional RAR members permitted by the frozen schema.
	// They are opaque committed content, never implicitly understood permissions.
	Extensions jsontext.Value `json:",embed"`
}

// ProposedAuthorityEntry retains client input, not an approved AuthorityEntry.
// In particular, client-supplied capability_sources is only opaque extension
// data: the frozen proposal schema does not validate it or make it trusted.
type ProposedAuthorityEntry struct {
	// ResourceAccess is the proposal's requested operation shape.
	ResourceAccess `json:",embed"`
	// Extensions preserve extra submitted members so proposal_hash cannot change
	// merely because Go does not interpret them. Derivation must not copy blindly.
	Extensions jsontext.Value `json:",embed"`
}

// AuthorityConstraints models exactly the four constraint keys the frozen
// engine supports. No fallback: an unknown restriction must not disappear.
type AuthorityConstraints struct {
	// MaxAmount is a decimal ceiling; floats would lose committed money precision.
	MaxAmount *AmountLimit `json:"max_amount,omitzero"`
	// Vendors restricts the permitted counterparties; nil and present [] differ.
	Vendors *[]string `json:"vendors,omitzero"`
	// TerminalWhen records completion conditions, not evaluated discharge state.
	TerminalWhen *[]TerminalWhenCondition `json:"terminal_when,omitzero"`
	// RequiresActionApproval preserves explicit false as well as absent and true.
	RequiresActionApproval *bool `json:"requires_action_approval,omitzero"`
}

// AmountLimit keeps the submitted decimal/currency spelling inside the anchor.
// Syntax is checked during record validation; exact arithmetic and narrowing
// belong to the later authority engine.
type AmountLimit struct {
	// Amount is decimal text, not a binary64 value to round or reformat.
	Amount string `json:"amount"`
	// Currency identifies which unit the amount bounds.
	Currency string `json:"currency"`
}

// TerminalWhenCondition is a closed object whose canonical bytes identify it.
// It describes when authority completes, not whether that condition has fired.
type TerminalWhenCondition struct {
	// EventType names the completion event understood by the deployment.
	EventType string `json:"event_type"`
	// DischargePolicy selects an issuer-held mapping, not a client authorization.
	DischargePolicy *string `json:"discharge_policy,omitzero"`
}

// AuthorityDelegation represents the frozen offline/child delegation controls.
// Carrying these fields implements neither attenuation nor child creation.
type AuthorityDelegation struct {
	// MaxDepth bounds offline re-delegation; zero is distinct from omission.
	MaxDepth float64 `json:"max_depth"`
	// AllowedDelegates restricts recipients by subject or configured actor class.
	AllowedDelegates *[]DelegateMatcher `json:"allowed_delegates,omitzero"`
	// Children controls child Mission creation, a different axis from MaxDepth.
	Children *ChildFanoutControls `json:"children,omitzero"`
	// Extensions retain the explicitly open companion-member space unchanged.
	Extensions jsontext.Value `json:",embed"`
}

// DelegateMatcher is a recipient selector, not evidence of that actor's identity.
// The proposal schema permits extra matcher members; retain rather than drop them.
type DelegateMatcher struct {
	// Sub selects an exact subject when present.
	Sub *string `json:"sub,omitzero"`
	// SubProfile selects membership in a configured actor class when present.
	SubProfile *string `json:"sub_profile,omitzero"`
	// Extensions are opaque selector content, not implemented matching rules.
	Extensions jsontext.Value `json:",embed"`
}

// ChildFanoutControls describes delegation's separately governed child grants.
// Defaults, integer bounds and drawdown policy evaluation are not enacted here.
type ChildFanoutControls struct {
	// MaxChildren caps concurrent non-terminal children, not lifetime issuance.
	MaxChildren *float64 `json:"max_children,omitzero"`
	// MaxChildDepth limits Mission-generation depth, not offline delegation depth.
	MaxChildDepth *float64 `json:"max_child_depth,omitzero"`
	// AllowedChildActors restricts who may receive a child Mission.
	AllowedChildActors *[]DelegateMatcher `json:"allowed_child_actors,omitzero"`
	// ChildCreationPolicy names the policy governing each child drawdown.
	ChildCreationPolicy *string `json:"child_creation_policy,omitzero"`
	// Extensions preserve the frozen schema's open companion-member space.
	Extensions jsontext.Value `json:",embed"`
}

// CapabilitySourceBinding is an asserted per-action discovery binding recorded
// by derivation. Its presence does not prove a catalog was actually verified.
type CapabilitySourceBinding struct {
	// Action identifies which approved action this binding covers.
	Action string `json:"action"`
	// ToolID is the stable capability identifier used by the executor.
	ToolID string `json:"tool_id"`
	// SourceURI names the discovery document from which the tool was resolved.
	SourceURI string `json:"source_uri"`
	// SourceDigest commits to the extracted capability definition, not an anchor envelope.
	SourceDigest string `json:"source_digest"`
	// OperationRef is the source-specific operation name, such as an MCP tool name.
	OperationRef string `json:"operation_ref"`
	// CatalogDigest optionally commits to exact source octets rather than parsed JSON.
	CatalogDigest *string `json:"catalog_digest,omitzero"`
}
