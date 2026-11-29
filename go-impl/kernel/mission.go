package kernel

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"time"

	"mission-bound-authorization/internal/lifecycle"
)

// NewMissionID returns an msn_ identifier with 144 bits of cryptographic randomness.
// It does not reserve the identifier or guarantee durable nonreuse.
func NewMissionID() string {
	var entropy [18]byte
	rand.Read(entropy[:])
	return "msn_" + base64.RawURLEncoding.EncodeToString(entropy[:])
}

// MissionRecord is an UNTRUSTED core/direct DTO with flat TS aggregate JSON,
// not a public draft projection, accepted snapshot or authenticated approval.
// Plain JSON decoding is not an acceptance path: presence/null policy, unknown
// profile refusal and full consistency must be checked on original JSON before
// owned acceptance. Supported parsing/validation comes in C10/C11.
type MissionRecord struct {
	// Inline keeps approval fields at the JSON top level, not in a nested object.
	MissionApproval `json:",inline"`
	// Inline also flattens bookkeeping without mixing it into MissionApproval.
	MissionOperations `json:",inline"`
}

// MissionApproval represents content fixed at approval in the issuer's record.
// These exported DTO fields are freely mutable: their names assert no approval
// and provide no ownership guarantee. Typed authority entries retain explicitly
// open extension content; representing or hashing it does not enforce permissions.
//
// @spec mission#mission-record
type MissionApproval struct {
	// ID names this Mission; secure generation and durable nonreuse are not checked here.
	ID string `json:"id"`
	// Issuer identifies the AS owning this record and binds each anchor's context.
	Issuer string `json:"issuer"`
	// Intent retains the requested task, not the machine-enforced permission set.
	Intent MissionIntent `json:"intent"`
	// AuthoritySet is the approved ceiling, not a live effective set after overlays.
	AuthoritySet []AuthorityEntry `json:"authority_set"`
	// These anchors commit separately to task and authority, not the whole record.
	// Approval provenance and operational bookkeeping are outside both.
	// IntentHash binds the exact semantic task under this Issuer, not Bob's identity.
	IntentHash string `json:"intent_hash"`
	// AuthorityHash binds the original approved AuthoritySet under this Issuer.
	AuthorityHash string `json:"authority_hash"`
	// Subject is whom the Mission acts for: Alice in the invoice example.
	Subject Identity `json:"subject"`
	// Approver is who consented: Bob, who need not be Alice or the executing client.
	Approver Identity `json:"approver"`
	// ApprovalBasis links Bob's consent to its activation event and authority root.
	ApprovalBasis DirectApprovalBasis `json:"approval_basis"`
	// AuthoritySource distinguishes whose authority was used from who approved it.
	AuthoritySource AuthoritySource `json:"authority_source"`
	// ClientID names the bound OAuth client; the string does not authenticate it.
	ClientID string `json:"client_id"`
	// PolicyVersion identifies retained policy used to derive authority and ceilings.
	PolicyVersion string `json:"policy_version"`
	// ApprovalEventID links the record and direct basis to the same approval event.
	ApprovalEventID string `json:"approval_event_id"`
	// Timestamp spelling is retained, including historical dates. Current intake
	// validation is not a historical-record validator; chronology waits for C10.
	// CreatedAt is the AS's creation instant, not when a consumer reads the record.
	CreatedAt string `json:"created_at"`
	// ExpiresAt is the effective deadline, which may narrow Intent.ExpiresAt.
	ExpiresAt string `json:"expires_at"`
	// A submitted proposal is provenance, not granted authority. Nil means absent;
	// empty-but-present arrays and their hashes must not disappear in encoding.
	ProposedAuthority *[]ProposedAuthorityEntry `json:"proposed_authority,omitzero"`
	// ProposalHash commits to ProposedAuthority, not the narrower approved set.
	ProposalHash *string `json:"proposal_hash,omitzero"`
	// The effective AS-established ceiling, not the client's requested value.
	// Nil means no effective ceiling and emits null in the TS aggregate (D-05),
	// unlike the public draft's omission. It does not mean zero issuances.
	DerivationLimit *float64 `json:"derivation_limit"`
}

// MissionOperations represents observations/bookkeeping outside approval content.
// Separating it prevents treating a state/count update as a change to the task
// or approved authority. This DTO itself enforces no immutability or counters.
// Numbers retain reference binary64 representation; C10 must enforce integer rules.
type MissionOperations struct {
	// State is the stored lifecycle label; expiry still overrides an active label.
	State MissionState `json:"state"`
	// Version tracks lifecycle/overlay revisions, not policy or issuance count.
	Version float64 `json:"version"`
	// DerivationCount counts successful issuer issuance operations, not API calls.
	DerivationCount float64 `json:"derivation_count"`
	// GrantID links a provider grant; nil means unbound, not a credential to use.
	GrantID *string `json:"grant_id"`
	// StatusListIndex is opt-in status linkage; nil means no participation, not 0.
	StatusListIndex *float64 `json:"status_list_idx"`
}

// Fresh checks only an asserted active state and now strictly before expiry.
// Equality is expired. It neither changes state nor checks creation, commitments,
// provenance or other issuance gates, so it must not authorize from this DTO.
func (r MissionRecord) Fresh(now time.Time) bool {
	if !r.State.Active() || !intentExpiry.MatchString(r.ExpiresAt) {
		return false
	}
	expiry, err := time.Parse(time.RFC3339Nano, strings.ToUpper(r.ExpiresAt))
	return err == nil && now.Before(expiry)
}

// MissionState names the frozen reference's core and companion states.
// Declaring a companion state implements neither its profile nor transitions.
type MissionState string

const (
	StateActive     MissionState = lifecycle.StateActive
	StateSuspended  MissionState = lifecycle.StateSuspended
	StateRevoked    MissionState = lifecycle.StateRevoked
	StateExpired    MissionState = lifecycle.StateExpired
	StateCompleted  MissionState = lifecycle.StateCompleted
	StateSuperseded MissionState = lifecycle.StateSuperseded
	StateCascaded   MissionState = lifecycle.StateCascaded
)

// Active checks only the state whitelist. Unknown values fail closed; an active
// label alone proves neither freshness, record validity nor permission to issue.
func (s MissionState) Active() bool { return s == StateActive }

// Identity is an asserted issuer/subject pair, not proof of authentication.
// Sub is scoped by Iss: "bob" from two issuers need not identify the same person.
type Identity struct {
	// Iss identifies the authority that assigned the subject identifier.
	Iss string `json:"iss"`
	// Sub identifies a person or workload within that issuer's namespace.
	Sub string `json:"sub"`
}

// ApprovalBasisDirect identifies approval of this Mission itself, not a template.
const ApprovalBasisDirect = "direct"

// DirectApprovalBasis records a human approving this Mission itself, rather than
// activation under earlier template/parent consent. For Alice's invoice task,
// Bob is both the consenting principal and the actor who activates the Mission.
// The event/root links explain which approval this claims; they are not proof.
// A template could reuse Bob's consent but be activated by a client instead;
// keeping the roles separate distinguishes that from Bob approving this task.
// C10 will check their consistency with the enclosing record, not authenticate Bob.
type DirectApprovalBasis struct {
	// Type must be ApprovalBasisDirect for this shape; it is not a role.
	Type string `json:"type"`
	// ConsentPrincipal is who consented, matching the record's Approver (Bob).
	ConsentPrincipal Identity `json:"consent_principal"`
	// Activation identifies the event that created this particular Mission.
	Activation ApprovalActivation `json:"activation"`
	// ActivationActor is also Bob for direct approval; other bases may differ.
	ActivationActor Identity `json:"activation_actor"`
	// RootCommitment is this record's AuthorityHash: what Bob consented to.
	RootCommitment string `json:"root_commitment"`
}

// ApprovalActivation names the issuer's recorded approval event, not proof of it.
type ApprovalActivation struct {
	// ApprovalEventID matches the enclosing record's event ID, not its Mission ID.
	ApprovalEventID string `json:"approval_event_id"`
}

// Authority-source discriminators describe whose authority approval draws on.
// Naming a source does not establish that the issuer verified it.
const (
	AuthoritySourceUserDelegated  = "user_delegated"
	AuthoritySourceServiceOwned   = "service_owned"
	AuthoritySourceOrganizational = "organizational"
)

// AuthoritySource records whose authority approval draws on, outside the anchors.
// Policy is required for organizational authority only; no trusted policy lookup
// or source/type consistency validation is performed by this representation.
type AuthoritySource struct {
	// Type uses the AuthoritySource constants to name whose authority, not
	// which person clicked approve or which OAuth client will execute.
	Type string `json:"type"`
	// Policy pins the governed policy for organizational authority; nil omits it.
	Policy *SourcePolicy `json:"policy,omitzero"`
}

// SourcePolicy retains a governed policy reference and asserted commitment;
// these strings alone do not establish that policy's authenticity or applicability.
type SourcePolicy struct {
	// ID selects the governed policy, not a Mission or an individual grant.
	ID string `json:"id"`
	// Version pins which policy revision the approval drew authority from.
	Version string `json:"version"`
	// Digest commits to that policy's content; this DTO does not verify it.
	Digest string `json:"digest"`
}
