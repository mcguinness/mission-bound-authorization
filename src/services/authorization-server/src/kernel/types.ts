import type { ActivationPolicyRef, AuthorityEntry, ContainmentSelector, JsonValue } from "@mission/core";
import type { RetainedOrigin } from "./eligibility-provenance.js";
export type { AuthorityEntry, DelegateMatcher, ChildFanoutControls, TerminalWhenCondition } from "@mission/core";

/**
 * @spec mission#mission-intent — pure TASK context. The Intent carries no
 * authority members: the client's concrete authority proposal rides the
 * standard top-level `authorization_details` request parameter pushed
 * alongside `mission_intent` (@spec mission#authority-proposal), and an
 * Intent carrying the retired `proposed_authority` member is refused as an
 * unknown top-level member under the closed-top-level rule
 * (@spec mission#submission-via-par).
 */
export interface MissionIntent {
  goal: string;
  /** @spec mission#mission-intent — OPTIONAL BCP 47 language tag for the
   *  Intent's human-readable prose; disclosure metadata, no authority
   *  semantics, committed by intent_hash like every member. */
  goal_lang?: string;
  /** @spec mission#mission-intent — client-requested Intent ceiling on
   *  target resources; NOT RFC 8707 `resource` carriage. */
  target_resources: string[];
  expires_at: string;
  /** @spec mission#mission-intent — human-readable, non-machine-readable
   *  task bounds (renamed from `constraints` so the name cannot collide
   *  with a Resource Access entry's enforced `constraints`). */
  task_bounds?: string[];
  purpose?: string;
  /** @spec mission#derivation-issuance-policy — client-requested ceiling on
   *  derivations; the AS-established effective ceiling is
   *  `MissionRecord.derivation_limit`, never copied verbatim. */
  requested_derivation_limit?: number;
  /**
   * @spec metering#bounds (#813, ruling 2): the cumulative monetary cap of a
   * standing-payment instance, `{amount, currency}`. Admitted only on a
   * dispatch intake under the `standing-payment-dispatch` capability and on
   * the successor expansions of such an instance; every other carrier refuses
   * it as an unknown member.
   */
  max_budget?: { amount: string; currency: string };
}

/**
 * @spec mission#submission-via-par, mission#intent-submission-evidence — one
 * presented Intent Submission Evidence entry: a typed artifact submitted in
 * support of claims about the Intent (inbound, client-presented — distinct
 * from the family's EMITTED Evidence objects). The REQUIRED `type` owns the
 * entry's remaining members, closed schema, and verification procedure (the
 * RAR type-dispatch discipline); an unknown type or an entry failing its
 * type's validation is refused, never silently ignored. Evidence is
 * authenticated policy input, never authority: it is never copied into the
 * Authority Set and never substitutes for the approval event.
 */
export type IntentSubmissionEvidenceEntry = {
  type: string;
} & {
  [k: string]: JsonValue | undefined;
};

/**
 * @spec mission#submission-via-par — the Mission Intent Submission envelope:
 * the VALUE of the `mission_intent` parameter. Its own closed top level:
 * `intent` (the semantic Mission Intent, the exact object `intent_hash`
 * commits) and OPTIONAL `evidence` (Intent Submission Evidence entries,
 * outside the `intent_hash` commitment, so intent-bound evidence can name the
 * hash without self-reference). The retired bare-Intent parameter shape is
 * refused.
 */
export interface MissionIntentSubmission {
  intent: MissionIntent;
  /** Present iff a non-empty `evidence` array was submitted. */
  evidence?: IntentSubmissionEvidenceEntry[];
}

/**
 * @spec mission#intent-submission-evidence — one VERIFIED evidence fact as the
 * Mission Record lands it: the entry type, the digest of the presented
 * artifact, the verification time, and the type-defined verified output facts.
 * Recorded provenance metadata OUTSIDE every integrity anchor (the
 * `approval_basis` treatment): trusted via the Mission Issuer's immutable
 * record, not an independently verifiable association. Empty in this
 * implementation today — no evidence types are registered, so every presented
 * entry is refused before verification — but the record plumbing is real.
 */
export interface IntentSubmissionEvidenceFact {
  type: string;
  artifact_hash: string;
  verified_at: string;
  facts?: Record<string, JsonValue>;
}


/**
 * @spec mission#lifecycle, status#state-machine: the Mission lifecycle
 * states: the OAuth binding's `active` and `terminated`, and Mission Status's
 * `suspended`. Only `active` permits derivation. A Mission ends in the one
 * terminal state `terminated`; its {@link Termination} says why.
 */
export type MissionState = "active" | "suspended" | "terminated";

/**
 * @spec mission#termination, mission#iana-termination-reasons: the
 * termination reasons this implementation commits: the OAuth binding's
 * `revoked` and `expired`, Mission Status's `completed`, Expansion's
 * `superseded`, and Child Delegation's `parent_terminated`. A recorded
 * reason is carried as an open string ({@link Termination.reason}): a reason
 * outside this set is still terminated, never active or suspended.
 */
export type TerminationReason = "revoked" | "expired" | "completed" | "superseded" | "parent_terminated";

export const TERMINATION_REASONS: ReadonlySet<string> = new Set<TerminationReason>([
  "revoked",
  "expired",
  "completed",
  "superseded",
  "parent_terminated",
]);

/**
 * @spec mission#termination: the `termination` object a `terminated`
 * Mission carries, in its record and beside `state` wherever the state is
 * reported. Written once, atomically with the transition to `terminated`,
 * and never changed.
 *
 * `version` is set on every termination this kernel commits, and
 * `terminated_at` on every one whose effective instant is known. They are
 * optional here for a termination read from a record committed before this
 * vocabulary (which exposes only the facts it retained, never an invented
 * member), for a `parent_terminated` termination under such a parent (its
 * instant stays unknown; the commit's own time is its `committed_at`), and
 * for an `expired` or `parent_terminated` termination observed before it is
 * committed (no `version` yet). `successor` is required for `superseded`, `parent` for
 * `parent_terminated`; `origin` and `origin_reason` are provenance only, and
 * `carried_to` is present exactly when Child Mission Carryover committed a
 * replacement.
 */
export interface Termination {
  reason: string;
  terminated_at?: string;
  /** @spec status#mission-status-response: the state version of the committing transition. */
  version?: number;
  successor?: string;
  parent?: string;
  origin?: string;
  origin_reason?: string;
  carried_to?: string;
}

export type LifecycleOperation = "revoke" | "suspend" | "resume" | "complete";

/**
 * @spec status#lifecycle-authorization, mission-base#management (D1478 K5),
 * mission-base#lifecycle (D1480 KF1, KF3): the party whose request commits a
 * transition: a client authenticated at the Lifecycle endpoint, at the RFC
 * 7009 revocation endpoint or by an endpoint token at the record `DELETE`; a
 * record operator; a service principal; a public client's token holder,
 * named by the token's client identifier with no authentication claimed
 * (`token-holder`); or the verified source of a protected event
 * (`event-source`).
 */
export interface TransitionActingParty {
  id: string;
  kind: "client" | "operator" | "service-principal" | "token-holder" | "event-source";
}

/**
 * The operation a {@link TransitionAttribution} records: a Lifecycle
 * operation, a record `DELETE` (`revoke`), an RFC 7009 revocation that ends
 * the Mission (`token-revocation`), the AS's own end of a lineage whose
 * credential was reused (`revoke`, cause `reuse`), or, as reference audit
 * policy beyond the Status requirement (D1480 KF3), a `discharge`, a
 * `contain` and a predecessor's supersession (`supersede`).
 */
export type AttributedOperation = LifecycleOperation | "token-revocation" | "discharge" | "contain" | "supersede";

/**
 * @spec status#lifecycle-authorization, mission-base#management (D1478 K5),
 * mission-base#lifecycle (D1480): the kernel's internal record of who or what
 * committed one transition, written in the transaction that commits it and
 * never disclosed by any response. A requested transition records its acting
 * party, and a supersession also the party accountable for the approval
 * decision (`authorizedBy`); a scheduled one records that the schedule
 * applied it, and the party that committed the schedule as the one that
 * authorized it; a lineage the AS ended on detecting credential reuse
 * records `reuse`. Expiry needs no row: the termination records its
 * authoritative deadline.
 */
export type TransitionAttribution = {
  /** The state version the transition committed. */
  version: number;
  operation: AttributedOperation;
  committedAt: string;
} & (
  | { cause: "request"; actingParty: TransitionActingParty; authorizedBy?: string }
  | { cause: "schedule"; authorizedBy: string }
  | { cause: "reuse" }
);

/** One attribution as a commit supplies it ({@link TransitionAttribution} without its version and time). */
export type AttributionInput =
  | { cause: "request"; operation: AttributedOperation; actingParty: TransitionActingParty; authorizedBy?: string }
  | { cause: "schedule"; operation: LifecycleOperation; authorizedBy: string }
  | { cause: "reuse"; operation: "revoke" };

/**
 * @spec mission-base#lifecycle (D1480 KF1): the source of a lineage
 * revocation, staged with the request ({@link requestLineageRevocation}) and
 * recorded when its `revoked` transition commits: an RFC 7009 revocation by
 * its client or token holder, or the AS's detection of credential reuse.
 */
export type LineageRevocationSource =
  | { cause: "request"; operation: "token-revocation"; actingParty: TransitionActingParty }
  | { cause: "reuse"; operation: "revoke" };

/**
 * @spec status#mission-lifecycle-endpoint ("Operations"), status#lifecycle-authorization:
 * a `suspend`'s schedule as the request that commits it supplies it: the
 * deadline, the transition applied when it passes, and the committing party
 * (the acting party of that request). The kernel receives it already
 * authorized; it checks no grant.
 */
export interface ScheduleRequest {
  /** An RFC 3339 date-time, as the request carried it. */
  suspend_until: string;
  on_expiry: "resume" | "revoke";
  committing_party: string;
}

/**
 * @spec status#mission-lifecycle-endpoint ("Operations"), status#idempotency:
 * the committed schedule of a `suspended` Mission. `generation` is the state
 * version of the commit that armed or replaced it, so it names one commit and
 * no later schedule can carry it: a timer delivery for any other generation
 * is stale. The schedule is current until its suspension ends (it is cleared
 * with every transition out of `suspended`) or an authorized replacement
 * supersedes it.
 */
export interface SuspensionSchedule extends ScheduleRequest {
  generation: number;
}

/**
 * @spec status#legal-transitions: each operation's legal source states, its
 * resulting state and, for a transition to `terminated`, the termination
 * reason it records.
 */
export const LEGAL_TRANSITIONS: Record<
  LifecycleOperation,
  { from: MissionState[]; to: MissionState; reason?: TerminationReason }
> = {
  revoke: { from: ["active", "suspended"], to: "terminated", reason: "revoked" },
  suspend: { from: ["active"], to: "suspended" },
  resume: { from: ["suspended"], to: "active" },
  complete: { from: ["active", "suspended"], to: "terminated", reason: "completed" },
};

/** @spec mission#lifecycle: the one terminal state. */
export const TERMINAL_STATES: ReadonlySet<MissionState> = new Set<MissionState>(["terminated"]);

/** True only for the terminal state `terminated`. */
export function isTerminated(state: string): boolean {
  return state === "terminated";
}

/**
 * @spec child-delegation#cascade — the cascade mode recorded on a Child
 * Mission. Only `immediate` is implemented (the profile's MUST-implement,
 * issuer-committed mode). The consumer-verified modes `bounded_staleness` and
 * `status_required` are experimental and deferred.
 */
export type CascadeMode = "immediate";

/**
 * @spec child-delegation#parent-member — the Parent Mission reference carried on
 * a Child Mission record (and in the `mission` claim of child-derived tokens).
 * Lineage and audit data only: it grants no authority. Immutable after creation.
 */
export interface ParentRef {
  /** The Parent Mission identifier. */
  id: string;
  /** The Parent Mission Issuer; the child's own `issuer` MUST equal this. */
  issuer: string;
  /** The parent authority commitment the child was derived under. */
  authority_hash: string;
  /** Child-generation depth: 1 for a child of a root Mission, +1 per generation. */
  depth: number;
  /** The cascade mode from @spec child-delegation#cascade. */
  cascade_mode: CascadeMode;
  /** Mission-Issuer-defined identifier for the child delegation event. */
  delegation_id?: string;
  /** Creation time of the Child Mission. */
  created_at?: string;
}

/**
 * @spec mission-template#template-lineage — the Mission Template reference
 * carried on an instance Mission dispatched from a template (and in the
 * `mission` claim of instance-derived tokens). Lineage and audit data only: it
 * grants no authority (the instance's Authority Set is the double intersection
 * of the derivation-policy ceiling AND the template ceiling). Defined here,
 * beside {@link ParentRef}, so {@link MissionRecord} can carry it with no import
 * cycle back into `template.ts`; re-exported from `template.ts` for the public
 * surface.
 */
export interface TemplateRef {
  /** The Mission Template identifier (`tmpl_`-prefixed). */
  id: string;
  /** The template Issuer; the instance's own `issuer` equals this. */
  issuer: string;
  /** The template version the instance was dispatched under. */
  template_version: string;
  /** The template integrity anchor (@spec mission-template) the instance commits to. */
  template_hash: string;
  /**
   * @spec mission-template#template-member — the template's Dispatch Policy as
   * an activation policy reference (`id`, `version`, `digest`); audit only.
   */
  dispatch_policy: ActivationPolicyRef;
}

/**
 * @spec child-delegation#child-evidence — the Child Evidence record: audit
 * material recording one child-creation decision. It grants no authority. Its
 * canonical bytes are its JCS (RFC 8785) canonicalization; its media type is
 * `application/mission-child-evidence+json`. `decision` is `created` or `denied`
 * per §child-evidence-object (the field the task calls the permit/deny outcome).
 * `child_actor`, `attenuation.result`, and `denial_reason` are typed structurally
 * here so types.ts stays free of a back-import from child-delegation.ts.
 */
export interface ChildEvidence {
  evidence_id: string;
  parent: { id: string; issuer: string; authority_hash: string };
  child: { id: string; issuer: string; authority_hash: string };
  child_actor: { sub: string; iss?: string; sub_profile?: string };
  /** Subset checks and their result (e.g. `strict_subset`, `not_strict_subset`). */
  attenuation: { result: string };
  /** Fan-out counters, present when fan-out controls apply to the justifying entry. */
  fanout?: { active_children: number; max_children?: number };
  cascade_mode: CascadeMode;
  decision: "created" | "denied";
  /** Present (and REQUIRED) when `decision` is `denied`. */
  denial_reason?: string;
  /**
   * @spec child-delegation#carryover-evidence — the Child Evidence extension a
   * Child Mission Carryover replacement carries. Absent on every ordinary child
   * creation, so the baseline record shape is unchanged. `parent`, `child`,
   * `attenuation`, `fanout` and `decision` above stay REQUIRED: a batch map
   * never replaces ordinary Child Evidence and never becomes authority.
   */
  creation_mode?: "carryover";
  /** The QUALIFIED old-child reference the replacement continues. */
  carried_from?: { issuer: string; mission_id: string };
  /** The committed Carryover Manifest commitment this replacement was rendered under. */
  manifest_hash?: string;
  /** An authenticated reference to the retained batch map (never the map itself). */
  carryover_evidence?: { batch_id: string; evidence_hash: string };
  created_at: string;
}

/**
 * Mission Containment: an issuer-held, versioned, MONOTONIC narrowing overlay
 * on an active Mission's effective authority. The approved `authority_set` and
 * `authority_hash` are immutable; containment is evaluated state layered on
 * top. Removal-only in v1 (entries/actions; no constraint deltas): each contain
 * transition UNIONS into `contained`, so the effective set only ever narrows.
 * Restore exists only via the Expansion successor path.
 */
export interface MissionContainment {
  /** Increments once per applied contain transition (1-based). */
  containment_version: number;
  /**
   * The contained capabilities, each a selector merged by its `resource` and
   * mode (@spec containment#selector-matching, #1463). A selector applies to
   * every approved entry whose resource set overlaps its own; one with no
   * `actions` member drops each such entry from the effective set, and one
   * with `actions` removes only those actions. `resource_match` is stored only
   * when `prefix`.
   */
  contained: ContainmentSelector[];
  /** The applied containment events, in order. `event_id` is the idempotency key. */
  events: ContainmentEventRecord[];
}

/**
 * @spec discharge#discharge-commit, discharge#determining — one committed entry
 * DISCHARGE latch: the issuer-held record that a `terminal_when` condition of
 * the named entry fired, so the entry no longer derives
 * (@spec discharge#discharge). Keyed by `entry_digest`, the Authority Set entry
 * commitment over the IMMUTABLE Mission-record entry, which makes the latch an
 * EQUIVALENCE-CLASS latch: every recorded entry resolving to that digest is
 * discharged by this one row, in one transition with one version increment
 * (@spec discharge#discharge-commit, "Duplicate entries"). MONOTONIC: a latch
 * is never removed and never re-latched, so a later delivery is acknowledged
 * `already_discharged` (@spec discharge#discharge-result). `condition_digest` /
 * `event_type` / `event_id` record WHICH condition fired and the asserted
 * occurrence, for audit and event correlation; the evidence members and
 * caller-asserted `observed_at` are audit metadata held by the event store,
 * never authorization input.
 */
export interface DischargedEntry {
  entry_digest: string;
  condition_digest: string;
  event_type: string;
  event_id: string;
  /** The AS's own commit time (`received_at` in audit), never `observed_at`. */
  discharged_at: string;
}

/** One applied containment event: the triggering signal plus what it removed. */
export interface ContainmentEventRecord {
  type: string;
  source: string;
  observed_at: string;
  event_id: string;
  removed: ContainmentSelector[];
}

/**
 * @spec mission#record-principal-members — convergence Finding #1: the reframed
 * invariant is "every Mission is rooted in an approved authorization basis,"
 * generalizing "every Mission is created by an explicit approval event."
 * `approval_basis` is a Mission Record member, fixed at creation and
 * immutable for the life of the Mission (like `subject`, unlike
 * containment, which is evaluated state). It separates three previously
 * collapsed facts: `consent_principal` (who consented: the Approver, which
 * every reader takes from here), `activation` (which policy/event activated
 * THIS instance), and
 * `activation_actor` (who or what dispatched it). It is provenance, NOT
 * folded into `intent_hash` or
 * `authority_hash` (the core keeps its two-anchor domain separation); `type`
 * MAY ride the `mission` claim as a read-only signal (see
 * {@link MissionClaim.approval_basis}) that MUST NOT be relied on to grant
 * authority.
 */
export type ApprovalBasis =
  | ApprovalBasisDirect
  | ApprovalBasisTemplate
  | ApprovalBasisPolicyDrawdown
  | ApprovalBasisCeilingDrawdown
  | ApprovalBasisGovernedPolicy;

export type ApprovalBasisType = ApprovalBasis["type"];

/**
 * @spec mission#authority-sources, mission#mission-record — the three sources
 * a Mission may draw its authority from: a delegating person's own authority,
 * a workload's own provisioned authority, or explicitly governed
 * organizational policy. The AS never approves a source outside these three:
 * an unrecognized value is refused at config load and at every approval-time
 * resolution. A STORED record that carries one keeps it as opaque provenance
 * ({@link UnrecognizedAuthoritySource}, #1503).
 */
export type AuthoritySourceType = "user_delegated" | "service_owned" | "organizational";

/**
 * @spec mission#authority-sources, mission#mission-record — WHOSE authority the
 * approval draws on, established at the approval event from trusted
 * configuration or authenticated governance state (never from client
 * assertion) and immutable thereafter, like `approver` and `approval_basis`.
 *
 * Provenance, exactly like `approval_basis`: folded into NEITHER `intent_hash`
 * NOR `authority_hash`, and not carried on access tokens. Resource Servers
 * enforce `authorization_details` and do not consult it.
 */
export interface AuthoritySource {
  type: AuthoritySourceType;
  /**
   * REQUIRED for `organizational`, absent otherwise: the stable reference to,
   * and commitment over, the governed organizational policy the Mission draws
   * on.
   */
  policy?: { id: string; version: string; digest: string };
}

/**
 * @spec mission#mission-record (#1503): a stored `authority_source` whose
 * `type` this issuer does not recognize, preserved unchanged as opaque
 * provenance, every member as stored. It does not by itself invalidate or
 * deactivate the Mission; an operation that needs recognized source
 * semantics (the source ceiling, the governed policy) refuses instead.
 */
export interface UnrecognizedAuthoritySource {
  readonly type: string;
  readonly [member: string]: unknown;
}

/**
 * @spec mission#mission-record (#1503): the `authority_source` a stored
 * record or committed root binding carries: a recognized source, held to its
 * type's member rules, or an unrecognized one kept as opaque provenance.
 */
export type RecordedAuthoritySource = AuthoritySource | UnrecognizedAuthoritySource;

/**
 * @spec mission#record-principal-members — the default and strongest basis: a human
 * approval event created this Mission directly. `approver`/`activation_actor`
 * are the SAME approving human; this is the pre-existing, unchanged behavior
 * of {@link MissionKernel.approve}, now named.
 */
export interface ApprovalBasisDirect {
  type: "direct";
  /** The approving human. Identical to {@link MissionRecord.approver}. */
  consent_principal: { iss: string; sub: string };
  /*
   * @spec mission#record-principal-members (#1912, D1047): the next three
   * members are OPTIONAL for `direct`. An omitted member has its implied
   * value, read through `directBasisMembers` (./approval-basis.ts) and never
   * written into the record; a present one MUST match it
   * (`assertDirectBasisConsistent`). Every direct path here still records
   * all three.
   */
  /** Implied: an object whose `approval_event_id` is the record's own. */
  activation?: { approval_event_id: string };
  /** The Approver themselves. Implied: `consent_principal`. */
  activation_actor?: { iss: string; sub: string };
  /** Implied: this Mission's own `authority_hash`. */
  root_commitment?: string;
  /**
   * @spec approval-governance#issuance-relationship (#1470): present only
   * where the issuer records a voluntary Approval Governance Record for this
   * approval; a human decided it.
   */
  adjudication?: { kind: "human"; governance_record: true };
}

/**
 * @spec mission-template#template-lineage — a template instance's basis:
 * standing consent to a template ceiling, activated at dispatch time with no
 * per-instance human approval. `consent_principal` is the template's
 * consenting human (identical to `approver`, unchanged from prior "copy the
 * human into approver" behavior); `activation_actor` is the Dispatcher client
 * that triggered THIS instance.
 */
export interface ApprovalBasisTemplate {
  type: "template";
  /** The template's consenting human. Identical to {@link MissionRecord.approver}. */
  consent_principal: { iss: string; sub: string };
  activation: {
    template_id: string;
    template_version: string;
    template_hash: string;
    dispatch_event_id: string;
  };
  /** The Dispatcher client that triggered this instance. */
  activation_actor: { iss: string; sub: string };
  /** The template's integrity anchor (`template_hash`). */
  root_commitment: string;
  /**
   * @spec mission#mission-record (#580) — the human approval instant of the
   * exact consented root `root_commitment` commits: the instant this
   * template version was consented, read from the issuer's RETAINED
   * template record at dispatch, never from the dispatch request.
   */
  approved_at: string;
}

/**
 * @spec child-delegation#child-creation — a policy-adjudicated child's basis:
 * the parent's own approval, drawn down by a fan-out policy with no
 * per-child human interaction (today's only child-creation path).
 * `consent_principal` is the parent's accountable human (identical to
 * `approver`, inherited from the Parent Mission); `activation_actor` is the
 * parent agent / requesting principal that triggered this child.
 */
export interface ApprovalBasisPolicyDrawdown {
  type: "policy_drawdown";
  /** The parent's accountable human. Identical to {@link MissionRecord.approver}. */
  consent_principal: { iss: string; sub: string };
  /**
   * @spec child-delegation#child-creation — with a `child_creation_policy`,
   * that policy's `id`, `version`, and `digest` plus this creation's event
   * identifier; without one, only the event identifier.
   */
  activation: {
    policy_id?: string;
    policy_version?: string;
    policy_digest?: string;
    activation_event_id: string;
  };
  /** The parent agent / requesting principal that triggered this child. */
  activation_actor: { iss: string; sub: string };
  /**
   * The child's authorizing commitment: the `digest` of the justifying entry's
   * `child_creation_policy` when carried, else the parent's `authority_hash`,
   * which commits the authorizing delegation entry. For a `direct` Parent
   * that is the root its Approver consented; for a standing-consent Parent it
   * is the set its activation derived, which traces through the Parent's own
   * basis to the human-consented root (#1514).
   */
  root_commitment: string;
  /**
   * @spec mission#mission-record (#580), child-delegation#record-requirements
   * (#1514) — the human approval instant of the consented root
   * `root_commitment` traces to, read from the retained Parent record, never
   * from the child-creation request. Both root forms share the Parent's root
   * (an entry-carried `child_creation_policy` reference rides a committed
   * entry of the Parent's authority). For a `direct` Parent that root was
   * consented at the Parent's approval event, so this is the Parent's
   * `created_at`. A standing-consent Parent's `authority_hash` commits the set
   * its activation derived, not a root a human approved verbatim; the trace
   * runs through its own basis, so this is the Parent's own `approved_at`.
   */
  approved_at: string;
}

/**
 * @spec progressive#in-ceiling-expansion: a policy-adjudicated in-ceiling
 * successor's basis. The Approver consented the ceiling at an earlier
 * approval event; the drawdown policy adjudicates this successor with no
 * fresh human approval. `activation_actor` is the requesting client.
 */
export interface ApprovalBasisCeilingDrawdown {
  type: "ceiling_drawdown";
  /** The Approver who consented the ceiling. */
  consent_principal: { iss: string; sub: string };
  /**
   * Exactly the drawdown policy's `id` and the `version` this adjudication
   * evaluated, whose content the Mission's `drawdown_policy.digest` commits.
   */
  activation: { policy_id: string; policy_version: string };
  /** The requesting client. */
  activation_actor: { iss: string; sub: string };
  /**
   * @spec progressive#ceiling-drawdown-basis (#1438, D572): REQUIRED. The
   * drawdown policy evaluated, naming the same `id` and `version` as
   * `activation`. `governance_record` is present only where the issuer
   * records a voluntary Approval Governance Record for this drawdown
   * (approval-governance, #1470).
   */
  adjudication: { kind: "policy"; policy: { id: string; version: string }; governance_record?: true };
  /** The `ceiling_hash`. */
  root_commitment: string;
  /**
   * The instant the Approver consented the ceiling `ceiling_hash` commits,
   * read from the issuer's retained record of that consent
   * ({@link MissionRecord.ceiling_consented_at}), never from the request.
   */
  approved_at: string;
}

/**
 * @spec approval-governance#governed-policy-record: a governed policy
 * activation's basis: an accountable human approved a bounded policy version
 * (the consented root, retained as the Approval Governance Record's
 * `approval_policy` snapshot), and that policy decided THIS instance with no
 * fresh human decision. Every member is fixed from retained, authenticated
 * governance state and the issuer's own evaluation, never from the request.
 * Distinct from an `organizational` source's `authority_source.policy`, which
 * bounds whose authority the Mission draws on, not whether it activates.
 */
export interface ApprovalBasisGovernedPolicy {
  type: "governed_policy";
  /** The human who approved the exact root version. */
  consent_principal: { iss: string; sub: string };
  /** That human approval's instant, read from the retained consent. */
  approved_at: string;
  /** The root's `approval_policy.digest` (typ `mission-approval-policy`). */
  root_commitment: string;
  activation: {
    /** This instance's approval event, equal to the record's own `approval_event_id`. */
    approval_event_id: string;
    /**
     * The deciding policy: the root itself (its `mission-approval-policy`
     * digest) or the separate evaluator the root commits (its
     * `mission-activation-policy` digest), never another policy.
     */
    policy: ActivationPolicyRef;
  };
  /** The authenticated client that requested this activation. */
  activation_actor: { iss: string; sub: string };
  adjudication: {
    kind: "policy";
    policy: { id: string; version: string };
    governance_record: true;
  };
}

/**
 * @spec approval-ceremony#record (#2095): `acr` and `auth_time` (seconds since
 * the epoch) are required, and `amr` is present only where the approval
 * surface supplies the methods.
 */
export interface ApproverAuthentication {
  acr: string;
  auth_time: number;
  amr?: string[];
}

/** @spec approval-ceremony#record (#2095): a well-formed stored value. */
export function isApproverAuthentication(value: unknown): value is ApproverAuthentication {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  return typeof v.acr === "string" && v.acr.length > 0 &&
    Number.isSafeInteger(v.auth_time) && (v.auth_time as number) >= 0 &&
    (v.amr === undefined || (Array.isArray(v.amr) && v.amr.every((m) => typeof m === "string" && m.length > 0))) &&
    Object.keys(v).every((k) => k === "acr" || k === "auth_time" || k === "amr");
}

/** @spec mission#mission-record */
export interface MissionRecord {
  id: string;
  issuer: string;
  state: MissionState;
  /**
   * @spec mission#termination: present exactly when `state` is
   * `terminated`. It holds the termination's references: `successor` for a
   * `superseded` predecessor, and `parent` plus, when Child Mission Carryover
   * committed a replacement, `carried_to` for a `parent_terminated` child
   * (@spec child-delegation#carryover-records). Neither reference exists
   * outside it. With `state`, the record's only mutable member.
   */
  termination?: Termination;
  /**
   * @spec intent#record, mission-base#requesting (#2095, D1415): the Mission
   * Intent extension's member, present exactly when the client submitted a
   * Mission Intent. A base-only Mission records none, and nothing synthesizes
   * one. An Intent-bound path reads it through `kernel/intent-extension.ts`,
   * which refuses a record without one.
   */
  intent?: MissionIntent;
  /**
   * @spec mission#mission-record — the `authorization_details` array the
   * client submitted as its authority proposal
   * (@spec mission#authority-proposal), recorded exactly as submitted.
   * Present iff a proposal was submitted; a Mission derived in template mode
   * records none. @spec derivation#record, mission-base#disclosure (#2095,
   * D1417 call 2): internal proposal state on every configuration; no read
   * projects it (`recordReadBody`), and its `proposal_hash` is disclosed
   * only where Derivation is implemented.
   */
  proposed_authority?: AuthorityEntry[];
  authority_set: AuthorityEntry[];
  /**
   * @spec resource-access#delegate-eligibility (#1275, D457): each approved
   * entry's delegate eligibility origin, index-aligned with `authority_set`,
   * recorded when the Authority Set is derived and immutable after creation.
   * Authorization-server state: outside every integrity anchor and never on
   * the wire. Absent, or not aligned with `authority_set`, it resolves no
   * entry, and every delegable entry narrows out of a delegated token.
   */
  eligibility_provenance?: RetainedOrigin[];
  /**
   * @spec child-delegation#fanout (#1304, D486): each approved entry's
   * child-actor eligibility origin, index-aligned with `authority_set`,
   * recorded when the Authority Set is derived, apart from
   * `eligibility_provenance`, and immutable after creation. The same
   * authorization-server state, outside every anchor and never on the wire.
   * Absent, or not aligned with `authority_set`, it resolves no entry, and
   * no child is created or carried under an entry it cannot resolve.
   */
  child_actor_provenance?: RetainedOrigin[];
  /**
   * @spec mission#transformation-capabilities (#1503 finding 7, D620, D733):
   * each approved entry's original approved audience, index-aligned with
   * `authority_set`: for an entry the record's own approval event approved,
   * the audiences the AS's trusted mapping assigned it at that event; for an
   * entry derived from earlier authority (a parent, predecessor, template,
   * ceiling or governed-policy consent), the association that authority
   * retained. Never re-read from a later mapping. The same
   * authorization-server state as `eligibility_provenance`: outside every
   * integrity anchor, never on the wire, immutable after creation. Absent, or
   * not aligned with `authority_set`, it approves no audience, so no token
   * carries the record's entries.
   */
  approved_audiences?: string[][];
  /**
   * @spec derivation-limits#effective-limit, child-delegation#derivation-budget
   * (#2026, D1249): for each entry whose policy-created children take the
   * deployment's per-child figure (a `children` grant with no
   * `child_creation_policy`), index-aligned with `authority_set`, the figure
   * the human approval behind the entry rendered and the Approver accepted:
   * `{ finite: n }`, or `{ finite: null }` for an explicitly retained "no
   * finite maximum"; `null` for every other entry, or where the figure is
   * unknown. Retained at a direct approval event, inherited by a record
   * derived from earlier authority, never re-read from a later policy. The
   * same authorization-server state as `approved_audiences`: outside every
   * integrity anchor, never on the wire, immutable after creation. Absent,
   * or not aligned with `authority_set`, it retains no figure, and no child
   * is created under an entry that takes one.
   */
  child_derivation_maxima?: ({ finite: number | null } | null)[];
  /**
   * @spec mission#record-content-members, mission#integrity-anchors (#1917,
   * D1061): OPTIONAL with an implied value, the `mission-intent` anchor over
   * the retained `intent` under `iss` = `issuer`. Absent when the deployment
   * does not persist it (`KernelOptions.recordAnchors: false`), and always
   * absent, with no implied value, on a record without `intent`. Read it only
   * through `resolvedAnchors(record)`, which computes the implied value and
   * refuses a recorded value that differs from it.
   */
  intent_hash?: string;
  /**
   * @spec mission#record-content-members, mission#integrity-anchors (#1917,
   * D1061): OPTIONAL with an implied value, the `mission-authority-set` anchor
   * over the retained `authority_set` in stored order. Read it only through
   * `resolvedAnchors(record)`.
   */
  authority_hash?: string;
  /**
   * @spec mission#mission-record — the integrity commitment over the recorded
   * `proposed_authority` (@spec mission#integrity-anchors, typ
   * `mission-proposed-authority`). Implied when `proposed_authority` is
   * present and the member is not persisted (#1917, D1061); read it only
   * through `resolvedAnchors(record)`. Approval-time provenance, not enforcement input: like
   * `approval_basis`, it is surfaced on the record and through introspection
   * and is NOT carried on the `mission` token claim.
   */
  proposal_hash?: string;
  /**
   * @spec mission#intent-submission-evidence — the VERIFIED Intent Submission
   * Evidence facts recorded at approval (present iff any evidence verified).
   * Provenance metadata OUTSIDE all integrity anchors — never folded into
   * `intent_hash` or `authority_hash` — trusted via this immutable record (the
   * `approval_basis` treatment), and never carried on the `mission` token
   * claim. Always absent today: no evidence types are registered, so every
   * presented entry is refused at intake before verification.
   */
  submission_evidence?: IntentSubmissionEvidenceFact[];
  subject: { iss: string; sub: string };
  /**
   * @spec approval-ceremony#record, approval-ceremony#principals (#2095): the
   * one accountable Approver, equal to `subject` for self-approval. The store
   * keeps it once, as `approval_basis.consent_principal`, and every record it
   * reads carries it here; a writer need not set it.
   */
  approver?: { iss: string; sub: string };
  /**
   * @spec approval-ceremony#record, approval-ceremony#authentication (#2095):
   * the Approver's achieved authentication at the approval, as the approval
   * surface that resolved it verified it, never anything the client sent.
   * Fixed at creation and never updated. Absent where the creating path relied
   * on no authenticated ceremony this server retains.
   */
  approver_authentication?: ApproverAuthentication;
  /**
   * @spec mission#record-principal-members: fixed at creation, immutable. The
   * Approver is `approval_basis.consent_principal`; see {@link ApprovalBasis}.
   */
  approval_basis: ApprovalBasis;
  /**
   * @spec mission#authority-sources — REQUIRED. Whose authority the approval
   * draws on, established at the approval event and immutable thereafter. A
   * drawdown (template dispatch, child creation) INHERITS its predecessor's
   * value verbatim; only the source ceiling is re-asserted at the moment
   * authority is drawn. A stored value of unrecognized `type` hydrates as
   * opaque provenance (#1503).
   */
  authority_source: RecordedAuthoritySource;
  client_id: string;
  policy_version: string;
  /**
   * The approval decision's internal transaction identifier: the store's key
   * for the decision's idempotency, reservations and outcome replay, kept on
   * every record. @spec commitments#approval-event, mission-base#disclosure
   * (#2095, D1417 call 2): it is Commitments' `approval_event_id` only where
   * Commitments is implemented, and a read projects it only through
   * `recordReadBody` (adapters/mission-record.ts), never under the base-only
   * configuration.
   */
  approval_event_id: string;
  created_at: string;
  expires_at: string;
  version: number;
  /** @spec mission#derivation-issuance-policy — the AS-established EFFECTIVE
   *  ceiling: min(deployment policy, `intent.requested_derivation_limit`),
   *  immutable after creation. Null when the deployment's policy imposes no
   *  ceiling on this Mission. */
  derivation_limit: number | null;
  derivation_count: number;
  grant_id: string | null;
  /**
   * @spec status-list#status-list: the opaque Status List index, assigned only when
   * a Mission participates (opt-in). Random, never derivable from `id`
   * (@spec status#mission-status-anti-oracle). Null for non-participants.
   */
  status_list_idx: number | null;
  /** @spec expansion#predecessor-member: set on a successor Mission only. */
  predecessor?: string;
  /**
   * @spec expansion#predecessor-member, child-delegation#carryover-records —
   * same-issuer correlation with a related Mission, a BARE Mission Identifier
   * string interpreted in this record's own issuing namespace (never an object
   * like `parent`). Set on a Child Mission Carryover replacement, naming the old
   * child it continues. Lineage and audit context only: it grants nothing,
   * selects no authority, and rebinds no credential. Immutable after creation,
   * so it is written only by `insertRecord`.
   */
  related_to?: string;
  /** @spec child-delegation#parent-member: set on a Child Mission only. */
  parent?: ParentRef;
  /**
   * @spec mission-template#template-lineage: set on an instance Mission
   * dispatched from a Mission Template. Immutable after creation (like
   * `parent`), written only by `insertRecord`. Absent on every other Mission,
   * so an ordinary Mission behaves identically (fast path).
   */
  template?: TemplateRef;
  /**
   * @spec child-delegation#child-state: a Child Mission's pre-suspension state,
   * recorded when a parent SUSPEND projects it to the reversible `suspended` hold
   * (always `active`, the only projectable source). Present ONLY while so held;
   * cleared on restore at parent resume. Absent on a Mission that was never
   * projected (e.g. one suspended independently), which is exactly why an
   * independently-suspended descendant is NOT restored on parent resume.
   */
  projected_from?: MissionState;
  /**
   * @spec status#mission-lifecycle-endpoint ("Operations"): the current
   * schedule, present only while `state` is `suspended` under a deadline.
   * Written with the `suspend` that arms it or the replacement that supersedes
   * it; every transition out of `suspended` clears it.
   */
  schedule?: SuspensionSchedule;
  /**
   * The containment overlay (see {@link MissionContainment}). Absent means no
   * containment has ever been applied: the effective authority IS the approved
   * `authority_set`, byte-identical behavior. Written only by `contain()`.
   */
  containment?: MissionContainment;
  /**
   * @spec discharge#discharge, discharge#determining — the committed entry-discharge
   * latches (see {@link DischargedEntry}), the SECOND issuer-held narrowing
   * overlay beside `containment` and, like it, evaluated state:
   * `authority_set`/`authority_hash` stay immutable. Absent means nothing has
   * ever been discharged (byte-identical behavior). Written only by
   * `discharge()`; MUST NOT revert.
   */
  discharged?: DischargedEntry[];
  /**
   * @spec progressive#progressive-authorization: the pre-consented maximum any
   * expansion of this Mission may reach without a further human approval.
   * Present only where the Approver consented a ceiling (and on a
   * policy-adjudicated successor, which carries it unchanged). A bound on
   * future expansions, not present authority: committed by `ceiling_hash`,
   * never by `authority_hash`, and never carried on a token.
   */
  authority_ceiling?: AuthorityEntry[];
  /**
   * @spec mission#transformation-capabilities (#1503 finding 7, D733): each
   * ceiling entry's original approved audience, index-aligned with
   * `authority_ceiling`: the audiences the trusted mapping assigned it at the
   * ceiling's consent, carried with the ceiling and never re-read from a
   * later mapping, so a drawdown's entries keep it. Authorization-server
   * state, outside `ceiling_hash` and never on the wire. Absent (a ceiling
   * consented before it was retained) or misaligned, it associates no
   * audience with any ceiling entry.
   */
  ceiling_audiences?: string[][];
  /**
   * @spec derivation-limits#approval-rendering, derivation-limits#effective-limit
   * (#2040, D1260 ruling 3): for each ceiling entry whose policy-created
   * children take the deployment's per-child figure, index-aligned with
   * `authority_ceiling`, the figure the ceiling consent rendered and the
   * Approver accepted (`{ finite: n }`, or `{ finite: null }` for no finite
   * maximum); `null` for every other entry. Retained at the consent, carried
   * with the ceiling and never re-read from a later policy, so authority a
   * drawdown adds takes it. The same state as `child_derivation_maxima`:
   * outside `ceiling_hash`, never on the wire. Absent (a ceiling consented
   * before it was retained) or misaligned, it retains no figure, and no child
   * is created under authority a drawdown adds from it.
   */
  ceiling_child_derivation_maxima?: ({ finite: number | null } | null)[];
  /**
   * @spec progressive#progressive-authorization: the activation policy
   * reference under which the Mission Issuer MAY adjudicate an in-ceiling
   * expansion by policy. Present only beside `authority_ceiling`.
   */
  drawdown_policy?: ActivationPolicyRef;
  /** @spec progressive#progressive-authorization: commits `authority_ceiling` and `drawdown_policy`. */
  ceiling_hash?: string;
  /**
   * @spec progressive#progressive-authorization, progressive#ceiling-drawdown-basis
   * (#1468): the `ceiling_hash` of the ceiling and drawdown policy a human last
   * explicitly consented, every drawdown's `root_commitment`. Equal to
   * `ceiling_hash` until a policy-adjudicated drawdown narrows the ceiling;
   * only a re-consent replaces it. Absent on a record stored before #1468,
   * whose ceiling was never narrowed, so `ceiling_hash` names that consent.
   */
  ceiling_consent_hash?: string;
  /**
   * @spec progressive#in-ceiling-expansion, progressive#ceiling-review: the
   * issuer's retained record of the instant the Approver consented the
   * ceiling `ceiling_hash` commits. A drawdown's `approved_at` and the ceiling
   * review cadence are read from it. Present beside `authority_ceiling`.
   */
  ceiling_consented_at?: string;
  /**
   * @spec progressive#ceiling-drawdown-basis, progressive#ceiling-reconsent
   * (#1413): the Approver who consented the ceiling `ceiling_hash` commits,
   * the `consent_principal` of every drawdown under it. Present beside
   * `authority_ceiling` on records stored since #1413.
   */
  ceiling_consent_principal?: { iss: string; sub: string };
  /**
   * @spec progressive#audit-linkage: the chain's cumulative count of
   * policy-adjudicated drawdowns, this record's own included. Present beside
   * `authority_ceiling`; 0 on the chain's root Mission, whose approval consented the ceiling.
   */
  drawdown_count?: number;
  /**
   * @spec progressive#audit-linkage, discovery#resource-identity (#1469): the
   * digest of the self-declaration this successor's adjudication evaluated,
   * over the bytes the Mission Issuer retrieved. Stored with the ceiling
   * members; on that successor only.
   */
  resource_declaration_digest?: string;
  /** @spec discovery#adjudication (#1469 stage 4): the encounter this successor's human approval resolved. */
  encounter_id?: string;
}

/**
 * @spec status-list#status-list, control-plane#fanout — the shared
 * lifecycle-commit event. Every commit funnel (`insertRecord`, `setState`,
 * `supersedeInCallerTx`, `contain`, the discharge latch) enqueues one on the
 * kernel's durable outbox inside its own state transaction, and publication
 * delivers it after that commit, at least once. The activating insert carries
 * `version: 1` and no `prior_state`. A contain commit is metadata-only:
 * `prior_state` EQUALS `state` (the version still increments), so the fan-out
 * propagates the narrowed authority with no new channels.
 */
export interface LifecycleCommit {
  id: string;
  issuer: string;
  /** Only `active` or `suspended`: a terminated Mission commits no further transition. */
  prior_state?: MissionState;
  state: MissionState;
  /**
   * @spec mission#termination, signals#lifecycle-event: present exactly
   * when `state` is `terminated`: the termination this commit wrote, its
   * `version` equal to this commit's `version`. It carries the termination's
   * references (`successor`, `parent`, and `carried_to` exactly when a
   * Carryover replacement committed with the transition); a commit has no
   * top-level reference member.
   */
  termination?: Termination;
  version: number;
  committed_at: string;
  expires_at: string;
  /**
   * @spec signals#delivery, control-plane#fanout — stable event identity for
   * replayable emission, assigned by the kernel INSIDE the state write's
   * transaction for every commit kind, so a replay is a redelivery of the SAME
   * event (the Signals SET reuses it as `jti`, per the same-`jti` redelivery
   * rule), never a newly asserted one. Optional on this type only because a
   * consumer-side fixture may build a commit by hand; the durable outbox
   * requires it ({@link PersistedLifecycleCommit}).
   */
  event_id?: string;
  /**
   * @spec signals#lifecycle-event — the generic effective-authority-narrowing
   * discriminator: true when this commit narrowed effective authority; absent
   * (never `false`) otherwise, mirroring `containment_version`'s
   * absent-means-none convention. {@link MissionKernel}'s private
   * `emitCommit` takes this as an EXPLICIT argument (default `false`) rather
   * than inferring it from `prior_state === state`: that equality marks a
   * commit metadata-only, but a metadata-only commit does not always narrow
   * (`contain()`'s fresh-`event_id`/already-represented-removal case is
   * metadata-only yet narrows nothing). `contain` and the discharge funnel
   * (`latchDischarge`) are the two funnels that pass `true`, each only after
   * comparing the effective set before/after and proving a strict narrowing.
   * CONSTRAINT for any future metadata-only funnel: it too MUST compute and
   * pass its own value; there is no inference to rely on.
   */
  authority_changed?: boolean;
  /**
   * @spec containment#propagation — the Mission's current
   * {@link MissionContainment.containment_version}, present whenever
   * containment has ever been applied (absent-means-none, mirroring
   * `introspectionMission` and `signedStatus`). A contain commit is
   * metadata-only (`state` equals `prior_state`); carrying the containment
   * version here is what makes an active-to-active authorization change
   * legible to a subscriber that only compares `state`.
   */
  containment_version?: number;
  /**
   * @spec signals#lifecycle-event, status#idempotency: the schedule a commit
   * to `suspended` armed, or a metadata-only commit replaced (`prior_state`
   * and `state` both `suspended`), with the values the Status profile
   * reports. Absent on every other commit, including a metadata-only commit
   * that leaves the schedule as it was.
   */
  suspend_until?: string;
  on_expiry?: "resume" | "revoke";
  /**
   * @spec status#lifecycle-authorization: the committing party of the schedule
   * this commit carries, so the durable event row keeps who committed each
   * schedule after the schedule itself ends. Not a wire member.
   */
  schedule_committing_party?: string;
  /**
   * @spec status#mission-lifecycle-endpoint ("Operations"): the schedule whose
   * deadline committed this transition: its generation and committing party.
   * Present on that transition alone, whether a read, a request or the timer
   * applied it, so a subscriber that owes the transition an effect outside
   * the kernel keys on the committed event. Not a wire member.
   */
  applied_schedule?: { generation: number; committing_party: string };
  /**
   * @spec control-plane#fanout — the Mission's own `created_at`, carried so a
   * subscriber acting on the ACTIVATING commit consumes the payload instead of
   * re-reading live state. A record read at delivery time can have advanced (or
   * be gone) after a restart, which is what makes a live read replay-unsafe.
   * Set by the kernel on every commit; not a wire member (the Signals SET
   * builder copies an explicit member list).
   */
  created_at?: string;
  /**
   * @spec control-plane#fanout — the Mission's `client_id`, carried for the
   * same reason as {@link LifecycleCommit.created_at}. Not a wire member.
   */
  client_id?: string;
}

/**
 * @spec control-plane#fanout — a commit as the durable outbox holds it: the
 * event identity is REQUIRED, minted inside the state write's transaction. It
 * is what makes a redelivery the same event, so the Signals SET reuses one
 * `jti` across attempts and its `UNIQUE(event_id, audience)` job key makes a
 * replay a no-op.
 */
export type PersistedLifecycleCommit = LifecycleCommit & { event_id: string };

/**
 * @spec control-plane#fanout — an ACTIVATING commit whose payload carries the
 * creation facts a rooting subscriber needs. The kernel sets both on every
 * commit; the guard exists so a hand-built commit cannot silently root nothing.
 */
export type ActivatingLifecycleCommit = PersistedLifecycleCommit & {
  created_at: string;
  client_id: string;
};

export function isActivatingCommit(
  commit: LifecycleCommit,
): commit is ActivatingLifecycleCommit {
  return (
    commit.version === 1 &&
    commit.prior_state === undefined &&
    commit.state === "active" &&
    typeof commit.created_at === "string" &&
    typeof commit.client_id === "string"
  );
}

/**
 * @spec mission#the-mission-claim (#702) — the baseline token projection of
 * the record is exactly `{id, issuer}`; they identify the Mission and carry
 * no authority of their own. `authority_hash`, `expires_at`, and
 * `approval_basis` are NOT part of the baseline claim: they are added only
 * by a companion profile that owns them as its own extension member (e.g.
 * child-delegation's `parent` ref, or the attenuation chain's lineage
 * anchor, the only token that carries `authority_hash`, @spec
 * commitments#disclosure, #2095), never inherited here. A caller that
 * needs the Mission's remaining lifetime reads the token's own `exp`, or
 * introspects for the record's `expires_at` under the profile that requires
 * it.
 */
export interface MissionClaim {
  id: string;
  issuer: string;
  /**
   * @spec mission#the-mission-claim (#702) — NOT carried on the baseline
   * claim. Present only where a companion profile adds it as its own
   * extension member (see the type doc above); do not set it here.
   */
  authority_hash?: string;
  /**
   * @spec mission#the-mission-claim (#702) — an RFC 3339 date-time STRING,
   * profile-scoped: NOT carried on the baseline claim. A profile that mints a
   * further credential downstream of this one, or that verifies remaining
   * lifetime from retained state rather than a live token, MUST require it
   * and MUST treat its absence as an error, never a silent downgrade.
   */
  expires_at?: string;
  /**
   * @spec mission#record-principal-members — the read-only wire signal of the basis
   * type. MUST NOT be relied on to grant authority; the full
   * {@link ApprovalBasis} lives on the Mission Record only. NOT carried on
   * the baseline claim (#702); disclosed only via introspection under the
   * caller's disclosure privilege.
   */
  approval_basis?: { type: ApprovalBasisType };
}
