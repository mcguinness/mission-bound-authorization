/**
 * @spec authzen#pdp-request (envelope binding; the entry match reads
 *   resource.properties.operation_target, #1276, D457)
 * @spec resource-access#resource-matching (the Resource Access matcher)
 * @spec authzen#denial-response, authzen#runtime-denial-classification
 * @spec runtime (abstract decision contract)
 *
 * The PDP decision function (D28): a function of the envelope, the loaded
 * MissionView, the FGA authority check, the independently administered
 * Resource policy (#828), the clock, and freshness inputs.
 * Permit properties are declared; the PEP owns redemption state, execution
 * leases and effects. The one state the PDP holds is the Exact idempotency
 * claim for keyed high-consequence actions (@spec runtime#idempotency, #917,
 * D223), which settles from authenticated Execution Evidence the executing PEP
 * sends (the owner's 2026-10-02 ruling); see ./idempotency-claims.ts.
 */

import { type ContextActor, validateContextActor } from "@mission/actor-chain";
import {
  actionsOf,
  AUTHORITY_ENTRY_TYP,
  type AuthorityEntry as CoreAuthorityEntry,
  type CollectionMemberFacts,
  collectionMemberConstraintFacts,
  commonConstraintGatesOverMembers,
  compareAmounts,
  computeAnchor,
  type ConstraintFacts,
  type AuthorityDependencyEnforcement,
  checkAuthorityDependency,
  conditionsNoBroader,
  contractDescriptor,
  type CredentialAuthorityEntry,
  entryMatchesTarget,
  isOperationTarget,
  credentialConstraintGates,
  entryMatchesAction,
  isSubsetEntry,
  parseCredentialAuthority,
  type EntitlementObservation,
  entitlementPermits,
  type EntitlementResolver,
  idempotencyScopeDigest,
  type EvaluationContextBindingDeclarations,
  type EvaluationContextBindingRef,
  isActionPhase,
  isCurrencyCode,
  isEvaluationContextBindingRef,
  isEvaluationContextDigest,
  sameEvaluationContextBinding,
  isIdempotencyKey,
  isValidAmount,
  MISSION_ORIGIN_SUBJECT_TYP,
  type OriginPrincipal,
  type PrincipalMappingObservation,
  type PrincipalMappingResolver,
  type ResourceContractDeclarations,
  type ResourceContractRef,
  refusedEntryMember,
  resourceContractOf,
  sameResourceContract,
  SUPPORTED_CONSTRAINT_KEYS,
  timeWindowEndMs,
  unsupportedEntryMember,
} from "@mission/core";
import { EVALUATION_CONTEXT_BINDING, RESOURCE_CONTRACTS } from "@mission/demo-data";
import { randomUUID } from "node:crypto";
import { getTracer } from "@mission/telemetry";
import { SignJWT, type CryptoKey, type JWTVerifyGetKey } from "jose";
import type {
  AuthorityBound,
  DecisionEvidenceEmitter,
  DecisionEvidenceObject,
  DecisionMeteringEntry,
  RuntimeActionClass,
  RuntimeConditions,
  RuntimePrincipalMapping,
  RuntimeCapabilitySource,
  RuntimeCredentialRef,
} from "./decision-evidence.js";
import { runtimeCapabilitySourceOf, evaluationRequestDigest, isEvaluationIdentifier } from "./decision-evidence.js";
import type { Fga } from "./fga.js";
import {
  type BudgetChargeRequest,
  type BudgetMetering,
  type ClaimInput,
  type ClaimRequester,
  type ClaimTicket,
  type ConsumptionStatusFn,
  type IdempotencyClaimDomain,
  LEASE_EXTENSION_OUTCOME,
} from "./idempotency-claims.js";
import { type JoinAssertionPolicy, joinAssertionRequired, verifyJoinAssertion } from "./join-assertion.js";
import { type DelegatePolicy, type JoinMappingContract, resolveAssertedJoin, resolveBaselineJoin } from "./mas-join.js";
import { decisionCacheKey, idempotencyScopeOf, operationIdentity } from "./projections.js";
import {
  type AuthorityEntry,
  committedEntry,
  committedEntryDigest,
  deriveContextualTuples,
  joinViewId,
  MISSION_RESOURCE_ACCESS_TYPE,
  type MissionView,
  policyViewId,
  vendorConstraintSatisfied,
  viewHoldsCommittedSet,
} from "./policy-view.js";
import { COVERED_PHASES, committedDestinationHolds, isMissionBudgetBinding } from "./budget-metering.js";
import { type DurationLeaseDomain, durationLeaseStep, renewalClaimIdentity } from "./duration-lease.js";
import { permitDeadline } from "./permit-deadline.js";
import { type ApprovalVerification, verifyApprovalBinding } from "./approval-binding.js";
import type { ExecutionCapabilityDeclaration } from "./enforcement-scope.js";
import {
  checkResourcePolicy,
  isResourcePolicy,
  type ResourcePolicy,
  ResourcePolicyConfigError,
  type ResourcePolicyTarget,
} from "./resource-policy.js";
import {
  allowsNoActiveFreshness,
  assignedClassConflicts,
  declaredActionClasses,
  phaseAbsentOnPhasedOperation,
  phaseOnPhaselessOperation,
  phaseUnmatchedWithFurtherClasses,
  RUNTIME_POSTURE,
  reversibleWritePermitMaxSeconds,
  stalenessBoundOver,
  type StalenessBound,
  type StateSourcePlacement,
} from "./runtime-posture.js";
import { type MissionStateObservation, parseStateObservation, rfc3339Ms, verifyStateAssertion } from "./state-observation.js";
import { ownReadCeiling } from "./own-read-ceiling.js";
import { parseWorkItem } from "./work-item.js";
import {
  assertHistoryBinding,
  type HistoryBinding,
  type HistoryPredicate,
  type HistoryPredicateResult,
  evaluateHistory,
  unavailableHistory,
} from "./history.js";

export type { EntitlementObservation, EntitlementResolver, OriginPrincipal, PrincipalMappingObservation, PrincipalMappingResolver } from "@mission/core";

/**
 * @spec runtime#classification — the high-consequence classes (a closed
 * set the draft defines by predicate: irreversible, external-commitment,
 * privileged-administration). @spec runtime#state-freshness — these are
 * the classes for which "the state source MUST be an active freshness
 * mechanism", never token-lifetime expiry alone; below this floor, token
 * expiry is itself a conforming state source, so absence of
 * `context.mission_state_observation` is not by itself a fail-closed signal there.
 */
const HIGH_CONSEQUENCE_ACTION_CLASSES = new Set(["irreversible_action", "external_commitment", "privileged_administration"]);

/**
 * @spec metering#metering (#816, decision h): the only classes in which an
 * amount-bearing action spends nothing under a budget-bound Mission: reads
 * and the non-consequential postures. Fail closed: an amount-bearing action
 * the statement does not meter, in any other class (`external_commitment`,
 * `privileged_administration`, `consequential_write`, `irreversible_action`,
 * a class this PDP does not recognize) or with no class at all, is refused
 * `constraint_unsupported`.
 */
const BUDGET_EXEMPT_CLASSES = new Set(["consequential_read", "non_consequential", "audit_only"]);

/**
 * @spec runtime#state-freshness: the default allowed future skew for
 * `freshness_at`, seconds. Small enough to absorb ordinary clock drift
 * between a state source and the PDP without meaningfully widening even the
 * tightest published staleness bound (30s for irreversible_action);
 * configurable per deployment via `EvaluateOptions.freshnessSkewToleranceSeconds`.
 */
const DEFAULT_FRESHNESS_SKEW_TOLERANCE_SECONDS = 5;

/** @spec authzen#context-approval */
export interface ActionApproval {
  id: string;
  approved_at?: string;
  /** ARAP: the approval's validity bound; the PDP refuses once now > this. */
  approved_until?: string;
  parameter_digest: string;
  /**
   * @spec authzen#context-approval (#2067, D1313): the integrity-protected
   * approval material: the Access Request Service's signed `state`, or the
   * transaction token a transaction-profile approval is carried in. The PDP
   * verifies it under its own trust anchors and reads the approval, the
   * qualified Mission identity it is bound to included, from it.
   */
  state?: string;
  /**
   * @spec authzen#context-approval (#249, D553): the approved Resource the
   * approval record or its binding material contains (ARAP Section 12.3.1),
   * read for its `properties.resource_contract`: "the Mission checks then
   * also establish that the approved Resource's
   * `properties.resource_contract` equals the request's, member for member."
   */
  resource?: { properties?: { resource_contract?: unknown } };
}

export interface EvaluationRequest {
  subject: {
    id: string;
    type?: string;
    /**
     * @spec authzen#pdp-request rule 10 — `subject.properties.iss` describes
     * the authenticated destination-local token subject's home issuer,
     * consulted only for a request claiming the cross-domain Origin
     * Principal profile (`context.mission.subject` present). Absent there,
     * the PDP cannot represent an issuer-qualified local subject and denies
     * `principal_mapping_failed`, never falls back to a bare `sub`
     * comparison.
     */
    properties?: { iss?: string };
  };
  /**
   * `type`/`id`: the fine-grained target object (Resource-policy only), NOT
   * the entry match, which reads `properties.operation_target` (#1276,
   * D457); neither stands in for the other. `vendor_ids`, when present,
   * names the FULL collection a
   * bound bulk read resolves to (@spec runtime#read-binding): `id`/`vendor_id`
   * still name one REPRESENTATIVE member (so every existing single-object
   * caller is unaffected), but Resource policy is checked against EVERY
   * member of `vendor_ids`, not just the representative one (see
   * evaluateInner's step 6a).
   */
  resource: {
    type: string;
    id: string;
    properties: {
      /**
       * @spec authzen#context-audience-freshness, authzen#pdp-request:
       * REQUIRED, the PEP's audience or protected-resource identifier: the
       * token-validation and permit-boundary input (the decision channel's
       * scope check, the idempotency scope, the state assertion's audience).
       * It is never the entry-match operand and never stands in for a
       * missing `operation_target` (#1276, D457).
       */
      audience: string;
      /**
       * @spec resource-access#resource-matching, authzen#pdp-request (#1276,
       * D457): REQUIRED, the one absolute URI the authenticated PEP
       * established as the operation's target, from its trusted operation
       * contract and validated arguments, independently of the presented
       * entries. The credential's authority and the Mission's current
       * authority are both matched against it with the Resource Access
       * matcher. Missing, malformed or ambiguous (any value other than one
       * well-formed URI string) refuses; there is no fallback to `audience`
       * or to `type`/`id`. It rides inside the authorization binding and the
       * cache key with the rest of `resource`, and inside operation identity
       * (./projections.ts).
       */
      operation_target: string;
      vendor_id?: string;
      vendor_ids?: string[];
      /**
       * @spec resource-access#initial-common-constraints (#1266): the RFC 3339
       * issuance instant of the one object the action targets, read by the
       * PEP from the resource's own record, never from tool arguments. The
       * `resource_issued_after`/`resource_issued_before` bounds read it, and
       * an absent value satisfies neither.
       */
      issued_at?: string;
      /**
       * @spec resource-access#initial-common-constraints (#1266): the tenant
       * that owns the one object the action targets, read by the PEP from the
       * resource's own record, never from the request. The `tenant` bound
       * reads it, and an absent value never satisfies it.
       */
      tenant?: string;
      /**
       * @spec resource-access#initial-common-constraints (#1266): the
       * classification label of the data the action targets, from the
       * resource's own labels, never from the request. The
       * `data_classification` bound reads it; an absent label satisfies none.
       */
      data_classification?: string;
      /**
       * @spec resource-access#initial-common-constraints (#1266): for an
       * action over a collection, every member the action reads, each with
       * the facts the PEP read from that member's own record. Present, the
       * issuance, tenant and classification bounds read each member's facts
       * instead of the single-object members above, and one member that
       * fails or lacks a fact denies the whole action. A list that cannot be
       * read establishes no member fact.
       */
      members?: CollectionMemberFacts[];
      /**
       * @spec authzen#context-resource-contract (#249, D553): CONDITIONAL,
       * "the `id`, `version`, and `digest` of the resource contract under
       * which the PEP will perform the operation. REQUIRED when a resource
       * contract applies to the action". The PEP establishes it "from the
       * applicable entry's reference, resolved against its own trusted
       * contract declarations, and never from a value the caller asserts".
       * Part of the authorization binding and the cache key with the rest of
       * `resource` (./projections.ts).
       */
      resource_contract?: ResourceContractRef;
      /**
       * @spec runtime#evaluation-context-binding, harness#work-item-prerequisite
       * (#815): a deployment-defined attribute, the `revision`-granularity
       * fact the PEP captured for the operation target from the resource's
       * authoritative interface ("authoritative facts remain available to
       * the PDP wherever policy needs their values"), never an agent
       * argument. `work_item_prerequisite_completed` joins on it; absent, that
       * predicate cannot be established.
       */
      revision?: string;
    };
  };
  action: {
    name: string;
    /**
     * @spec authzen#parameter-digest `idempotency_key`. CONDITIONAL: the
     * key the Operation Profile defines for a non-idempotent high-consequence
     * action, carried distinct from `parameter_digest` and never inside it.
     * Typed `string` deliberately: a malformed value is refused at the claim
     * step, never admitted by the type system.
     */
    properties?: {
      idempotency_key?: string;
      /**
       * @spec resource-access#initial-common-constraints (#1266): every final
       * recipient the action reaches, routing and list expansion applied,
       * resolved by the PEP from the resource's own records and never from
       * tool arguments. The `recipient_domain` bound reads it; an absent or
       * empty list satisfies no such bound.
       */
      recipients?: string[];
      /**
       * @spec resource-access#initial-common-constraints (#1266): the tool
       * the PEP dispatched this operation to, from its trusted operation
       * contract, never a name the caller supplies. The `allowed_tools` bound
       * reads it; an absent identity satisfies no such bound.
       */
      tool?: string;
      /**
       * @spec authzen#parameter-digest `parameters`, authzen#pdp-consistency-checks
       * check 8 (#813): CONDITIONAL, the operation-profile-normalized parameter
       * object, the same bytes `context.parameter_digest` is computed over.
       * Read where the PDP needs a raw parameter value: a budget-bound
       * Mission's metered action, whose payee is compared with the committed
       * destination (step 8c) after the PDP recomputes the digest over it.
       * Typed `unknown` deliberately: only `committedDestinationHolds` reads it.
       */
      parameters?: unknown;
    };
  };
  context: {
    mission: {
      id: string;
      issuer: string;
      /**
       * @spec mission#the-mission-claim, authzen#context-mission (#702) —
       * NOT part of the baseline `mission` claim; carried only where a
       * companion profile or the PEP's own view adds it. When present, rule
       * 1 below checks it for strict equality against the loaded view;
       * absence is never itself a denial (authzen#pdp-request rule 5).
       */
      authority_hash?: string;
      policy_view_id?: string;
      /** Retrospective policy reference supplied by the trusted PEP, when known. */
      policy_version?: string;
      /**
       * @spec cross-domain#mission-subject, authzen#pdp-request rule 10 —
       * the immutable origin principal, REQUIRED for a request claiming the
       * cross-domain Origin Principal profile and OPTIONAL otherwise. The
       * PEP populates it only from a verified token or delegation chain,
       * never from an unverified request value (@spec authzen#context-mission).
       */
      subject?: OriginPrincipal;
    };
    actor?: ContextActor;
    /**
     * Already verified by the authenticated PEP; never populated from tool
     * arguments. @spec authzen#context-credential (#825, D312): `authority` is
     * the verified credential's own authority entries, REQUIRED on every
     * decision. It is untrusted input to the PDP, typed `unknown` and read
     * through `parseCredentialAuthority`; it is request-only and never enters
     * Decision Evidence (`runtimeCredentialOf` keeps issuer and expiry).
     */
    credential?: RuntimeCredentialRef & { authority?: unknown };
    capability_source?: RuntimeCapabilitySource;
    /**
     * @spec authzen#context-work-item (#815): OPTIONAL, the qualified
     * work-item identifier `{issuer, id}` the PEP took from the harness's
     * authenticated attachment, never from tool arguments. Typed `unknown`
     * deliberately: a malformed value is refused before evaluation as
     * `work_item_invalid`, never admitted by the type system, and only a
     * value `parseWorkItem` accepts reaches the permit or Decision Evidence.
     */
    work_item?: unknown;
    /**
     * @spec authzen#context-audience-freshness: CONDITIONAL, present where
     * the deployment's declared state-source placement has the PEP supply
     * state, absent where it places state establishment with the PDP.
     * `freshness_at` MUST be the time the source actually read authoritative
     * state, never the time a later consumer happened to use it, so a cached
     * or relayed observation stays honestly stale (Finding 1).
     */
    mission_state_observation?: MissionStateObservation;
    /**
     * @spec metering#lease-renewal (#1440): OPTIONAL. On a duration-lease
     * renewal, the `evaluation_id` of the permit being renewed; absent on an
     * initial request. Typed `string` deliberately: a malformed value is
     * refused at the lease step (./duration-lease.ts), never admitted by the
     * type system.
     */
    prior_evaluation_id?: string;
    parameter_digest?: string;
    amount?: { amount: string; currency: string };
    action_class?: string;
    /**
     * @spec authzen#context-action-phase — CONDITIONAL: REQUIRED when the
     * PEP's trusted Operation Profile identifies this operation as a phase of
     * a compound action. Typed `string` deliberately: an untrusted or
     * mistyped value must be REFUSED, not admitted by the type system, so
     * {@link evaluate} checks it against the closed set before evaluation
     * (`phase_invalid`, #1629). The PEP derives it from its own profile and
     * never from an agent-supplied argument.
     *
     * The request member communicates the phase being evaluated; the permit's
     * `conditions.action_phase` is the live binding, and Decision Evidence's
     * `action_phase` is retrospective. Neither substitutes for the condition.
     */
    action_phase?: string;
    /**
     * @spec authzen#context-evaluation-binding (#773): CONDITIONAL, REQUIRED
     * for an operation the runtime profile's Evaluation-Context Binding
     * covers: the prefixed canonical-object digest of the context the PEP
     * captured, an observation this PDP echoes and cannot recompute without
     * the PEP's secret salt. Typed `unknown` deliberately: a malformed value
     * is refused before evaluation (`evaluation_context_invalid`), never
     * admitted by the type system.
     */
    evaluation_context_digest?: unknown;
    /** @spec authzen#context-evaluation-binding (#773): the versioned descriptor reference `{id, version, digest}`. */
    evaluation_context_binding?: unknown;
    /**
     * @spec authzen#context-compensation-link (#252): CONDITIONAL, REQUIRED
     * on a request whose `action_phase` is `compensate`. The `evaluation_id`
     * of the committed effect the operation offsets, which the PEP
     * establishes from its own retained, verified evidence and never from an
     * agent argument. Typed `unknown` deliberately: {@link evaluate} refuses
     * a malformed value, or a compensate-phase request without one, before
     * evaluation (`compensation_link_invalid`). Correlation only: it confers
     * no authority.
     */
    compensates_evaluation_id?: unknown;
    approval?: ActionApproval;
    /**
     * @spec authority-server#mission-join (#557 review point 1) — present
     * EXACTLY on the baseline-Join path: an ordinary credential carrying no
     * `mission` claim, joined against a PEP-supplied propagated Mission
     * reference. Its presence is what tells the PDP to run rules 3-6 (the
     * subject/client/delegate join) itself, resolved here against the
     * already-authenticated `subject`/`context.actor.client_id` this
     * envelope already carries, rather than trusting a pre-narrowed
     * `MissionView` a PEP helper resolved outside the PDP's view: "the spec
     * assigns the subject/client/delegate join to the PDP... the PDP cannot
     * verify the authenticated credential inputs or tell whether the join
     * occurred" otherwise. Absent on every ordinary Mission-bound request;
     * this whole step is then a complete no-op, byte-for-byte unchanged.
     *
     * @spec authority-server#join-authzen (#972 item 2) — the draft's
     * definition of this member. Its Join Assertion members (`assertion`,
     * `token_sha256`, `token_jkt`, `token_x5t`) are read only where this PDP
     * consumes Join Assertions (`EvaluateOptions.joinAssertion`, #1454);
     * otherwise they are ignored and the join runs under the mapping rules,
     * as the draft says a non-consuming PDP does.
     */
    mission_join?: {
      /**
       * @spec authority-server#mission-join rule 5 — the deployment's own
       * currently-recorded actor depth for `context.actor.client_id` under
       * this Mission, a REQUEST fact the PEP resolves fresh and carries
       * here (never looked up by the PDP from static configuration, and
       * never read from a token's own `act` chain). Absent is unbounded
       * depth: a `max_depth`-bearing delegate policy or entry denies
       * closed, never assumes a shallow default.
       */
      delegate_depth?: number;
      /** @spec authority-server#join-authzen (#1454): a Mission Join Assertion for the presented credential. */
      assertion?: string;
      /** The presented credential's digest; REQUIRED with `assertion`. */
      token_sha256?: string;
      /** With `assertion`, exactly one: the thumbprint of the credential's confirmation key or certificate. */
      token_jkt?: string;
      token_x5t?: string;
    };
  };
}

export type DenialReason =
  /**
   * @spec capability-binding#capability-drift-reason — the coordinated extension
   * value this family reserves: a catalog-sourced action whose approved entry
   * recorded a binding presents a current definition that no longer matches it.
   * Distinct from `out_of_authority` (never approved), `authority_contained`
   * (approved, trust lost) and `authority_discharged` (approved, work done).
   */
  | "capability_drift"
  | "out_of_authority"
  | "authority_contained"
  /**
   * @spec discharge#runtime, runtime#input-authority — the entry was approved and
   * its `terminal_when` completion condition has FIRED, so the Mission Issuer
   * discharged it: the task it was granted for is done. Distinct from
   * `authority_contained` (trust lost) and from `out_of_authority` (never
   * approved), and never expansion-eligible in the containment sense: a
   * discharged entry retired itself.
   */
  | "authority_discharged"
  | "stale_state"
  | "view_inconsistent"
  | "mission_inactive"
  | "actor_invalid"
  /**
   * @spec authzen#context-work-item, authzen#runtime-denial-classification
   * (#815): "the deployment claims work-item attribution for the action's
   * class and the decision request carries no `context.work_item`." A
   * malformed one is the pre-evaluation refusal `work_item_invalid` instead.
   */
  | "work_item_context_missing"
  /**
   * @spec authzen#context-history, authzen#runtime-denial-classification
   * (#2015): "Where deployment or Resource policy requires a history
   * predicate that is unsatisfied or cannot be established, the PDP MUST deny
   * with `history_not_satisfied`."
   */
  | "history_not_satisfied"
  /**
   * @spec authzen#pdp-request rule 6, authzen#context-credential (#825, D312) —
   * the PEP-supplied credential facts are expired, inconsistent, or otherwise
   * not usable: a passed or unreadable `expires_at`, or a credential authority
   * that is missing or cannot be read in full.
   */
  | "credential_invalid"
  | "parameter_violation"
  | "approval_required"
  | "unsupported_authorization_type"
  /**
   * @spec runtime#input-resource-policy, authzen#runtime-denial-classification
   * (#828): "Resource policy refuses the action independently of Mission
   * authority." The independently administered policy reached a refusal with
   * every Mission-authority gate satisfied. A policy that could not answer is
   * not this reason: it yields no decision at all.
   */
  | "resource_policy"
  /**
   * @spec cross-domain#dual-axis, authzen#pdp-request rule 10 — the
   * cross-domain Origin Principal profile's registered extension reason: a
   * failed, missing, ambiguous, or stale mapping from `context.mission.subject`
   * to the authenticated local subject, or a failed, missing, or stale
   * current-entitlement result for the mapped principal. One reason covers
   * every sub-cause of either step; the profile does not distinguish them at
   * the enforcement point.
   */
  | "principal_mapping_failed"
  /**
   * @spec authority-server#mission-join rule 6 (#557), authzen#runtime-denial-classification
   * (#972 item 27b, D289) — the baseline MAS Join's uniform denial, the
   * AuthZEN profile's classification for a failed externally-established
   * binding join: "A failure of the subject or client join MUST be denied
   * with the `mission_binding_failed` denial reason ... The PDP MUST NOT fall
   * back to evaluating the action against the referenced Mission's authority
   * when the join fails." This value replaced the MAS-only `mission_mismatch`
   * for join failures; the same-spelled `"mission_mismatch"` in
   * authorization-server/src/adapters/provider.ts (Protected Events) and
   * mcp-payments/src/server.ts's `"txn_mission_mismatch"` are unrelated
   * values and are unchanged.
   */
  | "mission_binding_failed"
  /**
   * @spec authzen#runtime-denial-classification, runtime#idempotency (#917):
   * the request's `idempotency_key` and operation identity match a prior
   * claim that is in flight, unresolved, completed, failed, or indeterminate,
   * or whose permit cannot be returned as a retransmission: no second permit
   * issues. Transient (`next_action: retry`) while the outcome is unresolved,
   * terminal (`next_action: none`) once it is not.
   */
  | "duplicate_suppressed"
  /**
   * @spec authzen#runtime-denial-classification, runtime#idempotency (#917):
   * the `idempotency_key` was claimed under a different operation identity:
   * a conflict, never a new execution, terminal in every claim state.
   */
  | "idempotency_conflict"
  /**
   * @spec authzen#runtime-denial-classification (#249, D553):
   * "`resource_contract_drift`: a resource contract applies to the action and
   * the applicable entry's reference is missing or does not resolve under the
   * resource's declared contract states ..., or the request's
   * `resource.properties.resource_contract` is absent or differs from it."
   * Distinct from `out_of_authority` and from `capability_drift`.
   */
  | "resource_contract_drift"
  /**
   * @spec authzen#context-approval (#249, D553): ARAP's `out_of_scope` for a
   * presented approval bound to a resource contract reference other than the
   * request's: "An approval given under one reference does not cover an
   * action under another, even when both references resolve: the PDP MUST
   * deny that re-evaluation with ARAP's `out_of_scope`".
   */
  | "out_of_scope"
  /**
   * @spec authzen#context-approval (#2067, D1313): ARAP's
   * `approval_unverifiable`, for a presented approval whose Mission binding
   * or grant time the PDP cannot establish from integrity-protected
   * approval material: no material, material no trusted issuer verifies, or
   * material that states no Mission identity.
   */
  | "approval_unverifiable"
  /**
   * @spec authzen#context-approval: ARAP's `approval_expired`, for a presented
   * approval past the deployment's maximum approval age or its own validity
   * bound.
   */
  | "approval_expired"
  /**
   * @spec authzen#runtime-denial-classification `quota_exceeded`,
   * metering#authzen-binding, metering#aggregate-bounds (#816): metering the
   * request's amount would exceed a counter, the instance's `max_budget` or
   * the standing approval's shared budget. An evaluated denial whose
   * Decision Evidence `metering` entry names the counter.
   */
  | "quota_exceeded"
  /**
   * @spec authzen#failure-condition-coverage "Unrecognized or unmetered
   * constraint", metering#metering (#816, decision b): the Mission carries a
   * budget binding this PDP cannot meter (no budget store, a budget its
   * statement does not declare as bound, another currency, or a limit or
   * Dispatch Policy reference that differs from the declaration), so it refuses rather
   * than pass the bound through unmetered. Also (#1772, D907): every
   * applicable Mission entry carries a `constraints` key outside the set this
   * PDP evaluates, so none can authorize.
   */
  | "constraint_unsupported";

export interface Decision {
  decision: boolean;
  context: Record<string, unknown>;
}

/**
 * @spec authzen#context-approval: the ARAP re-evaluation reasons a presented
 * approval that fails a Mission or ARAP check is denied with, never
 * `approval_required`.
 */
type ApprovalFailure = "approval_unverifiable" | "approval_expired" | "out_of_scope";

/** @spec authzen#context-approval: ARAP's default `next_action` for each reason. */
const ARAP_NEXT_ACTION: Readonly<Record<ApprovalFailure, "request" | "none">> = {
  approval_expired: "request",
  out_of_scope: "request",
  approval_unverifiable: "none",
};

/**
 * @spec authzen#pdp-request consistency check 11, authzen#context-operation-target
 * (#1276, D457), authzen#context-action-phase (#1629, D744): the Refusal
 * Record `denial_reason` values a PDP refuses a decision request with before
 * evaluating it. A refusal is not a decision: it carries no `evaluation_id`
 * and no Decision Evidence, and never a PDP denial reason such as
 * `out_of_authority`. `phase_invalid` and `compensation_link_invalid` (#252)
 * name unusable decision inputs, not evaluated policy denials (@spec
 * authzen#failure-condition-coverage).
 */
export type PdpRefusalReason =
  | "operation_target_invalid"
  | "phase_invalid"
  | "compensation_link_invalid"
  | "evaluation_context_invalid"
  // @spec authzen#context-work-item (#815): a present `context.work_item`
  // that is not exactly `{issuer, id}`, an unusable input like the phase.
  | "work_item_invalid"
  | "action_class_missing";

/**
 * Thrown by {@link evaluate} for a decision request the PDP refuses before
 * evaluation, after the refusal was handed to the bound
 * {@link PdpRefusalRecorder}. Like an unanswerable Resource policy, it yields
 * no decision at all; the remote decision channel answers it with a refusal,
 * never a signed decision.
 */
export class DecisionRequestRefused extends Error {
  constructor(readonly denial_reason: PdpRefusalReason) {
    super(`decision request refused before evaluation: ${denial_reason}`);
    this.name = "DecisionRequestRefused";
  }
}

/**
 * @spec runtime-evidence#pre-decision-refusal: what the PDP can attest about a
 * request it refused before evaluation, for its Refusal Record. Members the
 * request did not carry in a well-formed shape are absent, never invented; no
 * Mission is established, so `missionId` is store correlation only (the
 * claimed identifier, or `unknown`).
 */
export interface PdpRefusal {
  denial_reason: PdpRefusalReason;
  /** The request exactly as submitted (@spec runtime-evidence#request-digest-worked). */
  evaluation_request: unknown;
  missionId: string;
  audience?: string;
  action?: { name: string };
  subject?: { id: string; properties?: { iss: string } };
  resource?: { type: string; id: string };
}

/**
 * The PDP's Refusal Record emission path, bound PDP-side at decision-point or
 * server construction exactly as the Decision Evidence emitter is, and never
 * supplied by an enforcement component.
 */
export type PdpRefusalRecorder = (refusal: PdpRefusal) => unknown;

const objectOf = (v: unknown): Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

/** The attestable members of a refused request (see {@link PdpRefusal}). */
export function pdpRefusalOf(denial_reason: PdpRefusalReason, request: unknown): PdpRefusal {
  const r = objectOf(request);
  const resource = objectOf(r.resource);
  const properties = objectOf(resource.properties);
  const subject = objectOf(r.subject);
  const iss = objectOf(subject.properties).iss;
  const action = objectOf(r.action);
  const mission = objectOf(objectOf(r.context).mission);
  return {
    denial_reason,
    evaluation_request: request,
    missionId: typeof mission.id === "string" ? mission.id : "unknown",
    ...(typeof properties.audience === "string" ? { audience: properties.audience } : {}),
    ...(typeof action.name === "string" ? { action: { name: action.name } } : {}),
    ...(typeof subject.id === "string"
      ? { subject: { id: subject.id, ...(typeof iss === "string" ? { properties: { iss } } : {}) } }
      : {}),
    ...(typeof resource.type === "string" && typeof resource.id === "string"
      ? { resource: { type: resource.type, id: resource.id } }
      : {}),
  };
}

/**
 * Hand one refusal to the bound recorder. A recorder that fails does not turn
 * the refusal into a decision: the request stays refused either way.
 */
export async function recordPdpRefusal(
  recorder: PdpRefusalRecorder | undefined,
  denial_reason: PdpRefusalReason,
  request: unknown,
): Promise<void> {
  try {
    await recorder?.(pdpRefusalOf(denial_reason, request));
  } catch {
    /* the refusal stands; the missing record is the recorder's failure */
  }
}

export interface EvaluateOptions {
  view: MissionView;
  fga: Fga;
  modelId: string;
  /**
   * @spec runtime#input-resource-policy (#828): the independently
   * administered Resource policy, the third bound beside the credential's
   * authority and the Mission's. REQUIRED: {@link evaluate} throws
   * {@link ResourcePolicyConfigError} without one rather than permitting on
   * the other bounds alone. Bound PDP-side at decision-point construction,
   * like `evidence` and `claims`, and never supplied by an enforcement
   * component (see {@link DecisionOptions}). A unit test that evaluates the
   * Mission bound alone binds a named fixture from `@mission/pdp/test-support`.
   */
  resourcePolicy: ResourcePolicy;
  /**
   * @spec runtime#input-authority-dependency (#830, D798): a declared
   * authority dependency this PDP evaluates directly, as part of its
   * Resource-policy step: an action under a Mission the declaration governs
   * is refused `resource_policy` (the mechanism's own refusal) unless an
   * acceptable observation establishes the dependency, and a permit expires
   * no later than that observation's accepted validity. Applied only where
   * the declaration routes direct evaluation to the PDP. Bound PDP-side, like
   * `resourcePolicy`, and never supplied by an enforcement component.
   */
  authorityDependency?: AuthorityDependencyEnforcement;
  now: () => Date;
  /**
   * The declared freshness posture per action class: a window in seconds, an
   * explicit "no active freshness" posture, or `undeclared` for a label the
   * deployment's policy does not declare (@spec runtime#state-freshness).
   */
  stalenessBound: (actionClass: string | undefined) => StalenessBound;
  /**
   * @spec runtime#classification (#1735, #1994): this PDP's own operation
   * declarations, the source of every runtime action class that applies to
   * an action: the matched declaration's class and each further class it
   * names, beside the class the trusted PEP assigned. A PDP-side binding,
   * like `resourceContracts`: an enforcement component that could supply it
   * could drop a class. Defaults to the deployment's statement.
   */
  operationDeclarations?: ReadonlyArray<ExecutionCapabilityDeclaration>;
  /** Map an action name to the FGA relation and object type it needs. */
  relationForAction: (action: string) => { relation: "payer" | "reader"; needsAmount: boolean } | null;
  /** Deployment/Resource policy: does this action require an action-bound approval? */
  requiresActionApproval?: (action: string, actionClass: string | undefined) => boolean;
  /** Max approval age (seconds) the PDP enforces on context.approval. */
  maxApprovalAgeSeconds?: number;
  /** For requestable denials: sign the PDP denial binding + the ARS endpoint. */
  requestable?: { sign: CryptoKey; kid: string; endpoint: string };
  /**
   * @spec authzen#context-approval (#2067, D1313): the trust anchors for
   * integrity-protected approval material, from which the PDP establishes
   * a presented approval's Mission binding. Bound PDP-side, like `history`:
   * an enforcement component that could supply it could vouch for any
   * approval. Absent, no presented approval verifies.
   */
  approvalVerification?: ApprovalVerification;
  /**
   * @spec runtime-evidence#decision-evidence-object,
   * runtime#agent-isolated-evidence-emission (#741) — the PDP's own Decision
   * Evidence emission path: {@link evaluate} builds the record from the
   * decision it just reached and signs it here, then returns the complete
   * signed object at `context.decision_evidence`. Injected once at wiring,
   * the same way `requestable` carries the PDP's denial-binding signer.
   *
   * There is deliberately no seam here for a caller to supply the record,
   * the emitter identity, the decision, or the sequence position: the
   * emitter owns all four. Absent, no Decision Evidence is emitted and a
   * PEP that requires it refuses the action rather than executing an
   * unevidenced decision.
   */
  evidence?: DecisionEvidenceEmitter;
  /**
   * @spec runtime#state-freshness, authzen#context-audience-freshness: "A
   * runtime deployment MUST define the Mission state source it trusts for
   * each enforcement scope." The enforcement scope's declared state-source
   * placement, from its Enforcement Scope Statement: `pep`, where the PDP
   * relies on the authenticated PEP's `context.mission_state_observation`
   * read from that source; `pdp`, where it relies on its own read. Absent,
   * no placement is declared and no observation establishes state: a
   * presented one is denied the same way as a stale or malformed one (fail
   * closed on missing config, not open).
   */
  stateSourcePlacement?: StateSourcePlacement;
  /**
   * @spec authzen#pdp-request rule 1, runtime#state-freshness: under `pdp`
   * placement, when the PDP's own read of the declared state source produced
   * `view` (RFC 3339): the Mission state this PDP establishes is `view.state`
   * as of this instant. Read on the PDP's side of any channel. Absent or
   * malformed, the PDP has established no state within any bound. Unused
   * under `pep` placement.
   */
  stateObservedAt?: string;
  /**
   * @spec runtime#state-freshness, authority-server#mission-join rule 2
   * (#818): under `pdp` placement, the signed valid-through of that same own
   * read (RFC 3339): a Mission Status Response's reliance bound, the earliest
   * of its `mission.fresh_until`, its `exp`, its `iat` plus the advertised
   * `mission_max_stale_seconds` and, for `active`, the Mission's `expires_at`
   * (@spec status#mission-status-caching). The permit never outlives it (the `signed_state_fresh_until` ceiling), and
   * one already passed establishes no state. Absent, the read reported only
   * its observation time. Unused under `pep` placement.
   */
  stateFreshUntil?: string;
  /**
   * @spec authzen#context-audience-freshness `assertion`: the declared state
   * source's published Mission Status Response keys (the Mission issuer's
   * status-response JWKS). A presented `assertion` is verified against these
   * and must agree with the observation it rides in; absent, no assertion
   * can be verified, and a request carrying one is denied rather than
   * relied on unverified.
   */
  stateAssertionKeys?: JWTVerifyGetKey;
  /**
   * @spec runtime#state-freshness: allowed future clock skew for
   * `freshness_at`, seconds (default `DEFAULT_FRESHNESS_SKEW_TOLERANCE_SECONDS`).
   * Beyond this, a future-dated observation denies rather than passing
   * through on the negative age it produces.
   */
  freshnessSkewToleranceSeconds?: number;
  /**
   * @spec cross-domain#origin-principal-mapping, authzen#pdp-request rule 10
   * — resolves `context.mission.subject` to a destination-local mapping for
   * a request claiming the cross-domain Origin Principal profile ("The PDP
   * is authoritative for the mapping in the default placement"). Absent,
   * the same fail-closed-on-unconfigured idiom as `stateSourcePlacement`
   * applies: every request claiming the profile denies `principal_mapping_failed`;
   * a deployment not claiming the profile never sets `context.mission.subject`,
   * so it is unaffected either way.
   */
  principalMapping?: PrincipalMappingResolver;
  /**
   * @spec cross-domain#dual-axis — resolves current entitlement for the
   * mapped local principal. Absent fails closed the same way as a missing
   * `principalMapping`.
   */
  entitlement?: EntitlementResolver;
  /**
   * @spec cross-domain#dual-axis: "a deployment claiming this profile MUST
   * declare the source and maximum staleness of local principal entitlement,
   * separately from its Mission-state freshness declaration." Seconds;
   * deliberately its own option, never collapsed into `stalenessBound`
   * (Mission-state freshness) or the mapping's own `valid_until`. Absent
   * fails every cross-domain-profile request closed.
   */
  entitlementStalenessBoundSeconds?: number;
  /**
   * @spec authority-server#mission-join rule 4 (#557) — the deployment's
   * static delegate ceiling: which client ids may join as a delegate, and
   * each one's own maxDepth. Consulted only when the request carries
   * `context.mission_join` (the baseline-Join path); absent there, no
   * delegate is authorized (rule 4's "never a default", the same
   * fail-closed-on-unconfigured idiom as `stateSourcePlacement`).
   */
  delegatePolicy?: DelegatePolicy;
  /**
   * @spec authority-server#mapping-contract, authority-server#mission-join
   * rules 3 and 4 (#818): the deployment's mapping contract, one snapshot
   * per request. Present: a joined request's authenticated subject and client
   * are mapped under it, qualified by `context.credential.issuer`, before the
   * join compares them with the Mission's own; a request the contract does not
   * resolve denies `mission_binding_failed`, never falling back to bare
   * string equality. Absent: the shared-namespace join, unchanged (the
   * subject compared as an issuer-qualified pair, the client by equality).
   */
  joinMapping?: JoinMappingContract;
  /**
   * @spec authority-server#high-consequence-binding (#818): action classes
   * this enforcement scope admits only under a Mission-bound acting
   * credential. A joined request (`context.mission_join` present) in one is
   * denied before the join runs, so it is never evaluated under a mapping
   * join; the reason is this PDP's local choice. Absent: no class is
   * reserved, the floor's behavior.
   */
  missionBoundOnlyClasses?: ReadonlySet<string>;
  /**
   * @spec authority-server#join-assertion-pdp (#1454): present, this PDP
   * consumes Mission Join Assertions. A joined request carrying one is joined
   * by the assertion alone, in place of the mapping checks of rules 3 and 4:
   * one that does not verify, or a reported `delegate_depth` that differs
   * from its `join.depth`, denies `mission_binding_failed`, never falling
   * back to the mapping join. A joined request carrying none denies the
   * same way where the policy declares an assertion required for its action
   * class, and otherwise joins under the mapping rules (the floor). Absent:
   * the members are ignored and the mapping join runs, unchanged.
   */
  joinAssertion?: JoinAssertionPolicy;
  /**
   * @spec authzen#context-work-item, harness#work-item-identity (#815): the
   * action classes this PDP's trusted Enforcement Scope Statement claims
   * work-item attribution for. A request in one with no `context.work_item`
   * denies `work_item_context_missing`. A PDP-side binding, like
   * `phasedActions`: an enforcement component that could supply it could
   * drop its own claim. Absent: no class is claimed, and a work item is
   * carried where present but never required.
   */
  workItemAttributedClasses?: ReadonlySet<string>;
  /**
   * @spec runtime#idempotency (#917): this PDP's Exact idempotency claim
   * domain, bound at decision-point construction exactly as `evidence` is.
   * Absent, no high-consequence class has a declared domain, and a request in
   * one is refused rather than permitted without the claim.
   */
  claims?: IdempotencyClaimDomain;
  /**
   * @spec metering#metering, metering#topology (#816, decisions b and f):
   * this PDP's budget store, the `budget_metering` handle of the claim
   * domain above (`claims.budgetMetering()`), bound only by the co-resident
   * decision point (`createDecisionPoint`). A Mission whose view carries a
   * budget binding is metered through it; absent, or bound to another
   * domain than `claims`, every decision on such a Mission that would
   * otherwise permit is denied `constraint_unsupported`.
   */
  budgets?: BudgetMetering;
  /**
   * @spec metering#topology (#816, decision f): set to `remote` by the
   * remote PDP server on every decision it serves. Budget metering is scoped
   * to the co-resident PDP, so a remote decision on a budget-bound Mission is
   * denied `constraint_unsupported`, whatever decision function serves it.
   * A caller that sets it can only refuse its own metered decisions.
   */
  decisionChannel?: "remote";
  /**
   * @spec runtime#permit-binding (#918, #1028 review P2): where the
   * deployment's Enforcement Scope Statement declares that a request's
   * operation, a reversible consequential write, elects the "short validity
   * window combined with an idempotency key" control, that operation's
   * published `permit_validity_max_seconds`; `undefined` where it elects
   * none. A declared operation requires a well-formed key, and its permit
   * expires no later than the decision instant plus this maximum. Defaults to
   * the shipped statement. Stateless: the PDP makes no claim for this key,
   * and the enforcing PEP reserves it.
   */
  reversibleWritePermitMaxSeconds?: (actionClass: string | undefined, action: string) => number | undefined;
  /**
   * @spec runtime#idempotency, retransmission condition 5 (#917): the
   * authenticated PEP and redemption-store epoch this decision is issued to,
   * bound by the decision channel and never read from the request. Absent
   * (a direct call outside any channel), every claim gets a fresh epoch, so
   * no retransmission can ever match it.
   */
  requester?: ClaimRequester;
  /**
   * @spec runtime#idempotency, retransmission condition 6 (#917): the
   * requester's read-only consumption status for a stored `evaluation_id`,
   * answered from its D28 redemption store. Bound with the requester; absent
   * is `unknown`, which suppresses.
   */
  consumptionStatus?: ConsumptionStatusFn;
  /**
   * @spec authzen#pdp-request consistency check 11 (#1276, D457): this PDP's
   * Refusal Record emission path for a request it refuses before evaluation,
   * bound at decision-point or server construction exactly as `evidence` is.
   * Absent, the request is still refused; nothing records it.
   */
  refusals?: PdpRefusalRecorder;
  /**
   * @spec authzen#context-resource-contract, runtime#resource-contract (#249,
   * D553): the PDP's own trusted contract declarations, which a presented
   * reference must resolve under. A PDP-side binding, like `resourcePolicy`:
   * an enforcement component that could supply it could declare any contract
   * current. Defaults to the deployment's statement (`RESOURCE_CONTRACTS`).
   */
  resourceContracts?: ResourceContractDeclarations;
  /**
   * @spec metering#lease-renewal (#1440): this PDP's duration leases, bound at
   * decision-point construction exactly as `claims` is, and for the same
   * reason: a caller that could supply the ledger could answer for the
   * evaluation its renewal names. Absent, no action is duration-leased and a
   * renewal continues nothing.
   */
  durationLeases?: DurationLeaseDomain;
  /**
   * @spec authzen#context-action-phase (#1629, D744): the actions this PDP's
   * own trusted operation declaration places at the phases of a compound
   * action. A request for one that carries no `context.action_phase` is
   * refused before evaluation as `phase_invalid`. A PDP-side binding, like
   * `resourceContracts`: an enforcement component that could supply it could
   * declare its own phaseless request acceptable. Absent, the PDP declares no
   * phased action, and only an out-of-set phase is refused.
   */
  phasedActions?: ReadonlySet<string>;
  /**
   * @spec authzen#context-evaluation-binding, runtime#evaluation-context-binding
   * (#773): this PDP's own trusted Evaluation-Context Binding claim and
   * declaration, which the PEP's context inputs are validated against. A
   * PDP-side binding, like `resourceContracts`: an enforcement component that
   * could supply it could declare its own inputs compatible. Defaults to the
   * deployment's statement (`EVALUATION_CONTEXT_BINDING`), which covers
   * nothing without its claim.
   */
  evaluationContextBinding?: EvaluationContextBindingDeclarations;
  /**
   * @spec authzen#context-history (#2015, D1223): this PDP's own history
   * policy, the retained evidence it reads, and the key resolver that
   * verifies each record. A PDP-side binding, like the operation
   * declarations: an enforcement component that could supply it could select
   * favorable predicates or vouch for its own history. Absent, no history
   * predicate is selected.
   */
  history?: HistoryBinding;
}

/**
 * @spec runtime-evidence#decision-evidence-object,
 * runtime#agent-isolated-evidence-emission (#741, PR #753 review) — the
 * decision options a component OUTSIDE the PDP's emission boundary supplies:
 * everything {@link evaluate} needs except {@link EvaluateOptions.evidence}.
 * The emission path is bound at PDP construction
 * (`createDecisionPoint`, {@link ./decision-point.js}) and never travels
 * through a caller's options object: an enforcement component that could put
 * an emitter there holds the capability to have an arbitrary record signed
 * under the decision point's identity, which is the defect this split closes.
 *
 * @spec runtime#idempotency (#917): the claim domain, the requester and its
 * consumption-status capability are PDP-side and channel-side bindings for
 * the same reason: a caller that could supply them could point the claim at
 * a domain of its choosing or answer for another PEP's redemption store.
 *
 * @spec runtime#input-resource-policy (#828): the Resource policy is a
 * PDP-side binding too. An enforcement component that could supply it could
 * hand the PDP a policy that permits everything.
 *
 * @spec authzen#pdp-request consistency check 11 (#1276): so is the Refusal
 * Record path, for the reason the emitter is.
 *
 * @spec metering#lease-renewal (#1440): so are the duration leases, for the
 * reason the claim domain is.
 *
 * @spec authzen#context-action-phase (#1629): so is the trusted operation
 * declaration's phased actions, for the reason the contract declarations are.
 */
export type DecisionOptions = Omit<
  EvaluateOptions,
  | "evidence"
  | "claims"
  // @spec metering#metering (#816): so is the budget store, for the reason
  // the claim domain is.
  | "budgets"
  // @spec authzen#context-work-item (#815): so are the classes the statement
  // claims work-item attribution for, for the reason the phased actions are.
  | "workItemAttributedClasses"
  | "requester"
  | "consumptionStatus"
  | "resourcePolicy"
  | "authorityDependency"
  | "refusals"
  | "resourceContracts"
  | "durationLeases"
  | "phasedActions"
  | "evaluationContextBinding"
  // @spec runtime#classification (#1994): so are the operation declarations
  // the class set comes from, for the reason the contract declarations are.
  | "operationDeclarations"
  // @spec authzen#context-history (#2015): so is the history binding, for
  // the reason the operation declarations are.
  | "history"
  // @spec authzen#context-approval (#2067): so are the approval-material
  // trust anchors, for the reason the history binding is.
  | "approvalVerification"
>;

/** What the claim step left for {@link evaluate} to finish. */
interface ClaimContext {
  /** This evaluation holds a claim: its permit is persisted before it is returned. */
  ticket?: ClaimTicket;
  /** The returned decision is a stored one: it already carries its own signed evidence. */
  retransmitted?: boolean;
  /**
   * @spec metering#lease-renewal (#1464): the claimed decision is a keyed
   * renewal whose lease extension the PDP committed, so the claim settles
   * `completed` when it is persisted; no Execution Evidence is expected.
   */
  settled?: typeof LEASE_EXTENSION_OUTCOME;
  /**
   * @spec metering#metering-evidence (#816): the counters this evaluation
   * metered, set by the claim step on a reservation or a `quota_exceeded`
   * refusal, read only by the Decision Evidence emitter.
   */
  metering?: DecisionMeteringEntry[];
}

/**
 * @spec authority-server#join-rules rule 9 (#972 item 27a) — private
 * per-evaluation state, like {@link ClaimContext}: the joined-view commitment
 * step 4b sets once the baseline Join succeeds, read only by the Decision
 * Evidence emitter. Never placed on the AuthZEN response context.
 */
/**
 * @spec authzen#evidence `authority_bound` (#825 PR 2b-ii): the authority
 * bound that decided this evaluation's `out_of_authority` or
 * `parameter_violation` deny, set only at the site where that bound refused.
 */
interface BoundTrace {
  authority_bound?: AuthorityBound;
}

interface JoinTrace {
  viewId?: string;
}

/**
 * @spec authzen#context-history, runtime-evidence#evidence-extensions
 * `mission_history` (#2015): the predicates this PDP's policy selected for
 * the decision and their outcomes, recorded on its Decision Evidence whatever
 * the decision. Each starts `unavailable` and takes its evaluated outcome
 * once the Mission is established.
 */
interface HistoryTrace {
  selected: HistoryPredicate[];
  results: HistoryPredicateResult[];
}

/**
 * The PDP's decision entry point as an enforcement component sees it: submit
 * the evaluation request, receive the decision, with the PDP-built, PDP-signed
 * record at `context.decision_evidence` when the decision point behind it
 * emits one. This is the ONLY decision-side capability a PEP holds; it can ask
 * for a decision, and it can verify and retain what comes back, but it cannot
 * emit.
 *
 * The in-process implementation applies the caller's {@link DecisionOptions}
 * (the Mission view, the FGA client, the deployment's policy hooks) to
 * {@link evaluate}. A remote wrapper ignores them: the PDP server resolves its
 * own options on its side of the channel.
 */
export type DecisionFn = (req: EvaluationRequest, opts: DecisionOptions) => Promise<Decision>;

/**
 * @spec authzen#speculative-evaluations (#2067, D1313): a decision point's
 * speculative entry, for a planner weighing candidate actions. It returns
 * previews, never a decision a PEP can execute.
 */
export type SpeculateFn = (
  request: SpeculativeEvaluationRequest,
  opts: DecisionOptions,
) => Promise<SpeculativeEvaluationResponse>;

/**
 * @spec authzen#response-context `evaluation_id`, runtime#idempotency (#917):
 * unique across restarts, not only within one process. The claim domain
 * stores it durably and the PEP's redemption store answers for it by value,
 * so a counter that restarts at 1 would let one boot's identifier name
 * another boot's permit.
 */
function newDecisionId(): string {
  return `dec_${randomUUID()}`;
}

/**
 * @spec authzen#context-evaluation-binding (#773): the request's
 * evaluation-context inputs as this PDP establishes them against its trusted
 * declaration. For a covered operation (the action and, for a compound
 * action, the validated phase the declaration lists): both inputs, the
 * digest in the canonical-object digest form and the reference exactly
 * `{id, version, digest}` and equal to the one declared for the operation,
 * or `"invalid"`. The descriptor declared for the operation is the one the
 * request's contract names for the crossing (#249, D1155), so a retained
 * version is decided under its own descriptor, never under the one the live
 * declaration names now; a contract that names none for a covered crossing
 * leaves nothing the binding can equal. With no contract, it is the live
 * declaration's. A reference that names no declared version is left to the
 * contract step, which denies it `resource_contract_drift`. For an operation
 * the declaration does not cover: `undefined`, the inputs neither required
 * nor established, so nothing is echoed or recorded for it. Pure, by
 * reference and never by the clock, so the permit and its evidence read the
 * same values the pre-evaluation check accepted.
 */
function evaluationContextOf(
  req: EvaluationRequest,
  opts: Pick<EvaluateOptions, "evaluationContextBinding" | "resourceContracts">,
): { digest: string; binding: EvaluationContextBindingRef } | "invalid" | undefined {
  const declarations = opts.evaluationContextBinding ?? EVALUATION_CONTEXT_BINDING;
  const r = req as { action?: { name?: unknown }; context?: Record<string, unknown> } | undefined;
  const action = r?.action?.name;
  const phase = r?.context?.action_phase;
  if (typeof action !== "string") return undefined;
  const entry = declarations.operation(action, isActionPhase(phase) ? phase : undefined);
  if (!entry) return undefined;
  const digest = r?.context?.evaluation_context_digest;
  const binding = r?.context?.evaluation_context_binding;
  if (!isEvaluationContextDigest(digest) || !isEvaluationContextBindingRef(binding)) return "invalid";
  const contract = (r as { resource?: { properties?: { resource_contract?: unknown } } } | undefined)?.resource?.properties
    ?.resource_contract;
  if (contract === undefined) {
    if (!sameEvaluationContextBinding(binding, entry.descriptor)) return "invalid";
  } else {
    const named = (opts.resourceContracts ?? RESOURCE_CONTRACTS).versionOf(contract);
    // A version without its document (retired, its bytes dropped) is left
    // to the contract step, as an unknown one is.
    if (
      named !== undefined &&
      named.version.document !== undefined &&
      named.version.digest === (contract as { digest?: unknown }).digest
    ) {
      const expected = contractDescriptor(named.version, action, isActionPhase(phase) ? phase : undefined);
      if (!sameEvaluationContextBinding(binding, expected)) return "invalid";
    }
  }
  return { digest, binding: { id: binding.id, version: binding.version, digest: binding.digest } };
}

/**
 * @spec runtime#classification (#1735, #1994): every runtime action class
 * whose requirements apply to the request's action, the assigned class
 * first, resolved from this PDP's own operation declarations, never from a
 * request member. Empty when no class is assigned, which the PDP refuses
 * before evaluation.
 */
function actionClassesOf(
  req: { action: { name: string }; context: { action_class?: string; action_phase?: string } },
  opts: Pick<EvaluateOptions, "operationDeclarations">,
): readonly string[] {
  const phase = typeof req.context.action_phase === "string" ? req.context.action_phase : undefined;
  return declaredActionClasses(declarationsOf(opts), req.context.action_class, req.action.name, phase);
}

/** This PDP's operation declarations: its binding, else the deployment's statement. */
function declarationsOf(opts: Pick<EvaluateOptions, "operationDeclarations">): ReadonlyArray<ExecutionCapabilityDeclaration> {
  return opts.operationDeclarations ?? RUNTIME_POSTURE.extensions?.execution_capabilities ?? [];
}

/**
 * @spec authzen#pdp-consistency-checks, runtime-evidence#pre-decision-refusal:
 * the checks {@link evaluate} applies before evaluation, in order: the first
 * unusable input names the refusal, and otherwise the validated operation
 * target is returned for the entry match. Pure: the caller records the
 * refusal ({@link evaluate}) or reports it as an item error without a record
 * ({@link speculate}, @spec authzen#speculative-evaluations).
 */
function preEvaluation(
  req: EvaluationRequest,
  opts: EvaluateOptions,
): { refused: PdpRefusalReason } | { operationTarget: string } {
  // @spec authzen#pdp-request consistency check 11, authzen#context-operation-target,
  // resource-access#resource-matching (#1276, D457): every action this PDP
  // evaluates is evaluated against `mission_resource_access` authority, so the
  // PEP-established operation target is REQUIRED: one string holding one
  // absolute URI. Absent, malformed or ambiguous (an array of targets
  // included), the request is refused BEFORE evaluation and recorded as a
  // Refusal Record `operation_target_invalid`: no decision, no evaluation_id,
  // no Decision Evidence, and no fallback to `audience`, `type` or `id`. The
  // string is otherwise passed to the matcher unchanged.
  const operationTarget = (req as { resource?: { properties?: { operation_target?: unknown } } } | undefined)?.resource
    ?.properties?.operation_target;
  if (!isOperationTarget(operationTarget)) {
    return { refused: "operation_target_invalid" };
  }
  // @spec authzen#context-action-phase, authzen#failure-condition-coverage
  // (#1629, D744): "The PDP MUST refuse, before evaluation, a request whose
  // `action_phase` is outside this set, or is absent where its trusted
  // operation declaration requires a phase". Checked after the operation
  // target, so a request failing both is refused once, as
  // `operation_target_invalid`. A phase the PDP cannot use is an unusable
  // decision input, not an evaluated policy denial: it is recorded as a
  // Refusal Record `phase_invalid`, with no decision, no evaluation_id and no
  // Decision Evidence. The value is never coerced into the enum, and nothing
  // downstream reads it except through `isActionPhase`. The trusted
  // declaration is the PDP-side `phasedActions` binding, never a request
  // member.
  const actionPhase = (req as { context?: { action_phase?: unknown } } | undefined)?.context?.action_phase;
  const actionName = (req as { action?: { name?: unknown } } | undefined)?.action?.name;
  // @spec runtime#classification (#1994, cold read): so is a phase on an
  // operation this PDP's own declarations name only without one, whose class
  // set would otherwise match no declaration.
  // So is a phase, or its absence, that matches no declaration of an
  // operation whose declarations name further classes, and no phase for an
  // operation every declaration of which names one (#1994, owner review).
  const phaseUnusable =
    actionPhase !== undefined
      ? !isActionPhase(actionPhase) ||
        (typeof actionName === "string" &&
          (phaseOnPhaselessOperation(declarationsOf(opts), actionName, actionPhase) ||
            phaseUnmatchedWithFurtherClasses(declarationsOf(opts), actionName, actionPhase)))
      : typeof actionName === "string" &&
        (opts.phasedActions?.has(actionName) === true ||
          phaseAbsentOnPhasedOperation(declarationsOf(opts), actionName, undefined) ||
          phaseUnmatchedWithFurtherClasses(declarationsOf(opts), actionName, undefined));
  if (phaseUnusable) {
    return { refused: "phase_invalid" };
  }
  // @spec authzen#pdp-consistency-checks check 12, authzen#context-compensation-link,
  // authzen#failure-condition-coverage (#252): `compensates_evaluation_id`,
  // when present, is a well-formed evaluation identifier, and a request whose
  // validated phase is `compensate` carries one. Otherwise the request is
  // unusable, refused before evaluation as `compensation_link_invalid`: no
  // decision, no evaluation_id and no Decision Evidence, so no compensate
  // Decision is ever issued without its required link. Checked after the
  // phase, which it reads, so a request failing both is refused once, as
  // `phase_invalid`. Syntax only: the PEP established the link from its own
  // verified evidence, and the link confers no authority here.
  const compensationLink = (req as { context?: { compensates_evaluation_id?: unknown } } | undefined)?.context
    ?.compensates_evaluation_id;
  const linkUnusable =
    compensationLink !== undefined
      ? !isEvaluationIdentifier(compensationLink)
      : actionPhase === "compensate";
  if (linkUnusable) {
    return { refused: "compensation_link_invalid" };
  }
  // @spec authzen#context-evaluation-binding, authzen#failure-condition-coverage,
  // runtime-evidence#pre-decision-refusal (#773): "The PDP MUST validate their
  // shape and applicability against the declared operation binding, and MUST
  // NOT issue a covered permit when either is missing, malformed or
  // incompatible with that declaration; it refuses such a request before
  // evaluation". Checked after the phase, so a request failing both is
  // refused once, as `phase_invalid`. An unusable input, not a policy denial:
  // a Refusal Record `evaluation_context_invalid`, with no decision, no
  // evaluation_id and no Decision Evidence.
  if (evaluationContextOf(req, opts) === "invalid") {
    return { refused: "evaluation_context_invalid" };
  }
  // @spec authzen#context-work-item, authzen#failure-condition-coverage
  // (#815): "The PDP MUST refuse, before evaluation, a request whose
  // `context.work_item` is present but not of that shape". An unusable
  // decision input, not an evaluated policy denial: a Refusal Record
  // `work_item_invalid`, with no decision, no evaluation_id and no Decision
  // Evidence. Absence is not this refusal: where the class is claimed it is
  // the evaluated denial `work_item_context_missing` (step 1b).
  const presentedWorkItem = (req as { context?: { work_item?: unknown } } | undefined)?.context?.work_item;
  if (presentedWorkItem !== undefined && parseWorkItem(presentedWorkItem) === undefined) {
    return { refused: "work_item_invalid" };
  }
  // @spec runtime#classification, authzen#pdp-consistency-checks,
  // runtime-evidence#pre-decision-refusal (#956, D814): every Enforcement Scope
  // Statement declares action classes (the loader requires a non-empty
  // `mediated_scope.action_classes`), so a mediated request that reaches the
  // PDP with no action class established is a request fault, refused before
  // evaluation as a Refusal Record `action_class_missing`: no decision, no
  // evaluation_id and no Decision Evidence. It is never evaluated under a
  // default class such as `consequential_read`, and no class is recorded.
  // Checked after the evaluation context and the work item, so an earlier
  // fault keeps its code. Only a non-empty string establishes a class (#1994,
  // owner re-review): a JSON array or object that would stringify to a class
  // name is no class, refused the same way, so no later control reads a value
  // other than the one compared below.
  const carriedClass = (req as { context?: { action_class?: unknown } } | undefined)?.context?.action_class;
  if (typeof carriedClass !== "string" || carriedClass === "") {
    return { refused: "action_class_missing" };
  }
  // @spec runtime#classification, authzen#pdp-consistency-checks (#1994,
  // owner review): a class the PEP assigned that differs from the class this
  // PDP's own declaration assigns the same operation and phase establishes no
  // class either: deciding under the label would resolve the write-keyed
  // duties (the scheduling key, the single-use default) from a class the
  // declaration contradicts. The same Refusal Record, `action_class_missing`,
  // recorded with no class.
  if (
    typeof actionName === "string" &&
    assignedClassConflicts(
      declarationsOf(opts),
      carriedClass,
      actionName,
      isActionPhase(actionPhase) ? actionPhase : undefined,
    )
  ) {
    return { refused: "action_class_missing" };
  }
  return { operationTarget };
}

export async function evaluate(req: EvaluationRequest, opts: EvaluateOptions): Promise<Decision> {
  // @spec runtime#input-resource-policy (#828): a decision reached without
  // the Resource-policy bound would permit on the other bounds alone. Options
  // assembled outside the type system (a widened or cast object) are checked
  // here, before any evaluation work: no decision, never an implicit allow.
  if (!isResourcePolicy(opts.resourcePolicy)) {
    throw new ResourcePolicyConfigError("no Resource policy is bound to this decision");
  }
  // @spec authzen#context-history (#2017): a history binding assembled
  // outside a decision point is checked here, before any evaluation work.
  if (opts.history !== undefined) assertHistoryBinding(opts.history);
  // @spec authzen#speculative-evaluations (#2067, D1313): a request carrying
  // the speculative request's `items` member is a speculation sent to the
  // evaluation path. It is refused as a request error before any check, with
  // no Refusal Record and no decision, never evaluated as an attempt.
  if (carriesSpeculativeItems(req)) throw new SpeculativeRequestMisdirected();
  const pre = preEvaluation(req, opts);
  if ("refused" in pre) {
    await recordPdpRefusal(opts.refusals, pre.refused, req);
    throw new DecisionRequestRefused(pre.refused);
  }
  const { operationTarget } = pre;
  // @spec authzen#evaluation-request-digest-input: digest the request as
  // submitted, on receipt, before evaluation applies any default or enrichment.
  const requestDigest = evaluationRequestDigest(req);
  return getTracer("pdp").startActiveSpan("pdp.evaluate", async (span) => {
    try {
      // Private per-evaluation trace: never read a request-supplied list, and
      // never reconstruct outcomes by rewalking the authority set after a deny.
      const contributions = new Set<string>();
      const claim: ClaimContext = {};
      const join: JoinTrace = {};
      const bound: BoundTrace = {};
      const history: HistoryTrace = { selected: [], results: [] };
      const decision = await evaluateInner(req, opts, operationTarget, contributions, claim, join, bound, history, "execute");
      span.setAttribute("mission.action", req.action.name);
      span.setAttribute("mission.decision", decision.decision);
      if (decision.context.denial_reason) {
        span.setAttribute("mission.denial_reason", String(decision.context.denial_reason));
      }
      // @spec runtime#idempotency (#917): a retransmission is the stored
      // decision with its stored Decision Evidence; emitting again would sign
      // a second record for one `evaluation_id`.
      if (claim.retransmitted) return decision;
      try {
        if (opts.evidence) {
          decision.context.decision_evidence = await emitDecisionEvidence(
            req,
            opts,
            opts.evidence,
            decision,
            contributions,
            requestDigest,
            join,
            bound,
            history,
            claim.metering,
          );
        }
        // The single writer persists the whole decision before it returns,
        // so a crash after this point yields at most this same permit again.
        claim.ticket?.persist(decision, claim.settled);
      } finally {
        // Persisted or not, this evaluation no longer holds the claim. An
        // unpersisted row is adoptable: no permit left the PDP.
        claim.ticket?.release();
      }
      return decision;
    } finally {
      span.end();
    }
  });
}

/**
 * @spec authzen#speculative-evaluations (#2067, D1313): one item of a
 * speculative request: the `subject`, `resource` and `action` of an
 * evaluation and its own `context`, which the shared `context` completes.
 */
export interface SpeculativeEvaluationItem {
  id: string;
  subject: EvaluationRequest["subject"];
  resource: EvaluationRequest["resource"];
  action: EvaluationRequest["action"];
  context?: Record<string, unknown>;
}

/**
 * @spec authzen#speculative-evaluations: the speculative request. Its shared
 * `context` carries `context.mission`; it has no top-level `subject`,
 * `resource` or `action`, so an evaluation path that ignored `items` would
 * find no evaluation to run.
 */
export interface SpeculativeEvaluationRequest {
  context: Record<string, unknown>;
  items: SpeculativeEvaluationItem[];
}

/**
 * @spec authzen#speculative-evaluations: one item's preview. A permit preview
 * carries `prospective_conditions`, a deny its `reason`, an item error
 * AuthZEN's per-evaluation `error` object; none carries an `evaluation_id`,
 * `conditions`, obligations or Decision Evidence.
 */
export interface SpeculativeItemResult {
  id: string;
  decision: boolean;
  context: Record<string, unknown>;
}

export interface SpeculativeEvaluationResponse {
  items: SpeculativeItemResult[];
}

/**
 * @spec authzen#speculative-evaluations (#2067, D1313): an evaluation request
 * carrying the speculative request's `items` member. It is a request error,
 * never evaluated as an ordinary evaluation: the requester asked for a
 * preview, and an attempt would spend the Mission's counters on it.
 */
export class SpeculativeRequestMisdirected extends Error {
  constructor() {
    super("a speculative request is not an evaluation request");
    this.name = "SpeculativeRequestMisdirected";
  }
}

/**
 * @spec authzen#speculative-evaluations: a speculative request the PDP cannot
 * read as a whole (no shared `context.mission`, no items, or an item without
 * a unique `id`): a request error, with no item evaluated.
 */
export class SpeculativeRequestInvalid extends Error {
  constructor(readonly why: string) {
    super(`speculative request refused: ${why}`);
    this.name = "SpeculativeRequestInvalid";
  }
}

/**
 * @spec authzen#speculative-evaluations: why a speculative request cannot be
 * read as a whole, or `undefined`: its shared `context` must carry
 * `context.mission`, and `items` must be a non-empty array of objects, each
 * with an `id` unique within the request.
 */
export function speculativeRequestFault(request: unknown): string | undefined {
  const body = objectOrUndefined(request);
  const shared = objectOrUndefined(body?.context);
  if (shared === undefined || objectOrUndefined(shared.mission) === undefined) {
    return "the shared context carries no context.mission";
  }
  const items = body?.items;
  if (!Array.isArray(items) || items.length === 0) return "no items";
  const ids = items.map((item) => objectOrUndefined(item)?.id);
  if (ids.some((id) => typeof id !== "string" || id.length === 0) || new Set(ids).size !== ids.length) {
    return "every item needs a unique id";
  }
  return undefined;
}

/** Whether `req` carries the speculative request's own `items` member. */
export function carriesSpeculativeItems(req: unknown): boolean {
  return objectOrUndefined(req) !== undefined && Object.hasOwn(req as object, "items");
}

const objectOrUndefined = (v: unknown): Record<string, unknown> | undefined =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;

/** @spec authzen#speculative-evaluations: AuthZEN's per-evaluation error, for an item the PDP cannot evaluate. */
function itemError(id: string, status: number, message: string): SpeculativeItemResult {
  return { id, decision: false, context: { error: { status, message } } };
}

/**
 * @spec authzen#speculative-evaluations (#2067, D1313): the preview of one
 * decision, rebuilt rather than filtered, so nothing executable survives: a
 * permit's conditions become `prospective_conditions`; a deny keeps its
 * reason, and the transient or requestable members beside it. No
 * `evaluation_id`, `decision_id`, `conditions`, obligations, policy view or
 * Decision Evidence.
 */
function previewOf(id: string, decision: Decision): SpeculativeItemResult {
  const c = decision.context;
  if (decision.decision) {
    return { id, decision: true, context: { prospective_conditions: c.conditions } };
  }
  return {
    id,
    decision: false,
    context: {
      reason: c.reason,
      ...(c.next_action !== undefined ? { next_action: c.next_action } : {}),
      ...(c.retry_after !== undefined ? { retry_after: c.retry_after } : {}),
      ...(c.access_request !== undefined ? { access_request: c.access_request } : {}),
    },
  };
}

/**
 * @spec authzen#speculative-evaluations (#2067, D1313): evaluate each item of
 * a speculative request as a preview. Every item runs every check an
 * evaluation runs, the two authority bounds, Resource policy, the approval
 * and history checks and the claim domain's `declares()` among them, and
 * none of an evaluation's effects: no Decision Evidence and no `sequence`
 * position, no Refusal Record, no idempotency claim or budget reservation,
 * no lease opened or extended, and no unauthorized-execution flag raised
 * from the history read. A requestable deny may carry `access_request`,
 * whose PDP-signed binding marks itself speculative; submitting it is the
 * requester's own, separate step.
 *
 * Items are evaluated in request order. A member present in both an item's
 * `context` and the shared `context` is an item error, never an override;
 * so is an input the PDP would refuse before evaluation, and an item no
 * decision could be obtained for.
 */
export async function speculate(request: unknown, opts: EvaluateOptions): Promise<SpeculativeEvaluationResponse> {
  if (!isResourcePolicy(opts.resourcePolicy)) {
    throw new ResourcePolicyConfigError("no Resource policy is bound to this speculative evaluation");
  }
  if (opts.history !== undefined) assertHistoryBinding(opts.history);
  const fault = speculativeRequestFault(request);
  if (fault !== undefined) throw new SpeculativeRequestInvalid(fault);
  const { context: shared, items } = request as { context: Record<string, unknown>; items: unknown[] };
  // The speculative options: no emission path and no Refusal Record path,
  // whatever the caller bound, and a history read that flags nothing.
  const specOpts: EvaluateOptions = { ...opts };
  delete specOpts.evidence;
  delete specOpts.refusals;
  if (opts.history !== undefined) specOpts.history = { ...opts.history, onUnauthorizedExecution: () => {} };
  const results: SpeculativeItemResult[] = [];
  for (const raw of items as Record<string, unknown>[]) {
    const id = raw.id as string;
    const subject = objectOrUndefined(raw.subject);
    const resource = objectOrUndefined(raw.resource);
    const action = objectOrUndefined(raw.action);
    const own = raw.context === undefined ? {} : objectOrUndefined(raw.context);
    if (subject === undefined || resource === undefined || action === undefined || own === undefined) {
      results.push(itemError(id, 400, "malformed item"));
      continue;
    }
    const collisions = Object.keys(own).filter((k) => Object.hasOwn(shared, k));
    if (collisions.length > 0) {
      results.push(itemError(id, 400, `member present in both the item and the shared context: ${collisions.join(", ")}`));
      continue;
    }
    const req = { subject, resource, action, context: { ...shared, ...own } } as unknown as EvaluationRequest;
    const pre = preEvaluation(req, specOpts);
    if ("refused" in pre) {
      results.push(itemError(id, 400, pre.refused));
      continue;
    }
    try {
      const decision = await evaluateInner(
        req,
        specOpts,
        pre.operationTarget,
        new Set<string>(),
        {},
        {},
        {},
        { selected: [], results: [] },
        "speculate",
      );
      results.push(previewOf(id, decision));
    } catch {
      // No decision obtainable for this item (an unreachable Resource policy,
      // an unanswerable FGA check): it fails closed, never a permit preview.
      results.push(itemError(id, 503, "no decision obtainable"));
    }
  }
  return { items: results };
}

/**
 * @spec runtime-evidence#decision-evidence-object, #decision-evidence-integrity;
 * runtime#agent-isolated-evidence-emission (#741) — build and sign the
 * Decision Evidence for the decision just reached, and return the complete
 * signed object for carriage at `context.decision_evidence`.
 *
 * Every member comes from this evaluation's own state: the request envelope
 * the PDP validated, the Mission view it decided against, and the decision
 * context it just produced. Carriage does not change treatment: the record
 * is retrospective evidence of what the PDP decided, never authorization to
 * act (@spec authzen#permit-binding-split).
 */
async function emitDecisionEvidence(
  req: EvaluationRequest,
  opts: EvaluateOptions,
  emitter: DecisionEvidenceEmitter,
  decision: Decision,
  contributions: ReadonlySet<string>,
  requestDigest: string,
  join: Readonly<JoinTrace>,
  bound: Readonly<BoundTrace>,
  history: Readonly<HistoryTrace>,
  metering?: readonly DecisionMeteringEntry[],
): Promise<DecisionEvidenceObject> {
  const { view } = opts;
  // @spec cross-domain#origin-principal-mapping, runtime-evidence#principal_mapping,
  // runtime-evidence#evidence-pii — the decision context carries the RAW
  // origin/local {iss, sub} pairs (an ephemeral, in-process decision
  // contract); the SIGNED record must not. The PDP composed those pairs, so
  // the PDP is what anchors them (the family anchor idiom, typ
  // mission-origin-subject) before they are signed into a retained record.
  const raw = decision.context.principal_mapping as
    | {
        origin: OriginPrincipal;
        local: OriginPrincipal;
        policy: { id: string; version: string };
        observed_at: string;
        valid_until: string;
      }
    | undefined;
  const principal_mapping: RuntimePrincipalMapping | undefined = raw
    ? {
        origin: computeAnchor(MISSION_ORIGIN_SUBJECT_TYP, view.issuer, raw.origin as never),
        local: computeAnchor(MISSION_ORIGIN_SUBJECT_TYP, view.issuer, raw.local as never),
        policy: raw.policy,
        observed_at: raw.observed_at,
        valid_until: raw.valid_until,
      }
    : undefined;
  const capability_source = runtimeCapabilitySourceOf(req.context.capability_source);
  const contextInputs = evaluationContextOf(req, opts);
  const contextEvidence = contextInputs === "invalid" ? undefined : contextInputs;
  return emitter.emit({
    ...(capability_source ? { capability_source } : {}),
    mission: {
      id: req.context.mission.id,
      issuer: req.context.mission.issuer,
      policy_view_id: decision.context.policy_view_id as string,
      // A view-mismatch denial must not attach another Mission's anchor.
      ...(req.context.mission.id === view.id && req.context.mission.issuer === view.issuer
        ? { authority_hash: view.authority_hash } : {}),
      ...(typeof req.context.mission.policy_version === "string" ? { policy_version: req.context.mission.policy_version } : {}),
    },
    // @spec authority-server#join-rules rule 9 (#972 item 27a): the
    // joined-view commitment rides the signed record, top-level, whenever
    // this decision was reached over a successful join, a later policy
    // denial included. A failed join or a direct Mission-bound decision
    // never set it.
    ...(join.viewId !== undefined ? { join_view_id: join.viewId } : {}),
    // @spec runtime-evidence#evidence-extensions `work_item` (#815): REQUIRED
    // "when the decision request carried a well-formed work-item context,
    // recorded as presented", permit or denial; a malformed one is never
    // signed into the record.
    ...((w) => (w !== undefined ? { work_item: w } : {}))(parseWorkItem(req.context.work_item)),
    subject: {
      id: req.subject.id,
      ...(req.subject.properties?.iss !== undefined ? { properties: { iss: req.subject.properties.iss } } : {}),
    },
    resource: { type: req.resource.type, id: req.resource.id },
    action: { name: req.action.name },
    audience: req.resource.properties?.audience,
    evaluation_id: decision.context.evaluation_id as string,
    evaluation_request_digest: requestDigest,
    decision: decision.decision ? "permit" : "deny",
    ...(!decision.decision && bound.authority_bound !== undefined ? { authority_bound: bound.authority_bound } : {}),
    contributing_constraints: [...contributions],
    evaluated_at: opts.now().toISOString(),
    ...(req.context.action_class !== undefined
      ? { action_class: req.context.action_class as RuntimeActionClass }
      : {}),
    // @spec runtime-evidence#decision-evidence-object `action_classes`
    // (#1994): every class whose requirements this decision applied, when
    // more than one applies; `action_class` stays the assigned class.
    ...((classes) => (classes.length > 1 ? { action_classes: classes as RuntimeActionClass[] } : {}))(
      actionClassesOf(req, opts),
    ),
    // @spec runtime-evidence#decision-evidence-object `action_phase` — the
    // VALIDATED phase from the evaluation context, recorded on a permit and
    // on a denial alike. A denial has no permit condition to mirror, so the
    // validated request phase stands on its own; a malformed value never
    // reaches this point (evaluate refuses it before evaluation), and the
    // guard here keeps an unvalidated string out of a signed record either way.
    ...(isActionPhase(req.context.action_phase) ? { action_phase: req.context.action_phase } : {}),
    // @spec runtime-evidence#decision-evidence-object `compensates_evaluation_id`,
    // authzen#context-compensation-link (#252): the VALIDATED link, on a
    // permit and on a denial alike. A malformed value never reaches this point
    // (evaluate refuses it before evaluation), and the guard keeps one out of a
    // signed record either way.
    ...(isEvaluationIdentifier(req.context.compensates_evaluation_id)
      ? { compensates_evaluation_id: req.context.compensates_evaluation_id }
      : {}),
    ...(req.context.actor !== undefined ? { actor: req.context.actor } : {}),
    ...(req.context.credential !== undefined ? { credential: req.context.credential } : {}),
    ...(principal_mapping !== undefined ? { principal_mapping } : {}),
    ...(req.context.parameter_digest !== undefined ? { parameter_digest: req.context.parameter_digest } : {}),
    // @spec runtime-evidence#decision-evidence-object `evaluation_context_digest`,
    // `evaluation_context_binding` (#773): REQUIRED for a decision on a covered
    // operation, permit or denial, "when the corresponding validated input
    // was established"; a value this PDP did not establish is never signed.
    ...(contextEvidence !== undefined
      ? { evaluation_context_digest: contextEvidence.digest, evaluation_context_binding: contextEvidence.binding }
      : {}),
    ...(decision.context.conditions !== undefined
      ? { conditions: decision.context.conditions as RuntimeConditions }
      : {}),
    ...(decision.context.denial_reason !== undefined
      ? { denial_reason: decision.context.denial_reason as string }
      : {}),
    // @spec metering#metering-evidence (#816): "a Decision Evidence record
    // emitted for a metered evaluation, permit or refusal, MUST carry it".
    ...(metering !== undefined ? { metering } : {}),
    // @spec runtime-evidence#evidence-extensions `mission_history` (#2015):
    // REQUIRED "when policy selected any history predicate for the decision",
    // permit or denial; computed here, never copied from the request.
    ...(history.results.length > 0 ? { mission_history: history.results } : {}),
    ...(decision.context.entry_digest !== undefined
      ? { entry_digest: decision.context.entry_digest as string }
      : {}),
  });
}

/**
 * @spec runtime#input-resource-policy, runtime#read-binding (#828): every
 * object the action touches, as the trusted PEP named it: the request's
 * target object, then each member of a bound collection
 * (`resource.properties.vendor_ids`) not already named. Resource policy
 * decides on all of them; a representative member never stands for the rest.
 */
function resourcePolicyTargets(req: EvaluationRequest): ResourcePolicyTarget[] {
  const targets: ResourcePolicyTarget[] = [{ type: req.resource.type, id: req.resource.id }];
  for (const vendorId of req.resource.properties?.vendor_ids ?? []) {
    if (!targets.some((t) => t.type === "vendor" && t.id === vendorId)) targets.push({ type: "vendor", id: vendorId });
  }
  return targets;
}

async function evaluateInner(
  req: EvaluationRequest,
  opts: EvaluateOptions,
  /**
   * @spec resource-access#resource-matching (#1276, D457): the operation
   * target {@link evaluate} validated, exactly as the request carried it; the
   * one operand of every Mission Resource Access entry match below.
   */
  operationTarget: string,
  contributions: Set<string>,
  claim: ClaimContext,
  join: JoinTrace,
  bound: BoundTrace,
  history: HistoryTrace,
  /**
   * @spec authzen#speculative-evaluations (#2067, D1313): `speculate` runs
   * every check and none of the state-changing steps (the idempotency claim
   * and its budget reservation, a retransmission, a lease commit). Never an
   * option: a caller that could set it on an evaluation would obtain a
   * permit with no claim behind it. Only {@link evaluate} and
   * {@link speculate} pass it.
   */
  mode: "execute" | "speculate",
): Promise<Decision> {
  const { view, fga, modelId, now } = opts;
  const pvid = policyViewId(view, modelId);
  const actionClass = req.context.action_class;
  // @spec runtime#classification (#1735, #1994): every class whose
  // requirements apply. Comparable bounds resolve to the tightest across
  // it; a duty any class in it carries applies; an exemption applies only
  // where every class in it is exempt.
  const actionClasses = actionClassesOf(req, opts);
  const anyClass = (pred: (c: string) => boolean): boolean => actionClasses.some(pred);
  // @spec authzen#context-work-item (#815): the request's work item as this
  // PDP reads it; only this value reaches the permit condition.
  const workItem = parseWorkItem(req.context.work_item);
  // @spec authzen#context-audience-freshness: the PEP's audience, the
  // token-validation and permit-boundary input. Read once and validated
  // below; never the entry-match operand (#1276, D457).
  const audience = req.resource.properties?.audience;
  // @spec authzen#speculative-evaluations: a speculative item's internal
  // identifier is never an evaluation identifier: it names only the denial
  // binding of a requestable preview, and its prefix tells it apart.
  const decisionId = mode === "speculate" ? `spc_${randomUUID()}` : newDecisionId();
  // @spec cross-domain#origin-principal-mapping, runtime-evidence#principal_mapping
  // — set once step 4a below validates the mapping (before entitlement lookup,
  // so it is present on an entitlement-caused principal_mapping_failed denial
  // too, per "recorded on Decision Evidence and Refusal Records"). Declared
  // here, ahead of `base`, so every earlier `deny()` (steps 1-3) closes over
  // the same binding without a temporal-dead-zone reference.
  let principalMapping: PrincipalMappingObservation | undefined;
  // @spec runtime#state-freshness — the accepted Mission-state observation
  // (epoch ms) the permit cap is computed from, and the expiry or lease end
  // its source reported, if any; set only by the freshness gate in step 3,
  // and left `undefined` when the class's declared posture needed no
  // observation and none was presented.
  let acceptedObservationMs: number | undefined;
  let acceptedValidThroughMs: number | undefined;
  // @spec authzen#context-audience-freshness `assertion` (#1049 review P2-a):
  // the signed reliance bound of a verified Mission Status Response (its
  // `mission.fresh_until`, `exp` and, for `active`, the Mission's
  // `expires_at`), set at step 2a, and one more ceiling on the permit regardless of the
  // class's posture or of what the observation repeats.
  let signedFreshUntilMs: number | undefined;
  // @spec authority-server#mission-join (#557 review point 1) — set once
  // step 4b below resolves the baseline Join; step 5 matches against its
  // narrowed set. Step 4b also records the joined-view commitment in
  // `join` (rule 9, #972 item 27a), so the decision's signed Decision
  // Evidence carries `join_view_id` whichever later step denies.
  let joinedAuthority: { disposition: "direct" | "delegate"; clientId: string; authoritySet: AuthorityEntry[] } | undefined;
  // @spec authzen#response-context: `evaluation_id` is the profile's own
  // REQUIRED correlation identifier (ARAP's `evaluation_id`), additive
  // alongside the pre-existing `decision_id` deployment metadata (still load-
  // bearing as the permit id downstream: server.ts's redeemPermit/
  // operationKey). Both carry the SAME value; this is a carriage addition,
  // never a rename.
  const base = (extra: Record<string, unknown>) => ({
    decision_id: decisionId,
    evaluation_id: decisionId,
    policy_view_id: pvid,
    ...(actionClass ? { action_class: actionClass, class_source: "deployment" } : {}),
    ...(principalMapping
      ? {
          principal_mapping: {
            origin: req.context.mission.subject,
            local: principalMapping.local,
            policy: principalMapping.policy,
            observed_at: principalMapping.observed_at,
            valid_until: principalMapping.valid_until,
          },
        }
      : {}),
    ...extra,
  });
  // @spec authzen#response-context: `reason` is the profile's own response
  // member for the denial classification; `denial_reason` (the pre-existing
  // deployment field, also the Decision Evidence member name per
  // authzen#failure-condition-coverage) is kept alongside it, additive.
  // @spec authzen#evidence `authority_bound`: a deny one of the two authority
  // bounds decided names it here, at its own site; every other deny, including
  // Resource policy's and a deployment declaration's, names none.
  const deny = (denial_reason: DenialReason, authorityBound?: AuthorityBound): Decision => {
    if (authorityBound !== undefined) bound.authority_bound = authorityBound;
    return { decision: false, context: base({ denial_reason, reason: denial_reason }) };
  };
  // @spec authzen#runtime-denial-classification `stale_state` (#1629, D744):
  // "Where a fresh read or reconciliation is expected to resolve the
  // condition, the PDP SHOULD mark the denial transient with `next_action:
  // retry`; otherwise it does not recommend a retry." This PDP marks it
  // transient for a freshness-bound violation (an observation, own read or
  // signed status response that has aged past its bound), for state it is
  // required to establish under `pdp` placement and cannot (no usable own
  // read: its source may answer on the next read), and for a state-version
  // mismatch where the request's version is behind the PDP's tracked version
  // (the PEP missed a committed change a fresh read returns). It recommends no
  // retry where re-sending cannot help: a malformed or self-inconsistent
  // observation, a future-dated one, an assertion that does not verify, a
  // version ahead of the PDP's, a missing observation the declared `pep`
  // placement requires, or no declared placement at all. A Mission the PDP
  // knows is not active is `mission_inactive`, never a transient stale_state.
  const staleState = (resolvesOnFreshRead: boolean): Decision =>
    resolvesOnFreshRead
      ? { decision: false, context: base({ denial_reason: "stale_state", reason: "stale_state", next_action: "retry" }) }
      : deny("stale_state");

  // @spec authzen#context-action-phase (#1629): an out-of-set or missing
  // required phase never reaches this point; `evaluate` refused it before
  // evaluation as `phase_invalid`.

  // @spec authzen#context-audience-freshness (#1276, D457): `audience` is
  // REQUIRED and stays its own check. The operation target was validated
  // before evaluation (consistency check 11, in `evaluate`); a missing or
  // malformed audience is a request fault the PDP cannot place under the
  // PEP's declared scope, and the target never stands in for it, nor it for
  // the target. It takes the request-fault classification an undeclared
  // class takes ("or the request would broaden it",
  // @spec authzen#failure-condition-coverage); check 11 does not cover it.
  if (typeof audience !== "string" || audience.length === 0) return deny("out_of_authority");

  // @spec authzen#context-history (#2015): the predicates this PDP's own
  // policy selects for the operation, from the validated operation target
  // and audience; the request selects none. Each is recorded `unavailable`
  // until the Mission is established below.
  if (opts.history) {
    history.selected = [
      ...opts.history.policy({
        action: req.action.name,
        ...(isActionPhase(req.context.action_phase) ? { actionPhase: req.context.action_phase } : {}),
        operationTarget,
        audience,
        mission: { id: req.context.mission.id, issuer: req.context.mission.issuer },
      }),
    ];
    history.results = unavailableHistory(history.selected);
  }

  // 1. View consistency (@spec: view_inconsistent). `id`/`issuer` are the
  // mandatory identity check; `authority_hash` and `policy_view_id` (#702:
  // authority_hash is no longer on the baseline claim) are present-then-check
  // — a caller that supplies either MUST match, but neither's absence is
  // itself a denial (@spec authzen#pdp-request rule 5).
  if (
    req.context.mission.id !== view.id ||
    req.context.mission.issuer !== view.issuer ||
    (req.context.mission.authority_hash !== undefined &&
      req.context.mission.authority_hash !== view.authority_hash) ||
    (req.context.mission.policy_view_id !== undefined && req.context.mission.policy_view_id !== pvid)
  ) {
    return deny("view_inconsistent");
  }

  // 1-hist. History (@spec authzen#context-history, #2015): with the Mission
  // established, each selected predicate is evaluated against the retained
  // evidence, verified and linked, for this Mission. Recorded on every
  // decision from here; the deny is taken after Resource policy (step 6c).
  // @spec harness#work-item-prerequisite (#815): the request's own join
  // keys, as validated here: the operation target, the well-formed work item,
  // and the revision the PEP captured for the target, carried as the
  // deployment-defined `resource.properties.revision`. They select which
  // retained records can satisfy a predicate; none asserts an outcome.
  if (opts.history && history.selected.length > 0) {
    const revision = req.resource.properties?.revision;
    history.results = await evaluateHistory(opts.history, history.selected, { id: view.id, issuer: view.issuer }, {
      operationTarget,
      ...(workItem !== undefined ? { workItem } : {}),
      ...(typeof revision === "string" && revision.length > 0 ? { revision } : {}),
    });
  }

  // 1a. Credential facts (@spec authzen#pdp-request rule 6, authzen#context-
  // credential; #825, D312). An expiry that has passed or cannot be read, and
  // a credential authority that is missing or cannot be read in full, leave
  // the PEP-supplied credential facts unusable for a runtime decision:
  // `credential_invalid`, never a fall back to the Mission's authority.
  const credentialExpiresAt = req.context.credential?.expires_at;
  if (credentialExpiresAt !== undefined) {
    const expiresMs = Date.parse(credentialExpiresAt);
    if (!Number.isFinite(expiresMs) || expiresMs <= now().getTime()) return deny("credential_invalid");
  }
  let credentialAuthority: readonly CredentialAuthorityEntry[];
  try {
    credentialAuthority = parseCredentialAuthority(req.context.credential?.authority);
  } catch {
    return deny("credential_invalid");
  }

  // 1b. Work-item context (@spec authzen#context-work-item, #815): "Where the
  // deployment's Enforcement Scope Statement claims work-item attribution for
  // the action's class, the PDP MUST deny with `work_item_context_missing` a
  // decision from which `context.work_item` is absent." A malformed member
  // never reaches this point: `evaluate` refused it before evaluation as
  // `work_item_invalid`. The class is the deployment class the trusted PEP
  // supplied; the claim is this PDP's own binding, never a request member.
  // Elsewhere an absent member relaxes nothing: Mission-level attribution only.
  if (workItem === undefined && anyClass((c) => opts.workItemAttributedClasses?.has(c) === true)) {
    return deny("work_item_context_missing");
  }

  // 2. Mission state (@spec: mission_inactive).
  if (view.state !== "active") return deny("mission_inactive");

  // 2a. The PEP-supplied Mission state observation, wherever it is present
  // (@spec authzen#context-audience-freshness). A member its `mode` REQUIRES
  // is missing, or one it carries is malformed: the PDP cannot establish
  // Mission state from it, so it denies the way a stale observation does,
  // before any rule reads the observation's state.
  const skewToleranceMs = (opts.freshnessSkewToleranceSeconds ?? DEFAULT_FRESHNESS_SKEW_TOLERANCE_SECONDS) * 1000;
  const presented = req.context.mission_state_observation;
  const observation = presented === undefined ? undefined : parseStateObservation(presented);
  if (presented !== undefined) {
    if (observation === undefined) return staleState(false);
    // @spec authzen#context-audience-freshness, authzen#clock-skew:
    // `freshness_at` "can precede this value by no more than the published
    // maximum clock skew", and an issuance dated past the skew in the future
    // is not one the source has made yet.
    if (
      observation.issuedAtMs !== undefined &&
      (observation.freshnessAtMs < observation.issuedAtMs - skewToleranceMs ||
        observation.issuedAtMs - now().getTime() > skewToleranceMs)
    ) {
      return staleState(false);
    }
    // @spec authzen#pdp-request rule 1: the PEP-supplied state is "exactly
    // `active`; every other value, recognized or not, is non-active". Step 2
    // already held the PDP's own view active, so any other value here is also
    // a disagreement with it, and the PDP's view is the floor either way:
    // `mission_inactive`. PEP-supplied state can only narrow, never substitute.
    if (observation.state !== "active") return deny("mission_inactive");
    // @spec authzen#pdp-request rule 4: a presented `version` is compared
    // against the PDP's own tracked Mission state version (the loaded view's
    // `version`), never against `policy_view_id`, and a mismatch is
    // staleness: one side has missed a committed change.
    if (observation.version !== undefined && observation.version !== view.version) {
      return staleState(observation.version < view.version);
    }
    // @spec authzen#context-audience-freshness `assertion`: where the PEP
    // carries the signed Mission Status Response, the PDP verifies it against
    // the declared source's keys rather than trusting the unsigned snapshot.
    // One it cannot verify, or one that disagrees with the observation,
    // establishes nothing.
    if (observation.assertion !== undefined) {
      const relianceBoundMs = await verifyStateAssertion(
        { ...observation, assertion: observation.assertion },
        { missionId: req.context.mission.id, issuer: req.context.mission.issuer, audience },
        opts.stateAssertionKeys,
        now(),
        skewToleranceMs / 1000,
      );
      if (relianceBoundMs === undefined) return staleState(false);
      // #1049 review P2-a: the signed reliance bound binds whether or not the
      // observation repeats `mission.fresh_until` as `mission_status_expires_at`
      // (OPTIONAL in `fresh` mode). @spec status#mission-status-caching: it
      // ends at the earliest of `fresh_until`, `exp` and, for `active`, the
      // Mission's `expires_at`, with no skew allowance. Already passed, the
      // signed state is no longer relied on; otherwise it caps the permit below.
      if (relianceBoundMs <= now().getTime()) return staleState(true);
      signedFreshUntilMs = relianceBoundMs;
    }
  }

  // 3. Freshness against the staleness bound (@spec: stale_state).
  // @spec runtime#state-freshness: "The PDP MUST refuse a consequential
  // action when it cannot establish, within the deployment's published
  // staleness bound, that the Mission is `active`." An absent observation
  // on a high-consequence action class means Mission
  // state cannot be established at all, which is not weaker than state
  // established-but-stale: it MUST fail closed the same way, never pass
  // through as if no staleness bound applied. Under either declared
  // placement the state input is required at every class (below); with no
  // declared placement, the high-consequence floor still refuses an absent
  // observation, and token-lifetime expiry is a conforming state source
  // beneath it.
  //
  // The posture is a declaration, not a number. A class the deployment
  // declares with no active freshness requirement (the draft's Audit-only
  // row) runs the remaining gates with no observation window, and an action
  // class the policy does not declare at all is a request fault refused
  // below. Neither is `stale_state`, which asserts a freshness fact.
  const declaredStaleness =
    actionClasses.length === 0
      ? opts.stalenessBound(actionClass)
      : stalenessBoundOver(actionClasses.map((c) => opts.stalenessBound(c)));
  // A custom/injected policy cannot opt a consequential class out of the
  // freshness floor even if it bypasses the deployment config loader.
  if (declaredStaleness.kind === "none" && (actionClasses.length === 0 || anyClass((c) => !allowsNoActiveFreshness(c)))) {
    return deny("out_of_authority");
  }
  // @spec authzen#runtime-denial-classification, authzen#failure-condition-coverage
  // ("Action outside the Authority Set ..., or the request would broaden it"):
  // the PDP cannot place an undeclared class under any gate the deployment
  // published, and evaluating it as if a class applied would broaden the
  // declared scope. A `bounded` posture the PDP cannot enforce (a non-finite
  // or non-positive window from an injected policy) is not a bound either,
  // and refuses the same way.
  const enforceableWindowMs =
    declaredStaleness.kind === "bounded" && Number.isFinite(declaredStaleness.seconds) && declaredStaleness.seconds > 0
      ? declaredStaleness.seconds * 1000
      : undefined;
  if (declaredStaleness.kind !== "none" && enforceableWindowMs === undefined) return deny("out_of_authority");
  // @spec authzen#context-audience-freshness, authzen#pdp-request rule 1
  // (#1049 owner rulings): the state input the declared placement names is
  // present at every class that reaches a permit, whatever its freshness
  // posture. Under `pep` placement the observation is REQUIRED; a lower
  // class may rely on token-lifetime freshness as its state source, but
  // that never excuses omitting the input. Under `pdp` placement the PDP
  // "MUST establish state from its own source or deny with `stale_state`",
  // with no class exception, `audit_only` included: no freshness window is
  // not the same as no state.
  const pdpPlaced = opts.stateSourcePlacement === "pdp";
  if (opts.stateSourcePlacement === "pep" && observation === undefined) return staleState(false);
  if (pdpPlaced && rfc3339Ms(opts.stateObservedAt) === undefined) return staleState(true);
  // #818: the own read's signed valid-through caps the permit like a
  // verified assertion's (own-read-ceiling.ts).
  const ownCeiling = pdpPlaced ? ownReadCeiling(opts.stateFreshUntil, now().getTime()) : undefined;
  if (ownCeiling === "passed") return staleState(true);
  if (ownCeiling !== undefined) signedFreshUntilMs = Math.min(signedFreshUntilMs ?? ownCeiling, ownCeiling);
  if (enforceableWindowMs !== undefined) {
    // @spec authzen#context-audience-freshness, runtime#state-freshness: the
    // trusted source is the enforcement scope's declared one. Under `pep`
    // placement the authenticated PEP supplies its read of that source; under
    // `pdp` placement the PDP's own read is the only one relied on, and a
    // PEP-supplied observation's telemetry never counts; with no declared
    // placement, no observation establishes state.
    const relied = pdpPlaced
      ? opts.stateObservedAt === undefined
        ? undefined
        : { observedAtMs: rfc3339Ms(opts.stateObservedAt) ?? Number.NaN }
      : observation === undefined
        ? undefined
        : { observedAtMs: observation.freshnessAtMs, validThroughMs: observation.expiresAtMs };
    if (relied !== undefined) {
      const observedAtMs = relied.observedAtMs;
      const ageMs = now().getTime() - observedAtMs;
      // A malformed read time, an observation the declared placement does not
      // rely on, or one dated far enough in the future to be fabricated rather
      // than ordinary clock drift: none lets the PDP establish Mission state,
      // so each denies the same way as present-but-stale (@spec
      // runtime#state-freshness, "cannot establish ... within the staleness
      // bound"), never permits on an unverifiable input. A malformed
      // PEP-supplied observation was refused at step 2a.
      if (!Number.isFinite(observedAtMs) || (!pdpPlaced && opts.stateSourcePlacement !== "pep") || ageMs < -skewToleranceMs) {
        return staleState(false);
      }
      // The freshness-bound violation itself: a fresh read is expected to clear it.
      if (ageMs > enforceableWindowMs) return staleState(true);
      // @spec runtime#state-freshness — the observation this Decision is
      // ACTUALLY taken against, recorded only now that it passed every gate
      // above (parseable, inside the class window, from the declared source).
      // The permit cap below reads this and nothing else: request freshness
      // metadata the PDP rejected, or would have rejected, must never be able
      // to buy a longer permit. Under `pep` placement the source's reported
      // expiry (`mission_status_expires_at`) is that observation's
      // valid-through; under `pdp` placement the PDP's own read reports none.
      acceptedObservationMs = observedAtMs;
      acceptedValidThroughMs = "validThroughMs" in relied ? relied.validThroughMs : undefined;
    } else if (anyClass((c) => HIGH_CONSEQUENCE_ACTION_CLASSES.has(c))) {
      // Reached only with no declared placement: both declared placements
      // refused a missing state input above.
      return staleState(false);
    }
  }

  // 4. Actor chain shape/consistency (@spec: actor_invalid).
  if (req.context.actor) {
    try {
      validateContextActor(req.context.actor, { subject: req.subject.id });
    } catch {
      return deny("actor_invalid");
    }
  }

  // 4a. Cross-domain Origin Principal dual-axis mapping and entitlement
  // (@spec cross-domain#dual-axis, authzen#pdp-request rule 10). Applies
  // only to a request claiming the profile (`context.mission.subject`
  // present); a deployment not claiming it is completely unaffected, this
  // block never partially runs. Runs before the authority-entry match: WHO
  // the mapped local principal is gates WHAT they can do, not the reverse.
  if (req.context.mission.subject) {
    const origin: OriginPrincipal = req.context.mission.subject;
    const localIss = req.subject.properties?.iss;

    // @spec cross-domain#origin-principal-mapping — "The PDP is
    // authoritative for the mapping in the default placement." A missing
    // resolver, a missing/ambiguous/disabled mapping (`resolve` returns
    // undefined), a mapping stale beyond its OWN `valid_until`, or a mapped
    // local principal that does not equal the authenticated request subject
    // (rule 10's `require mapped_subject == (subject.properties.iss,
    // subject.id)`) are all "a failed ... result" at this step: one
    // classification, no bypass on any sub-cause. A network/store failure
    // inside the resolver is the SAME kind of failed result, not a distinct
    // authorization outcome or an unclassified transport exception (#686
    // review): caught here and normalized to the identical denial, so it
    // takes the ordinary evidence path rather than escaping evaluate().
    let mappingResult: PrincipalMappingObservation | undefined;
    try {
      mappingResult = await opts.principalMapping?.resolve({ origin, audience });
    } catch {
      mappingResult = undefined;
    }
    // The explicit undefined check (rather than folding it into
    // `mappingEstablished` below) is also what lets TypeScript narrow
    // `mappingResult` for every use after this point.
    if (mappingResult === undefined) return deny("principal_mapping_failed");
    const validUntilMs = Date.parse(mappingResult.valid_until);
    const mappingEstablished =
      Number.isFinite(validUntilMs) &&
      now().getTime() <= validUntilMs &&
      localIss !== undefined &&
      mappingResult.local.iss === localIss &&
      mappingResult.local.sub === req.subject.id;
    if (!mappingEstablished) return deny("principal_mapping_failed");
    // Bound to `base()` from here on: a subsequent denial at any later step
    // (including the entitlement check just below) still carries the
    // principal_mapping evidence object, since the mapping itself is fully
    // established at this point.
    principalMapping = mappingResult;

    // @spec cross-domain#dual-axis — "Mission-state freshness and
    // entitlement freshness are separate declarations and MUST NOT be
    // collapsed into one timestamp": entitlement is resolved and
    // freshness-checked against its OWN declared bound, never
    // `stalenessBound`. A missing resolver, a missing entitlement
    // result, `entitled !== true`, or entitlement staler than the bound each
    // deny the same way ("entitlement staleness beyond the declared bound
    // denies likewise"). The same skew floor step 3 applies to
    // `context.mission_state_observation` applies here too (@spec runtime#state-freshness,
    // GAP 3, #612): a bare `age <= bound` check alone lets a future-dated
    // `observed_at` produce a negative age that trivially satisfies any
    // bound, so a future timestamp must be rejected on its own, not merely
    // relied on to eventually exceed the bound.
    // A throwing entitlement resolver is likewise a failed result, not a
    // transport exception (#686 review): caught and normalized the same way
    // as a throwing mapping resolver, above.
    const entitlementBoundS = opts.entitlementStalenessBoundSeconds;
    let entitlement: EntitlementObservation | undefined;
    if (entitlementBoundS !== undefined) {
      try {
        entitlement = await opts.entitlement?.resolve({ local: mappingResult.local, audience });
      } catch {
        entitlement = undefined;
      }
    }
    const observedAtMs = entitlement ? Date.parse(entitlement.observed_at) : NaN;
    const entitlementAgeMs = now().getTime() - observedAtMs;
    // @spec cross-domain#dual-axis (#744) -- the OPTIONAL action- and
    // resource-scoped grain of the same observation. Absent `authority`
    // keeps the audience-scoped grain exactly as before. Present, it is
    // intersected with this request's own (resource, action) pair, so an
    // entitlement gap on one action denies that action alone and leaves the
    // rest of the delegated set evaluable. The resource matched here is
    // `resource.properties.audience`, the audience the entitlement is
    // observed at; the AuthZEN `resource.id` names the object instance, a
    // different namespace the delegated set is not keyed by. Entitlement
    // rows are not `mission_resource_access` entries, so this grain stays on
    // the audience, while step 5 matches the Authority Set entries, and step
    // 5c the credential's, against the operation target (#1276, D457).
    const entitlementCurrent =
      entitlementBoundS !== undefined &&
      entitlement !== undefined &&
      entitlement.entitled === true &&
      Number.isFinite(observedAtMs) &&
      entitlementAgeMs >= -skewToleranceMs &&
      entitlementAgeMs <= entitlementBoundS * 1000 &&
      (entitlement.authority === undefined ||
        entitlementPermits(entitlement.authority, audience, req.action.name));
    if (!entitlementCurrent) return deny("principal_mapping_failed");
  }

  // 4b. Baseline MAS Join (@spec authority-server#mission-join rules 3-6,
  // #557 review point 1): resolved HERE, in the PDP -- the party that can
  // verify the credential inputs (the ALREADY-AUTHENTICATED subject and
  // context.actor.client_id this envelope already carries) and can tell
  // whether the join actually ran, unlike a PEP-side helper the PDP never
  // observes. Present exactly on the baseline-Join path (an ordinary
  // credential carrying no `mission` claim, `context.mission_join` set); a
  // Mission-bound request never carries it, so this block is a complete
  // no-op for the existing path -- byte-for-byte unchanged.
  if (req.context.mission_join) {
    // @spec authority-server#high-consequence-binding (#818): a class this
    // scope reserves for Mission-bound credentials denies a joined request
    // before the join runs, rather than falling back to the mapping join.
    if (anyClass((c) => opts.missionBoundOnlyClasses?.has(c) === true)) {
      return deny("mission_binding_failed");
    }
    const clientId = req.context.actor?.client_id;
    if (typeof clientId !== "string" || !clientId) return deny("mission_binding_failed");
    // @spec authority-server#join-assertion-pdp (#1454): where this PDP
    // consumes Join Assertions, a carried assertion is the join, in place of
    // the mapping checks of rules 3 and 4. Every check it fails, and a
    // reported `delegate_depth` that differs from its `join.depth`, denies
    // `mission_binding_failed` with no fallback to the mapping join; so does
    // a missing assertion where the deployment declares one required. The
    // joining client and disposition the commitment below changes with are
    // the assertion's.
    const assertionPolicy = opts.joinAssertion;
    const carried = req.context.mission_join.assertion;
    if (assertionPolicy !== undefined && carried !== undefined) {
      const asserted = await verifyJoinAssertion(
        carried,
        req.context.mission_join,
        { id: view.id, issuer: view.issuer, authorityHash: view.authority_hash },
        assertionPolicy,
        now(),
      );
      if (!asserted) return deny("mission_binding_failed");
      // The owner's ruling (#1454 review): a client join counts as
      // `delegate_depth` 0, the depth a PEP's actor records give the
      // Mission's own client. A reported 0 agrees with a client join, and
      // any other reported value denies.
      const reportedDepth = req.context.mission_join.delegate_depth;
      if (reportedDepth !== undefined && reportedDepth !== (asserted.disposition === "delegate" ? asserted.depth : 0)) {
        return deny("mission_binding_failed");
      }
      const joined = resolveAssertedJoin({ view, join: asserted, onEntryEvaluated: entry => { contributions.add(entry.type); } });
      if (!joined.ok) return deny("mission_binding_failed");
      joinedAuthority = { disposition: joined.disposition, clientId: asserted.clientId, authoritySet: joined.authoritySet };
    } else if (
      assertionPolicy !== undefined &&
      (actionClasses.length === 0
        ? joinAssertionRequired(assertionPolicy, actionClass)
        : anyClass((c) => joinAssertionRequired(assertionPolicy, c)))
    ) {
      return deny("mission_binding_failed");
    } else {
      let joinSubject = { iss: req.subject.properties?.iss ?? "", sub: req.subject.id };
      let joinClientId = clientId;
      // @spec authority-server#mission-join rules 3 and 4, #mapping-contract
      // (#818): under a mapping contract the credential's own issuer qualifies
      // both identities, and only the contract's resolution reaches the
      // comparison below. An unresolved mapping, or a request naming no
      // credential issuer to qualify them, fails the join.
      if (opts.joinMapping) {
        const credentialIssuer = req.context.credential?.issuer;
        if (typeof credentialIssuer !== "string" || !credentialIssuer) return deny("mission_binding_failed");
        const mapped = opts.joinMapping.resolveIdentity({
          subject: joinSubject,
          client: { iss: credentialIssuer, clientId },
          missionIssuer: view.issuer,
          now: now(),
        });
        if (!mapped) return deny("mission_binding_failed");
        joinSubject = mapped.subject;
        joinClientId = mapped.clientId;
      }
      const joined = resolveBaselineJoin({
        view,
        onEntryEvaluated: entry => { contributions.add(entry.type); },
        subject: joinSubject,
        clientId: joinClientId,
        ...(req.context.mission_join.delegate_depth !== undefined
          ? { delegateDepth: req.context.mission_join.delegate_depth }
          : {}),
        ...(opts.delegatePolicy !== undefined ? { delegatePolicy: opts.delegatePolicy } : {}),
      });
      // Rule 6: uniform mission_binding_failed, no fallback to the unjoined
      // view -- `joinedAuthority` stays undefined on failure, so step 5 below
      // never sees `view.authority_set` for this request either, and no
      // joined-view commitment is recorded.
      if (!joined.ok) return deny("mission_binding_failed");
      // The commitment binds the client as authenticated, not as mapped (#818):
      // two credential clients a contract maps to one Mission client are two
      // joined views.
      joinedAuthority = { disposition: joined.disposition, clientId, authoritySet: joined.authoritySet };
    }
    // Rule 9: a SEPARATE commitment for a joined decision, distinct from
    // policy_view_id: it tells a joined decision from a direct Mission-bound
    // one, and one joined view (a subject/client/delegate-narrowed authority
    // set) from another (#557 review point 4).
    join.viewId = joinViewId(view, modelId, joinedAuthority);
  }

  // 5. Authority entry match: the approved entry's resource is matched
  //    against the PEP-established operation target with the Resource Access
  //    matcher (@spec resource-access#resource-matching, #1276, D457):
  //    literal `exact`, or `prefix` at a path-segment boundary after the one
  //    URI normalization; an unrecognized `resource_match`, or a `prefix`
  //    base the matcher cannot enforce, provides no authority. Never the
  //    audience, never the AuthZEN resource object's type/id. On the baseline-Join path (4b
  //    above), matched against the JOINED authority set, never the Mission's
  //    raw view.authority_set.
  // @spec runtime#input-authority — "For any other `authorization_details`
  // type, the PDP MUST evaluate the action under that type's documented
  // runtime semantics and MUST refuse if it does not understand or cannot
  // enforce those semantics." The PDP understands exactly one type, so
  // recognition is a whitelist: an entry whose `type` is not
  // MISSION_RESOURCE_ACCESS_TYPE never matches by resource/actions alone,
  // even if the AS admission layer's type closure ever broke upstream (a
  // new entry type admitted, a deserialization change). It falls through
  // fail-closed by construction, never by an explicit blocklist entry
  // that could omit a case.
  const candidateAuthoritySet = joinedAuthority?.authoritySet ?? view.authority_set;
  const matched: AuthorityEntry | undefined = candidateAuthoritySet.find(
    (e) => {
      contributions.add(e.type);
      // @spec mission#other-types (D1497): an entry naming no action
      // ({@link actionsOf}) matches no action, and never throws.
      return e.type === MISSION_RESOURCE_ACCESS_TYPE &&
      entryMatchesTarget(e, operationTarget) &&
      actionsOf(e)?.includes(req.action.name) === true;
    },
  );
  if (!matched) {
    // @spec authzen#failure-condition-coverage: the mapping table keeps
    // `out_of_authority` ("Action outside the Authority Set") and
    // `unsupported_authorization_type` ("Unsupported authorization_details
    // type") as two different failure kinds, not two degrees of the same
    // one: the first means the PDP understood the entry and it was
    // insufficient; the second means the PDP could not evaluate the
    // entry's semantics at all. An entry that matches this request's
    // resource/actions under a type other than MISSION_RESOURCE_ACCESS_TYPE
    // is exactly the second case. This arm is reached only when no
    // RECOGNIZED-type entry matched above, so skip-not-shortcircuit is
    // unaffected: a mixed authority_set with a valid recognized entry
    // elsewhere for the same resource/actions still permits there.
    // @spec mission#other-types (D1497): an entry of another type naming no
    // action (RFC 9396 Section 2.2 lets its type define its own members) may
    // carry this action under semantics the PDP cannot evaluate, so at the
    // target it is the second failure kind, never a throw.
    const unrecognizedTypeMatch = candidateAuthoritySet.some((e) => {
      if (e.type === MISSION_RESOURCE_ACCESS_TYPE || e.resource !== operationTarget) return false;
      const named = actionsOf(e);
      return named === undefined || named.includes(req.action.name);
    });
    if (unrecognizedTypeMatch) return deny("unsupported_authorization_type");
    return deny("out_of_authority", "mission");
  }

  // 5'. Resource contract (@spec runtime#resource-contract,
  //     authzen#context-resource-contract; #249, D553). "Where the applicable
  //     authority entry references a contract, or the resource requires a
  //     reference for the operation: 1. The PDP MUST refuse the action unless
  //     the entry carries a reference that resolves." The PDP "MUST deny the
  //     action with `resource_contract_drift` unless the reference resolves
  //     under the PDP's own trusted declarations and equals, member for
  //     member, the reference of an applicable entry that authorizes the
  //     action. An absent member where a contract applies is denied the same
  //     way." The entry relied on from here on is that applicable entry; an
  //     approval that committed no reference never gains one here ("A missing
  //     reference refuses: it is never replaced by the current contract").
  const requestContract = req.resource.properties?.resource_contract as unknown;
  const contracts = opts.resourceContracts ?? RESOURCE_CONTRACTS;
  const applicableEntries = candidateAuthoritySet.filter(
    (e) => e.type === MISSION_RESOURCE_ACCESS_TYPE && entryMatchesTarget(e, operationTarget) && actionsOf(e)?.includes(req.action.name) === true,
  );
  const contractApplies =
    requestContract !== undefined ||
    applicableEntries.some((e) => e.resource_contract !== undefined) ||
    contracts.requiresReference(operationTarget, req.action.name);
  // @spec resource-access#common-constraints, resource-access#rs-enforcement
  // (#1375): entries are alternative grants, never conjunctive filters. Each
  // entry-scoped check below narrows `candidates`, the applicable entries in
  // Authority Set order; the request is refused only when none remains, with
  // the reason of the step at which the last fell, and the entry relied on is
  // the first that survives every check. Each entry is judged whole, so parts
  // of several entries never combine, and a single applicable entry is judged
  // exactly as before. Checks that do not depend on the entry run once.
  let candidates: AuthorityEntry[] = applicableEntries;
  const narrow = (keep: (e: AuthorityEntry) => boolean): boolean => {
    const kept = candidates.filter(keep);
    if (kept.length === 0) return false;
    candidates = kept;
    return true;
  };
  // @spec resource-access#rs-enforcement (#1258 item 4, #1375): an entry
  // carrying `locations`, or a member outside the set this implementation
  // supports (the type's members, `capability_sources` and
  // `resource_contract`), is one this resource server cannot fully enforce,
  // so it provides no authority and lends nothing to another entry. Decided
  // by presence, never by value. `delegation` is disregarded here, whatever
  // it carries: it governs issuance, not the use of this token. Judged on
  // the committed entry, so a PDP-local member a loader adds (today
  // `join_delegation`) is never mistaken for one the entry carries.
  const fullyEnforceable = (e: AuthorityEntry): boolean => {
    const committed = committedEntry(e);
    return refusedEntryMember(committed) === undefined && unsupportedEntryMember(committed) === undefined;
  };
  if (!narrow(fullyEnforceable)) {
    return deny("out_of_authority", "mission");
  }
  if (contractApplies) {
    if (requestContract === undefined) return deny("resource_contract_drift");
    const resolved = contracts.resolve(requestContract, { target: operationTarget, action: req.action.name, now: now() });
    if (!resolved.ok) return deny("resource_contract_drift");
    if (!narrow((e) => sameResourceContract(e.resource_contract, requestContract))) {
      return deny("resource_contract_drift");
    }
  }
  /** The reference the permit binds: present exactly where a contract applies. */
  const permitContract = contractApplies ? resourceContractOf(requestContract) : undefined;
  /**
   * @spec authzen#context-evaluation-binding (#773): the validated context
   * inputs of a covered operation, which `evaluate` already refused when
   * unusable; absent for an operation the declaration does not cover.
   */
  const establishedContextInputs = evaluationContextOf(req, opts);
  const establishedContext = establishedContextInputs === "invalid" ? undefined : establishedContextInputs;

  // 5a. Containment overlay: the entry WAS approved (step 5 matched), but the
  //     containment delta covers this (resource, action) pair, so the issuer
  //     narrowed the effective authority after approval. Ordering is
  //     load-bearing: `out_of_authority` (step 5) stays "never approved";
  //     `authority_contained` means "approved, trust lost". A contained entry
  //     with no `actions` contains all the entry's actions.
  const containment = view.containment;
  if (containment) {
    const contained = (e: AuthorityEntry): boolean =>
      containment.contained.some(
        (c) => c.resource === e.resource && (c.actions === undefined || c.actions.includes(req.action.name)),
      );
    if (!narrow((e) => !contained(e))) {
      return {
        decision: false,
        context: base({
          denial_reason: "authority_contained",
          reason: "authority_contained",
          containment_version: containment.version,
        }),
      };
    }
  }

  // 5b. Discharge overlay: the entry WAS approved (step 5 matched), but its
  //     `terminal_when` completion condition has fired and the Mission Issuer
  //     committed the discharge, so the entry no longer derives and MUST NOT be
  //     honored at the point of use either (@spec discharge#runtime: a PEP/PDP that
  //     recognizes `terminal_when` denies a discharged entry, closing the window
  //     between discharge and token expiry). Keyed by the entry commitment, the
  //     same `entry_digest` a permit already carries, so an equivalence class of
  //     byte-identical entries is covered by one delta member. Ordering mirrors
  //     5a: `out_of_authority` stays "never approved", `authority_contained` is
  //     "approved, trust lost", `authority_discharged` is "approved, work done".
  const dischargedDigests = view.discharged?.entry_digests;
  if (dischargedDigests?.length) {
    // When every candidate is discharged, the first is reported, as one entry was.
    const digest = committedEntryDigest(view.issuer, candidates[0] as AuthorityEntry);
    if (!narrow((e) => !dischargedDigests.includes(committedEntryDigest(view.issuer, e)))) {
      return {
        decision: false,
        context: base({
          denial_reason: "authority_discharged",
          reason: "authority_discharged",
          entry_digest: digest,
        }),
      };
    }
  }

  // 5c. Credential authority (@spec runtime#input-authority, runtime-oauth#
  //     authorization-details-mapping; #825, D312): the action must also fall
  //     within the credential's own authority, matched independently of the
  //     Mission entry above and never substituted by it. One credential entry
  //     must cover the action whole, on the same facts the Mission bound
  //     reads: resource, action, every vendor reached, and the amount. A
  //     failure is classified as the Mission bound's is (@spec authzen#
  //     runtime-denial-classification, #801; D324): no entry naming the
  //     resource and action is `out_of_authority`; entries that name them but
  //     none of which satisfies its vendor and amount constraints is
  //     `parameter_violation`. Each gate records its key where it runs, so a
  //     check never reached is never listed. Its approval requirement joins
  //     step 8's.
  //
  //     Its discharge condition is read through the Mission entries it can
  //     derive from, because discharge state is kept per Mission entry digest
  //     (5b), never per condition: two entries can carry one condition and
  //     differ in state. A source is a recognized entry of the view's set that
  //     the credential entry is no broader than (@spec mission#subset;
  //     discharge#subset-extension) and that carries exactly its conditions by
  //     canonical identity, so the PDP holds state for each one. The search is
  //     sound only over every entry the credential could derive from, so it
  //     runs only when the view proves it holds the full committed set
  //     (`authority_hash` recomputed over the committed entries; D335): an
  //     effective-set view omits discharged entries, and a surviving
  //     overlapping entry cannot establish which one issued the credential.
  //     Without that proof, or with no source, the condition cannot be
  //     established and does not permit (`out_of_authority`). If ANY source is
  //     discharged the entry does not permit either, deliberately, even when
  //     another source is live: the PDP cannot tell which one the credential
  //     derives from, and it refuses that ambiguity. That refusal is 5b's
  //     `authority_discharged`, naming the discharged source, so the answer
  //     does not depend on entry order. The proof covers the set, not the
  //     discharge delta, whose completeness stays the loader's obligation.
  const credentialVendorIds: readonly string[] =
    req.resource.properties?.vendor_ids ??
    (req.resource.properties?.vendor_id ? [req.resource.properties.vendor_id] : []);
  // @spec resource-access#rs-enforcement, runtime#input-parameters (#1266):
  // the authoritative facts the implemented Common Constraints read, as the
  // authenticated PEP established them. One reading serves the credential
  // bound here and the Mission bound at step 7a.
  const constraintFacts: ConstraintFacts = {
    ...(typeof req.resource.properties?.issued_at === "string"
      ? { resourceIssuedAt: req.resource.properties.issued_at }
      : {}),
    ...(typeof req.resource.properties?.tenant === "string" ? { tenant: req.resource.properties.tenant } : {}),
    ...(typeof req.resource.properties?.data_classification === "string"
      ? { dataClassification: [req.resource.properties.data_classification] }
      : {}),
    ...(typeof req.action.properties?.tool === "string" ? { tool: req.action.properties.tool } : {}),
    // `time_window` reads this PDP's own clock at the decision, never a
    // request member; the permit's `valid_until` carries the window's end to
    // every later use (step 8a's ceiling).
    now: now().getTime(),
    // A list with any member that is not a string is unreadable as a whole:
    // it is carried as empty, which satisfies no recipient bound, rather than
    // filtered to the members that happen to read.
    ...(Array.isArray(req.action.properties?.recipients)
      ? {
          recipients: req.action.properties.recipients.every((r) => typeof r === "string")
            ? [...req.action.properties.recipients]
            : [],
        }
      : {}),
  };
  // @spec resource-access#initial-common-constraints (#1266): a collection
  // read's members, each with its own facts. A list with any member that
  // cannot be read is unreadable as a whole: it is carried as empty, which
  // establishes no member fact, rather than filtered to the members that read.
  const rawMembers = req.resource.properties?.members as unknown;
  const memberFacts =
    rawMembers === undefined
      ? undefined
      : Array.isArray(rawMembers)
        ? rawMembers.map(collectionMemberConstraintFacts)
        : [undefined];
  const constraintMembers: ConstraintFacts[] | undefined =
    memberFacts === undefined
      ? undefined
      : memberFacts.every((m): m is ConstraintFacts => m !== undefined)
        ? memberFacts
        : [];
  let viewHoldsFullSet: boolean | undefined;
  const credentialDischarge = (
    c: CredentialAuthorityEntry,
  ): { state: "live" | "unestablished" } | { state: "discharged"; digest: string } => {
    const conditions = c.constraints?.terminal_when;
    if (!conditions?.length) return { state: "live" };
    viewHoldsFullSet ??= viewHoldsCommittedSet(view);
    if (!viewHoldsFullSet) return { state: "unestablished" };
    // @spec resource-access#subset step 1 (#1276): each side keeps its
    // `resource_match`, so a credential entry is sourced only from a Mission
    // entry whose resource set contains its own.
    // #249: each side keeps its `resource_contract`, so subset step 4 sources
    // a credential entry only from a Mission entry under the same contract.
    const asEntry: CoreAuthorityEntry = {
      type: c.type,
      resource: c.resource,
      ...(c.resource_match !== undefined ? { resource_match: c.resource_match } : {}),
      actions: c.actions,
      ...(c.resource_contract !== undefined ? { resource_contract: c.resource_contract } : {}),
      ...(c.constraints ? { constraints: c.constraints } : {}),
    };
    let sources = 0;
    for (const m of view.authority_set) {
      if (m.type !== MISSION_RESOURCE_ACCESS_TYPE) continue;
      const match = (m as { resource_match?: unknown }).resource_match;
      const source = {
        type: m.type,
        resource: m.resource,
        ...(match !== undefined ? { resource_match: match } : {}),
        actions: m.actions,
        ...(m.resource_contract !== undefined ? { resource_contract: m.resource_contract } : {}),
        ...(m.constraints ? { constraints: m.constraints } : {}),
      } as CoreAuthorityEntry;
      if (!isSubsetEntry(asEntry, source)) continue;
      if (!conditionsNoBroader(m.constraints?.terminal_when, conditions)) continue;
      sources++;
      const digest = committedEntryDigest(view.issuer, m);
      if (dischargedDigests?.includes(digest)) return { state: "discharged", digest };
    }
    return { state: sources > 0 ? "live" : "unestablished" };
  };
  // @spec runtime#input-authority, resource-access#resource-matching (#1276,
  // D457): the credential bound reads the SAME operation target as the
  // Mission bound, through the same matcher (`entryMatchesAction`).
  const credentialFacts = {
    resource: operationTarget,
    action: req.action.name,
    vendorIds: credentialVendorIds,
    ...(req.context.amount ? { amount: req.context.amount } : {}),
    constraintFacts,
    ...(constraintMembers !== undefined ? { constraintMembers } : {}),
  };
  const credentialNaming = credentialAuthority.filter((c) => entryMatchesAction(c, credentialFacts));
  if (credentialNaming.length === 0) return deny("out_of_authority", "credential");
  // @spec resource-access#resource-contract (#249, D553): a credential entry
  // authorizes the action only under exactly the contract it references, and
  // one without a reference only where no contract applies: "A resource
  // server MUST NOT treat an entry carrying `resource_contract` as
  // authorizing an operation unless it performs that operation under exactly
  // the referenced contract", and "an applicable entry without one provides
  // no authority" where one is required.
  const credentialMatches = credentialNaming.filter((c) =>
    sameResourceContract(c.resource_contract, permitContract),
  );
  if (credentialMatches.length === 0) return deny("resource_contract_drift");
  const credentialSatisfying: CredentialAuthorityEntry[] = [];
  for (const c of credentialMatches) {
    contributions.add(c.type);
    const gates = credentialConstraintGates(c, credentialFacts);
    for (const key of gates.evaluated) contributions.add(key);
    if (gates.satisfied) credentialSatisfying.push(c);
  }
  if (credentialSatisfying.length === 0) return deny("parameter_violation", "credential");
  let dischargedSource: string | undefined;
  const credentialCandidates = credentialSatisfying.filter((c) => {
    if (c.constraints?.terminal_when?.length) contributions.add("terminal_when");
    const discharge = credentialDischarge(c);
    if (discharge.state === "discharged") dischargedSource ??= discharge.digest;
    return discharge.state === "live";
  });
  if (credentialCandidates.length === 0) {
    if (dischargedSource !== undefined) {
      return {
        decision: false,
        context: base({
          denial_reason: "authority_discharged",
          reason: "authority_discharged",
          entry_digest: dischargedSource,
        }),
      };
    }
    return deny("out_of_authority", "credential");
  }
  const credentialRequiresApproval = credentialCandidates.every(
    (c) => c.constraints?.requires_action_approval === true,
  );

  // @spec capability-binding#capability-verification — applicability comes
  // ONLY from recorded policy for this action. A presented member cannot opt
  // out, substitute another action's binding, or create applicability.
  const capabilityVerified = (e: AuthorityEntry): boolean => {
    const bindings = e.capability_sources?.filter(b => b.action === req.action.name) ?? [];
    if (!bindings.length) return true;
    const presented = runtimeCapabilitySourceOf(req.context.capability_source);
    const recorded = presented && bindings.find(b => b.tool_id === presented.tool_id);
    return !(!presented || !recorded || !runtimeCapabilitySourceOf(recorded) ||
        presented.source_digest !== recorded.source_digest ||
        presented.source_uri !== recorded.source_uri ||
        presented.operation_ref !== recorded.operation_ref ||
        (recorded.catalog_digest !== undefined && presented.catalog_digest !== recorded.catalog_digest));
  };
  if (!narrow(capabilityVerified)) return deny("capability_drift");

  // 5d. @spec resource-access#rs-enforcement (#1266): "MUST fail closed on any
  // `constraints` key it does not understand, or understands but cannot
  // enforce". The matched Mission entry is evaluated whole: a key outside the
  // set this PDP evaluates refuses here, never passes as though absent, so a
  // Common Constraint this deployment does not yet implement cannot reach a
  // permit unenforced. Such an entry provides no authority and is dropped
  // from the candidates, so another applicable entry the PDP can fully
  // evaluate still authorizes on its own (resource-access#common-constraints).
  // @spec authzen#runtime-denial-classification, authzen#failure-condition-
  // coverage "Unrecognized or unmetered constraint" (#1772, D907): when no
  // candidate survives, the denial is `constraint_unsupported`, distinct from
  // `parameter_violation`, which stays for a constraint the PDP evaluated and
  // found violated. It names no `authority_bound`: that member is recorded
  // only on an `out_of_authority` or `parameter_violation` deny.
  // Reference precedence (D929): when every candidate fails, the denial is
  // the reason of the stage that eliminates the final surviving candidate,
  // not of the last entry in array order. An unsupported entry beside a
  // violated one is `parameter_violation` (a later constraint stage removes
  // the survivor); one entry carrying both is `constraint_unsupported`.
  // Credential-specific qualification: a credential entry carrying an
  // unrecognized constraint is denied `credential_invalid` at step 1a
  // (authzen#context-credential), never `constraint_unsupported`.
  if (!narrow((e) => !e.constraints || Object.keys(e.constraints).every((k) => SUPPORTED_CONSTRAINT_KEYS.includes(k)))) {
    return deny("constraint_unsupported");
  }

  const mapping = opts.relationForAction(req.action.name);
  if (!mapping) return deny("out_of_authority");

  // 6. FGA authority check with contextual tuples derived from the record.
  const vendorId = req.resource.properties?.vendor_id ?? "";
  // @spec authzen#runtime-denial-classification (#801) — decide vendor-
  // constraint satisfaction BEFORE tuple construction, sharing the predicate
  // with deriveContextualTuples so the two paths cannot drift. The entry was
  // already matched (step 5); a declared vendors constraint that excludes
  // this target fails a parameter constraint (parameter_violation), distinct
  // from a withheld tuple or denied relationship for any other reason
  // (out_of_authority, below). The contribution is recorded here, at the
  // predicate's own call site, so a declared-and-passed constraint still
  // appears in contributing_constraints and one never evaluated does not.
  if (candidates.some((e) => e.constraints?.vendors !== undefined)) contributions.add("vendors");
  if (!narrow((e) => vendorConstraintSatisfied(e, vendorId))) return deny("parameter_violation", "mission");
  const tuples = deriveContextualTuples({
    view,
    entry: candidates[0] as AuthorityEntry,
    target: {
      objectType: req.resource.type === "vendor" ? "vendor" : "invoice",
      objectId: req.resource.id,
      vendorId,
    },
    relation: mapping.relation,
  });
  // The vendor constraint (if any) is already established above; an empty
  // tuple here is some OTHER withholding cause as deriveContextualTuples
  // evolves, or a required tuple genuinely unavailable: the established
  // boundary reason (@spec authzen#failure-condition-coverage, "Action
  // outside the Authority Set ... or the request would broaden it").
  if (tuples.length === 0) return deny("out_of_authority", "mission");
  const allowed = await fga.checkWithContext(
    { user: `mission:${view.id}`, relation: mapping.relation, object: `${req.resource.type}:${req.resource.id}` },
    tuples,
  );
  // A negative relationship/FGA result independent of any parameter
  // constraint: the entry was matched but no relation to the target holds.
  // The check reads only the Mission's own tuples, so the refusal is the
  // Mission's bound (#828, D404).
  if (!allowed) return deny("out_of_authority", "mission");

  // 6a. @spec runtime#read-binding: a bound bulk/cross-tenant read names a
  // COLLECTION, not one object: the check above names only the entry's first
  // (representative) member, which proves the Mission's relation holds for
  // THAT member, never for every OTHER member the read actually returns.
  // `entry_digest` (Decision Evidence) anchors the Mission ceiling (what the
  // Authority Set allows), not the relation each member holds; Resource
  // policy checks every member at step 6b. When the request names the full
  // collection (`resource.properties.vendor_ids`), every member is checked
  // independently here; the FIRST refusal denies the WHOLE read
  // out_of_authority. Narrowing the response to just the permitted subset
  // is deliberately not done instead: the response contract has no lane for
  // a partially narrowed permit (@spec authzen#response-context), so
  // inventing one here would be a new, uncoordinated wire member; fail
  // closed on the whole read is the choice this contract already supports.
  const vendorIds = req.resource.properties?.vendor_ids;
  if (vendorIds) {
    for (const memberVendorId of vendorIds) {
      // Same distinction as step 6, applied per member: a vendor exclusion
      // for THIS member is parameter_violation; a contextual-check refusal
      // for THIS member is out_of_authority. Neither classification permits
      // the whole collection because some OTHER member passes (comment
      // above: no partially-narrowed lane).
      if (!narrow((e) => vendorConstraintSatisfied(e, memberVendorId))) {
        return deny("parameter_violation", "mission");
      }
      const memberTuples = deriveContextualTuples({
        view,
        entry: candidates[0] as AuthorityEntry,
        target: { objectType: "vendor", objectId: memberVendorId, vendorId: memberVendorId },
        relation: mapping.relation,
      });
      if (memberTuples.length === 0) return deny("out_of_authority", "mission");
      const memberAllowed = await fga.checkWithContext(
        { user: `mission:${view.id}`, relation: mapping.relation, object: `vendor:${memberVendorId}` },
        memberTuples,
      );
      if (!memberAllowed) return deny("out_of_authority", "mission");
    }
  }

  // 6b. Independent Resource policy (@spec runtime#input-resource-policy,
  // authzen#runtime-denial-classification `resource_policy`, #828): "The
  // action MUST fail closed unless both Mission authority and Resource policy
  // permit it." Asked once every Mission-authority gate above has passed, and
  // before the parameter, approval and claim steps, so a policy refusal is
  // never offered as requestable and never claims an idempotency key. The
  // query carries the authenticated subject, the authenticated client, the
  // action and every target (the named object and each collection member),
  // and nothing derived from the Mission. A policy that cannot answer throws
  // out of `evaluate` (no decision; the PEP records `pdp_unreachable`), so
  // no Decision Evidence ever claims a policy evaluation that did not happen.
  // On a joined request the subject and client are the ones the PEP
  // authenticated, in the credential's own namespace, never the mapping
  // contract's resolution from step 4b: the policy stays a bound evaluated
  // independently of the join (@spec authority-server#mission-join rule 8,
  // #818).
  // @spec runtime#input-authority-dependency (#830, D798): direct
  // evaluation of a declared authority dependency, composed into this
  // Resource-policy step: "A dependency enforced through an existing
  // mechanism keeps that mechanism's refusal", so a dependency not
  // established refuses `resource_policy`, and the refusal's cause
  // (withdrawn, invalidated, stale or unavailable) is retained in the
  // deployment's dependency evidence, not on the wire.
  let dependencyValidUntilMs: number | undefined;
  const dependency = opts.authorityDependency;
  // @spec runtime#input-authority-dependency (#830): under lifecycle-mediated
  // enforcement the PDP also refuses while the reconciliation is overdue,
  // whatever the Mission's state reads ("A current `active` state does not
  // show that this reconciliation is current").
  const directHere = dependency?.declaration.enforcement.direct === "pdp";
  const lifecycleHere = dependency?.declaration.enforcement.lifecycle === true;
  if (dependency !== undefined && (directHere || lifecycleHere)) {
    const checked = checkAuthorityDependency(
      dependency,
      { id: view.id, issuer: view.issuer },
      { enforcer: "pdp", action: req.action.name },
      { direct: directHere, lag: lifecycleHere },
    );
    if (!checked.ok) {
      return { decision: false, context: base({ denial_reason: "resource_policy", reason: "resource_policy", next_action: "none" }) };
    }
    dependencyValidUntilMs = checked.validUntilMs;
  }
  const iss = req.subject.properties?.iss;
  const client = req.context.actor?.client_id;
  const policy = await checkResourcePolicy(opts.resourcePolicy, {
    subject: { sub: req.subject.id, ...(typeof iss === "string" ? { iss } : {}) },
    ...(typeof client === "string" ? { client } : {}),
    action: req.action.name,
    targets: resourcePolicyTargets(req),
  });
  if (!policy.allowed) {
    // @spec authzen#runtime-denial-classification: "A terminal policy refusal
    // SHOULD carry `next_action: none`".
    return { decision: false, context: base({ denial_reason: "resource_policy", reason: "resource_policy", next_action: "none" }) };
  }

  // 6c. History (@spec authzen#context-history, #2015): a policy-required
  // predicate that is unsatisfied or cannot be established denies
  // `history_not_satisfied`. No outcome comes from any request member.
  if (history.results.some((r) => r.outcome !== "satisfied")) return deny("history_not_satisfied");

  // 7. Numeric constraint (overlay, O-6): per-payment cap.
  // @spec runtime#input-parameters: keyed on the constraint's OWN presence
  // (`entry.constraints?.max_amount`), never on whether the mapped action's
  // input schema happens to carry an amount (`mapping.needsAmount`): a bound
  // `max_amount` the PDP cannot supply the input for (no `context.amount`)
  // or cannot evaluate (unparseable amount or cap, mismatched currency) MUST
  // refuse, the same "cannot supply the declared inputs for" case the
  // Parameters rule names, never fall through as unenforced. Absent a bound
  // `max_amount`, `needsAmount` alone never synthesizes an amount
  // requirement that isn't there.
  if (candidates.some((e) => e.constraints?.max_amount)) contributions.add("max_amount");
  const amt = req.context.amount;
  const withinCap = (e: AuthorityEntry): boolean => {
    const cap = e.constraints?.max_amount;
    if (!cap) return true;
    // @spec mission#max-amount — exact decimal-value comparison at the
    // enforcement point, never IEEE-754 float; an absent amount or a
    // malformed amount on either side fails closed (denied), never
    // silently permitted. @spec resource-access#initial-common-constraints
    // (#1595, D727): a malformed cap currency is a key the PDP cannot
    // enforce, even when the input's currency is spelled the same.
    if (
      !amt ||
      !isCurrencyCode(cap.currency) ||
      amt.currency !== cap.currency ||
      !isValidAmount(amt.amount) ||
      !isValidAmount(cap.amount)
    ) {
      return false;
    }
    return compareAmounts(amt.amount, cap.amount) <= 0;
  };
  if (!narrow(withinCap)) return deny("parameter_violation", "mission");

  // 7a. The implemented Common Constraints (@spec resource-access#rs-enforcement,
  // runtime#input-parameters; #1266): each key the matched entry carries is
  // evaluated against the facts the PEP established, through the same shared
  // gate the credential bound uses. Keyed on the constraint's own presence; an
  // absent fact or a malformed value refuses, never permits open.
  // A collection read's members are each evaluated with their own facts.
  const commonSatisfied = (e: AuthorityEntry): boolean => {
    const gates = commonConstraintGatesOverMembers(e.constraints, constraintFacts, constraintMembers);
    for (const key of gates.evaluated) contributions.add(key);
    return gates.satisfied;
  };
  if (!narrow(commonSatisfied)) return deny("parameter_violation", "mission");

  // 8. Action-bound approval (@spec authzen#context-approval). A presented
  //    approval is read from its integrity-protected material, verified
  //    under this PDP's own trust anchors, once; every check below reads
  //    that one outcome.
  const presentedApproval = req.context.approval;
  const approvalBinding =
    presentedApproval === undefined
      ? undefined
      : await verifyApprovalBinding(presentedApproval, opts.approvalVerification, now());
  /**
   * The presented approval against every check step 8 applies, as its
   * verified material states it: the Mission binding, the contract, the
   * parameter digest, the grant age and the validity bound. `undefined` when
   * none is presented; otherwise satisfied, or the ARAP re-evaluation reason
   * it fails with.
   */
  const approvalCheck = (): { satisfied: true } | { satisfied: false; reason: ApprovalFailure } | undefined => {
    if (approvalBinding === undefined) return undefined;
    const fail = (reason: ApprovalFailure) => ({ satisfied: false as const, reason });
    // @spec authzen#context-approval (#2067, D1313): the Mission binding is
    // established from the material, never from `context.mission`; material
    // that does not verify or states no Mission is unverifiable.
    if (approvalBinding.kind === "unverifiable") return fail("approval_unverifiable");
    if (approvalBinding.kind === "expired") return fail("approval_expired");
    const a = approvalBinding.approval;
    // The qualified Mission identity, `issuer` and `id` both: an approval
    // bound to another Mission, the predecessor of an expanded one included,
    // does not cover an action under this one.
    if (a.mission.issuer !== view.issuer || a.mission.id !== view.id) return fail("out_of_scope");
    // @spec authzen#context-approval, runtime#resource-contract rule 4 (#249,
    // D553): "An approval given under one reference MUST NOT satisfy the
    // approval requirement for an action under another"; the approved
    // Resource's `properties.resource_contract` must equal the request's,
    // member for member, absent only against absent, even when both
    // references resolve and the parameters are unchanged.
    if (!sameResourceContract(a.resource_contract, permitContract)) return fail("out_of_scope");
    // The approval covers these parameters only.
    if (a.parameter_digest !== req.context.parameter_digest) return fail("out_of_scope");
    // A grant time or validity bound that cannot be read is not established.
    const grantedAt = a.approved_at === undefined ? Number.NaN : Date.parse(a.approved_at);
    const until = a.approved_until === undefined ? undefined : Date.parse(a.approved_until);
    if (!Number.isFinite(grantedAt) || (until !== undefined && !Number.isFinite(until))) {
      return fail("approval_unverifiable");
    }
    const maxAge = (opts.maxApprovalAgeSeconds ?? 300) * 1000;
    if (now().getTime() - grantedAt > maxAge) return fail("approval_expired");
    // ARAP: honor the approval's validity bound when present.
    if (until !== undefined && now().getTime() > until) return fail("approval_expired");
    return { satisfied: true };
  };
  const approvalSatisfies = (): boolean => approvalCheck()?.satisfied === true;

  // When policy requires an action-bound approval, a presented one that fails
  // a check is denied with the ARAP re-evaluation reason and ARAP's default
  // `next_action`, never `approval_required`; with none presented, the
  // denial is `approval_required`. Each is marked requestable
  // (@spec requestable-denials, #2067, D1328) except `approval_unverifiable`.
  // @spec txn-authorization#applicability — the requirement is the DEPLOYMENT
  // predicate OR the matched entry's effective Common Constraint, so a
  // delegated leaf carrying `requires_action_approval: true` is gated even
  // where deployment policy alone would not gate the action.
  if (
    candidates.some((e) => e.constraints?.requires_action_approval !== undefined) ||
    credentialCandidates.some((c) => c.constraints?.requires_action_approval !== undefined)
  ) {
    contributions.add("requires_action_approval");
  }
  const entryRequiresApproval = (e: AuthorityEntry): boolean => e.constraints?.requires_action_approval === true;
  const policyRequiresApproval =
    (actionClasses.length === 0
      ? opts.requiresActionApproval?.(req.action.name, actionClass) === true
      : anyClass((c) => opts.requiresActionApproval?.(req.action.name, c) === true)) || credentialRequiresApproval;
  /**
   * @spec authzen#requestable-denials, authzen#context-approval (#2067,
   * D1313, D1328): a fresh `access_request` for this denied evaluation, or
   * nothing where the deployment does not mark denials requestable. Its
   * PDP-signed binding names THIS evaluation and the values it established:
   * the decision id, the evaluated Mission's qualified identity (after an
   * expansion, the successor's), the action, the request's
   * `parameter_digest` and contract reference, never a presented approval's.
   * The denial reason and the applicable action classes ride with it, so the
   * Access Request Service bounds auto-approval for a renewal or replacement
   * request exactly as for a first one.
   */
  const requestableAccessRequest = async (
    reason: "approval_required" | "out_of_scope" | "approval_expired",
  ): Promise<Record<string, unknown> | undefined> => {
    if (!opts.requestable || !req.context.parameter_digest) return undefined;
    // ARAP: the access request is valid only while the denial binding is.
    const requestableExp = Math.floor(now().getTime() / 1000) + 300;
    const binding = await new SignJWT({
      decision_id: decisionId,
      // @spec authzen#context-approval (#2067, D1313): the qualified
      // Mission identity the approval will be bound to, from the view
      // this PDP evaluated, never from the request.
      mission_id: view.id,
      mission_issuer: view.issuer,
      action: req.action.name,
      parameter_digest: req.context.parameter_digest,
      // @spec authzen#context-approval (#249): the approved Resource's
      // contract reference rides the PDP-signed binding material the
      // Access Request Service binds its approval to (ARAP 12.3.1).
      ...(permitContract !== undefined ? { resource_contract: permitContract } : {}),
      reason,
      action_classes: actionClasses.length > 0 ? [...actionClasses] : actionClass !== undefined ? [actionClass] : [],
      // @spec authzen#speculative-evaluations (#2067, D1313): denial-binding
      // state kept for a speculative deny is distinguishable from that of an
      // execution decision.
      ...(mode === "speculate" ? { speculative: true } : {}),
    })
      .setProtectedHeader({ alg: "ES256", kid: opts.requestable.kid, typ: "pdp-denial-binding+jwt" })
      .setIssuedAt()
      .setExpirationTime(requestableExp)
      .sign(opts.requestable.sign);
    return {
      endpoint: opts.requestable.endpoint,
      denial_binding: decisionId,
      binding_token: binding,
      expires_at: new Date(requestableExp * 1000).toISOString(),
    };
  };
  // @spec resource-access#initial-common-constraints (#1375): an entry carrying
  // `requires_action_approval: true` is satisfied only by an approval that
  // passes every check below; without one, an applicable entry that requires
  // none still authorizes the request on its own, unless deployment policy or
  // the credential requires an approval for the action.
  if (!policyRequiresApproval && !approvalSatisfies()) narrow((e) => !entryRequiresApproval(e));
  if (policyRequiresApproval || candidates.every(entryRequiresApproval)) {
    const check = approvalCheck();
    if (check !== undefined && !check.satisfied) {
      const ctx: Record<string, unknown> = base({
        denial_reason: check.reason,
        reason: check.reason,
        next_action: ARAP_NEXT_ACTION[check.reason],
      });
      // @spec authzen#requestable-denials (#2067, D1328): an `out_of_scope` or
      // `approval_expired` re-evaluation denial is requestable, for a
      // replacement approval bound to this evaluation; the approval presented
      // stays insufficient. `approval_unverifiable` never is.
      if (check.reason !== "approval_unverifiable") {
        const accessRequest = await requestableAccessRequest(check.reason);
        if (accessRequest) ctx.access_request = accessRequest;
      }
      return { decision: false, context: ctx };
    }
    if (check === undefined) {
      const ctx: Record<string, unknown> = base({
        denial_reason: "approval_required",
        reason: "approval_required",
        ...(req.context.parameter_digest ? { parameter_digest: req.context.parameter_digest } : {}),
      });
      const accessRequest = await requestableAccessRequest("approval_required");
      if (accessRequest) {
        ctx.access_request = accessRequest;
        ctx.next_action = "request";
      }
      return { decision: false, context: ctx };
    }
  }

  /** The entry the permit relies on: the first applicable entry that survived every check. */
  const entry = candidates[0] as AuthorityEntry;

  // 8a. Duration lease (@spec metering#lease-renewal,
  // authzen#failure-condition-coverage, #1440, #1464): a renewal that names
  // an unknown evaluation or an ended activity, or fails continuity, is
  // denied `out_of_authority`, since continuing another evaluation's activity
  // would draw on a reservation this request was never issued. Run after the
  // authority, lifecycle and constraint checks, like the claim step, so a
  // renewal passes every current check (a failure there keeps its own
  // denial) and a caller without authority learns nothing about leases.
  const lease = durationLeaseStep(req, opts.durationLeases, now().getTime());
  if (lease.kind === "refused") return deny("out_of_authority");

  // Permit (@spec authzen#response-context permit shape). Properties
  // declared; PEP redeems. `entry_digest` (the evidence resolved-scope
  // anchor, @spec authzen#decision-evidence-object) is NOT one of the
  // profile's `conditions`: it is not named among the response-context
  // lanes at all, so it stays top-level deployment metadata, unchanged.
  // `conditions` carries the profile's three named condition members:
  // `valid_until` (REQUIRED; was `permit_expires_at`), `use_limit`
  // (REQUIRED exactly 1 for a high-consequence-class permit; was the
  // boolean `single_use`), and `parameter_digest` (CONDITIONAL, present
  // when the action was parameter-bound).
  const permitTtl = anyClass((c) => c === "irreversible_action") ? 120 : 300;
  // @spec runtime#state-freshness — "A permit issued from that state view MUST
  // expire no later than this state valid-through". ONE calculation owns every
  // ceiling on a permit's validity (permit-deadline.ts), fed the observation
  // step 3 actually accepted; #594 W4-13's authority, credential and policy
  // ceilings extend that helper rather than competing with it.
  //
  // A ceiling already reached by the time evaluation completes yields no
  // permit: an expired positive Decision would assert a window that had
  // already closed, so this denies `stale_state`, the staleness-bound breach
  // it actually is.
  //
  // @spec runtime#permit-binding (#918, #1028 review P2): an operation that
  // elects the reversible-write key control publishes the short validity
  // window its key is combined with, and that window is one more named
  // ceiling here, measured from the same decision instant, so the permit
  // never outlives the window the published retention was validated against.
  const decisionNowMs = now().getTime();
  const windowCeilings: Array<{ name: string; atMs: number }> = [];
  const missionWindowEnd = timeWindowEndMs(entry.constraints);
  if (missionWindowEnd !== undefined) {
    windowCeilings.push({ name: "mission_time_window_not_after", atMs: missionWindowEnd });
  }
  const credentialWindowEnds = credentialCandidates.map((c) => timeWindowEndMs(c.constraints));
  if (credentialWindowEnds.length > 0 && credentialWindowEnds.every((end) => end !== undefined)) {
    windowCeilings.push({
      name: "credential_time_window_not_after",
      atMs: Math.max(...(credentialWindowEnds as number[])),
    });
  }
  const reversibleWriteMaxSeconds = anyClass((c) => HIGH_CONSEQUENCE_ACTION_CLASSES.has(c))
    ? undefined
    : (
        opts.reversibleWritePermitMaxSeconds ??
        ((c: string | undefined, a: string) => reversibleWritePermitMaxSeconds(RUNTIME_POSTURE, c, a))
      )(actionClass, req.action.name);
  const deadline = permitDeadline({
    nowMs: decisionNowMs,
    permitTtlSeconds: permitTtl,
    stalenessBound: declaredStaleness,
    ...(acceptedObservationMs !== undefined ? { stateObservedAtMs: acceptedObservationMs } : {}),
    ...(acceptedValidThroughMs !== undefined ? { stateValidThroughMs: acceptedValidThroughMs } : {}),
    ceilings: [
      ...(reversibleWriteMaxSeconds !== undefined
        ? [{ name: "reversible_write_permit_max", atMs: decisionNowMs + reversibleWriteMaxSeconds * 1000 }]
        : []),
      // #1049 review P2-a: a verified status response's signed state ceiling.
      ...(signedFreshUntilMs !== undefined ? [{ name: "signed_state_fresh_until", atMs: signedFreshUntilMs }] : []),
      // @spec resource-access#initial-common-constraints (`time_window`,
      // #1266): the permit expires no later than the matched entry's window,
      // so neither a retained permit nor an execution lease derived from it
      // reaches past the window's end. The credential bound rests on any one
      // satisfying candidate, so its ceiling is the latest of their window
      // ends, and none when one of them carries no end.
      ...windowCeilings,
      // @spec metering#metering (#1440): a duration-leased permit expires with its lease.
      ...(lease.kind === "leased" ? [lease.ceiling] : []),
      // @spec runtime#input-authority-dependency (#830): "A permit issued in
      // reliance on a dependency observation MUST expire no later than that
      // observation's accepted validity."
      ...(dependencyValidUntilMs !== undefined ? [{ name: "authority_dependency_valid_until", atMs: dependencyValidUntilMs }] : []),
    ],
  });
  if (deadline.kind === "elapsed") {
    // A window that closes at the decision instant leaves no time to rely on
    // the permit: the window refuses it, not the state view.
    // A state ceiling (the accepted observation's valid-through, or a signed
    // status response's reliance bound) already reached is a freshness-bound
    // violation a fresh read clears; any other ceiling recommends no retry.
    if (deadline.source.endsWith("time_window_not_after")) return deny("parameter_violation");
    return staleState(deadline.source === "state_view" || deadline.source === "signed_state_fresh_until");
  }
  const validUntil = deadline.validUntil;
  // @spec runtime#classification: the high-consequence classes are
  // irreversible_action, external_commitment, and privileged_administration
  // (this deployment defines no privileged_administration action), the same
  // pairing policy.ts's stalenessBound already keys its tight bound
  // on. Previously this checked only "irreversible_action", so a
  // send_remittance_email (external_commitment) permit never carried a use
  // limit at all: a genuine value-level bug this migration also fixes.
  const highConsequence = anyClass((c) => HIGH_CONSEQUENCE_ACTION_CLASSES.has(c));
  // @spec runtime#permit-binding (#1080, D317): a reversible consequential
  // write takes "either a single-use decision identifier or a short validity
  // window combined with an idempotency key". One whose selected declaration
  // is not the key control (no published window) takes single use: the
  // statement publishes `single_use_decision_identifier` as the class default
  // (D333), and an undeclared operation gets the same, so no
  // `consequential_write` permit leaves here carrying neither control.
  const singleUseDefault = actionClass === "consequential_write" && reversibleWriteMaxSeconds === undefined;

  // 8b. Reversible-write key control (@spec runtime#permit-binding, #918):
  // "a short validity window combined with an idempotency key that prevents
  // repeat execution of the same normalized action". Where the deployment
  // declares that control for this operation, the permit below is the short
  // validity window, so a request carrying no well-formed key has no control
  // at all and is refused. Stateless: no claim is made here (the PDP "makes no
  // claim for a reversible consequential write's idempotency-key control");
  // the enforcing PEP reserves the key.
  if (reversibleWriteMaxSeconds !== undefined && !isIdempotencyKey(req.action.properties?.idempotency_key)) {
    return deny("parameter_violation");
  }

  // 8c. Budget metering (@spec metering#metering, metering#topology,
  // metering#aggregate-bounds, #816, D830). A Mission whose view carries a
  // budget binding is metered only by the co-resident PDP that holds the
  // claim domain the reservation shares a transaction with (decision f): at
  // any other PDP (no budget store, a store over another domain, a remote
  // channel) every decision that would otherwise permit is denied
  // `constraint_unsupported`, since this PDP cannot tell which of its actions
  // consume the budget. Where it can meter, an action the statement meters
  // is charged the request's amount, the same `context.amount` the
  // `max_amount` step reads, against both counters inside the claim (step
  // 9). The declared action's preflight and prepare phases
  // ({@link COVERED_PHASES}) are covered by that charge and charge nothing;
  // any other action or phase carrying an amount (the declared action's
  // `compensate` included), unless its class is exempt
  // ({@link BUDGET_EXEMPT_CLASSES}: reads and the non-consequential
  // postures), is a spend this PDP does not meter, refused
  // `constraint_unsupported` rather than passed through unmetered (decision
  // h). An unclassified action is not exempt. A view without a binding is
  // unmetered and reaches none of this.
  //
  // A binding this PDP cannot read, the decision point's `UNDERIVABLE_BUDGET`
  // marker included (#813: the kernel records the Mission as a standing
  // payment but its binding cannot be derived), denies every decision that
  // would otherwise permit `constraint_unsupported`, as a budget it cannot
  // meter does: never evaluated as unmetered.
  //
  // @spec mission-template#standing-payment-exception (#813, D830 ruling 4):
  // every crossing of the declared metered action, its covered phases
  // included, is also held to the committed destinations: the payee the PEP
  // established (inside the digest-verified `action.properties.parameters`)
  // must be the destination the approved policy commits for the request's
  // vendor, else `parameter_violation`, before anything is reserved.
  let budgetCharge: BudgetChargeRequest | undefined;
  if (view.budget !== undefined) {
    const budgets = opts.decisionChannel === "remote" ? undefined : opts.budgets;
    if (budgets === undefined || opts.claims === undefined || budgets.domain !== opts.claims) {
      return deny("constraint_unsupported");
    }
    const binding = view.budget;
    if (!isMissionBudgetBinding(binding)) return deny("constraint_unsupported");
    const phase = isActionPhase(req.context.action_phase) ? req.context.action_phase : undefined;
    const metered = budgets.meters(req.action.name, phase);
    const covered =
      !metered && budgets.declaresAction(req.action.name) && phase !== undefined && COVERED_PHASES.has(phase);
    if (
      (metered || covered) &&
      !committedDestinationHolds({
        parameters: req.action.properties?.parameters,
        parameterDigest: req.context.parameter_digest,
        vendorId: req.resource.properties?.vendor_id,
        amount: req.context.amount,
        destinations: binding.destinations,
      })
    ) {
      return deny("parameter_violation");
    }
    if (metered) {
      contributions.add("max_budget");
      // The reservation runs inside the claim: a metered action outside the
      // classes the domain claims has nowhere to reserve.
      if (!highConsequence || !opts.claims.declares(actionClass)) return deny("constraint_unsupported");
      const amount = req.context.amount;
      if (!amount || typeof amount.amount !== "string" || !isValidAmount(amount.amount) || typeof amount.currency !== "string") {
        return deny("parameter_violation");
      }
      budgetCharge = {
        binding,
        issuer: view.issuer,
        missionId: view.id,
        amount: { amount: amount.amount, currency: amount.currency },
      };
    } else if (
      req.context.amount !== undefined &&
      (actionClasses.length === 0 || anyClass((c) => !BUDGET_EXEMPT_CLASSES.has(c))) &&
      !covered
    ) {
      return deny("constraint_unsupported");
    }
  }

  /** The permit this evaluation reaches, once every step above has passed. */
  const permit = (): Decision => ({
    decision: true,
    context: base({
      entry_digest: committedEntryDigest(view.issuer, entry),
      conditions: {
        valid_until: validUntil,
        ...(highConsequence || singleUseDefault ? { use_limit: 1 } : {}),
        // @spec authzen#decision-conditions `work_item` (#815): "REQUIRED on a
        // permit for a decision whose request carried `context.work_item`,
        // and equal to it." The executing PEP compares it at every use.
        ...(workItem !== undefined ? { work_item: workItem } : {}),
        ...(req.context.parameter_digest ? { parameter_digest: req.context.parameter_digest } : {}),
        // @spec authzen#response-context `action_phase` — the LIVE permit
        // binding: the validated request phase, echoed so the executing PEP
        // compares it against its own Operation Profile at every use. Present
        // exactly when the operation is a phase of a compound action; the
        // request mirror and the evidence member never substitute for it.
        ...(isActionPhase(req.context.action_phase) ? { action_phase: req.context.action_phase } : {}),
        // @spec authzen#response-context `resource_contract`,
        // runtime#permit-binding (#249, D553): "REQUIRED on a permit for an
        // action to which a resource contract applies, and equal to the
        // validated request's `resource.properties.resource_contract`". The
        // executing PEP compares it at every use.
        ...(permitContract !== undefined ? { resource_contract: permitContract } : {}),
        // @spec authzen#response-context `evaluation_context_digest`,
        // runtime#evaluation-context-binding (#773): "The PDP MUST return the
        // supplied context digest as a permit condition for a covered
        // operation", equal to the validated request's. Echoed, never
        // recomputed: the PDP holds neither the salt nor the PEP's
        // observation.
        ...(establishedContext !== undefined ? { evaluation_context_digest: establishedContext.digest } : {}),
      },
    }),
  });

  // 9. Idempotency claim (@spec runtime#idempotency, authzen#parameter-digest,
  // #917): "Before issuing a permit for a keyed action in the
  // irreversible-action, external-commitment, or privileged-administration
  // classes, the PDP MUST atomically claim the pair (idempotency scope,
  // `idempotency_key`) together with the request's operation identity". It
  // runs only here, once the request would otherwise permit, so a caller
  // without authority learns nothing about which keys exist.
  if (highConsequence) {
    const domain = opts.claims;
    // A high-consequence class with no declared claim domain is a class the
    // deployment published no Exact domain for: the undeclared-class
    // refusal, never a permit issued without the claim.
    if (!domain?.declares(actionClass)) return deny("out_of_authority");
    const key = req.action.properties?.idempotency_key;
    if (!isIdempotencyKey(key)) return deny("parameter_violation");
    // @spec authzen#runtime-denial-classification `actor_invalid` ("the PDP
    // cannot establish the runtime actor context"): an instance-profiled
    // leaf with no client to key it on has no stable identity, and keying on
    // the volatile instance would let another instance claim the same key.
    const scope = idempotencyScopeOf(req);
    if (!scope) return deny("actor_invalid");
    // @spec metering#lease-renewal (#1464, D606): a renewal's key is claimed
    // with the renewal's identity, the operation identity bound to the
    // evaluation it renews, so the key never stands for the operation
    // itself or for another renewal. The operation identity is unchanged.
    const opIdentity = operationIdentity(req);
    const input: ClaimInput = {
      actionClass: actionClass as string,
      scope,
      scopeDigest: idempotencyScopeDigest(scope),
      key,
      operationIdentity:
        lease.kind === "leased" && lease.renews !== undefined ? renewalClaimIdentity(opIdentity, lease.renews) : opIdentity,
      cacheKey: decisionCacheKey(req, view, modelId),
      evaluationId: decisionId,
      validUntilMs: deadline.validUntilMs,
      requester: opts.requester ?? { pep_id: "unbound", pep_epoch: `unbound:${randomUUID()}` },
      // The decision's own clock, read by the domain inside each transaction
      // it decides in, never a reading taken before an await.
      clock: () => now().getTime(),
      ...(budgetCharge !== undefined ? { budget: budgetCharge } : {}),
    };
    // @spec authzen#speculative-evaluations (#2067, D1313): a speculative
    // evaluation claims nothing and reserves nothing. Every check above ran;
    // the claim and the budget reservation inside it do not, so the preview
    // cannot see an existing claim or an exhausted counter.
    if (mode === "speculate") return permit();
    // An unreachable domain throws here: no decision, so the PEP records
    // `pdp_unreachable` and nothing executes (runtime: "MUST fail closed
    // rather than issue a permit").
    const outcome = await domain.claim(input);
    const idempotencyDenial = (reason: "duplicate_suppressed" | "idempotency_conflict", next: Record<string, unknown>): Decision => ({
      decision: false,
      context: base({ denial_reason: reason, reason, ...next }),
    });
    if (outcome.kind === "conflict") return idempotencyDenial("idempotency_conflict", { next_action: "none" });
    // @spec metering#authzen-binding, metering#metering-evidence (#816): an
    // exhausted counter is an evaluated denial, recorded with the counters it
    // metered; nothing was claimed or reserved. A binding the domain's own
    // declaration does not meter as bound is `constraint_unsupported`, and an
    // amount its unit cannot count exactly is a parameter the PDP cannot use.
    if (outcome.kind === "quota_exceeded") {
      claim.metering = outcome.metering;
      return deny("quota_exceeded");
    }
    if (outcome.kind === "budget_unsupported") return deny("constraint_unsupported");
    if (outcome.kind === "budget_amount_invalid") return deny("parameter_violation");
    if (outcome.kind === "suppressed") {
      return idempotencyDenial(
        "duplicate_suppressed",
        outcome.transient ? { next_action: "retry", retry_after: outcome.retryAfterSeconds ?? 1 } : { next_action: "none" },
      );
    }
    if (outcome.kind === "retransmission_candidate") {
      const prior = await domain.retransmit(input, outcome, opts.consumptionStatus);
      if (prior) {
        claim.retransmitted = true;
        return prior;
      }
      return idempotencyDenial("duplicate_suppressed", { next_action: "retry", retry_after: 1 });
    }
    claim.ticket = outcome.ticket;
    if (outcome.metering !== undefined) claim.metering = outcome.metering;
  }

  // @spec authzen#speculative-evaluations: a speculative evaluation opens or
  // extends no lease.
  if (lease.kind === "leased" && mode === "execute") {
    try {
      lease.commit(decisionId, deadline.validUntilMs);
    } catch (e) {
      // @spec metering#lease-renewal (#1464): no permit leaves, so the claim
      // is released, adoptable by a retry under the same key, never left held.
      claim.ticket?.release();
      delete claim.ticket;
      throw e;
    }
    // A keyed renewal's only effect is this extension: its claim settles here.
    if (claim.ticket && lease.renews !== undefined) claim.settled = LEASE_EXTENSION_OUTCOME;
  }
  return permit();
}
