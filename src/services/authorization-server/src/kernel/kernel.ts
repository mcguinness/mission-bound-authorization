/**
 * The mission-kernel (decision D30): mission records, approval events,
 * lifecycle, gating, projections, and the signed Status surface. No
 * oidc-provider types cross this boundary.
 */

import { createHash, createPublicKey, KeyObject, randomBytes, randomInt, sign } from "node:crypto";
import {
  type ActivationPolicyRef,
  type ApprovalContextManifestInput,
  authorityHash,
  canonicalize,
  COMMIT_IS_EFFECT_REASONS,
  entryOverlapsResource,
  intentHash,
  isSubsetEntryUnder,
  type JsonValue,
  NARROWING_IN_FULL,
  type NarrowingDeclaration,
  namesActions,
  proposalHash,
  type ResourceContractDeclarations,
  submissionEvidenceCommitment,
} from "@mission/core";
import { MISSION_MAX_STALE_SECONDS, RESOURCE_CONTRACTS } from "@mission/demo-data";
import {
  openStore,
  type StoreOptions,
  UniqueViolationError,
  withTransaction,
  type Database,
} from "@mission/store";
import { SignJWT, type CryptoKey } from "jose";
import {
  attachCapabilitySources,
  type CapabilitySourceResolution,
  type CapabilitySourceResolver,
  resolveFreshCapabilitySources,
} from "./capability-binding.js";
import {
  assertContainmentSelectors,
  buildContainmentEvidence,
  containmentAtEntries,
  containmentRemovalFor,
  type ContainmentEvidence,
  type ContainmentPolicy,
  type ContainmentSelector,
  mergeContainmentSelectors,
  selectorOverlapsEntry,
  UnknownProtectedEventError,
} from "./containment.js";
import {
  assertApproverMayActivate,
  assertLocalPrincipal,
  assertPolicyDigestMatches,
  assertRecordedSourceResolved,
  assertSubjectDiscipline,
  assertWithinSourceCeiling,
  bindAuthoritySourceCatalog,
  bindingOf,
  catalogAuthoritySourceResolver,
  type AuthoritySourceBinding,
  type AuthoritySourceCatalog,
  type AuthoritySourceResolution,
  type AuthoritySourceResolver,
  type BoundAuthoritySourceCatalog,
  type LocalPrincipal,
  authoritySourceOf,
  isRecognizedAuthoritySource,
  parseRecordedAuthoritySource,
  resolveApprovalSource,
  resolveCommittedSource,
  resolveRenderingSource,
  validateAuthoritySourceCatalog,
} from "./authority-source.js";
import type { DerivationPolicy, DerivedAuthority, ExpiryCeilings } from "./derive.js";
import {
  deriveAuthoritySetWithProvenance,
  isSubsetSet,
  ofDeploymentType,
  type OriginProjection,
  projectThroughEffectiveWithOrigin,
  resolveDerivationLimit,
  resolveEffectiveExpiry,
} from "./derive.js";
import {
  renderedChildMaxima,
  type RetainedChildMaximum,
  type StandingConsentMaximum,
  withinStandingConsentMaximum,
} from "./standing-consent-limit.js";
import {
  assertDischargeAuthoritiesResolvable,
  conditionCanonicalBytes,
  conditionDigest,
  DISCHARGE_RECEIPT_TYP,
  type DischargeAuthorityMapping,
  type DischargeAuthorityPolicy,
  dischargeAssertionFingerprint,
  DischargeConflictError,
  DischargeNotFoundError,
  type DischargeRequest,
  DischargeTraversalError,
  type DischargeResult,
  type DischargeTargetForm,
  entryDigest,
  mappingPermits,
  resolveConditionMapping,
  targetFormOf,
  terminalWhenOf,
} from "./discharge.js";
import { DischargeMappingPinStore } from "./discharge-pin-store.js";
import {
  type AuthoritySourceReconciliation,
  reconcileSourceBindings,
} from "./source-binding-reconciliation.js";
import { SourceBindingStore } from "./source-binding-store.js";
import { DischargeSelectorStore } from "./discharge-selector-store.js";
import type { DelegateCandidate } from "./delegate-matcher.js";
import {
  DENY_ALL_DELEGATION_POLICY,
  type DelegationAuthorizationPolicy,
  type DelegationCandidate,
  delegateEligibility,
  type EligibilityOutcome,
  readOrigin,
  type RetainedOrigin,
  retainedOrigins,
} from "./eligibility-provenance.js";
import {
  type ChildActorParent,
  type ChildCreationAuthorizationPolicy,
  DENY_ALL_CHILD_CREATION_POLICY,
} from "./child-actor-eligibility.js";
import { justifyingIndex } from "./child-delegation.js";
import type { CarryoverEntryPair, CarryoverMap } from "./carryover.js";
import {
  DEFAULT_DISCHARGE_EVENT_TTL_S,
  DischargeEventStore,
  type DischargeEventAudit,
  type DischargeEventKey,
  type StoredDischargeEvent,
} from "./lifecycle-idempotency.js";
import {
  type DerivationReservation,
  type DerivationReservationResult,
  DerivationReservationStore,
} from "./derivation-reservations.js";
import { INTERACTION_TTL_S, PROVIDER_CLOCK_TOLERANCE_S } from "./interaction-lifetime.js";
import { type DurableCommitSubscriber, LifecycleOutbox } from "./lifecycle-outbox.js";
import {
  DEFAULT_AUDIT_RETENTION_S,
  DEFAULT_CLOCK_SKEW_S,
  MissionIdReuseError,
  MissionTombstoneStore,
  type TombstoneRetentionInputs,
} from "./tombstones.js";
import type { ActivationPolicyRegistry } from "./activation-policy.js";
import {
  type ActivationPolicyCommitmentCheck,
  ActivationPolicySnapshotStore,
  committedActivationPolicy,
  type EvaluatedActivationPolicy,
} from "./activation-policy-snapshots.js";
import { DrawdownPolicyPinStore } from "./drawdown-policy-pins.js";
import { JoinEvidenceStore } from "./join-evidence-store.js";
import { CredentialAssociationStore } from "./credential-associations.js";
import { type ApprovalGovernanceRecord, ApprovalGovernanceRecordStore, signApprovalGovernanceRecord } from "./approval-governance.js";
import {
  assertDirectApprovalRecord,
  buildDirectApprovalRecord,
  type DirectApprovalAuthentication,
  type DirectApprovalInputs,
  DirectApprovalRecordStore,
  type DirectApprovalRule,
  directApprovalRuleRef,
  evaluateDirectApprovalRule,
  parseDirectApprovalRule,
  type RegisteredDirectApprovalRule,
} from "./direct-approval-record.js";
import {
  type GovernedPolicyApprovalConfig,
  GovernedPolicyConsentStore,
  validateGovernedPolicyApprovalConfig,
} from "./governed-policy-approval.js";
import { BoundGrantIndexWriteError, MissionBoundGrantStore } from "./mission-bound-grant-store.js";
import { DispatchHandoffStore } from "./dispatch-handoff-store.js";
import { ContinuationStore } from "./continuation-store.js";
import {
  guardKernelStore,
  type RecoveryGuard,
  type RecoveryUncertainError,
  refuseUnwitnessedOpen,
  witnessSharesStoreTree,
} from "./recovery-witness.js";
import { newMissionId } from "./mission-id.js";
import {
  assertRenewalFor,
  type MissionRenewal,
  REFRESH_RENEWAL,
  type RenewalForm,
  renewalColumns,
  renewalFromColumns,
} from "./renewal.js";
import { resolvedAnchors } from "./anchors.js";
import { intentAnchorOf, type IntentRequirement, requestedCeilings } from "./intent-extension.js";
import {
  assertDirectAdjudicationHuman,
  assertDirectBasisConsistent,
  isRecognizedApprovalBasisType,
} from "./approval-basis.js";
import { recordExtensionsJson, storedExtensionMembers } from "./record-extensions.js";
import {
  assembleResourceContracts,
  assertCarriedContractsResolvable,
  assertProposedContractsCurrent,
} from "./resource-contract.js";
import {
  type CeilingConsent,
  ceilingMembersOf,
  consentCeiling,
  consentedDrawdownPolicy,
  decideDrawdown,
  type DrawdownFallbackReason,
  DrawdownRefusal,
  type DrawdownGovernanceReason,
  gatherDrawdownInputs,
  type ProgressiveDrawdownOptions,
  serializeCeiling,
} from "./progressive.js";
import {
  assertDrawdownRecord,
  buildDrawdownRecord,
  consentProvenanceOf,
  DrawdownApprovalRecordStore,
  drawdownGovernanceGate,
  type DrawdownRecordingRule,
  drawdownRecordingRuleRef,
  type DrawdownRecordInputs,
  parseDrawdownRecordingRule,
  type RegisteredDrawdownRecordingRule,
  ruleWriteSeparation,
} from "./drawdown-approval-record.js";
import { type DeploymentDefinedTypes, deploymentTypesViolation } from "./authorization-details-metadata.js";
import { StandingPaymentStore } from "./standing-payment.js";
import { TemplateApprovalRecordStore } from "./template-approval-record.js";
import {
  ExpiryPassedError,
  IntentError,
  type IntentIntakeOptions,
  type IntentSubmissionAcceptedReference,
  type IntentSubmissionEvidenceTypes,
  type IntentSubmissionPresenter,
  provisionalIntentHash,
  resumeRecordedIntentSubmissionEvidence,
  type SubmissionAdmission,
  type SubmissionEvidenceBounds,
  type SubmissionIntakeOptions,
  validateAuthorityProposal,
  validateMissionIntent,
  validateMissionIntentSubmission,
  verifyIntentSubmissionEvidence,
} from "./intent.js";
import {
  signStatusListToken,
  STATUS_LIST_SIZE,
  type StatusEntry,
  STATUS_UNAVAILABLE,
  stateToBit,
  statusListUri,
} from "./status-list.js";
import {
  type ApprovalBasis,
  type ApprovalBasisCeilingDrawdown,
  type ApprovalBasisDirect,
  type AuthorityEntry,
  type AuthoritySource,
  type ContainmentEventRecord,
  type DischargedEntry,
  type IntentSubmissionEvidenceEntry,
  type IntentSubmissionEvidenceFact,
  isActivatingCommit,
  LEGAL_TRANSITIONS,
  type LifecycleCommit,
  type LifecycleOperation,
  type PersistedLifecycleCommit,
  type MissionClaim,
  type MissionContainment,
  type MissionIntent,
  type MissionIntentSubmission,
  type MissionRecord,
  type MissionState,
  type ParentRef,
  type RecordedAuthoritySource,
  type ScheduleRequest,
  type SuspensionSchedule,
  type TemplateRef,
  type AttributedOperation,
  type AttributionInput,
  type LineageRevocationSource,
  type TransitionActingParty,
  type TransitionAttribution,
  TERMINAL_STATES,
  type TerminalWhenCondition,
  type Termination,
  isApproverAuthentication,
  type ApproverAuthentication,
} from "./types.js";
import {
  LEGACY_TERMINAL_REASONS,
  normalizeStoredLifecycle,
  parentTerminatedTermination,
  UNKNOWN_TERMINATION_REASON,
} from "./termination.js";

/**
 * @spec status#as-metadata, discharge#discharge-receipt — the JWS algorithm
 * this AS signs the Mission Status Response shape and the Discharge Receipt
 * with (its Status key). Published as `mission_status_signing_alg_values_supported`
 * wherever either can be served, so a consumer checks `alg` against discovery.
 */
export const STATUS_SIGNING_ALG = "ES256";

/** The most lapsed approval reservations one reservation prunes (#1922). */
export const APPROVAL_RESERVATION_PRUNE_BATCH = 100;

/**
 * The interval facility the scheduled sweep ({@link MissionKernel.scheduleSweep})
 * runs on. The default is the process's own; a test injects a controlled one.
 */
export interface SweepTimers {
  every(tick: () => void, intervalMs: number): unknown;
  clear(handle: unknown): void;
}

/** A process interval, unreferenced so the sweep never holds the process open. */
export const SYSTEM_SWEEP_TIMERS: SweepTimers = {
  every: (tick, intervalMs) => {
    const handle = setInterval(tick, intervalMs);
    handle.unref();
    return handle;
  },
  clear: (handle) => clearInterval(handle as ReturnType<typeof setInterval>),
};

/** How often the scheduled sweep runs when the deployment names no interval: once a minute. */
export const DEFAULT_SWEEP_INTERVAL_MS = 60_000;

/** The longest interval a process timer honors: a longer one fires at once. */
const MAX_SWEEP_INTERVAL_MS = 2 ** 31 - 1;

/**
 * @spec mission-base#approval (#2095): how the Approver of a decision
 * authenticated it: the browser approval session (`interactive`) or a trusted
 * approval service (`service`).
 */
export type ApprovalChannel = "interactive" | "service";

/**
 * @spec mission-base#approval (#2095): the authorization response an approval
 * interaction ended with, as recorded for a repeat of its decision: a
 * redirect (its status and Location), or a `form_post` page (its status, its
 * HTML and any Content-Security-Policy it was sent with).
 */
export type RecordedAuthorizationResponse =
  | { status: number; location: string }
  | { status: number; html: string; contentSecurityPolicy?: string };

function recordedAuthorizationResponse(json: string): RecordedAuthorizationResponse | undefined {
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    return undefined;
  }
  const r = value as Record<string, unknown> | null;
  if (!r || typeof r !== "object" || !Number.isSafeInteger(r.status)) return undefined;
  if (typeof r.location === "string") return { status: r.status as number, location: r.location };
  if (typeof r.html !== "string") return undefined;
  if (r.contentSecurityPolicy !== undefined && typeof r.contentSecurityPolicy !== "string") return undefined;
  return {
    status: r.status as number,
    html: r.html,
    ...(typeof r.contentSecurityPolicy === "string" ? { contentSecurityPolicy: r.contentSecurityPolicy } : {}),
  };
}

/** Retry budget for random Status List index allocation on UNIQUE collision. */
const STATUS_INDEX_MAX_ATTEMPTS = 16;

/**
 * @spec status#mission-status-caching — the default Status response lifetime,
 * seconds. Every value, requested or default, is capped at the advertised
 * `mission_max_stale_seconds` inside {@link MissionKernel.signedStatus}.
 */
const DEFAULT_STATUS_FRESHNESS_SECONDS = 60;

/**
 * @spec mission-base#lineage (#2095, D1411): how long a claim on a `none`
 * Mission's first response may stay uncounted before another presentation
 * takes it over ({@link MissionKernel.claimFirstDelivery}). A claim whose
 * derivation was counted is never taken over.
 */
export const FIRST_DELIVERY_CLAIM_STALE_S = 60;

/**
 * Who a `none` Mission's first response goes to: its client, or the
 * Dispatcher a template instance is delivered to before its Agent redeems it.
 */
export type FirstDeliveryChannel = "client" | "dispatcher";

/**
 * @spec mission-base#lineage (#2095, D1411): a mint whose claim on a `none`
 * Mission's first response was taken over, refused at the count, so it
 * counts nothing and issues nothing.
 */
export class FirstDeliveryClaimLostError extends Error {}

/**
 * @spec status#lifecycle-authorization, mission-base#management (D1478 K5),
 * mission-base#lifecycle (D1480): who or what committed each transition the
 * kernel attributes ({@link TransitionAttribution}). A request names its
 * acting party, and a supersession also the approval decision's accountable
 * party; a schedule names the party that committed it; reuse names none.
 */
const TRANSITION_ATTRIBUTIONS_TABLE = `CREATE TABLE IF NOT EXISTS mission_transition_attributions (
  mission_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  operation TEXT NOT NULL,
  cause TEXT NOT NULL CHECK (cause IN ('request', 'schedule', 'reuse')),
  acting_party TEXT,
  acting_party_kind TEXT,
  authorized_by TEXT,
  committed_at TEXT NOT NULL,
  PRIMARY KEY (mission_id, version),
  CHECK (
    (cause = 'request' AND acting_party IS NOT NULL AND acting_party_kind IS NOT NULL) OR
    (cause = 'schedule' AND acting_party IS NULL AND acting_party_kind IS NULL AND authorized_by IS NOT NULL) OR
    (cause = 'reuse' AND acting_party IS NULL AND acting_party_kind IS NULL AND authorized_by IS NULL)
  )
) STRICT;`;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS kernel_issuer (
  k INTEGER PRIMARY KEY CHECK (k = 1),
  issuer TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS missions (
  id TEXT PRIMARY KEY,
  issuer TEXT NOT NULL,
  state TEXT NOT NULL,
  intent_json TEXT,
  proposed_authority_json TEXT,
  authority_set_json TEXT NOT NULL,
  intent_hash TEXT,
  proposal_hash TEXT,
  authority_hash TEXT,
  subject_iss TEXT NOT NULL,
  subject_sub TEXT NOT NULL,
  approver_iss TEXT NOT NULL,
  approver_sub TEXT NOT NULL,
  approval_basis_json TEXT NOT NULL,
  authority_source_json TEXT NOT NULL,
  client_id TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  approval_event_id TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  derivation_limit INTEGER,
  derivation_count INTEGER NOT NULL DEFAULT 0,
  grant_id TEXT,
  status_list_idx INTEGER UNIQUE,
  predecessor TEXT,
  successor TEXT,
  related_to TEXT,
  carried_to TEXT,
  parent_id TEXT,
  parent_json TEXT,
  template_id TEXT,
  template_json TEXT,
  projected_from TEXT,
  containment_json TEXT,
  discharged_json TEXT,
  submission_evidence_json TEXT,
  termination_json TEXT,
  ceiling_json TEXT,
  schedule_json TEXT,
  eligibility_provenance_json TEXT,
  child_actor_provenance_json TEXT,
  approved_audiences_json TEXT,
  extensions_json TEXT,
  child_derivation_maxima_json TEXT,
  approver_authentication_json TEXT,
  renewal_form TEXT,
  ending_authorization_json TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS none_first_deliveries (
  mission_id TEXT NOT NULL,
  channel TEXT NOT NULL,
  claim TEXT NOT NULL,
  claimed_at INTEGER NOT NULL,
  counted INTEGER NOT NULL DEFAULT 0,
  response_json TEXT,
  jkt TEXT,
  exp INTEGER,
  PRIMARY KEY (mission_id, channel)
) STRICT;
CREATE TABLE IF NOT EXISTS approval_reservations (
  approval_event_id TEXT PRIMARY KEY,
  approver_iss TEXT NOT NULL,
  approver_sub TEXT NOT NULL,
  subject_iss TEXT NOT NULL,
  subject_sub TEXT NOT NULL,
  client_id TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  decision TEXT,
  channel TEXT,
  outcome_json TEXT,
  outcome_expires_at TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS approval_reservations_created_at ON approval_reservations (created_at);
CREATE TABLE IF NOT EXISTS lineage_revocations (
  grant_id TEXT PRIMARY KEY,
  requested_at TEXT NOT NULL,
  cause TEXT,
  operation TEXT,
  acting_party TEXT,
  acting_party_kind TEXT
) STRICT;
${TRANSITION_ATTRIBUTIONS_TABLE}
CREATE TABLE IF NOT EXISTS approval_decision_provenance (
  mission_id TEXT PRIMARY KEY,
  approval_event_id TEXT NOT NULL,
  channel TEXT NOT NULL CHECK (channel IN ('interactive', 'service')),
  service_principal TEXT,
  decided_at TEXT NOT NULL,
  CHECK ((channel = 'service') = (service_principal IS NOT NULL))
) STRICT;
`;

/**
 * @spec mission-base#approval (#2095): what decided a direct approval
 * ({@link MissionKernel.approvalDecisionProvenance}).
 */
export interface ApprovalDecisionProvenance {
  approval_event_id: string;
  /** `interactive`: the Approver's browser login; `service`: an authenticated headless approval service. */
  channel: "interactive" | "service";
  /** The headless approval service's registered principal identifier; absent for a browser decision. */
  service?: string;
  decided_at: string;
}

/**
 * The channel and service of a direct approval decision. A browser decision
 * names no service, and a headless one must name the service that made it:
 * anything else is refused, and no Mission is created.
 */
function decisionProvenanceOf(
  authentication: DirectApprovalAuthentication,
  service: string | undefined,
): { channel: "interactive" | "service"; service?: string } {
  if (authentication.interactive) {
    if (service !== undefined) throw new Error("a browser approval decision names no approval service");
    return { channel: "interactive" };
  }
  if (typeof service !== "string" || !service) {
    throw new Error("a headless approval decision names the approval service that made it");
  }
  return { channel: "service", service };
}

/** Tables that hold no Mission state: the issuer record itself and the recovery marker. */
const OWNERSHIP_UNSCANNED = new Set(["kernel_issuer", "recovery_marker"]);

/**
 * @spec control-plane#isolation (#1748): one issuer owns a kernel database,
 * recorded in `kernel_issuer`, and an open under any other issuer is refused
 * before anything is written. A store with no record is bound only as its own
 * state allows: an empty store to the issuer that opens it; a populated store
 * (one written before the record existed) only to the one issuer its state
 * names, in every `issuer` column and the source bindings' `deployment`. State
 * naming another issuer, several issuers or none is refused, and the store is
 * left as it was.
 */
function bindKernelIssuer(db: Database, issuer: string): void {
  const bound = db.prepare("SELECT issuer FROM kernel_issuer WHERE k = 1").get() as { issuer: string } | undefined;
  if (bound !== undefined) {
    if (bound.issuer !== issuer) {
      throw new KernelIssuerMismatchError(`the kernel store belongs to ${bound.issuer}, not ${issuer}`);
    }
    return;
  }
  const { populated, issuers } = recordedOwnership(db);
  if (populated && !(issuers.size === 1 && issuers.has(issuer))) {
    throw new KernelIssuerMismatchError(
      issuers.size === 0
        ? `the kernel store has no issuer record and holds state naming no issuer, so it opens under no issuer, ${issuer} included`
        : `the kernel store has no issuer record and holds state naming ${[...issuers].sort().join(", ")}, so it cannot be bound to ${issuer}`,
    );
  }
  db.prepare("INSERT INTO kernel_issuer (k, issuer) VALUES (1, ?)").run(issuer);
}

/**
 * Whether any table other than the issuer record and the marker holds a row,
 * and every issuer those rows name. Reads only.
 */
function recordedOwnership(db: Database): { populated: boolean; issuers: Set<string> } {
  const tables = (
    db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all() as Array<{
      name: string;
    }>
  )
    .map((t) => t.name)
    .filter((name) => !OWNERSHIP_UNSCANNED.has(name));
  let populated = false;
  const issuers = new Set<string>();
  for (const table of tables) {
    const quoted = `"${table.replaceAll('"', '""')}"`;
    if (db.prepare(`SELECT 1 FROM ${quoted} LIMIT 1`).get() === undefined) continue;
    populated = true;
    const columns = new Set(
      (db.prepare("SELECT name FROM pragma_table_info(?)").all(table) as Array<{ name: string }>).map((c) => c.name),
    );
    const column = columns.has("issuer") ? "issuer" : table === "authority_source_bindings" ? "deployment" : undefined;
    if (column === undefined) continue;
    for (const row of db.prepare(`SELECT DISTINCT ${column} AS issuer FROM ${quoted}`).all() as Array<{ issuer: unknown }>) {
      issuers.add(String(row.issuer));
    }
  }
  return { populated, issuers };
}

/**
 * The Child Mission Carryover correlation columns are additive, and `openStore`
 * only ever runs `CREATE TABLE IF NOT EXISTS`, so a kernel database created
 * before them (a file-backed store opened again after the upgrade) keeps the
 * older `missions` table and every approval INSERT naming `related_to` fails.
 * They are added in place here, each guarded by a `PRAGMA table_info` snapshot
 * so a second open is a no-op rather than a duplicate-column error. Precedent:
 * the Mission Signals outbox key migration, and the lifecycle-response
 * retention columns.
 */
function migrateMissions(db: Database): void {
  const columns = new Set(
    (db.prepare("PRAGMA table_info(missions)").all() as Array<{ name: string }>).map((c) => c.name),
  );
  // @spec child-delegation#carryover-records — both are nullable correlation
  // strings with no default, so no existing row's meaning changes: a Mission
  // that predates carryover correlates to nothing and is carried to nothing.
  if (!columns.has("related_to")) {
    db.exec("ALTER TABLE missions ADD COLUMN related_to TEXT");
  }
  if (!columns.has("carried_to")) {
    db.exec("ALTER TABLE missions ADD COLUMN carried_to TEXT");
  }
  // @spec mission#termination: the `termination` object, written once in
  // the same statement that sets `state = 'terminated'` and never updated.
  // Nullable with no default: a row that predates it is normalized on read
  // (rowToRecord) from its legacy state and the `successor` / `carried_to`
  // columns, which stay readable for exactly those rows.
  if (!columns.has("termination_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN termination_json TEXT");
  }
  // @spec progressive#progressive-authorization: the consented ceiling and
  // its commitment, written once at creation. Nullable with no default: a
  // row without it carries no ceiling, so it has no progressive authorization.
  if (!columns.has("ceiling_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN ceiling_json TEXT");
  }
  // @spec status#mission-lifecycle-endpoint ("Operations"): the current
  // suspension schedule. Nullable with no default: a row that predates it
  // holds no schedule, which is what it always meant.
  if (!columns.has("schedule_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN schedule_json TEXT");
  }
  // @spec resource-access#delegate-eligibility (#1275): each approved entry's
  // eligibility origin, written once at creation. Nullable with no default: a
  // row that predates it retains no provenance, so its delegable entries
  // narrow out of every delegated token rather than being guessed.
  if (!columns.has("eligibility_provenance_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN eligibility_provenance_json TEXT");
  }
  // @spec child-delegation#fanout (#1304, D486): each approved entry's
  // child-actor eligibility origin, written once at creation, apart from the
  // delegate origin. Nullable with no default and no backfill: a row that
  // predates it retains no origin, so no child is created or carried under
  // its entries rather than one being guessed from the entry's list.
  if (!columns.has("child_actor_provenance_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN child_actor_provenance_json TEXT");
  }
  // @spec mission#transformation-capabilities (#1503 finding 7): each
  // approved entry's original approved audience, written once at creation.
  // Nullable with no default and no backfill: a row that predates it retains
  // no association, so it approves no audience rather than one being read
  // from the mapping current at issuance.
  if (!columns.has("approved_audiences_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN approved_audiences_json TEXT");
  }
  // @spec mission#mission-record (#1923): the record's unrecognized top-level
  // members, written once at creation and never updated. Nullable with no
  // default and no backfill: a row that predates it kept no such member, so
  // it reads back with none.
  if (!columns.has("extensions_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN extensions_json TEXT");
  }
  // @spec derivation-limits#effective-limit, child-delegation#derivation-budget
  // (#2026, D1249): the per-child derivation maximum each entry's approval
  // rendered, written once at creation. Nullable with no default and no
  // backfill: a row that predates it retains no figure, so no child is
  // created under an entry that takes the deployment's figure until a fresh
  // human approval retains one. Nothing is read from the current deployment
  // policy, the row's own `derivation_limit` or its `policy_version` in its
  // place, and the stored approval is never rewritten.
  if (!columns.has("child_derivation_maxima_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN child_derivation_maxima_json TEXT");
  }
  // @spec approval-ceremony#record (#2095): the Approver's achieved
  // authentication, written once at creation. Nullable with no backfill: a
  // row that predates it records none, and nothing reconstructs it.
  if (!columns.has("approver_authentication_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN approver_authentication_json TEXT");
  }
  // @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409): the
  // renewal form and the ending authorization, written once at creation. Nullable
  // with no backfill: a row that predates them was created `refresh`, which
  // is how it reads back.
  if (!columns.has("renewal_form")) {
    db.exec("ALTER TABLE missions ADD COLUMN renewal_form TEXT");
  }
  if (!columns.has("ending_authorization_json")) {
    db.exec("ALTER TABLE missions ADD COLUMN ending_authorization_json TEXT");
  }
  // @spec mission#record-content-members, mission#integrity-anchors (#1917,
  // D1061): after every additive step, so the rebuilt table has every column.
  rebuildMissionsWithNullableAnchors(db);
}

/**
 * @spec mission-base#approval, commitments#approval-event (#2095): the
 * authorization response that ended an approval interaction, kept on its
 * approval event's row so a retried or duplicate delivery of the decision
 * receives it. Additive and nullable with no backfill, each guarded by a
 * `PRAGMA table_info` snapshot as {@link migrateMissions} is: a row that
 * predates them records no outcome, so a repeat of its decision is refused
 * as an unknown interaction is.
 */
const APPROVAL_OUTCOME_COLUMNS = ["decision", "channel", "outcome_json", "outcome_expires_at"] as const;

function migrateApprovalReservations(db: Database): void {
  const columns = new Set(
    (db.prepare("PRAGMA table_info(approval_reservations)").all() as Array<{ name: string }>).map((c) => c.name),
  );
  for (const column of APPROVAL_OUTCOME_COLUMNS) {
    if (!columns.has(column)) db.exec(`ALTER TABLE approval_reservations ADD COLUMN ${column} TEXT`);
  }
}

/**
 * @spec mission-base#lifecycle (D1480 KF1): the staged source of a lineage
 * revocation, added to a store created before it. Nullable with no backfill:
 * a revocation staged before them commits with no attribution.
 */
const LINEAGE_SOURCE_COLUMNS = ["cause", "operation", "acting_party", "acting_party_kind"] as const;

function migrateLineageRevocations(db: Database): void {
  const columns = new Set(
    (db.prepare("PRAGMA table_info(lineage_revocations)").all() as Array<{ name: string }>).map((c) => c.name),
  );
  for (const column of LINEAGE_SOURCE_COLUMNS) {
    if (!columns.has(column)) db.exec(`ALTER TABLE lineage_revocations ADD COLUMN ${column} TEXT`);
  }
}

/**
 * @spec mission-base#lifecycle (D1480): a store created under D1478 K5's
 * attribution table admits only the `request` and `schedule` causes and no
 * accountable party beside a request's acting party. SQLite cannot change a
 * CHECK in place, so such a table is rebuilt once, in one transaction, under
 * {@link TRANSITION_ATTRIBUTIONS_TABLE}, with every row copied unchanged and
 * the count checked before the commit. A table already admitting `reuse` is
 * left as it is.
 */
function rebuildTransitionAttributions(db: Database): void {
  const stored = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'mission_transition_attributions'")
    .get() as { sql: string } | undefined;
  if (!stored || stored.sql.includes("'reuse'")) return;
  const columns = "mission_id, version, operation, cause, acting_party, acting_party_kind, authorized_by, committed_at";
  withTransaction(db, () => {
    const before = (db.prepare("SELECT COUNT(*) AS n FROM mission_transition_attributions").get() as { n: number }).n;
    db.exec("ALTER TABLE mission_transition_attributions RENAME TO mission_transition_attributions_prior");
    db.exec(TRANSITION_ATTRIBUTIONS_TABLE);
    db.exec(`INSERT INTO mission_transition_attributions (${columns}) SELECT ${columns} FROM mission_transition_attributions_prior`);
    db.exec("DROP TABLE mission_transition_attributions_prior");
    const after = (db.prepare("SELECT COUNT(*) AS n FROM mission_transition_attributions").get() as { n: number }).n;
    if (after !== before) throw new Error("the rebuilt attribution table does not hold every prior row");
  });
}

/**
 * The columns an earlier store declares NOT NULL: the two anchor columns of a
 * store created before #1917, and `intent_json` of every store created before
 * a Mission could omit its Intent (#2095, D1415).
 */
const NULLABLE_ANCHOR_COLUMNS = ["intent_json", "intent_hash", "authority_hash"] as const;

type ColumnInfo = { cid: number; name: string; type: string; notnull: number; dflt_value: unknown; pk: number };

/**
 * @spec mission#record-content-members, mission#integrity-anchors (#1917,
 * D1061): the anchors are OPTIONAL record members, so a deployment that does
 * not retain them stores NULL. SQLite cannot drop a NOT NULL constraint in
 * place, so a store created with the earlier schema is rebuilt once, inside
 * one transaction: create the new table, copy every row with its rowid, drop
 * the old table, rename the new one, recreate the old table's indexes and
 * triggers. The new table's DDL is the stored DDL with only those columns'
 * NOT NULL clauses removed, so every other column, the PRIMARY KEY, both
 * UNIQUE constraints, the defaults, any foreign key and STRICT are kept
 * exactly; the rebuilt column list is checked against the old one before the
 * commit. Guarded by `PRAGMA table_info`: a store none of whose
 * {@link NULLABLE_ANCHOR_COLUMNS} is NOT NULL (a new store, or a second open)
 * is left as it is. Every stored value, the anchors and Intents included, is
 * copied unchanged.
 *
 * @spec intent#record (#2095, D1415): a base-only Mission records no Intent,
 * so `intent_json` is NULL for it; a store whose `intent_json` is NOT NULL is
 * rebuilt the same way, once, whether or not its anchors already are
 * nullable.
 */
function rebuildMissionsWithNullableAnchors(db: Database): void {
  const before = db.prepare("PRAGMA table_info(missions)").all() as ColumnInfo[];
  if (!NULLABLE_ANCHOR_COLUMNS.some((column) => before.find((c) => c.name === column)?.notnull === 1)) return;
  const stored = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'missions'").get() as
    | { sql: string }
    | undefined;
  if (!stored) throw new Error("the missions table has no stored definition to rebuild from");
  let ddl = stored.sql.replace(/^CREATE TABLE\s+("?)missions\1\s*\(/i, "CREATE TABLE missions_rebuild (");
  if (ddl === stored.sql) throw new Error("the missions table definition is not in the expected form");
  for (const column of NULLABLE_ANCHOR_COLUMNS) {
    if (before.find((c) => c.name === column)?.notnull !== 1) continue;
    const clause = new RegExp(`(\\b${column}\\s+TEXT)\\s+NOT\\s+NULL\\b`, "i");
    if (!clause.test(ddl)) throw new Error(`the missions table definition declares ${column} in an unexpected form`);
    ddl = ddl.replace(clause, "$1");
  }
  // Every index and trigger on the table (an automatic index has no SQL: the
  // table's own PRIMARY KEY and UNIQUE constraints recreate it).
  const dependents = db
    .prepare("SELECT type, name, sql FROM sqlite_master WHERE tbl_name = 'missions' AND type IN ('index', 'trigger') AND sql IS NOT NULL")
    .all() as Array<{ type: string; name: string; sql: string }>;
  const columnList = before.map((c) => `"${c.name.replaceAll('"', '""')}"`).join(", ");
  // Foreign key enforcement cannot change inside a transaction; it is off for
  // the rebuild, checked before the commit, and restored afterwards.
  const foreignKeys = db.pragma("foreign_keys", { simple: true }) === 1;
  if (foreignKeys) db.pragma("foreign_keys = OFF");
  try {
    withTransaction(db, () => {
      db.exec(ddl);
      db.exec(`INSERT INTO missions_rebuild (rowid, ${columnList}) SELECT rowid, ${columnList} FROM missions`);
      db.exec("DROP TABLE missions");
      db.exec("ALTER TABLE missions_rebuild RENAME TO missions");
      for (const dependent of dependents) db.exec(dependent.sql);
      const after = db.prepare("PRAGMA table_info(missions)").all() as ColumnInfo[];
      const expected = before.map((c) =>
        (NULLABLE_ANCHOR_COLUMNS as readonly string[]).includes(c.name) ? { ...c, notnull: 0 } : c,
      );
      if (JSON.stringify(after) !== JSON.stringify(expected)) {
        throw new Error("the rebuilt missions table does not match the original apart from the nullable columns");
      }
      if (foreignKeys && (db.prepare("PRAGMA foreign_key_check").all() as unknown[]).length > 0) {
        throw new Error("the missions rebuild would leave a foreign key violation");
      }
    });
  } finally {
    if (foreignKeys) db.pragma("foreign_keys = ON");
  }
}

export class LifecycleConflictError extends Error {}
/**
 * @spec status#mission-status-errors: the referenced Mission does not exist at
 * this issuer. Typed so a surface can tell an unknown reference (`not_found`)
 * from a backend failure (`unavailable`) without matching message text.
 */
export class MissionNotFoundError extends Error {}
/**
 * @spec status#idempotency: a lifecycle request's `expected_version` differs
 * from the Mission's current state version (`stale_version`, HTTP 409).
 */
export class StaleVersionError extends Error {}

/** A kernel store opened under an issuer other than the one that owns it (#1748). */
export class KernelIssuerMismatchError extends Error {}
/** An `expected_version` for a stale-version message: a canonical numeral beyond any state version is carried as Infinity (#1724 C6). */
function staleVersionLabel(expected: number): string {
  return Number.isFinite(expected) ? String(expected) : "beyond any state version";
}
/**
 * @spec status#mission-lifecycle-endpoint ("Operations") (#1659, D771): a due
 * schedule's transition could not be persisted, and a re-read shows no other
 * request committed it or replaced the schedule. A decision never reports the
 * pre-deadline state in its place: the Status operation answers `unavailable`
 * and issuance fails closed.
 */
export class MissionStateUnavailableError extends Error {}
/**
 * @spec control-plane#fresh-observation — raised only under the OPTIONAL
 * `strictObservationWatermark` policy: state advanced between the observation
 * point and delivery, and this deployment chose refusal over delivering a
 * still-valid older observation.
 */
export class ObservationWatermarkError extends Error {}
export class GateError extends Error {
  constructor(
    readonly reason:
      | "mission_not_active"
      | "mission_expired"
      | "derivation_cap_exhausted"
      // @spec issuance-grant#effective-set-projection (#617 review 2) — an
      // empty effective set is refused BY ITS CAUSE: `authority_contained`
      // only where Containment CAUSALLY removed the authority,
      // `authority_exhausted` where the Mission has nothing to derive with the
      // overlay taken away. Both refuse `invalid_grant` at the wire; the
      // Containment denial reason rides only the former.
      | "authority_contained"
      | "authority_exhausted"
      // @spec control-plane#serialization (issue #250, owner review) — the
      // operation identity was settled by an authoritative NON-acceptance and
      // its count was returned. That identity is TERMINAL: retrying it would
      // mint a second artifact for one operation, off a count nobody holds.
      | "operation_refunded"
      // @spec runtime#input-authority-dependency (#830, D798): a declared
      // authority dependency the Mission relies on is not established. It
      // carries no `mission_error`. `failure` names the kind (#2095, D1378):
      // known state (`withdrawn`, `invalidated`) refuses `invalid_grant`, or
      // `invalid_request` at a Token Exchange, and state the gate cannot
      // establish refuses 503 at the token endpoint.
      | "authority_dependency",
    message: string,
    /** @spec runtime#input-authority-dependency: the dependency failure kind, on an `authority_dependency` refusal. */
    readonly failure?: string,
  ) {
    super(message);
  }
}

export interface ApproveInput {
  /**
   * @spec intent#record, mission-base#requesting (#2095, D1415): the Mission
   * Intent the client submitted, recorded with its anchor; absent for a
   * base-only Mission request, which then needs `requestedLifetimeS`.
   */
  intent?: MissionIntent;
  /**
   * @spec mission#authority-proposal — the client-submitted
   * `authorization_details` array (already validated at intake), recorded on
   * the Mission exactly as submitted and committed by `proposal_hash`. Absent
   * (or empty) means no proposal was submitted: template-mode derivation, and
   * the record carries neither `proposed_authority` nor `proposal_hash`.
   */
  proposedAuthority?: AuthorityEntry[];
  /**
   * @spec mission#derivation-modes, mission#scope-projection: the entries the
   * request's `scope` values stand for at a `scope`-only target
   * (`requestedScopeEntries`). Used only when no proposal was submitted, as
   * the configured-mapping key; not a proposal, so never recorded or hashed
   * as one.
   */
  requestedScope?: AuthorityEntry[];
  subject: { iss: string; sub: string };
  approver: { iss: string; sub: string };
  /**
   * @spec approval-governance#assertion-authority (#1470): the authentication
   * the approval surface verified for the Approver, never anything the client
   * sent. Read only where direct approval recording is configured, which
   * refuses an approval without it.
   */
  authentication?: DirectApprovalAuthentication;
  /**
   * @spec mission-base#approval (#2095): the approval service whose
   * authenticated request made a headless decision (its registered principal
   * identifier), with `authentication.interactive` false; absent for a
   * browser decision. Kept with the Mission apart from its record
   * ({@link MissionKernel.approvalDecisionProvenance}).
   */
  decisionService?: string;
  clientId: string;
  approvalEventId: string;
  /**
   * @spec mission#intent-submission-evidence — the VERIFIED evidence facts to
   * record on the Mission (provenance metadata outside all integrity
   * anchors; see {@link MissionRecord.submission_evidence}). Absent or empty
   * means none verified — always the case today, with no registered types.
   */
  submissionEvidence?: IntentSubmissionEvidenceFact[];
  /**
   * @spec capability-binding#capability-source-binding — the validating
   * server's TRUSTED CATALOG RESOLUTION for this approval: one outcome per
   * catalog-sourced `(resource, action)` pair of the derived set. Verified
   * facts, produced by the AS approval path from configured trusted catalogs,
   * exactly as `submissionEvidence` is: the client's proposal never supplies
   * them, and a client-supplied digest is never authoritative. Absent means no
   * action was resolved as catalog-sourced, and every derived entry keeps the
   * member absent.
   */
  capabilityResolution?: CapabilitySourceResolution[];
  /**
   * @spec mission#approval-event (step 7) (#916) — the provider grant, already
   * saved, that this approval binds. The record commits with it as its
   * `grant_id`, so the Mission is never committed unbound, and a repeated
   * decision (the same `approvalEventId`) that names another grant is refused
   * rather than rebinding the Mission.
   */
  grantId?: string;
  /**
   * @spec progressive#progressive-authorization: the authority ceiling and
   * drawdown policy the Approver consented at this approval event, from the
   * authenticated approval surface, never from the client. The drawdown
   * policy's `digest` is minted here from the snapshot this issuer holds.
   * Absent: the Mission has no progressive authorization.
   */
  ceiling?: CeilingConsent;
  /**
   * @spec mission#approval-context-changes (#1446, D583): the effective
   * `expires_at` the approval rendering showed, a ceiling on the one this
   * approval commits, so a lifetime measured from the decision never commits
   * a later expiry than the Approver saw. Absent: no rendering bounds it.
   */
  renderedExpiresAt?: string;
  requestedLifetimeS?: number;
}

/**
 * @spec mission#approval-event (steps 2-3) (#916) — everything an approval
 * computes before anything is written ({@link MissionKernel.prepareApproval}).
 */
export interface PreparedApproval {
  proposal: AuthorityEntry[] | undefined;
  authoritySet: AuthorityEntry[];
  /**
   * @spec resource-access#delegate-eligibility: each entry's eligibility
   * origin from the derivation, index-aligned with `authoritySet`.
   */
  provenance: RetainedOrigin[];
  /**
   * @spec child-delegation#fanout (#1304): each entry's child-actor origin
   * from the derivation, index-aligned with `authoritySet`.
   */
  childActorProvenance: RetainedOrigin[];
  resolvedSource: AuthoritySourceResolution;
}

/**
 * @spec control-plane#fresh-observation — the request-scoped inputs a signed
 * state observation is taken for.
 */
export interface StatusObservationOptions {
  audience?: string;
  requester: string;
  /**
   * @spec status#lifecycle-authorization: the envelope `sub`: the acting
   * party of a Lifecycle request, reflected in the signed response's audit
   * surface. Absent, `sub` is the caller below, or the Mission's client.
   */
  actingParty?: string;
  /**
   * @spec status#mission-status-response (consumer check 6, "`sub` equals the
   * requesting client's identifier") (#1407): the authenticated caller of a
   * Mission Status read, signed as the envelope `sub`, so the response is
   * bound to the caller that asked for it and names no other party. Both
   * Status routes set it. A Lifecycle response's `actingParty` takes
   * precedence; absent both, `sub` is the Mission's client (the discharge
   * response, unchanged).
   */
  caller?: string;
  /**
   * @spec authority-server#join-disclosure (#818): the authenticated caller
   * is a PDP enrolled for the requested audience, so the `mission` object
   * also discloses the Mission's `subject` (`iss`, `sub`) and `client_id`.
   * The provider decides it from the deployment's enrollment configuration;
   * absent, neither member is included and the response is unchanged.
   */
  joinDisclosure?: boolean;
  /**
   * @spec status#mission-status-response (#1682, D795): the authenticated
   * caller holds the deployment's audit-or-correlation disclosure privilege,
   * so the `mission` object also carries `authority_hash`. The provider
   * decides it from the client's configured disclosure privileges, never from
   * a Status-read or lifecycle grant or from join enrollment; absent, the
   * member is omitted.
   */
  discloseProvenance?: boolean;
  nonce?: string;
  freshnessSeconds?: number;
  /**
   * @spec discharge#discharge-result — the `discharge_result` object a
   * `discharge` delivery's response carries as a SIBLING of `mission` in
   * this same envelope. Absent on every other request, so the Status
   * response shape is unchanged for them.
   */
  dischargeResult?: DischargeResult;
}

/**
 * @spec control-plane#fresh-observation — the committed point an observation
 * was taken at: the Mission's state `version` and the kernel's durable
 * lifecycle-commit sequence. Both are monotonic, so a later value means state
 * moved after the observation, never that the observation moved.
 */
export interface ObservationWatermark {
  version: number;
  commit: number;
}

/**
 * @spec discharge#discharge-receipt — a Discharge Receipt complete except for
 * its signature, fixed at the point the forwarded operation committed: the
 * `iat`/`exp` and the payload are reproduced verbatim if the response has to be
 * recovered after a crash, exactly as a {@link StatusObservation} is.
 */
export interface DischargeReceiptObservation {
  audience: string;
  iat: number;
  exp: number;
  payload: Record<string, unknown>;
}

/**
 * An authoritative state observation, complete except for its signature. Its
 * timestamps belong to the observation point and are never restamped: {@link
 * MissionKernel.signObservation} signs exactly these bytes, and a response
 * recovered from a retained observation carries the same `iat` and `exp` as
 * the original.
 */
export interface StatusObservation {
  mission_id: string;
  audience: string;
  iat: number;
  exp: number;
  watermark: ObservationWatermark;
  payload: Record<string, unknown>;
}

export interface KernelOptions {
  capabilityResolver?: CapabilitySourceResolver;
  issuer: string;
  policy: DerivationPolicy;
  /**
   * @spec derivation-limits#conformance, mission#submission-via-par (#2018):
   * whether this AS implements Mission Derivation Limits. Default true. False:
   * intake refuses a `requested_derivation_limit` Intent member
   * `invalid_request` as a member no implemented profile defines, every
   * creation path establishes no `derivation_limit`, and a record carrying
   * either member is refused at commit. Construction refuses a policy that
   * sets `derivation_limit_ceiling`.
   */
  derivationLimits?: boolean;
  /**
   * @spec mission-base#requesting, intent#record (#2095, D1415): whether
   * this deployment requires a Mission Intent for every Mission. Default
   * `required`: {@link MissionKernel.insertRecord}, the funnel every creation
   * path commits through, refuses a record without `intent`, whatever path
   * built it. `optional`: a base-only Mission records no Intent, and an
   * Intent-bound one records its Intent exactly as before.
   */
  intent?: IntentRequirement;
  /**
   * @spec commitments#conformance, mission-base#record (#2095, D1415):
   * whether this deployment implements Mission Commitments. Default `true`.
   * `false` (the base-only configuration): a direct approval computes no
   * anchor for its record, the creation funnel persists none (as
   * `recordAnchors: false` does), and the approval's basis omits the two
   * OPTIONAL members that name the approval event and the authority anchor
   * (`activation`, `root_commitment`). The record still carries
   * `approval_event_id`, the approval decision's key in this store.
   */
  commitments?: boolean;
  /**
   * @spec mission-base#lineage, mission-base#lifecycle,
   * mission-base#creation-paths (#2095, D1409, D1411): the renewal form a
   * Mission of `clientId` receives at its creation, or undefined where it can
   * receive none; `predecessor` is the form of the Mission a successor
   * replaces. The assembly decides it from the client registrations and the
   * Mission Record policy ({@link MissionKernel.renewalForCreation} reads it).
   * Absent, as on a kernel no assembly configures: every client is issued
   * refresh tokens and none can end a Mission without one, so a Mission is
   * `refresh`, a successor of a `refresh` Mission too, and a successor of
   * any other is refused.
   */
  renewal?: (clientId: string, predecessor?: RenewalForm) => MissionRenewal | undefined;
  statusKey: CryptoKey;
  statusKid: string;
  /**
   * @spec #831 B2: the public JWKs of the Status role's generations the AS
   * still accepts (active and overlap), each under its `kid`. A record the
   * status signer signed under an earlier generation verifies by its `kid`
   * through {@link MissionKernel.statusVerificationKeyFor}. Absent: the
   * active key alone.
   */
  statusVerificationJwks?: Record<string, unknown>[];
  /**
   * @spec containment#containment-policy — the ISSUER-HELD ContainmentPolicy
   * (the map from a protected-event class to what narrows). OPTIONAL: only
   * {@link MissionKernel.containOnEvent} reads it, so a kernel constructed
   * without it behaves byte-identically to before (the manual `remove[]` path is
   * unaffected). Absent means every event fails closed at containOnEvent.
   */
  containmentPolicy?: ContainmentPolicy;
  /**
   * @spec discharge#discharge-authority — the ISSUER-HELD discharge-authority
   * policy (the map from a `discharge_authority` value, or a bare `event_type`,
   * to the principals that may assert it). OPTIONAL and FAIL CLOSED: absent, no
   * condition's selector resolves, so a `terminal_when` condition cannot enter a
   * record at all and every `discharge` delivery joins the `not_found` collapse.
   */
  dischargeAuthority?: DischargeAuthorityPolicy;
  /**
   * @spec discharge#discharge-idempotency ("Retention") — override the event-dedup
   * retention window (seconds); defaults to the published retry horizon. A test
   * shortens it to prove that a repeated assertion after eviction is processed
   * fresh against the monotonic latch.
   *
   * @spec control-plane#tombstones — the EFFECTIVE value (this or the default)
   * is derived once and floors `tombstoneHorizons.idempotency_retry_seconds`.
   * A declared retry and idempotency horizon that outlived the tombstone detail
   * would let a replay reach a terminal record whose terminal state, version
   * and commit reference had already been pruned.
   */
  dischargeEventRetentionSeconds?: number;
  now?: () => Date;
  /**
   * @spec status#mission-status-anti-oracle — Status List index allocator.
   * Injected so tests are deterministic; production draws a random index into a
   * list sized well above the population. The index MUST NOT be sequential and
   * MUST NOT be derivable from the Mission Identifier.
   */
  allocateStatusIndex?: () => number;
  /**
   * @spec status-list#status-list — the shared lifecycle-commit hook. Invoked
   * once per publication of a committed transition, from the durable outbox
   * ({@link LifecycleOutbox}) rather than from the commit funnels directly, so
   * the commit funnels (`insertRecord`, `setState`, `supersedeInCallerTx`,
   * `contain`, the discharge latch) enqueue in their own transaction and this
   * hook runs after it. Subscribers here are synchronous, and a redelivery
   * carries the same event identity, so acceptance must be idempotent. A
   * subscriber whose effect leaves the process registers with
   * {@link MissionKernel.registerDurableSubscriber} instead.
   */
  onLifecycleCommit?: (commit: LifecycleCommit) => void;
  /**
   * @spec runtime#input-authority-dependency (#830, D798): the issuance
   * gates' check of a declared authority dependency, beside the `active`
   * check: consulted at the approval decision ({@link prepareApproval},
   * {@link approve}) and at every gate a derivation passes
   * ({@link gateActive}, {@link gateDerivation}, {@link checkDerivation}),
   * before any count is written. It reads a cached observation and does no
   * I/O, so it never holds a transaction across a source read. A refusal
   * names its cause, which the caller retains and the derivation gate
   * carries on its {@link GateError}; the wire refusal is the gate's own
   * (`access_denied` at the approval; at a derivation, `invalid_grant` for
   * known state, or `invalid_request` at a Token Exchange, and 503
   * `temporarily_unavailable` for state the gate cannot establish), with no
   * new identifier. Absent, no dependency is gated.
   */
  authorityDependencyGate?: (
    candidate: {
      /** The Mission, once it exists; absent at the approval decision. */
      mission?: { id: string; issuer: string };
      subject: { iss: string; sub: string };
      clientId: string;
      authoritySource: string;
    },
    surface: "approval" | "derivation",
  ) => { failure: string } | undefined;
  /**
   * @spec draft-mcguinness-oauth-mission#per-entry-enforcement,
   * child-delegation#fanout — the AS's actor-type ASSERTION registry: a map from
   * a delegate / child-actor client identifier to the `sub_profile` the AS
   * asserts for it. Consulted ONLY by the actor-eligibility matcher
   * ({@link delegatePermitted}); a request-supplied (self-asserted) profile is
   * never matched against a `sub_profile` matcher. Absent means the AS asserts no
   * class for any actor, so only `{ "sub": ... }` matchers can admit a delegate.
   */
  actorProfiles?: Record<string, string>;
  /**
   * @spec resource-access#delegate-eligibility (#1275, D457): the
   * authorization server's delegation-authorization policy, consulted at every
   * delegated issuance for an approved entry whose eligibility defers to it.
   * Read at each call, never cached. Absent, the reference policy denies every
   * delegate ({@link DENY_ALL_DELEGATION_POLICY}).
   */
  delegationPolicy?: DelegationAuthorizationPolicy;
  /**
   * @spec child-delegation#fanout (#1304, D486): the authorization server's
   * child-creation policy, consulted for the child actor at every creation
   * and carryover commit where a justifying parent entry's child-actor
   * eligibility defers to it (its `children` grant derives from one carrying
   * no `allowed_child_actors`). Read at each call, never cached; never asked
   * for an entry whose eligibility is its list. Absent, the reference policy
   * denies every child actor ({@link DENY_ALL_CHILD_CREATION_POLICY}).
   * Distinct from an entry's `child_creation_policy` digest reference.
   */
  childCreationPolicy?: ChildCreationAuthorizationPolicy;
  /**
   * @spec approval-governance#activation-policy-commitment — the activation policies this issuer
   * evaluates for a policy-adjudicated child creation, keyed by policy `id`
   * ({@link ActivationPolicyRegistry}). An Authority Set entry's
   * `child_creation_policy` is verified against it before each child creation;
   * absent, no carried child-creation policy can match.
   */
  activationPolicies?: ActivationPolicyRegistry;
  /**
   * @spec approval-governance#governed-policy: the `governed_policy`
   * standing-consent basis: the consented roots this issuer holds and the
   * humans authorized to approve each. OPTIONAL and default off: absent, no
   * consent is recorded and nothing activates under this basis.
   */
  governedPolicyApproval?: GovernedPolicyApprovalConfig;
  /**
   * @spec approval-governance#triggers (#1470, D597): voluntary Approval
   * Governance Records for `direct` approvals. OPTIONAL and default off:
   * absent, a direct approval records none. Present, every approval through
   * {@link MissionKernel.approve} evaluates this rule again at the commit,
   * refuses the Mission when it denies, and records the signed record, the
   * rule snapshot and the evaluated inputs in the Mission's creation
   * transaction. Build the rule with `directApprovalRuleFrom` from the
   * configuration the approval surface enforces.
   */
  directApprovalRecording?: { rule: RegisteredDirectApprovalRule };
  /**
   * @spec approval-governance#accountable-assertion, approval-governance#recency-high-risk
   * (#1470 slice 2, D626): voluntary Approval Governance Records for
   * policy-adjudicated `ceiling_drawdown` successors. OPTIONAL and default
   * off. Present, a drawdown passes the eligibility gate over the whole
   * successor or falls back to a fresh human approval, and an activated one
   * commits its signed record, the recording rule and the inputs its decision
   * read in the creation transaction. Build the rule with
   * `drawdownRecordingRuleFrom` from the configuration the deployment enforces.
   */
  ceilingDrawdownRecording?: { rule: RegisteredDrawdownRecordingRule };
  /**
   * @spec resource-access#resource-contract (#249, D553): the trusted
   * configuration "which states whether an entry's `resource` requires a
   * reference and which contract version is current for it": the contract
   * versions each resource declares. Defaults to the shipped deployment's,
   * `RESOURCE_CONTRACTS`, the Enforcement Scope Statement's
   * `extensions.resource_contracts`, the same declarations the PDP and the
   * PEP resolve against. With no declarations, every proposed or carried
   * `resource_contract` is refused `invalid_authorization_details`, never
   * dropped, and none is required.
   */
  resourceContracts?: ResourceContractDeclarations;
  /**
   * @spec mission#transformation-capabilities, resource-access#qualified-narrowing
   * (#1377, D1025): the `narrowing` capability this server declares for
   * `mission_resource_access`, as it resolves it. Absent: declared in full,
   * so a kernel constructed without it narrows as before.
   */
  narrowing?: NarrowingDeclaration;
  /**
   * @spec mission#transformation-capabilities (#1377, D1037): the `delegation`
   * and `projection` capabilities this server declares for
   * `mission_resource_access`, read at each use. Absent: both declared, so a
   * kernel constructed without it behaves as before.
   */
  transformationCapabilities?: { readonly delegation: boolean; readonly projection: boolean };
  /**
   * @spec mission#other-types, mission#transformation-capabilities (#2019):
   * the deployment-defined `authorization_details` types this server supports
   * beside `mission_resource_access`, each with its documented definition.
   * None declares a transformation capability, so an entry of one is only
   * ever carried as approved. Absent: `mission_resource_access` alone.
   */
  deploymentTypes?: DeploymentDefinedTypes;
  /**
   * @spec mission#authority-sources, mission#approval-event — the deployment's
   * TRUSTED authority-source catalog. The approval event establishes
   * `authority_source` from this and from nothing else: never from
   * {@link ApproveInput}, a submission envelope, or any other client
   * assertion. REQUIRED: whose authority an approval draws on is a deployment
   * declaration, and a kernel with no catalog would have to invent one, which
   * is exactly the fail-open the five gates exist to prevent.
   */
  authoritySourceCatalog: AuthoritySourceCatalog;
  /**
   * @spec mission#transformation-capabilities (#1503 finding 7, D620, D733):
   * the AS's trusted mapping of entries to the audiences that consume them,
   * read only at an approval or consent event (the record-creation funnel's
   * `fresh` entries, a template, ceiling or governed-policy consent) and
   * retained as each entry's original approved audience. Deployment
   * configuration, never taken from a request. Absent, nothing retains an
   * association, so no audience is approved for any entry.
   */
  entryAudiences?: (entry: AuthorityEntry) => readonly string[];
  /**
   * @spec mission#authority-sources (#829): the one issuer namespace this
   * kernel's Subjects and Approvers belong to: the catalog's subject strings
   * denote principals of this namespace, and a principal from any other
   * issuer is refused. Defaults to {@link issuer}, the namespace the shipped
   * adapters build principals in. Set it when the deployment's principals are
   * issued by its own identity provider rather than by the AS. It is
   * configuration, never taken from a request; a deployment accepting another
   * namespace's identities maps them to this one first, through its own
   * separately trusted mapping.
   */
  principalIssuer?: string;
  /**
   * @spec mission#authority-sources (#827): the trusted resolver that selects
   * the one source an approval completion draws on, for the authenticated
   * client and the issuer-qualified Subject. Defaults to the resolver over
   * {@link authoritySourceCatalog}. Deployment configuration, never taken
   * from a request; the kernel verifies each answer against what it asked.
   */
  authoritySourceResolver?: AuthoritySourceResolver;
  /**
   * @spec mission#authority-sources (#827): trusted evidence for Mission rows
   * that predate committed-root bindings (a durable store opened again after
   * the upgrade). Each such row is bound at construction only from an
   * explicit mapping or a declared historical catalog, never from a match in
   * the current catalog; a row with neither stays unbound and its drawdowns
   * refuse. Absent, no row is reconciled.
   */
  authoritySourceReconciliation?: AuthoritySourceReconciliation;
  /**
   * @spec control-plane#deployment-declaration (D27) — the kernel store. The
   * default stays in-memory and single-process; a `file` names the OPT-IN
   * file-backed SINGLE-WRITER store that makes restart recovery of the durable
   * lifecycle outbox and the terminal tombstones observable. It authorizes no
   * second writer: multi-process claiming stays behind #641's deployment
   * trigger. Without a {@link recoveryWitness} the file takes no lock and no
   * busy timeout; with one it is held exclusively (#250 step 3).
   */
  store?: StoreOptions;
  /**
   * @spec control-plane#rollback (#250 step 3): the recovery witness for a
   * file-backed `store`, a file kept outside the database restore unit. With
   * it, the kernel opens the store exclusively, admits it only when its
   * recovery marker matches the witness exactly, and advances both on every
   * write transaction ({@link guardKernelStore}). Without it, a restored
   * older store is not detected.
   */
  recoveryWitness?: { file: string };
  /**
   * @spec control-plane#tombstones — the deployment's declared retention
   * horizons. The detailed tombstone horizon is their COMPOSED maximum; the
   * identity row outlives it permanently as the nonreuse marker. Defaults hold
   * the reference deployment's own declarations.
   */
  tombstoneHorizons?: Partial<TombstoneRetentionInputs>;
  /**
   * @spec submission-evidence#verification-bounds (#1962) — the verification
   * work one submission's evidence may impose, beyond the size and count
   * bounds: a non-negative integer of units, each one signature verification
   * or a step of like cost. Absent: the dispatch default,
   * `DEFAULT_MAX_EVIDENCE_VERIFICATION_WORK` (16).
   */
  submissionEvidenceVerificationWork?: number;
  /**
   * @spec mission#intent-submission-evidence (#939 slice 2a-2): the evidence
   * types this kernel's submissions accept beside the process-wide registry,
   * consulted first. A type that holds per-AS state (the
   * `mission-request-provenance` type's trust and replay store) is
   * registered here. Absent: the process-wide registry alone.
   */
  submissionEvidenceTypes?: IntentSubmissionEvidenceTypes;
  /**
   * @spec control-plane#fanout — bounded retry for durable subscriber
   * deliveries. Tests shorten it; production takes the defaults.
   */
  outboxRetry?: { baseMs?: number; capMs?: number; maxAttempts?: number };
  /**
   * @spec control-plane#fresh-observation — OPTIONAL stricter observation
   * policy, default off. When set, a signed state observation is refused
   * ({@link ObservationWatermarkError}) if any commit landed between its
   * observation point and its delivery. The invariant itself permits
   * delivering an authenticated authoritative observation inside its own
   * validity, so this is a deployment choice, not a defect fix: it trades
   * churn on a busy Mission, and reader starvation under sustained writes,
   * for a narrower delivery window.
   */
  strictObservationWatermark?: boolean;
  /**
   * @spec mission#record-content-members, mission#integrity-anchors (#1917,
   * D1061): whether the creation funnel persists the three integrity anchors
   * on the record. Default `true`. With `false`, {@link MissionKernel.insertRecord}
   * persists NULL for `intent_hash`, `authority_hash` and `proposal_hash`,
   * so the stored record omits them and every reader resolves their implied
   * values (`resolvedAnchors`). Every ceremony and artifact that needs an
   * anchor at approval still computes it then; only its retention on the
   * record changes.
   */
  recordAnchors?: boolean;
}

/**
 * @spec mission#issuance-gating — the derivation cap rule (the Derivation
 * Limits companion): a Mission derives while it has no limit or its count is
 * below it. The counter's conditional `UPDATE`
 * ({@link MissionKernel.gateDerivation}) applies the same rule to the STORED
 * row, which is authoritative against a stale snapshot; this form is for a
 * read that must not count.
 */
function withinDerivationCap(record: MissionRecord): boolean {
  return record.derivation_limit === null || record.derivation_count < record.derivation_limit;
}

/** The cap refusal, identical from the counted gate and the non-counting check. */
function derivationCapExhausted(id: string): GateError {
  return new GateError("derivation_cap_exhausted", `mission ${id} derivation cap exhausted`);
}

export class MissionKernel {
  readonly db: Database;
  /** @spec control-plane#rollback (#250 step 3): the commit guard of a witnessed store, else undefined. */
  readonly recovery: RecoveryGuard | undefined;
  /**
   * @spec issuance-grant#effective-set-projection (#617 review 3) — the durable
   * Mission-bound grant index. Its own store handle, deliberately NOT this
   * kernel's `db`: a `DELETE FROM missions` (or any future record pruning) must
   * not take the discriminator with it, or the token-plane hooks would read a
   * purged Mission-bound grant as an ordinary one and fail OPEN.
   */
  readonly missionBoundGrants: MissionBoundGrantStore;
  /** @spec mission-template#dispatch-handoff (#1158): consumed handoff grants (single use). */
  readonly dispatchHandoffs: DispatchHandoffStore;
  /**
   * @spec id-continuation-assertion, control-plane#serialization (#250) — the
   * continuation anchors and handles, on THIS kernel's database: the
   * approval-time root commits with the activating transition and the
   * terminal propagation with the terminal one ({@link emitCommit}).
   */
  readonly continuations: ContinuationStore;
  /**
   * @spec discharge#discharge-idempotency — the durable event-dedup store, on THIS
   * kernel's database so an event row commits in the same transaction as the
   * latch it records (@spec discharge#discharge-commit, "Atomicity").
   */
  readonly dischargeEvents: DischargeEventStore;
  /**
   * @spec discharge#discharge-authority — the pinned mapping per condition,
   * written in `insertRecord`'s transaction and the ONLY resolution discharge
   * target authorization reads (never the live policy).
   */
  readonly dischargePins: DischargeMappingPinStore;
  /**
   * @spec mission#authority-sources (#827): the committed authority-source
   * root of every Mission, written in the record transaction and read by
   * every drawdown.
   */
  readonly sourceBindings: SourceBindingStore;
  /**
   * @spec discharge#condition-selectors — the issuer-held selector table: one
   * opaque selector per (mission_id, entry_digest, condition_digest) target,
   * never committed and never deleted while the record lives.
   */
  readonly dischargeSelectors: DischargeSelectorStore;
  /**
   * @spec control-plane#fanout — the durable lifecycle fan-out. On THIS
   * kernel's database, so an event row commits in the same transaction as the
   * state write it describes.
   */
  readonly outbox: LifecycleOutbox;
  /**
   * @spec control-plane#serialization — the derivation counter's reservation
   * ledger: durable operation and artifact identity for every counted
   * derivation, with named recovery states for the window between the count
   * and the artifact's acceptance.
   */
  readonly derivationReservations: DerivationReservationStore;
  /**
   * @spec control-plane#tombstones — the terminal-state tombstones, on this
   * kernel's database (rollback resistance and identifier nonreuse are issuer
   * duties the issuer answers from its own store; the audit surface mirrors a
   * tombstone, it does not own it).
   */
  readonly tombstones: MissionTombstoneStore;
  /**
   * @spec approval-governance#activation-policy-commitment: the retained activation policy
   * snapshots, on this kernel's database and written in `insertRecord`'s
   * transaction, kept for the audit horizon of every Mission activated under
   * each. An audit read only: no activation gate consults it.
   */
  readonly activationPolicySnapshots: ActivationPolicySnapshotStore;
  /**
   * @spec progressive#sec-drawdown-policy (#1017, D1162): each drawdown policy
   * version a ceiling consent committed, pinned to its one content.
   */
  readonly drawdownPolicyPins: DrawdownPolicyPinStore;
  /**
   * @spec authority-server#join-assertion-artifact (#1560): the join evidence
   * events, one per Join Assertion minted, on this kernel's database and kept
   * for the audit horizon of the Mission each names. An audit read only: no
   * minting check consults it.
   */
  readonly joinEvidence: JoinEvidenceStore;
  /**
   * @spec mission-base#gating (#2095): the retained association of each
   * Mission-bound refresh token and authorization code with its grant, on
   * this kernel's database, so the token endpoint recognizes a credential of
   * an ended Mission after the provider's own storage has lost it.
   */
  readonly credentialAssociations: CredentialAssociationStore;
  /**
   * @spec approval-governance#atomic-commitment: the signed Approval
   * Governance Records, on this kernel's database and written only in the
   * creation transaction of the Mission each governs.
   */
  readonly governanceRecords: ApprovalGovernanceRecordStore;
  /**
   * @spec approval-governance#approval-policy (#1470): the retained direct
   * approval rule snapshots and the inputs each recorded direct approval
   * evaluated. Always present, so records stay re-checkable after recording
   * is turned off.
   */
  readonly directApprovalRecords: DirectApprovalRecordStore;
  /**
   * @spec approval-governance#approval-policy (#1470 slice 2): the retained
   * ceiling-drawdown recording rules and each recorded drawdown's inputs.
   * Always present, so records stay re-checkable after recording is turned off.
   */
  readonly drawdownApprovalRecords: DrawdownApprovalRecordStore;
  /**
   * @spec approval-governance#approval-policy, mission-template#prohibited-classes
   * (#813): the retained standing-payment recording rules and each recorded
   * instance's inputs. Always present, so records stay re-checkable after the
   * capability is turned off.
   */
  readonly templateApprovalRecords: TemplateApprovalRecordStore;
  /**
   * @spec mission-template#prohibited-classes (#813, D830 rulings 1 and 3):
   * the standing-payment workflow's kernel-database state: each Dispatch
   * Policy's pinned budget identity, each admitted instance, and the dispatch
   * accounting committed in each instance's creation transaction. Always
   * present, so a lineage admitted once stays restricted after the capability
   * is turned off.
   */
  readonly standingPayments: StandingPaymentStore;
  /** The configured ceiling-drawdown recording rule, parsed, with its `approval_policy` reference. */
  private readonly drawdownRule?: {
    registered: RegisteredDrawdownRecordingRule;
    parsed: DrawdownRecordingRule;
    ref: { id: string; version: string; digest: string };
  };
  /** The configured direct approval rule, parsed, with its `approval_policy` reference. */
  private readonly directRule?: {
    registered: RegisteredDirectApprovalRule;
    parsed: DirectApprovalRule;
    ref: { id: string; version: string; digest: string };
  };
  /**
   * @spec approval-governance#governed-policy-root: the retained governance
   * state of the `governed_policy` basis (consented roots, human consents,
   * recorded activation inputs), on this kernel's database.
   */
  readonly governedPolicyConsents: GovernedPolicyConsentStore;
  /**
   * @spec control-plane#serialization — the in-flight owner of each
   * (mission, operation) identity; see {@link exclusiveDerivation}.
   */
  private readonly derivationsInFlight = new Map<string, Promise<unknown>>();
  private readonly now: () => Date;
  /**
   * @spec mission#approval-idempotency (#1922): how long an approval
   * reservation is kept, in milliseconds: the interaction lifetime plus the
   * declared clock skew, never less than the provider's clock tolerance. Past
   * it no decision on that interaction can arrive.
   */
  private readonly reservationRetentionMs: number;
  /** The scheduled sweep's interval, while one is armed ({@link scheduleSweep}). */
  private sweepSchedule: { timers: SweepTimers; handle: unknown } | undefined;
  private readonly allocateStatusIndex: () => number;
  /**
   * @spec mission#authority-sources (#829): the trusted catalog BOUND to this
   * kernel's issuer namespace. Every source gate reads this, never the
   * unbound `opts.authoritySourceCatalog`, so a Subject or Approver from
   * another namespace cannot match a local catalog entry by `sub` alone.
   */
  private readonly sourceCatalog: BoundAuthoritySourceCatalog;
  /** @spec mission#authority-sources (#827): the one resolver every approval
   *  completion consults; see {@link KernelOptions.authoritySourceResolver}. */
  private readonly sourceResolver: AuthoritySourceResolver;

  constructor(private readonly opts: KernelOptions) {
    // @spec mission#transformation-capabilities (#2019): a deployment-defined
    // type that declares a transformation, or redefines the built-in type,
    // refuses construction.
    const typesViolation = opts.deploymentTypes ? deploymentTypesViolation(opts.deploymentTypes) : undefined;
    if (typesViolation) throw new Error(typesViolation);
    // @spec derivation-limits#effective-limit (#2018): a policy ceiling is a
    // Derivation Limits setting, so a deployment that does not implement the
    // profile and sets one is misconfigured, refused here rather than ignored.
    if (opts.derivationLimits === false && (opts.policy.derivation_limit_ceiling ?? null) !== null) {
      throw new Error(
        "the derivation policy sets derivation_limit_ceiling, but this deployment does not implement Derivation Limits (the derivation-limits capability is off)",
      );
    }
    // @spec mission#authority-sources — the catalog's own invariants are
    // enforced HERE, not only over the shipped file: a duplicate root id, or
    // two declarations that select the same (client, Subject), would make
    // establishment ambiguous (#827). Both refuse construction rather than
    // letting a lookup silently pick a winner.
    // A plain Error, not an IntentError: a missing catalog is deployment
    // misconfiguration, never a request refusal, so it must not reach a client
    // as `access_denied`. The five gates stay the only `access_denied` source.
    if (!opts.authoritySourceCatalog) {
      throw new Error(
        "authoritySourceCatalog is required: an Authorization Server that declares no authority source has no authority for an approval to activate",
      );
    }
    validateAuthoritySourceCatalog(opts.authoritySourceCatalog);
    // @spec submission-evidence#verification-bounds (#1962): a malformed budget
    // refuses construction, never a submission.
    const work = opts.submissionEvidenceVerificationWork;
    if (work !== undefined && !(Number.isSafeInteger(work) && work >= 0)) {
      throw new Error(`submissionEvidenceVerificationWork must be a non-negative integer, not ${String(work)}`);
    }
    // @spec mission#authority-sources (#829): bind the catalog to THIS
    // kernel's configured principal namespace (`principalIssuer`, else the
    // kernel's issuer): its subject strings denote principals of that one
    // namespace. A catalog already bound to another issuer refuses
    // construction, so two kernels never share a principal namespace.
    this.sourceCatalog = bindAuthoritySourceCatalog(
      opts.authoritySourceCatalog,
      opts.principalIssuer ?? opts.issuer,
      opts.issuer,
    );
    this.sourceResolver = opts.authoritySourceResolver ?? catalogAuthoritySourceResolver(this.sourceCatalog);
    // @spec control-plane#rollback (#250 step 3): a witnessed store is opened
    // exclusively and admitted before anything below writes to it.
    if (opts.recoveryWitness && !opts.store?.file) {
      throw new Error("recoveryWitness needs a file-backed kernel store");
    }
    if (opts.recoveryWitness && opts.store?.file && witnessSharesStoreTree(opts.store.file, opts.recoveryWitness.file)) {
      throw new Error("the recovery witness must be outside the store's directory, and the store outside the witness's");
    }
    // @spec status#lifecycle-processing (#1684, D826): a file-backed kernel
    // store runs WAL with synchronous=FULL, configured independently of
    // locking: normal locking for the ordinary store, exclusive for a
    // witnessed one.
    const durability = opts.store?.file ? { synchronous: "FULL" as const } : {};
    this.db = openStore(
      SCHEMA,
      opts.recoveryWitness ? { ...opts.store, ...durability, exclusive: true } : { ...(opts.store ?? {}), ...durability },
    );
    // D1482: a construction that fails once the store is open closes it, and
    // with it the store's exclusive lock and the witness's, so a failed
    // migration leaves the store free to open again.
    try {
      if (opts.recoveryWitness && opts.store?.file) {
        this.recovery = guardKernelStore(this.db, opts.store.file, opts.recoveryWitness.file);
      } else if (opts.store?.file) refuseUnwitnessedOpen(this.db);
      bindKernelIssuer(this.db, opts.issuer);
      migrateMissions(this.db);
      migrateApprovalReservations(this.db);
      migrateLineageRevocations(this.db);
      rebuildTransitionAttributions(this.db);
      this.sourceBindings = new SourceBindingStore(this.db);
      reconcileSourceBindings(
        this.db,
        this.sourceBindings,
        { deployment: opts.issuer, principalIssuer: this.sourceCatalog.principalIssuer },
        opts.authoritySourceReconciliation,
      );
      this.missionBoundGrants = new MissionBoundGrantStore(opts.now ?? (() => new Date()));
      this.dispatchHandoffs = new DispatchHandoffStore(opts.now ?? (() => new Date()));
      this.continuations = new ContinuationStore(this.db);
      // D1482: while a decision is open, every reading of the clock is its instant.
      const clock = opts.now ?? (() => new Date());
      this.now = () => (this.decisionAtMs === undefined ? clock() : new Date(this.decisionAtMs));
      this.allocateStatusIndex = opts.allocateStatusIndex ?? (() => randomInt(STATUS_LIST_SIZE));
      // @spec discharge#discharge-idempotency, control-plane#tombstones (issue
      // #250, owner review) — the effective discharge retention, derived ONCE.
      // One value reaches both the discharge event store and the composed
      // tombstone horizon, so a caller that constructs KernelOptions directly
      // cannot leave the horizon behind the retry window it declared.
      const dischargeRetentionSeconds =
        opts.dischargeEventRetentionSeconds ?? DEFAULT_DISCHARGE_EVENT_TTL_S;
      const declaredHorizons = {
        credential_artifact_lifetime_seconds: 0,
        state_staleness_seconds: Number(MISSION_MAX_STALE_SECONDS),
        clock_skew_seconds: DEFAULT_CLOCK_SKEW_S,
        idempotency_retry_seconds: 0,
        child_cascade_seconds: 0,
        audit_retention_seconds: DEFAULT_AUDIT_RETENTION_S,
        ...opts.tombstoneHorizons,
      };
      this.tombstones = new MissionTombstoneStore(this.db, {
        now: this.now,
        horizons: {
          ...declaredHorizons,
          // The discharge window is one of the idempotency horizons, never a
          // separate one: it floors the declared value rather than replacing it.
          // A non-numeric declaration still reaches the composition as NaN and
          // is still refused there.
          idempotency_retry_seconds: Math.max(
            declaredHorizons.idempotency_retry_seconds,
            dischargeRetentionSeconds,
          ),
        },
      });
      this.outbox = new LifecycleOutbox(this.db, {
        now: this.now,
        publish: (commit) => this.opts.onLifecycleCommit?.(commit),
        recoverCascade: (missionId) => this.cascadeChildren(missionId),
        ...(opts.outboxRetry ? { retry: opts.outboxRetry } : {}),
      });
      this.dischargeEvents = new DischargeEventStore(this.db, {
        now: this.now,
        retentionSeconds: dischargeRetentionSeconds,
      });
      this.derivationReservations = new DerivationReservationStore(this.db, { now: this.now });
      // @spec approval-governance#activation-policy-commitment, mission#mission-record: the
      // snapshot horizon is each Mission's expiry plus the SAME declared audit
      // retention the tombstones compose, so the deployment declares one audit
      // horizon, not two that can drift.
      this.drawdownPolicyPins = new DrawdownPolicyPinStore(this.db);
      this.activationPolicySnapshots = new ActivationPolicySnapshotStore(this.db, {
        now: this.now,
        auditRetentionSeconds: this.tombstones.horizons().audit_retention_seconds,
      });
      // @spec authority-server#join-assertion-artifact (#1560): the same one
      // declared audit retention, so a join evidence event is kept for its
      // Mission's audit horizon.
      this.joinEvidence = new JoinEvidenceStore(this.db, {
        now: this.now,
        auditRetentionSeconds: this.tombstones.horizons().audit_retention_seconds,
      });
      // @spec mission-base#gating (#2095): the same one declared audit
      // retention past each credential's own expiry. Every row past it goes at
      // open.
      this.credentialAssociations = new CredentialAssociationStore(this.db, {
        now: this.now,
        auditRetentionSeconds: this.tombstones.horizons().audit_retention_seconds,
      });
      // @spec mission#approval-idempotency (#1922): the SAME declared clock skew
      // the tombstones compose, never less than the provider's clock tolerance,
      // within which it still accepts an expired interaction. Every lapsed
      // reservation goes at open, after the issuer binding has read the store.
      this.reservationRetentionMs =
        (INTERACTION_TTL_S + Math.max(this.tombstones.horizons().clock_skew_seconds, PROVIDER_CLOCK_TOLERANCE_S)) * 1000;
      this.pruneApprovalReservations();
      this.dischargePins = new DischargeMappingPinStore(this.db);
      this.dischargeSelectors = new DischargeSelectorStore(this.db, this.now);
      // @spec approval-governance#governed-policy: a configuration fault refuses
      // construction, never an activation at request time.
      if (opts.governedPolicyApproval) validateGovernedPolicyApprovalConfig(opts.governedPolicyApproval);
      this.governanceRecords = new ApprovalGovernanceRecordStore(this.db);
      this.governedPolicyConsents = new GovernedPolicyConsentStore(this.db);
      this.directApprovalRecords = new DirectApprovalRecordStore(this.db);
      this.drawdownApprovalRecords = new DrawdownApprovalRecordStore(this.db);
      this.templateApprovalRecords = new TemplateApprovalRecordStore(this.db);
      this.standingPayments = new StandingPaymentStore(this.db);
      if (opts.ceilingDrawdownRecording) {
        const registered = opts.ceilingDrawdownRecording.rule;
        this.drawdownRule = {
          registered,
          parsed: parseDrawdownRecordingRule(registered.content),
          ref: drawdownRecordingRuleRef(opts.issuer, registered),
        };
      }
      // A malformed rule refuses construction, never an approval.
      if (opts.directApprovalRecording) {
        const registered = opts.directApprovalRecording.rule;
        this.directRule = {
          registered,
          parsed: parseDirectApprovalRule(registered.content),
          ref: directApprovalRuleRef(opts.issuer, registered),
        };
      }
    } catch (e) {
      // Closed as close() closes, the store and then the witness's lock; a
      // failure closing either never hides the error that refused construction.
      try {
        this.db.close();
      } catch {
        // The construction error is the one reported.
      }
      try {
        this.recovery?.release();
      } catch {
        // The construction error is the one reported.
      }
      throw e;
    }
  }

  validateIntent(raw: string, opts: Pick<IntentIntakeOptions, "admitMaxBudget"> = {}): MissionIntent {
    return validateMissionIntent(raw, { ...opts, now: this.now(), derivationLimits: this.derivationLimitsEnabled() });
  }

  /** @spec derivation-limits#conformance (#2018): whether this AS implements Mission Derivation Limits. */
  derivationLimitsEnabled(): boolean {
    return this.opts.derivationLimits !== false;
  }

  /**
   * @spec mission#submission-via-par — intake of the `mission_intent`
   * parameter VALUE: the Mission Intent Submission envelope
   * ({@link validateMissionIntentSubmission}). The returned `intent` is the
   * exact semantic object `intent_hash` commits; presented `evidence` is
   * typed, bounded, and never silently ignored. A carrier following the
   * Submission Processing Order passes `deferEvidenceDispatch`
   * (@spec mission#submission-processing, #1411, #1503 finding 12).
   */
  validateSubmission(
    raw: string,
    bounds?: SubmissionEvidenceBounds,
    opts: Pick<SubmissionIntakeOptions, "deferEvidenceDispatch" | "admitMaxBudget"> = {},
  ): MissionIntentSubmission {
    return validateMissionIntentSubmission(raw, bounds, {
      ...opts,
      now: this.now(),
      derivationLimits: this.derivationLimitsEnabled(),
      ...(this.opts.submissionEvidenceTypes ? { evidenceTypes: this.opts.submissionEvidenceTypes } : {}),
    });
  }

  /**
   * @spec mission#intent-submission-evidence — STAGE-2 verification of a
   * parsed submission's evidence, per the processing order: the semantic
   * `intent` is already validated, so the PROVISIONAL `intent_hash` is
   * computed here and handed to each type's verifier together with this
   * issuer, the presenter the containing exchange established, and the
   * kernel clock. `required` is the policy-resolved anti-downgrade set (a
   * required type absent => refused). Returns the normalized verified facts
   * the Mission Record lands (undefined when no evidence was presented and
   * none is required). On idempotent operations the caller MUST run its
   * completed-operation recovery lookup BEFORE this.
   */
  async verifySubmissionEvidence(input: {
    intent: MissionIntent;
    evidence?: IntentSubmissionEvidenceEntry[];
    presenter: IntentSubmissionPresenter;
    required?: readonly string[];
    requestContext?: Record<string, unknown>;
    /**
     * @spec request-provenance#replay (#939 slice 2a-2): the carrier's
     * admission scope, where this call admits the submission (PAR).
     */
    admission?: SubmissionAdmission;
    /**
     * @spec request-provenance#replay (#939 slice 2a-2): a later step of a
     * submission the carrier accepted under this reference.
     */
    accepted?: IntentSubmissionAcceptedReference;
  }): Promise<IntentSubmissionEvidenceFact[] | undefined> {
    return verifyIntentSubmissionEvidence(
      input.evidence,
      {
        intentHash: provisionalIntentHash(this.opts.issuer, input.intent),
        issuer: this.opts.issuer,
        presenter: input.presenter,
        now: this.now(),
        ...(input.requestContext ? { requestContext: input.requestContext } : {}),
        ...(input.admission ? { admission: input.admission } : {}),
        ...(input.accepted ? { accepted: input.accepted } : {}),
      },
      input.required ?? [],
      // @spec submission-evidence#verification-bounds (#1962): every carrier's
      // verification passes here, so one budget bounds them all.
      {
        ...(this.opts.submissionEvidenceVerificationWork !== undefined
          ? { maxVerificationWork: this.opts.submissionEvidenceVerificationWork }
          : {}),
      },
      this.opts.submissionEvidenceTypes,
    );
  }

  /**
   * @spec request-provenance#replay (#939 slice 3a, D1119 Q1, D1315): a later
   * step of an accepted submission whose pending operation kept the entries
   * as presented and the facts verified at acceptance (a deferred
   * expansion's activation). An entry of a type that defines `resume` relies
   * on its acceptance record under `accepted`; every other entry of a type
   * this server accepts keeps its recorded fact and is not verified again,
   * and a type it does not accept is refused
   * ({@link resumeRecordedIntentSubmissionEvidence}). Returns the facts the
   * step records.
   */
  async resumeSubmissionEvidence(input: {
    intent: MissionIntent;
    evidence?: IntentSubmissionEvidenceEntry[];
    recorded?: IntentSubmissionEvidenceFact[];
    presenter: IntentSubmissionPresenter;
    accepted?: IntentSubmissionAcceptedReference;
  }): Promise<IntentSubmissionEvidenceFact[] | undefined> {
    return resumeRecordedIntentSubmissionEvidence(
      input.evidence,
      input.recorded,
      {
        intentHash: provisionalIntentHash(this.opts.issuer, input.intent),
        issuer: this.opts.issuer,
        presenter: input.presenter,
        now: this.now(),
        ...(input.accepted ? { accepted: input.accepted } : {}),
      },
      this.opts.submissionEvidenceTypes,
    );
  }

  /**
   * The Authority Set a fresh approval of `intent` (and its proposal) renders
   * and grants, with each entry's `resource_contract` assembled from
   * configuration ({@link assembleResourceContracts}, #249).
   */
  derive(
    intent: MissionIntent | undefined,
    proposal?: readonly AuthorityEntry[],
    requestedScope?: readonly AuthorityEntry[],
  ): AuthorityEntry[] {
    return this.builtInOnly(this.deriveWithProvenance(intent, proposal, requestedScope).entries, (entries) =>
      assembleResourceContracts(entries, this.resourceContracts()),
    );
  }

  /**
   * @spec mission#other-types (#2019 review): `transform` applied to the
   * entries held to the built-in `mission_resource_access` rules alone, an
   * entry of a deployment-defined type kept as it stands, in place. The
   * members those transforms add or check (`resource_contract`,
   * `capability_sources`, a `terminal_when` authority) are that type's, never
   * another's. `transform` returns one entry per entry, in order.
   */
  private builtInOnly(entries: AuthorityEntry[], transform: (builtIn: AuthorityEntry[]) => AuthorityEntry[]): AuthorityEntry[] {
    const types = this.opts.deploymentTypes;
    if (!types) return transform(entries);
    const transformed = transform(entries.filter((e) => !ofDeploymentType(e, types)));
    let next = 0;
    return entries.map((e) => (ofDeploymentType(e, types) ? e : (transformed[next++] as AuthorityEntry)));
  }

  /** @spec resource-access#resource-contract (#249): the configured contract declarations. */
  resourceContracts(): ResourceContractDeclarations {
    return this.opts.resourceContracts ?? RESOURCE_CONTRACTS;
  }

  /** @spec mission#transformation-capabilities (#1377, D1037): whether `delegation` is declared for `type`. */
  delegationDeclared(type: string): boolean {
    const caps = this.opts.transformationCapabilities;
    return type === "mission_resource_access" && (caps ? caps.delegation === true : true);
  }

  /** @spec mission#transformation-capabilities (#1377, D1037): whether `projection` is declared for `type`. */
  projectionDeclared(type: string): boolean {
    const caps = this.opts.transformationCapabilities;
    return type === "mission_resource_access" && (caps ? caps.projection === true : true);
  }

  /** @spec mission#other-types (#2019): the deployment-defined types this server supports, if any. */
  deploymentTypes(): DeploymentDefinedTypes | undefined {
    return this.opts.deploymentTypes;
  }

  /**
   * @spec resource-access#qualified-narrowing (#1377, D1025): the declared
   * `narrowing` capability every narrowing site applies.
   *
   * @spec mission-base#subset (Stage 3 W1a, D1424): with the deployment-defined
   * types this server registers as its `types`, so that every site comparing
   * entries under it compares an entry of such a type by that type's own
   * definition, and none by a global registration.
   */
  narrowingDeclaration(): NarrowingDeclaration {
    const declaration = this.opts.narrowing ?? NARROWING_IN_FULL;
    const types = this.opts.deploymentTypes;
    if (types === undefined) return declaration;
    this.registeredNarrowing ??= Object.freeze({ ...declaration, types });
    return this.registeredNarrowing;
  }

  /** {@link narrowingDeclaration} with the registered types, built once. */
  private registeredNarrowing: NarrowingDeclaration | undefined;

  /**
   * {@link derive}, with each derived entry's delegate eligibility origin
   * (@spec resource-access#delegate-eligibility, #1275), index-aligned with
   * the entries. A creating surface records it on the Mission as
   * `eligibility_provenance`, carried through any order-preserving
   * per-entry transform it applies before the record commits, and the
   * separate child-actor origins as `child_actor_provenance` (@spec
   * child-delegation#fanout, #1304).
   */
  deriveWithProvenance(
    intent: MissionIntent | undefined,
    proposal?: readonly AuthorityEntry[],
    requestedScope?: readonly AuthorityEntry[],
  ): DerivedAuthority {
    const derived = deriveAuthoritySetWithProvenance(
      intent,
      this.opts.policy,
      proposal,
      undefined,
      undefined,
      requestedScope,
      this.narrowingDeclaration(),
      this.opts.deploymentTypes,
    );
    // @spec mission#other-types (#2019 review): the two checks below read
    // built-in members, so an entry of a deployment-defined type is left out.
    const builtIn = derived.entries.filter((e) => !ofDeploymentType(e, this.opts.deploymentTypes));
    // @spec discharge#discharge-authority: resolve every `discharge_authority`
    // selector the derived entries carry, refusing the derivation when one maps
    // to nothing. Early and typed here (an IntentError the submission carriers
    // already map); `insertRecord` re-checks as the single record funnel, which
    // also covers child creation (a requested subset, never a fresh derivation).
    assertDischargeAuthoritiesResolvable(builtIn, this.opts.dischargeAuthority);
    // @spec resource-access#resource-contract (#249): a reference a derived
    // entry carries is preserved, never re-assembled here, and must still
    // resolve against configuration: every Mission-creating surface (a child,
    // an expansion, a template or governed instance, a carryover successor)
    // reaches it through this one derivation.
    assertCarriedContractsResolvable(builtIn, this.resourceContracts(), this.now());
    return derived;
  }

  /**
   * @spec mission#derivation-issuance-policy — resolve a requested
   * `requested_derivation_limit` against THIS deployment's own
   * `derivation_limit_ceiling`, for every Mission-creating surface (direct
   * approval, child creation, template dispatch, expansion): the immutable
   * effective `derivation_limit` a record commits is never the requested
   * value copied verbatim.
   */
  resolveDerivationLimit(requested: number | null | undefined): number | null {
    // @spec derivation-limits#introduction (#2018): an AS that does not
    // implement Derivation Limits establishes no derivation limit.
    if (!this.derivationLimitsEnabled()) return null;
    return resolveDerivationLimit(requested, this.opts.policy.derivation_limit_ceiling);
  }

  /**
   * @spec derivation-limits#effective-limit, derivation-limits#approval-rendering
   * (#2026, D1249): the per-child figures an approval event at this instant
   * establishes for `entries`: for each entry whose policy-created children
   * take the deployment's figure, this deployment's ceiling for a child's
   * `derivation_limit` (none where it sets none or does not implement
   * Derivation Limits), the figure the approval page renders
   * (`approvalDerivationRendering`, from the same read). A decision is bound
   * to its rendering's derivation policy content (#1446, D583), so the figure
   * a direct approval retains is the one its Approver was shown. @spec
   * derivation-limits#approval-rendering (#2040): the same read gives the
   * figure a ceiling consent, an Expansion decision and the template
   * consent stand-in retain for the consents they render.
   */
  establishedChildMaxima(entries: readonly AuthorityEntry[]): RetainedChildMaximum[] {
    return renderedChildMaxima(entries, this.resolveDerivationLimit(undefined));
  }

  /**
   * @spec derivation-limits#effective-limit (#1119, D327, #2018): the
   * `derivation_limit` a Mission created under a standing consent records:
   * its own resolved limit, never above a finite committed maximum. Where
   * this AS does not implement Derivation Limits, none for a consent that
   * guarantees no finite maximum. A finite committed maximum is never turned
   * into no limit: only a fresh human approval replaces it, so turning the
   * capability off does not remove it. Each creating path refuses such a
   * creation first ({@link MissionKernel.standingConsentMaximumRefusal});
   * reaching here with one is a defect, refused.
   */
  standingConsentDerivationLimit(requested: number | null | undefined, maximum: StandingConsentMaximum): number | null {
    if (!this.derivationLimitsEnabled()) {
      if (maximum.finite !== null) {
        throw new Error(
          `a standing consent committed a finite derivation_limit maximum of ${maximum.finite}, which this deployment cannot record: Derivation Limits is off`,
        );
      }
      return null;
    }
    return withinStandingConsentMaximum(this.resolveDerivationLimit(requested), maximum);
  }

  /**
   * @spec derivation-limits#effective-limit (#2018): whether a Mission can be
   * created under a standing consent committing `maximum`. Where this AS does
   * not implement Derivation Limits it cannot establish the limit a finite
   * committed maximum requires, and recording none would lift a bound only a
   * fresh human approval replaces, so the creation is refused: the returned
   * reason, or undefined where the creation can proceed.
   */
  standingConsentMaximumRefusal(maximum: StandingConsentMaximum): string | undefined {
    if (this.derivationLimitsEnabled() || maximum.finite === null) return undefined;
    return `the standing consent committed a per-Mission derivation limit of at most ${maximum.finite}, which this deployment cannot establish because it does not implement Derivation Limits; disabling the capability does not remove the commitment, which only a fresh human approval replaces`;
  }

  /**
   * @spec mission#mission-record, mission#approval-event — establish the
   * effective `expires_at` a Mission Record commits, for every Mission-creating
   * surface (direct approval, child creation, template dispatch, expansion):
   * the earliest of the requested ceiling, THIS deployment's
   * `max_mission_lifetime_s`, and whatever ceilings the creating surface
   * contributes. The caller supplies the exact instant it commits as
   * `created_at`, so every lifetime addend is measured from that one instant.
   */
  resolveEffectiveExpiry(input: {
    /** The Intent's `expires_at`; absent for a base-only Mission, whose `ceilings.requestedLifetimeS` bounds it. */
    requested?: string;
    createdAt: string;
    ceilings?: ExpiryCeilings;
  }): string {
    return resolveEffectiveExpiry({
      ...input,
      policyMaxLifetimeS: this.opts.policy.max_mission_lifetime_s,
    });
  }

  /** @spec mission#authority-proposal — intake of the submitted proposal. */
  /**
   * `targetResources` is the Mission Intent's ceiling on the proposal's
   * resources; absent for a base-only request, which has no Intent to bound
   * it (@spec intent#ceiling, mission-base#requesting, #2095, D1415).
   */
  validateProposal(raw: string, targetResources: readonly string[] | undefined): AuthorityEntry[] {
    const proposal = validateAuthorityProposal(raw, targetResources, this.opts.deploymentTypes);
    // @spec resource-access#resource-contract (#249): a proposed reference is
    // a proposal; one configuration does not name as current refuses here,
    // at intake, before anything is derived or rendered.
    assertProposedContractsCurrent(proposal, this.resourceContracts());
    return proposal;
  }

  /**
   * @spec draft-mcguinness-oauth-mission#per-entry-enforcement — the `sub_profile`
   * the AS ASSERTS for an actor (delegate / child-actor) client identifier, from
   * deployment config (D25), or undefined when the AS asserts no class. A
   * request-supplied profile is NEVER consulted here: only this AS-asserted value
   * can satisfy a `{ "sub_profile": ... }` matcher ({@link delegatePermitted}).
   */
  actorProfile(sub: string): string | undefined {
    return this.opts.actorProfiles?.[sub];
  }

  /**
   * @spec approval-governance#activation-policy-commitment — the activation policy registry
   * consulted before a policy-adjudicated child creation, or undefined when
   * the deployment configures none.
   */
  activationPolicies(): ActivationPolicyRegistry | undefined {
    return this.opts.activationPolicies;
  }

  /**
   * @spec progressive#progressive-authorization (#1255): refuse a consented
   * drawdown policy this issuer does not hold at that version
   * (`invalid_request`). The approval decision calls it before any write. It
   * reads the issuer and registry the commit reads; the commit mints the
   * reference again at its creation instant ({@link approve}).
   */
  assertDrawdownPolicyHeld(consent: CeilingConsent): void {
    consentedDrawdownPolicy(this.opts.issuer, this.opts.activationPolicies, consent);
  }

  /**
   * @spec approval-governance#governed-policy: the governed policy
   * configuration, or undefined when the deployment leaves the basis off.
   */
  governedPolicyApproval(): GovernedPolicyApprovalConfig | undefined {
    return this.opts.governedPolicyApproval;
  }

  /** The Mission Issuer this kernel creates records for. */
  issuerId(): string {
    return this.opts.issuer;
  }

  /** The derivation policy version a Mission created here records as `policy_version`. */
  policyVersion(): string {
    return this.opts.policy.policy_version;
  }

  /**
   * @spec mission#approval-context-changes (#1446, D583): a content digest of
   * the whole derivation policy as it stands, so an edit under the same
   * `policy_version` (a ceiling, a mapping, `max_mission_lifetime_s`,
   * `derivation_limit_ceiling`) is a changed policy input even when every
   * anchor agrees. It covers the whole policy, so an unrelated edit also
   * re-renders an approval: a fresh decision, never a wrong one.
   */
  derivationPolicyDigest(): string {
    return `sha-256:${createHash("sha256").update(canonicalize(this.opts.policy as unknown as JsonValue)).digest("base64url")}`;
  }

  /**
   * The public half of the Status key {@link statusSigner} signs with, as a
   * verifier resolves it by `kid` from the issuer's published key material.
   */
  statusVerificationKey(): KeyObject {
    if (!this.statusPublicKey) this.statusPublicKey = createPublicKey(KeyObject.from(this.opts.statusKey));
    return this.statusPublicKey;
  }
  private statusPublicKey?: KeyObject;

  /**
   * @spec #831 B2: the Status key a record names by `kid`, among the
   * generations the AS still accepts (active and overlap); undefined for any
   * other `kid`, a retired or compromised generation's included.
   */
  statusVerificationKeyFor(kid: string): KeyObject | undefined {
    if (kid === this.opts.statusKid) return this.statusVerificationKey();
    const jwk = this.opts.statusVerificationJwks?.find((k) => k.kid === kid);
    return jwk ? createPublicKey({ key: jwk as never, format: "jwk" }) : undefined;
  }

  /**
   * @spec approval-governance#activation-policy-commitment: the auditor's check of a Mission's
   * committed activation policy, recomputed from the retained snapshot alone.
   * Independent of the current registry: a policy since replaced or retired
   * still verifies within the audit horizon, and verifying grants nothing.
   */
  verifyActivationPolicyCommitment(record: MissionRecord): ActivationPolicyCommitmentCheck {
    // @spec mission#record-principal-members (#1923): `not_applicable` is a
    // statement about the basis, so it needs the basis's semantics. An
    // unrecognized type is reported as such, never as `not_applicable`.
    const type: unknown = record.approval_basis.type;
    if (!isRecognizedApprovalBasisType(type)) return { status: "unrecognized_basis", type };
    const ref = committedActivationPolicy(record);
    if (!ref) return { status: "not_applicable" };
    return this.activationPolicySnapshots.verify(record.issuer, ref);
  }

  /**
   * @spec approval-governance#approval-context-manifest — the Approval Context
   * Manifest input for a Mission, taken FROM THE RECORD. `authority_source` is
   * a REQUIRED manifest input, so the manifest is computable only because the
   * record carries the member: nothing here supplies a stand-in.
   */
  approvalContextInput(record: MissionRecord): ApprovalContextManifestInput {
    const fresh = this.applyExpiry(record);
    // @spec mission#integrity-anchors (#1917, D1061): each anchor recorded or
    // implied, so a Mission that omits them builds the same manifest; a
    // recorded anchor that differs from its implied value refuses here.
    const anchors = resolvedAnchors(fresh);
    return {
      issuer: fresh.issuer,
      id: fresh.id,
      // @spec intent#record (#2095, D1415): the closed manifest commits the
      // intent anchor, so a Mission without an Intent has no manifest.
      intent_hash: intentAnchorOf(fresh, "the Approval Context Manifest"),
      ...(anchors.proposal_hash !== undefined ? { proposal_hash: anchors.proposal_hash } : {}),
      authority_hash: anchors.authority_hash,
      ...(fresh.ceiling_hash ? { ceiling_hash: fresh.ceiling_hash } : {}),
      subject: fresh.subject,
      // @spec approval-governance#approval-context-manifest (#705): the
      // closed v1 manifest keeps its `approver` member; its value is the
      // Approver, `approval_basis.consent_principal`, the identical value the
      // retired record alias held, so every committed digest stands.
      approver: fresh.approval_basis.consent_principal,
      client_id: fresh.client_id,
      created_at: fresh.created_at,
      expires_at: fresh.expires_at,
      approval_basis: fresh.approval_basis as never,
      authority_source: fresh.authority_source as never,
      policy_version: fresh.policy_version,
      approval_event_id: fresh.approval_event_id,
      // @spec approval-governance#approval-context-manifest (#1927 item B):
      // present exactly when the record carries `submission_evidence`, the
      // anchor over that array exactly as recorded.
      ...(fresh.submission_evidence !== undefined
        ? {
            submission_evidence_commitment: submissionEvidenceCommitment(
              fresh.issuer,
              fresh.submission_evidence as unknown as JsonValue[],
            ),
          }
        : {}),
    };
  }

  /**
   * @spec approved-set-verification#retrieval, mission#integrity-anchors
   * (#1917, D1061): the body of an authenticated complete-set retrieval for
   * Approved-Set Verification Tier 1: the Mission's complete approved
   * Authority Set as served ({@link approvedSetProjection}), and the
   * `authority_hash` a verifier recomputes it against. The anchor is the
   * stored record's, recorded or implied (`resolvedAnchors`), never one
   * computed over the set being served, so a served set that differs from
   * the approved one fails the verifier's recomputation. A kernel read with
   * no HTTP route and no disclosure gate of its own: a deployment that
   * provisions a retrieval surface adds the gate
   * (@spec approved-set-verification#retrieval-surface). Undefined for an
   * unknown Mission.
   */
  approvedSetRetrieval(id: string): { issuer: string; authority_set: AuthorityEntry[]; authority_hash: string } | undefined {
    const record = this.get(id);
    if (!record) return undefined;
    // The authoritative anchor is captured before the projection runs: a
    // projection that changed the record in place must not change the value
    // its served set is checked against (#1931 review).
    const authority_hash = resolvedAnchors(record).authority_hash;
    return {
      issuer: record.issuer,
      authority_set: this.approvedSetProjection(record),
      authority_hash,
    };
  }

  /**
   * @spec approved-set-verification#retrieval: the complete approved Authority
   * Set a retrieval serves: the record's `authority_set` exactly as stored,
   * never the effective set (containment and discharge narrow that one).
   */
  approvedSetProjection(record: MissionRecord): AuthorityEntry[] {
    return record.authority_set;
  }

  /**
   * @spec mission#authority-sources — the trusted catalog, for the one surface
   * that establishes a source OUTSIDE a Mission Record: template consent
   * ({@link createTemplate}). Exposed rather than duplicated as an adapter
   * option so a deployment has exactly one catalog.
   */
  authoritySourceOptions(): {
    authoritySourceCatalog: BoundAuthoritySourceCatalog;
    authoritySourceResolver: AuthoritySourceResolver;
    capabilityResolver?: CapabilitySourceResolver;
  } {
    return { authoritySourceCatalog: this.sourceCatalog, authoritySourceResolver: this.sourceResolver,
      ...(this.opts.capabilityResolver ? { capabilityResolver: this.opts.capabilityResolver } : {}) };
  }

  resolveFreshCapabilities(entries: AuthorityEntry[]): AuthorityEntry[] {
    return this.builtInOnly(entries, (builtIn) => resolveFreshCapabilitySources(builtIn, this.opts.capabilityResolver));
  }

  /**
   * @spec mission#approval-event (steps 3 and 5), mission#authority-sources:
   * the source an approval RENDERING identifies. With the Subject known, it is
   * that Subject's resolution (#827); without one, it is defined only where
   * every source the client could resolve shares one provenance. Both come
   * from the configured resolver the decision consults, never the catalog
   * behind it, and the decision re-resolves for the actual Subject regardless.
   */
  renderAuthoritySource(input: { clientId: string; subject?: unknown }): AuthoritySource {
    if (input.subject === undefined) {
      return resolveRenderingSource(this.sourceResolver, { deployment: this.opts.issuer, clientId: input.clientId });
    }
    return this.resolveAuthoritySource({ clientId: input.clientId, subject: input.subject }).provenance;
  }

  /**
   * @spec mission#approval-event (step 3), mission#authority-sources (#827):
   * GATE 1, resolve the one trusted source for this Subject through this
   * client. The Subject is held to this kernel's namespace before the
   * resolver runs; the catalog is deployment configuration and nothing a
   * client sends reaches it.
   */
  resolveAuthoritySource(input: { clientId: string; subject: unknown }): AuthoritySourceResolution {
    return resolveApprovalSource(this.sourceCatalog, this.sourceResolver, {
      deployment: this.opts.issuer,
      subject: input.subject,
      clientId: input.clientId,
    });
  }

  /**
   * @spec mission#authority-sources (#829): hold a supplied principal to this
   * kernel's issuer namespace without running any source gate. For a path
   * that must refuse a foreign principal BEFORE an idempotent return, where
   * the full gates run only for a new result (template dispatch).
   */
  assertDeploymentPrincipal(principal: unknown, role: "approver" | "subject"): LocalPrincipal {
    return assertLocalPrincipal(this.sourceCatalog, principal, role);
  }

  /**
   * @spec mission#approval-event (step 3) — ESTABLISH the authority source for
   * a FRESH approval event (direct approval and Expansion). Runs gates 1, 2, 4
   * and 5; gate 3 is {@link assertAuthorityWithinSource}, kept separate so
   * activation authority is never read as possession. Every refusal is
   * `access_denied`, raised BEFORE any integrity anchor is computed and before
   * the record is created. Returns the one resolution (#827) the caller hands
   * to gate 3, so no gate resolves again by different inputs.
   */
  establishAuthoritySource(input: {
    clientId: string;
    subject: { iss: string; sub: string };
    approver: { iss: string; sub: string };
  }): AuthoritySourceResolution {
    const resolved = this.resolveAuthoritySource({ clientId: input.clientId, subject: input.subject });
    assertApproverMayActivate(this.sourceCatalog, resolved.entry, input.approver);
    assertSubjectDiscipline(this.sourceCatalog, resolved.entry, input.subject);
    assertPolicyDigestMatches(resolved.entry, resolved.provenance);
    return resolved;
  }

  /**
   * @spec mission#approval-event (step 3) — GATE 3: the derived Authority Set
   * lies wholly within the source's own authority. An assertion that refuses,
   * never a derivation input: intersecting the source ceiling into
   * `deriveAuthoritySet` would silently narrow where the core says the AS MUST
   * refuse.
   */
  assertAuthorityWithinSource(
    resolved: AuthoritySourceResolution,
    authoritySet: readonly AuthorityEntry[],
  ): void {
    assertWithinSourceCeiling(resolved.entry, authoritySet, this.opts.deploymentTypes);
  }

  /**
   * @spec mission#authority-sources (#827): the root a Mission committed. A
   * Mission with none (a row that predates bindings and found no trusted
   * reconciliation evidence at startup) refuses: provenance alone never
   * stands in for the root.
   */
  committedSourceBinding(missionId: string): AuthoritySourceBinding {
    const binding = this.sourceBindings.get(missionId);
    if (!binding) {
      throw new IntentError(
        "access_denied",
        `Mission ${missionId} has no committed authority-source root; it needs reconciliation before authority is drawn from it`,
      );
    }
    return binding;
  }

  /** @spec mission#authority-sources (#827): the CURRENT declaration of a
   *  committed root, through the configured resolver. */
  resolveCommittedSource(binding: AuthoritySourceBinding): AuthoritySourceResolution {
    return resolveCommittedSource(this.sourceResolver, { deployment: this.opts.issuer, binding });
  }

  /**
   * @spec mission#authority-sources, mission#mission-record: the DRAWDOWN
   * path (child creation, template dispatch): the Mission inherits its
   * origin's committed root verbatim, and only the ceiling assertion re-runs,
   * against that root's declaration current at the moment authority is drawn.
   * A root narrowed since the origin was approved refuses `access_denied`
   * without ever rewriting provenance. Returns the resolution, so the caller
   * runs gate 4 on the same answer.
   */
  assertInheritedAuthoritySource(
    binding: AuthoritySourceBinding,
    authoritySet: readonly AuthorityEntry[],
  ): AuthoritySourceResolution {
    const resolved = this.resolveCommittedSource(binding);
    assertWithinSourceCeiling(resolved.entry, authoritySet, this.opts.deploymentTypes);
    return resolved;
  }

  /**
   * @spec mission#authority-sources: GATE 4 against an inherited root. A
   * drawdown inherits the root but may bind a fresh Subject (a template
   * instance acts for its own Subject), so the subject discipline re-runs at
   * that surface while the root does not.
   */
  assertInheritedSubjectDiscipline(
    resolved: AuthoritySourceResolution,
    subject: { iss: string; sub: string },
  ): void {
    assertSubjectDiscipline(this.sourceCatalog, resolved.entry, subject);
  }

  /**
   * @spec mission#integrity-anchors, mission-substrate#approved-context: the
   * approval event creates the record with both anchors (and, where a
   * proposal was submitted, the third); approval_event_id is the idempotency
   * key.
   */
  /**
   * @spec mission#approval-event (steps 2-3) (#916) — everything an approval
   * computes before anything is written: the principal checks, the derived
   * Authority Set with its capability-source bindings, and the established
   * authority source and its ceiling. Every refusal of the approval happens
   * here, except the progressive ceiling consent: the approval decision
   * checks its entries and drawdown policy before any write
   * ({@link assertDrawdownPolicyHeld}), and `approve` establishes it at the
   * commit's creation instant. The approval decision calls it once,
   * saves the provider grant from
   * its result, then commits exactly that result through {@link approve},
   * which recomputes nothing.
   */
  prepareApproval(input: ApproveInput): PreparedApproval {
    // Trusted wiring modes are exclusive. Reject before derivation or resolver
    // side effects; an empty fact list still means no caller-supplied facts.
    if (this.opts.capabilityResolver && input.capabilityResolution?.length) {
      throw new Error("capabilityResolution cannot be supplied when capabilityResolver is configured");
    }
    // @spec mission#approval-event (step 3), mission#authority-sources (#829)
    //: the Subject and Approver are principals of THIS kernel's issuer
    // namespace. Checked first, before derivation and before any resolver
    // side effect: a foreign or malformed tuple refuses `access_denied`
    // before anything else runs. The source gates below repeat the check on
    // the same tuples.
    this.assertDeploymentPrincipal(input.subject, "subject");
    this.assertDeploymentPrincipal(input.approver, "approver");
    // @spec mission#authority-proposal — normalize: an empty proposal is no
    // proposal (matches the wire, where an empty authorization_details array
    // is treated as absent). Present iff submitted: template-mode Missions
    // carry neither `proposed_authority` nor `proposal_hash`.
    const proposal = input.proposedAuthority?.length ? input.proposedAuthority : undefined;
    // @spec capability-binding#capability-source-binding — the resolved
    // bindings are attached to the DERIVED entries here, before
    // `authorityHash` below, so `authority_hash` covers them by construction.
    // An unresolvable catalog-sourced action refuses the derivation
    // (IntentError) rather than being approved unbound.
    // @spec resource-access#delegate-eligibility: the derivation's origins
    // stay index-aligned through the two per-entry capability transforms.
    const derived = this.deriveWithProvenance(input.intent, proposal, input.requestedScope);
    // @spec resource-access#resource-contract (#249): the reference is
    // assembled from configuration before `authorityHash` below, so
    // `authority_hash` commits it; the transform is one entry per entry, so
    // the origins stay index-aligned.
    const authoritySet = this.resolveFreshCapabilities(
      this.builtInOnly(derived.entries, (builtIn) =>
        attachCapabilitySources(
          assembleResourceContracts(builtIn, this.resourceContracts()),
          this.opts.capabilityResolver ? undefined : input.capabilityResolution,
        ),
      ),
    );
    // @spec mission#approval-event (step 3) — establish the authority source
    // BEFORE any anchor is computed and before the record exists: gates 1, 2,
    // 4 and 5 here, then gate 3 (the source ceiling) as its own assertion.
    // `ApproveInput` carries no source member by design; establishment is
    // kernel-side from injected trusted configuration, which is what "never
    // from client assertion" requires.
    const resolvedSource = this.establishAuthoritySource({
      clientId: input.clientId,
      subject: input.subject,
      approver: input.approver,
    });
    this.assertAuthorityWithinSource(resolvedSource, authoritySet);
    this.assertAuthorityDependency(input, resolvedSource);
    return {
      proposal,
      authoritySet,
      provenance: derived.provenance,
      childActorProvenance: derived.childActorProvenance,
      resolvedSource,
    };
  }

  /**
   * @spec runtime#input-authority-dependency (#830, D798): the approval
   * decision's check of a declared authority dependency, for the Subject and
   * client the new Mission would carry under its established source. Refuses
   * `access_denied`, the approval decision's refusal, naming no cause.
   */
  private assertAuthorityDependency(input: ApproveInput, resolvedSource: AuthoritySourceResolution): void {
    const refused = this.opts.authorityDependencyGate?.(
      { subject: input.subject, clientId: input.clientId, authoritySource: resolvedSource.provenance.type },
      "approval",
    );
    if (refused) throw new IntentError("access_denied", "the approval's declared authority dependency is not established");
  }

  /**
   * @spec mission#approval-event (step 7) (#916) — reserve an interaction's
   * approval for one decision, synchronously, before the decision's
   * asynchronous grant save. The first decision to reserve names the
   * Approver, Subject, client and grant every later decision on the
   * interaction must match: a matching decision (a retry) proceeds, any other
   * refuses. So concurrent decisions cannot leave a Mission recording one
   * Approver and a provider grant owned by another. Returns whether this
   * decision holds the reservation.
   */
  reserveApproval(input: {
    approvalEventId: string;
    approver: { iss: string; sub: string };
    subject: { iss: string; sub: string };
    clientId: string;
    grantId: string;
  }): boolean {
    this.pruneApprovalReservations(APPROVAL_RESERVATION_PRUNE_BATCH);
    const inserted = this.db
      .prepare(
        `INSERT INTO approval_reservations (approval_event_id, approver_iss, approver_sub, subject_iss, subject_sub, client_id, grant_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (approval_event_id) DO NOTHING`,
      )
      .run(
        input.approvalEventId,
        input.approver.iss,
        input.approver.sub,
        input.subject.iss,
        input.subject.sub,
        input.clientId,
        input.grantId,
        this.now().toISOString(),
      );
    if (inserted.changes === 1) return true;
    const held = this.db
      .prepare("SELECT * FROM approval_reservations WHERE approval_event_id = ?")
      .get(input.approvalEventId) as Record<string, string> | undefined;
    return (
      held !== undefined &&
      held.approver_iss === input.approver.iss &&
      held.approver_sub === input.approver.sub &&
      held.subject_iss === input.subject.iss &&
      held.subject_sub === input.subject.sub &&
      held.client_id === input.clientId &&
      held.grant_id === input.grantId
    );
  }

  /**
   * @spec mission-base#approval, commitments#approval-event (#2095): record
   * the authorization response that ended an approval interaction, once. The
   * first recorded outcome is kept and never replaced. A decision that
   * reserved the approval event records it on that reservation, and only for
   * the Approver, Subject and client the reservation names. A decision that
   * reserved nothing (a decline, or a refusal before the reservation) records
   * it on a row of its own that names no grant, so no reservation matches it.
   * `channel` is how the Approver authenticated the decision. `expiresAt` is
   * when the interaction itself expires. Returns whether this call recorded
   * the outcome.
   */
  recordApprovalOutcome(input: {
    approvalEventId: string;
    approver: { iss: string; sub: string };
    subject: { iss: string; sub: string };
    clientId: string;
    decision: "approve" | "deny";
    channel: ApprovalChannel;
    response: RecordedAuthorizationResponse;
    expiresAt: string;
  }): boolean {
    this.pruneApprovalReservations(APPROVAL_RESERVATION_PRUNE_BATCH);
    const response = JSON.stringify(input.response);
    const inserted = this.db
      .prepare(
        `INSERT INTO approval_reservations (approval_event_id, approver_iss, approver_sub, subject_iss, subject_sub, client_id, grant_id, created_at, decision, channel, outcome_json, outcome_expires_at)
         VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?) ON CONFLICT (approval_event_id) DO NOTHING`,
      )
      .run(
        input.approvalEventId,
        input.approver.iss,
        input.approver.sub,
        input.subject.iss,
        input.subject.sub,
        input.clientId,
        this.now().toISOString(),
        input.decision,
        input.channel,
        response,
        input.expiresAt,
      );
    if (inserted.changes === 1) return true;
    const updated = this.db
      .prepare(
        `UPDATE approval_reservations SET decision = ?, channel = ?, outcome_json = ?, outcome_expires_at = ?
         WHERE approval_event_id = ? AND outcome_json IS NULL
           AND approver_iss = ? AND approver_sub = ? AND subject_iss = ? AND subject_sub = ? AND client_id = ?`,
      )
      .run(
        input.decision,
        input.channel,
        response,
        input.expiresAt,
        input.approvalEventId,
        input.approver.iss,
        input.approver.sub,
        input.subject.iss,
        input.subject.sub,
        input.clientId,
      );
    return updated.changes === 1;
  }

  /**
   * @spec mission-base#approval (#2095): the outcome recorded for an approval
   * event's interaction, with the decision, channel, Approver, Subject and
   * client it was recorded for. Undefined when none is recorded, or when the
   * recorded response does not read back as one.
   */
  approvalOutcome(approvalEventId: string):
    | {
        decision: string;
        channel: string;
        approver: { iss: string; sub: string };
        subject: { iss: string; sub: string };
        clientId: string;
        response: RecordedAuthorizationResponse;
        expiresAt: string;
      }
    | undefined {
    const row = this.db
      .prepare("SELECT * FROM approval_reservations WHERE approval_event_id = ? AND outcome_json IS NOT NULL")
      .get(approvalEventId) as Record<string, string> | undefined;
    if (!row) return undefined;
    const response = recordedAuthorizationResponse(row.outcome_json as string);
    if (!response) return undefined;
    return {
      decision: row.decision as string,
      channel: row.channel as string,
      approver: { iss: row.approver_iss as string, sub: row.approver_sub as string },
      subject: { iss: row.subject_iss as string, sub: row.subject_sub as string },
      clientId: row.client_id as string,
      response,
      expiresAt: row.outcome_expires_at as string,
    };
  }

  /**
   * @spec mission#approval-idempotency (#1922): a reservation is read only
   * while its interaction can still be decided, so one older than
   * {@link reservationRetentionMs} is deleted: every one at open, at most
   * `limit` on each reservation. A committed decision's
   * identifier is its Mission's `approval_event_id`, which this never touches,
   * so a replayed decision still resolves to its one Mission.
   */
  private pruneApprovalReservations(limit?: number): void {
    const cutoff = new Date(this.now().getTime() - this.reservationRetentionMs).toISOString();
    if (limit === undefined) {
      this.db.prepare("DELETE FROM approval_reservations WHERE created_at < ?").run(cutoff);
      return;
    }
    this.db
      .prepare(
        `DELETE FROM approval_reservations WHERE approval_event_id IN
           (SELECT approval_event_id FROM approval_reservations WHERE created_at < ? ORDER BY created_at LIMIT ?)`,
      )
      .run(cutoff, limit);
  }

  /**
   * @spec mission-base#approval, commitments#approval-event (#2095): erase
   * every recorded authorization response past its `outcome_expires_at`. A
   * repeated decision never receives one by then (the recovery in
   * decision-outcome.ts refuses it), and a recorded Location carries an
   * authorization code. The reservation on the same row keeps its own retention
   * ({@link pruneApprovalReservations}), so a decline's row still names no
   * grant until that prune deletes it.
   */
  private pruneExpiredApprovalOutcomes(now: Date): void {
    this.db
      .prepare(
        `UPDATE approval_reservations SET decision = NULL, channel = NULL, outcome_json = NULL, outcome_expires_at = NULL
         WHERE outcome_expires_at IS NOT NULL AND outcome_expires_at <= ?`,
      )
      .run(now.toISOString());
  }

  /**
   * @spec mission-base#approval (#2095), control-plane#deployment-declaration:
   * the scheduled sweep. It removes the state past its lifetime that would
   * otherwise wait for a later write or a restart: every lapsed approval
   * reservation (the prune at open), every recorded authorization response
   * past its expiry, and every retained credential association past its
   * audit horizon ({@link CredentialAssociationStore.prune}). It needs no
   * request, approval or restart. Another store's prune of expired state
   * joins it here.
   */
  sweepExpired(): void {
    const now = this.now();
    this.pruneApprovalReservations();
    this.pruneExpiredApprovalOutcomes(now);
    this.credentialAssociations.prune(now);
  }

  /**
   * Run {@link sweepExpired} every `intervalMs` on `timers` until
   * {@link close}. A sweep that fails leaves its rows to the next one, and to
   * the prunes at write and at open. Arming it again replaces the interval.
   */
  scheduleSweep(intervalMs: number, timers: SweepTimers = SYSTEM_SWEEP_TIMERS): void {
    if (!Number.isInteger(intervalMs) || intervalMs <= 0 || intervalMs > MAX_SWEEP_INTERVAL_MS) {
      throw new Error(`the sweep interval must be a whole number of milliseconds from 1 to ${MAX_SWEEP_INTERVAL_MS}`);
    }
    this.stopSweep();
    const handle = timers.every(() => {
      try {
        this.sweepExpired();
      } catch {
        // The next sweep retries.
      }
    }, intervalMs);
    this.sweepSchedule = { timers, handle };
  }

  private stopSweep(): void {
    if (!this.sweepSchedule) return;
    this.sweepSchedule.timers.clear(this.sweepSchedule.handle);
    this.sweepSchedule = undefined;
  }

  /**
   * @spec mission#approval-event (step 3) (#916) — revalidate, at the commit,
   * the authority source an approval was prepared under. The same root, with
   * the same provenance, must still pass every gate; a source withdrawn or
   * changed in between refuses `access_denied`, and no other root is ever
   * substituted. Returns the current resolution.
   */
  private revalidatePreparedSource(input: ApproveInput, prepared: PreparedApproval): AuthoritySourceResolution {
    const current = this.establishAuthoritySource({
      clientId: input.clientId,
      subject: input.subject,
      approver: input.approver,
    });
    if (
      current.rootId !== prepared.resolvedSource.rootId ||
      canonicalize(current.provenance as unknown as JsonValue) !==
        canonicalize(prepared.resolvedSource.provenance as unknown as JsonValue)
    ) {
      throw new IntentError(
        "access_denied",
        "the authority source changed between the approval's preparation and its commit",
      );
    }
    this.assertAuthorityWithinSource(current, prepared.authoritySet);
    // @spec runtime#input-authority-dependency (#830): checked again at the
    // commit, as the source is: the observation can change during the grant save.
    this.assertAuthorityDependency(input, current);
    return current;
  }

  approve(input: ApproveInput, preparedEarlier?: PreparedApproval): MissionRecord {
    // A result prepared earlier (the approval decision prepares, then saves its
    // grant asynchronously) is revalidated here, at the commit.
    const prepared = preparedEarlier
      ? { ...preparedEarlier, resolvedSource: this.revalidatePreparedSource(input, preparedEarlier) }
      : this.prepareApproval(input);
    const { proposal, authoritySet, provenance, childActorProvenance, resolvedSource } = prepared;
    const authoritySource = resolvedSource.provenance;
    // @spec mission#mission-identifier: opaque URL-safe, >=128 bits entropy,
    // drawn from the single mission-id.ts minting helper.
    const id = newMissionId();
    // @spec mission#integrity-anchors (TOCTOU) — all three commitments
    // (intent_hash, proposal_hash, authority_hash) are computed TOGETHER here,
    // at the approval decision, over the exact context being recorded: a task,
    // proposal, or derived-set change between approval rendering and the
    // decision re-enters this method with the changed inputs and recomputes
    // every anchor, so a swapped proposal under an unchanged intent_hash
    // cannot equivocate.
    // @spec commitments#conformance (#2095, D1415): only where Commitments is
    // implemented; the base-only configuration computes no anchor here.
    const commitments = this.opts.commitments !== false;
    const authorityHashValue = commitments ? authorityHash(this.opts.issuer, authoritySet as never) : undefined;
    // @spec mission#approval-event (step 4) — ONE creation instant: the record's
    // `created_at` and the instant every lifetime ceiling is measured from are
    // the same read, so the established expiry and the committed creation time
    // can never drift apart.
    const createdAt = this.now().toISOString();
    // @spec progressive#progressive-authorization: a ceiling consented at this
    // approval event is recorded with its `ceiling_hash`, and its consent
    // instant is this event's own.
    const ceiling = input.ceiling
      ? consentCeiling(this.opts.issuer, this.opts.activationPolicies, input.ceiling, createdAt, input.approver, this.resourceContracts())
      : undefined;
    // @spec mission#transformation-capabilities (D733 ruling 2): the ceiling's
    // entries keep the association the mapping assigns them at this consent,
    // so a later drawdown draws them with it rather than with a later mapping.
    const ceilingAudiences = ceiling ? this.mappedEntryAudiences(ceiling.authority_ceiling) : undefined;
    if (ceiling && ceilingAudiences) ceiling.ceiling_audiences = ceilingAudiences;
    // @spec derivation-limits#approval-rendering, derivation-limits#effective-limit
    // (#2040, D1260 ruling 3): the per-child figure this approval rendered for
    // each delegable ceiling entry with no child_creation_policy, from the
    // same read as the Mission's own entries (the page's ceiling block), is
    // retained with the ceiling, so the authority a later drawdown adds takes
    // it rather than the figure current at the drawdown.
    if (ceiling) ceiling.ceiling_child_derivation_maxima = this.establishedChildMaxima(ceiling.authority_ceiling);
    // @spec mission#record-principal-members — direct: the human approval event itself
    // creates the record; consent_principal == activation_actor == approver,
    // and root_commitment is this Mission's own authority_hash.
    const approvalBasis: ApprovalBasis = {
      type: "direct",
      consent_principal: input.approver,
      // @spec mission#record-principal-members, commitments#conformance
      // (#2095, D1415): OPTIONAL members, with their implied values, that
      // name the approval event and the authority anchor; omitted where
      // Commitments is not implemented.
      ...(authorityHashValue !== undefined
        ? { activation: { approval_event_id: input.approvalEventId } }
        : {}),
      activation_actor: input.approver,
      ...(authorityHashValue !== undefined ? { root_commitment: authorityHashValue } : {}),
      // @spec approval-governance#issuance-relationship (#1470): a recorded
      // direct approval names its mechanism and its record.
      ...(this.directRule ? { adjudication: { kind: "human" as const, governance_record: true as const } } : {}),
    };
    const record: MissionRecord = {
      id,
      issuer: this.opts.issuer,
      state: "active",
      // @spec intent#record (#2095, D1415): only the Intent the client
      // submitted, with its anchor below; a base-only Mission records neither.
      ...(input.intent !== undefined ? { intent: input.intent } : {}),
      ...(proposal ? { proposed_authority: proposal } : {}),
      authority_set: authoritySet,
      // @spec resource-access#delegate-eligibility: retained from the derivation.
      eligibility_provenance: provenance,
      // @spec child-delegation#fanout (#1304): retained apart, from the same derivation.
      child_actor_provenance: childActorProvenance,
      // @spec derivation-limits#effective-limit, derivation-limits#approval-rendering
      // (#2026, D1249): the per-child figure this approval rendered for each
      // delegable entry with no child_creation_policy, retained with it.
      child_derivation_maxima: this.establishedChildMaxima(authoritySet),
      ...(input.intent !== undefined && commitments ? { intent_hash: intentHash(this.opts.issuer, input.intent as never) } : {}),
      ...(proposal && commitments ? { proposal_hash: proposalHash(this.opts.issuer, proposal as never) } : {}),
      // @spec mission#intent-submission-evidence — verified facts land on the
      // record only (never in any anchor input above).
      ...(input.submissionEvidence?.length ? { submission_evidence: input.submissionEvidence } : {}),
      ...(authorityHashValue !== undefined ? { authority_hash: authorityHashValue } : {}),
      subject: input.subject,
      // @spec approval-ceremony#record (#2095): the Approver, and the
      // authentication the approval surface verified for them. Only the
      // surface's `acr` and `auth_time` are recorded: no `amr`, since the
      // surface supplies none, and nothing the client requested.
      approver: input.approver,
      ...(input.authentication
        ? { approver_authentication: { acr: input.authentication.acr, auth_time: input.authentication.auth_time } }
        : {}),
      approval_basis: approvalBasis,
      // @spec mission#authority-sources: whose authority this approval draws
      // on, established above from trusted configuration and immutable.
      authority_source: authoritySource,
      // @spec mission-substrate#actor-binding: the Actor handle, bound to
      // the Mission Context at approval.
      client_id: input.clientId,
      policy_version: this.opts.policy.policy_version,
      approval_event_id: input.approvalEventId,
      created_at: createdAt,
      // @spec mission#mission-record — the AS-ESTABLISHED effective expiry, not
      // the requested value copied verbatim: the requested ceiling narrowed by
      // this deployment's own `max_mission_lifetime_s`, and by the expiry the
      // approval rendering showed (#1446), the one other ceiling direct
      // creation carries.
      expires_at: this.resolveEffectiveExpiry({
        ...(input.intent !== undefined ? { requested: input.intent.expires_at } : {}),
        createdAt,
        ceilings: {
          ...(input.renderedExpiresAt ? { rendered: input.renderedExpiresAt } : {}),
          ...(input.requestedLifetimeS !== undefined ? { requestedLifetimeS: input.requestedLifetimeS } : {}),
        },
      }),
      version: 1,
      // @spec mission#derivation-issuance-policy — the immutable EFFECTIVE
      // ceiling: min(deployment policy, the client's requested_derivation_limit),
      // never the requested value copied verbatim.
      derivation_limit: this.resolveDerivationLimit(input.intent?.requested_derivation_limit),
      derivation_count: 0,
      // @spec mission#approval-event (step 7) (#916): bound at the commit, never after.
      grant_id: input.grantId ?? null,
      status_list_idx: null,
      ...(ceiling ?? {}),
    };
    // @spec approval-governance#atomic-commitment (#1470): where direct
    // approvals are recorded, the issuer evaluates the rule, then signs, then
    // persists the record with the Mission in one transaction; a denial or a
    // failure creates no Mission. A repeated event returns its Mission below.
    const repeated = this.findByApprovalEvent(input.approvalEventId);
    const governance =
      this.directRule && !repeated
        ? this.prepareDirectRecord(record, input, resolvedSource.rootId, ceiling?.authority_ceiling)
        : undefined;
    const insert = {
      source: resolvedSource,
      audiences: "fresh" as const,
      // @spec mission-base#lineage, mission-base#creation-paths (#2095,
      // D1411): no predecessor, so the ordinary rules for the client now. A
      // repeated event creates nothing and decides no form: its insert fails
      // on the event's uniqueness and returns the Mission the event created,
      // so the attempt carries that Mission's own form, never written again.
      renewal: repeated ? (this.renewalOf(repeated.id) as MissionRenewal) : this.renewalForCreation(input.clientId),
      // @spec mission-base#record (#2095, D1415): the requested lifetime as
      // an instant from this creation, the ceiling the funnel holds
      // `expires_at` to beside any Intent's own.
      ...(input.requestedLifetimeS !== undefined
        ? { requestedExpiry: new Date(Date.parse(createdAt) + input.requestedLifetimeS * 1000).toISOString() }
        : {}),
      // @spec progressive#sec-drawdown-policy (#1017, D1162): a ceiling consent pins its policy version.
      ...(ceiling?.drawdown_policy ? { drawdownPolicyConsent: ceiling.drawdown_policy } : {}),
    };
    // @spec mission-base#approval (#2095): what decided, committed with the Mission.
    const decided = input.authentication ? decisionProvenanceOf(input.authentication, input.decisionService) : undefined;
    try {
      if (governance || decided) {
        withTransaction(this.db, () => {
          this.insertRecord(record, undefined, insert);
          if (decided) {
            this.db
              .prepare(
                "INSERT INTO approval_decision_provenance (mission_id, approval_event_id, channel, service_principal, decided_at) VALUES (?, ?, ?, ?, ?)",
              )
              .run(record.id, input.approvalEventId, decided.channel, decided.service ?? null, createdAt);
          }
          if (governance) {
            this.directApprovalRecords.retainInCallerTx(record.id, this.opts.issuer, governance.ref, governance.rule, governance.inputs);
            this.governanceRecords.retainInCallerTx(record.id, governance.signed);
          }
        });
      } else {
        this.insertRecord(record, undefined, insert);
      }
    } catch (e) {
      if (e instanceof UniqueViolationError) {
        // Idempotent approval: return the record this event already created.
        // @spec mission#approval-event (step 7) (#916): a repeated decision
        // binds nothing new. It names the same grant (the approval decision
        // derives the grant's identity from the interaction), and a different
        // one is refused, never a rebind.
        const existing = this.findByApprovalEvent(input.approvalEventId);
        if (existing) {
          if (input.grantId) this.bindGrant(existing.id, input.grantId);
          return this.get(existing.id) ?? existing;
        }
      }
      throw e;
    }
    // @spec issuance-grant#effective-set-projection — the durable discriminator,
    // on its own store handle (it must outlive the record), written once the
    // record commits. A record whose `grant_id` is set resolves through
    // `findByGrant` first, so the gap before this write refuses nothing.
    if (input.grantId) {
      try {
        this.missionBoundGrants.record({ grantId: input.grantId, missionId: id, kind: "approval" });
      } catch (e) {
        throw new BoundGrantIndexWriteError(input.grantId, e);
      }
    }
    return record;
  }

  /**
   * @spec approval-governance#atomic-commitment, approval-governance#assertion-authority
   * (#1470): evaluate the direct approval rule over the inputs this approval
   * presents, at the creation instant; build the record with the Approver's
   * `human` assertion; pass the commit gate; sign. A denial refuses the
   * approval `access_denied`.
   */
  /** Whether policy-adjudicated ceiling drawdowns are recorded. */
  get recordsCeilingDrawdowns(): boolean {
    return this.drawdownRule !== undefined;
  }

  /**
   * @spec approval-governance#atomic-commitment, approval-governance#recency-high-risk,
   * approval-governance#re-check (#1470 slice 2, D626): inside the drawdown's
   * creation transaction, at its creation instant: gather the inputs and
   * decide from them, run the eligibility gate over the whole successor, then
   * build, gate and sign the record. A decision or gate that does not admit
   * the drawdown refuses it before activation, nothing written, and the
   * adapter falls back to a fresh human approval.
   */
  prepareDrawdownRecordInCallerTx(args: {
    record: MissionRecord;
    predecessor: MissionRecord;
    deciding: ActivationPolicyRef;
    options: ProgressiveDrawdownOptions;
    isCrossDomain: (resource: string) => boolean;
  }): { signed: ApprovalGovernanceRecord; inputs: DrawdownRecordInputs } {
    const rule = this.drawdownRule as NonNullable<MissionKernel["drawdownRule"]>;
    const { record, predecessor, deciding } = args;
    const refuse = (reason: DrawdownGovernanceReason | DrawdownFallbackReason) => {
      throw new DrawdownRefusal("governance_refused", `the recorded drawdown falls back to a fresh human approval: ${reason}`, reason);
    };
    const { inputs: adjudication } = gatherDrawdownInputs(this, args.options, {
      predecessor,
      requested: record.authority_set,
      isCrossDomain: args.isCrossDomain,
      now: new Date(record.created_at),
      // @spec mission#approval-authentication (D37, D1497): the rule's record of the role, as its replay reads it.
      writeSeparation: ruleWriteSeparation(rule.parsed),
    });
    const decision = decideDrawdown(adjudication);
    if (decision.outcome === "fresh_approval") refuse(decision.reason);
    const committed = adjudication.drawdown_policy;
    if (
      decision.outcome !== "policy" ||
      !committed ||
      committed.id !== deciding.id ||
      committed.version !== deciding.version ||
      committed.digest !== deciding.digest
    ) {
      refuse("drawdown_policy_changed");
    }
    const consent = consentProvenanceOf(this, predecessor);
    if (!consent) return refuse("governance_consent_unverified");
    const gate = drawdownGovernanceGate(this.opts.issuer, rule.parsed, {
      deciding,
      consent,
      authority: record.authority_set,
      decided_at: record.created_at,
    });
    if (!gate.ok) refuse(gate.reason);
    const unsigned = buildDrawdownRecord(record, rule.ref, deciding);
    assertDrawdownRecord(unsigned, record.approval_basis as ApprovalBasisCeilingDrawdown, rule.ref, deciding);
    // @spec mission#approval-authentication (D37, D1497): the write-separation
    // facts are not retained; replay derives them from the retained rule and
    // the bound consent.
    const { write_separation: _derived, ...retained } = adjudication;
    return {
      signed: signApprovalGovernanceRecord(unsigned, this.statusSigner()),
      inputs: {
        approval_event_id: record.approval_event_id,
        intent_hash: intentAnchorOf(record, "a drawdown approval record"),
        authority: record.authority_set,
        adjudication: retained,
        consent,
        decided_at: record.created_at,
      },
    };
  }

  /** Retain a prepared drawdown record, its rule and its inputs; only in the Mission's creation transaction. */
  retainDrawdownRecordInCallerTx(missionId: string, prepared: { signed: ApprovalGovernanceRecord; inputs: DrawdownRecordInputs }): void {
    const rule = this.drawdownRule as NonNullable<MissionKernel["drawdownRule"]>;
    this.drawdownApprovalRecords.retainInCallerTx(missionId, this.opts.issuer, rule.ref, rule.registered, prepared.inputs);
    this.governanceRecords.retainInCallerTx(missionId, prepared.signed);
  }

  private prepareDirectRecord(record: MissionRecord, input: ApproveInput, sourceRoot: string, ceiling: AuthorityEntry[] | undefined) {
    const rule = this.directRule as NonNullable<MissionKernel["directRule"]>;
    if (!input.authentication) {
      throw new Error("direct approval recording needs the authentication the approval surface verified");
    }
    const inputs: DirectApprovalInputs = {
      approval_event_id: record.approval_event_id,
      intent_hash: intentAnchorOf(record, "a direct approval record"),
      approver: input.approver,
      subject: record.subject,
      source_root: sourceRoot,
      authority: record.authority_set,
      ...(ceiling?.length ? { ceiling } : {}),
      authentication: {
        acr: input.authentication.acr,
        auth_time: input.authentication.auth_time,
        interactive: input.authentication.interactive,
      },
    };
    const decision = evaluateDirectApprovalRule(rule.parsed, inputs, record.created_at);
    if (decision.decision !== "approve") throw new IntentError("access_denied", `the direct approval rule denies: ${decision.reason}`);
    const unsigned = buildDirectApprovalRecord(record, rule.ref, inputs);
    assertDirectApprovalRecord(unsigned, record.approval_basis as ApprovalBasisDirect, rule.ref);
    return { ref: rule.ref, rule: rule.registered, inputs, signed: signApprovalGovernanceRecord(unsigned, this.statusSigner()) };
  }

  /** Insert a full record (shared by approve, expansion, template dispatch, and
   *  child creation): the single Mission-record creation funnel. */
  insertRecord(
    record: MissionRecord,
    precondition: (() => void) | undefined,
    options: {
      /**
       * @spec discharge#discharge-authority, discharge#discharge-carryover — a
       * carryover replacement INHERITS the old child's pinned mapping for every
       * carried condition: one whose replacement entry has a recorded old
       * counterpart (`pairs`, the Carryover Evidence pairing) carrying the same
       * condition. Such a condition does not first enter this record, so it is
       * not resolved again; an absent old pin stays absent (fail closed).
       */
      inheritPinsFrom?: { missionId: string; pairs: readonly CarryoverEntryPair[] };
      /**
       * @spec mission#authority-sources (#827), REQUIRED: the one resolution a
       * FRESH approval (direct, Expansion) established its source from, or
       * the committed root a DRAWDOWN inherits (child, template dispatch,
       * carryover). The funnel re-asserts against it and records the binding
       * in the record transaction; nothing resolves a source from provenance.
       */
      source: AuthoritySourceResolution | { inherited: AuthoritySourceBinding };
      /**
       * @spec approval-governance#activation-policy-commitment: each activation policy this
       * activation was adjudicated under, with the held snapshot its gate
       * verified. Retained in the record transaction, so the Mission never
       * commits without the bytes an auditor needs to recompute the digest;
       * bytes that do not reproduce the committed digest refuse the creation.
       */
      activationPolicies?: readonly EvaluatedActivationPolicy[];
      /**
       * @spec progressive#sec-drawdown-policy (#1017, D1162): the drawdown
       * policy a ceiling consent or re-consent this record gives commits. Its
       * version is pinned to its digest in the record transaction; a version
       * an earlier consent committed with other content refuses the creation.
       */
      drawdownPolicyConsent?: ActivationPolicyRef;
      /**
       * @spec mission#transformation-capabilities (#1503 finding 7, D733),
       * REQUIRED: how each entry's original approved audience is established.
       * `fresh`: this event approves every entry, so the trusted mapping
       * assigns it now. Otherwise the creating body hands over, index-aligned
       * with the Authority Set, the association each entry keeps from the
       * authority it derives from ({@link inheritedAudiences}), or the
       * mapping now for an entry its own approval adds. Creating a record
       * never resets an inherited association.
       */
      audiences: "fresh" | { inherited: readonly (readonly string[])[] };
      /**
       * @spec mission-base#lineage, mission-base#lifecycle,
       * mission-base#creation-paths (#2095, D1409, D1411), REQUIRED: the
       * renewal form the creating path decided for this Mission's client
       * ({@link MissionKernel.renewalForCreation}), with the ending
       * authorization a form other than `refresh` records for this Mission
       * alone.
       */
      renewal: MissionRenewal;
      /**
       * @spec mission-base#record (#2095, D1415): the instant the request's
       * own lifetime gives (`created_at` plus `mission_expires_in`), which
       * `expires_at` must not pass, beside the Intent's `expires_at` where
       * the record carries one. A record with neither is refused.
       */
      requestedExpiry?: string;
    },
  ): void {
    // @spec control-plane#isolation — one issuer owns a kernel store.
    if (record.issuer !== this.opts.issuer) throw new Error("record issuer does not own this kernel");
    // @spec mission-base#requesting, intent#record (#2095, D1415): where this
    // deployment requires a Mission Intent for every Mission, no record
    // without one commits, whatever path built it. Optional Intent in the
    // shared record never makes it optional here.
    if ((this.opts.intent ?? "required") === "required" && record.intent === undefined) {
      throw new Error(`mission ${record.id} records no Mission Intent, which this deployment requires for every Mission`);
    }
    // @spec derivation-limits#introduction (#2018): every creator funnels
    // through here, so where this AS does not implement Derivation Limits no
    // record commits its members, whatever path built it.
    if (!this.derivationLimitsEnabled()) {
      if (record.derivation_limit !== null) {
        throw new Error(
          `mission ${record.id} would establish derivation_limit ${record.derivation_limit}, but this deployment does not implement Derivation Limits`,
        );
      }
      if (record.intent !== undefined && Object.hasOwn(record.intent, "requested_derivation_limit")) {
        throw new Error(
          `mission ${record.id} would commit requested_derivation_limit, but this deployment does not implement Derivation Limits`,
        );
      }
    }
    // @spec resource-access#delegate-eligibility: provenance a creating surface
    // records is index-aligned with the Authority Set it commits; a misaligned
    // array is a creation defect, refused rather than stored.
    if (
      record.eligibility_provenance !== undefined &&
      record.eligibility_provenance.length !== record.authority_set.length
    ) {
      throw new Error(`mission ${record.id}: eligibility provenance is not aligned with its Authority Set`);
    }
    // @spec child-delegation#fanout (#1304): the same for the child-actor origins.
    if (
      record.child_actor_provenance !== undefined &&
      record.child_actor_provenance.length !== record.authority_set.length
    ) {
      throw new Error(`mission ${record.id}: child-actor provenance is not aligned with its Authority Set`);
    }
    // @spec derivation-limits#effective-limit (#2026, D1249): the same for the
    // retained per-child figures.
    if (
      record.child_derivation_maxima !== undefined &&
      record.child_derivation_maxima.length !== record.authority_set.length
    ) {
      throw new Error(`mission ${record.id}: retained per-child derivation maxima are not aligned with its Authority Set`);
    }
    // @spec mission#record-principal-members (#1912, D1048): a `direct` basis
    // that carries activation, activation_actor or root_commitment carries
    // each at its implied value. Every creating body reaches this funnel, so a
    // contradicting member is refused here, before any write, whatever built
    // the record. An omitted member passes and stays omitted: nothing inserts
    // its implied value into the record committed below.
    // @spec mission#record-principal-members (#1923): where `adjudication` is
    // present for `direct`, its `kind` is `human`; an omitted `adjudication`
    // passes. Refused here too, before any write. Only a `direct` basis is
    // checked: an unrecognized basis type is stored as opaque provenance.
    if (record.approval_basis.type === "direct") {
      assertDirectBasisConsistent(record);
      assertDirectAdjudicationHuman(record);
    }
    // @spec mission#integrity-anchors (#1917, D1061): every anchor the
    // creating body computed must be the anchor over the object it commits;
    // a contradicting one is refused here, before any write. Where the
    // deployment does not persist anchors, the record commits without them
    // (NULL columns, absent members), and readers resolve the implied values.
    // @spec commitments#conformance (#2095, D1415): where Commitments is not
    // implemented the funnel neither computes nor persists an anchor.
    const persistAnchors = this.opts.recordAnchors !== false && this.opts.commitments !== false;
    const anchors = this.opts.commitments !== false ? resolvedAnchors(record) : undefined;
    const inheritedPin = this.inheritedPinResolver(record, options.inheritPinsFrom);
    // @spec discharge#discharge-authority — the LAST point at which a
    // `terminal_when` condition can enter an immutable Mission-record entry: the
    // AS resolves and validates every `discharge_authority` here, whatever built
    // the set (derivation, a child's requested subset, a template's double
    // intersection), and refuses the creation when one maps to nothing. A
    // carried condition is the one exception: it enters nothing new.
    // `terminal_when` is a built-in member: an entry of a deployment-defined
    // type carries none (#2019 review), here or at the pins below.
    assertDischargeAuthoritiesResolvable(
      record.authority_set.filter((e) => !ofDeploymentType(e, this.opts.deploymentTypes)),
      this.opts.dischargeAuthority,
      (entry, condition) => inheritedPin(entry, condition) !== undefined,
    );
    // @spec mission#approval-event (step 3), mission#authority-sources — the
    // single record-creation funnel re-asserts the source relationship for
    // EVERY creating body (direct approval, Expansion, template dispatch,
    // child creation): the declared source still agrees with the immutable
    // member the record carries, and the set being committed still lies within
    // that source's authority. A drawdown against a source narrowed since its
    // predecessor was approved refuses here. A fresh approval hands over the
    // one resolution its gates ran on, and a drawdown its origin's committed
    // root (#827), so the funnel never resolves again by different inputs.
    if (!options?.source) {
      throw new Error("insertRecord requires the source the record was established from (#827)");
    }
    const inherited = "inherited" in options.source ? options.source.inherited : undefined;
    const resolvedSource = inherited
      ? this.resolveCommittedSource(inherited)
      : (options.source as AuthoritySourceResolution);
    assertRecordedSourceResolved(record.authority_source, resolvedSource);
    this.assertAuthorityWithinSource(resolvedSource, record.authority_set);
    const binding = inherited ?? bindingOf(resolvedSource);
    // @spec mission#transformation-capabilities (#1503 finding 7, D733): every
    // creating body funnels through here and names how its entries' original
    // approved audiences are established: from the trusted mapping now, for
    // an approval event's own entries, or inherited from the authority they
    // derive from. Retained once; issuance reads this, never a later mapping.
    const inheritedAudiences = options.audiences === "fresh" ? undefined : options.audiences?.inherited;
    if (
      options.audiences !== "fresh" &&
      (!Array.isArray(inheritedAudiences) || inheritedAudiences.length !== record.authority_set.length)
    ) {
      throw new Error(`mission ${record.id}: inherited audiences are not aligned with its Authority Set`);
    }
    const entryAudiences = this.opts.entryAudiences;
    if (!entryAudiences) {
      delete record.approved_audiences;
    } else if (inheritedAudiences) {
      record.approved_audiences = inheritedAudiences.map((audiences) => [...audiences]);
    } else {
      record.approved_audiences = record.authority_set.map((entry) => [...entryAudiences(entry)]);
    }
    // @spec approval-ceremony#record (#2095): every creation path commits the
    // approval basis's consent principal as the record's `approver`, the
    // value the `approver_*` columns hold and every read returns.
    const consentPrincipal = record.approval_basis.consent_principal;
    record.approver = { iss: consentPrincipal.iss, sub: consentPrincipal.sub };
    // @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409,
    // D1411): the form the creating path decided, refused where it decided
    // none; a form other than `refresh` records the ending authorization to
    // the Mission's own client.
    if (options.renewal === undefined) throw new Error(`mission ${record.id}: the creating path decided no renewal form`);
    assertRenewalFor(record, options.renewal);
    const renewal = renewalColumns(options.renewal);
    withTransaction(this.db, () => {
      // @spec mission#mission-record, mission#approval-event (step 4) — the
      // creation-transaction expiry invariant, checked INDEPENDENTLY of whatever
      // established the value: `created_at < expires_at <= intent.expires_at`.
      // Every creator funnels through here, so a surface that forgot to narrow,
      // or narrowed the wrong way, creates no Mission rather than committing a
      // record the core forbids. Inside the transaction, so the check and the
      // INSERT are one atomic commit: a requested ceiling that passes while an
      // approval pends completes as no Mission at all.
      precondition?.();
      // @spec control-plane#tombstones — identifier nonreuse rests on the
      // TOMBSTONE, not only on the `missions` primary key: the key stops
      // reuse only while the terminal row is still there, and a pruned or
      // purged record would let the same identifier be approved again.
      if (this.tombstones.exists(record.issuer, record.id)) {
        throw new MissionIdReuseError(
          `mission identifier ${record.id} reached a terminal state and is never reused`,
        );
      }
      const createdMs = Date.parse(record.created_at);
      const expiresMs = Date.parse(record.expires_at);
      // @spec mission-base#record (#2095, D1415): every requested ceiling, the
      // Intent's and the request's own lifetime; a record with none commits
      // no expiry the request bounded, so it is refused.
      const ceilings = requestedCeilings(record, options.requestedExpiry);
      if (ceilings.length === 0) throw new Error(`mission ${record.id} has no requested ceiling to hold its expires_at to`);
      for (const ceiling of ceilings) {
        if (!(expiresMs <= Date.parse(ceiling))) {
          throw new Error(
            `mission ${record.id} would commit expires_at ${record.expires_at} later than the requested ceiling ${ceiling}`,
          );
        }
      }
      // Typed (#1721, D845) so a direct approval decision completes this
      // refusal `access_denied`; every other creator keeps its own mapping.
      if (!(createdMs < expiresMs)) {
        throw new ExpiryPassedError(
          `effective expires_at ${record.expires_at} is not later than the creation instant ${record.created_at}`,
        );
      }
      this.db
        .prepare(
          `INSERT INTO missions (id, issuer, state, intent_json, proposed_authority_json,
           authority_set_json, intent_hash, proposal_hash,
           authority_hash, subject_iss, subject_sub, approver_iss, approver_sub,
           approval_basis_json, authority_source_json, client_id,
           policy_version, approval_event_id, created_at, expires_at, version, derivation_limit,
           derivation_count, grant_id, predecessor, related_to, parent_id, parent_json, template_id,
           template_json, projected_from, submission_evidence_json, ceiling_json,
           eligibility_provenance_json, child_actor_provenance_json, approved_audiences_json,
           extensions_json, child_derivation_maxima_json, approver_authentication_json,
           renewal_form, ending_authorization_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          record.id,
          record.issuer,
          record.state,
          // @spec intent#record (#2095, D1415): NULL for a Mission without an Intent, never a stand-in.
          record.intent !== undefined ? JSON.stringify(record.intent) : null,
          // @spec mission#mission-record — the submitted proposal exactly as
          // recorded (null when none: template mode), with its commitment.
          record.proposed_authority ? JSON.stringify(record.proposed_authority) : null,
          JSON.stringify(record.authority_set),
          // @spec mission#integrity-anchors (#1917, D1061): the resolved
          // anchors, or NULL for each when the deployment does not retain
          // them. Never a sentinel: a stored hash is retention.
          persistAnchors ? (anchors?.intent_hash ?? null) : null,
          persistAnchors ? (anchors?.proposal_hash ?? null) : null,
          persistAnchors ? (anchors?.authority_hash ?? null) : null,
          record.subject.iss,
          record.subject.sub,
          // @spec mission#record-principal-members, approval-ceremony#record
          // (#2095): the NOT NULL `approver_*` columns hold the Approver,
          // `approval_basis.consent_principal` (the identical value), and
          // every read carries them as the record's `approver`.
          record.approval_basis.consent_principal.iss,
          record.approval_basis.consent_principal.sub,
          // @spec mission#record-principal-members: fixed at creation, immutable (like
          // `parent`/`template`), so it is written only here.
          JSON.stringify(record.approval_basis),
          // @spec mission#authority-sources: established at the approval event
          // and immutable thereafter (the `approval_basis` treatment), so it is
          // written only here.
          JSON.stringify(record.authority_source),
          record.client_id,
          record.policy_version,
          record.approval_event_id,
          record.created_at,
          record.expires_at,
          record.version,
          record.derivation_limit,
          record.derivation_count,
          record.grant_id,
          record.predecessor ?? null,
          // @spec child-delegation#carryover-records: `related_to` is a bare
          // same-issuer correlation string, immutable after creation (the
          // `predecessor` treatment), so it is written only here. `carried_to`
          // is deliberately NOT written here: it lands on the OLD child at its
          // committed carried cascade, never at a replacement's creation.
          record.related_to ?? null,
          // @spec child-delegation#parent-member: `parent` is immutable after
          // creation (like `predecessor`), so it is written only here.
          record.parent?.id ?? null,
          record.parent ? JSON.stringify(record.parent) : null,
          // @spec mission-template#template-lineage: `template` is immutable
          // after creation (like `parent`/`predecessor`), so it is written only
          // here. Null on every non-template Mission (fast path preserved).
          record.template?.id ?? null,
          record.template ? JSON.stringify(record.template) : null,
          // @spec child-delegation#child-state: a fresh Mission is never a
          // projected-suspended hold; the marker is written later by setState.
          record.projected_from ?? null,
          // @spec mission#intent-submission-evidence — verified facts, immutable
          // after creation (like approval_basis), written only here.
          record.submission_evidence ? JSON.stringify(record.submission_evidence) : null,
          // @spec progressive#progressive-authorization: the consented ceiling,
          // immutable after creation, written only here.
          serializeCeiling(record),
          // @spec resource-access#delegate-eligibility: retained provenance,
          // immutable after creation, written only here (null when the
          // creating surface recorded none).
          record.eligibility_provenance ? JSON.stringify(record.eligibility_provenance) : null,
          // @spec child-delegation#fanout (#1304): the child-actor origins,
          // immutable after creation, written only here.
          record.child_actor_provenance ? JSON.stringify(record.child_actor_provenance) : null,
          // @spec mission#transformation-capabilities (#1503 finding 7): the
          // original approved audiences, immutable after creation, written
          // only here.
          record.approved_audiences ? JSON.stringify(record.approved_audiences) : null,
          // @spec mission#mission-record (#1923): every member this store
          // does not recognize, exactly as the record carries it, written
          // only here; no later UPDATE touches it.
          recordExtensionsJson(record),
          // @spec derivation-limits#effective-limit (#2026, D1249): the
          // retained per-child figures, immutable after creation, written
          // only here (null when the creating surface retained none).
          record.child_derivation_maxima ? JSON.stringify(record.child_derivation_maxima) : null,
          // @spec approval-ceremony#record, approval-ceremony#authentication
          // (#2095): the Approver's achieved authentication as the approval
          // surface verified it, immutable after creation, written only here
          // (null when the creating path relied on no ceremony it retains).
          record.approver_authentication ? JSON.stringify(record.approver_authentication) : null,
          // @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409):
          // the renewal form and any ending authorization, fixed at creation and
          // written only here.
          renewal.form,
          renewal.ending,
        );
      // @spec mission#authority-sources (#827): the committed root, in the
      // SAME transaction as the record: a Mission never exists without the
      // root a later drawdown recovers.
      this.sourceBindings.bindInCallerTx(record.id, binding, inherited ? "inherited" : "resolved");
      // @spec discharge#discharge-authority — bind the RESOLVED mapping
      // (identifier, version, and content) to this exact entry_digest +
      // condition_digest, in the SAME transaction as the record: discharge
      // target authorization reads this pin, never the live policy, so a
      // later policy edit cannot retroactively change who may discharge an
      // already-approved entry.
      for (const entry of record.authority_set) {
        if (ofDeploymentType(entry, this.opts.deploymentTypes)) continue;
        const conditions = terminalWhenOf(entry);
        if (!conditions) continue;
        const eDigest = entryDigest(record.issuer, entry);
        for (const condition of conditions) {
          const inherited = inheritedPin(entry, condition);
          if (inherited !== undefined) {
            // A carried condition: the old child's pin, or (none recorded) no
            // pin at all, which every discharge of it then refuses closed.
            if (inherited) {
              this.dischargePins.pinInCallerTx(record.id, eDigest, conditionDigest(condition), inherited);
            }
            continue;
          }
          const mapping = resolveConditionMapping(this.opts.dischargeAuthority, condition);
          // Unreachable: assertDischargeAuthoritiesResolvable above refused any
          // condition that maps to nothing. Guarded anyway so a future
          // reordering fails the creation, never creates an unpinned record.
          if (!mapping) {
            throw new Error(
              `no discharge-authority mapping resolvable for event_type '${condition.event_type}' at pin time`,
            );
          }
          this.dischargePins.pinInCallerTx(record.id, eDigest, conditionDigest(condition), mapping);
        }
      }
      // @spec approval-governance#activation-policy-commitment: retain every activation policy
      // snapshot this activation evaluated, in the SAME transaction as the
      // record, for this Mission's audit horizon.
      for (const evaluated of options.activationPolicies ?? []) {
        this.activationPolicySnapshots.retainInCallerTx(record, evaluated);
      }
      // @spec progressive#sec-drawdown-policy (#1017, D1162): the consent and
      // its policy version's pin commit together, or neither does.
      if (options.drawdownPolicyConsent) {
        this.drawdownPolicyPins.pinInCallerTx(record.issuer, options.drawdownPolicyConsent, record.created_at);
      }
      // The activating event: version 1, no prior_state. Shared by approve()
      // and expansion; the commit is built from the persisted row and its
      // durable outbox row commits with the record
      // (@spec control-plane#serialization, control-plane#fanout).
      const inserted = this.get(record.id);
      if (inserted) this.emitCommit(inserted);
    });
    // @spec mission#integrity-anchors (#1917, D1061): the record the creating
    // body holds is the record committed, so a Mission whose anchors are not
    // retained carries none in memory either (the `approved_audiences`
    // treatment above), and its approval event bytes are the stored record's.
    if (!persistAnchors) {
      delete record.intent_hash;
      delete record.authority_hash;
      delete record.proposal_hash;
    }
  }

  /**
   * @spec discharge#discharge-authority — for a carryover replacement, the pin a
   * carried condition inherits. Returns `undefined` for a condition that is NOT
   * carried (it is resolved live, as any condition entering a record is),
   * `null` for a carried condition whose old counterparts hold no pin, or
   * disagree about it (fail closed: the replacement gets no pin for it), and
   * the old child's mapping otherwise.
   */
  private inheritedPinResolver(
    record: MissionRecord,
    from: { missionId: string; pairs: readonly CarryoverEntryPair[] } | undefined,
  ): (entry: AuthorityEntry, condition: TerminalWhenCondition) => DischargeAuthorityMapping | null | undefined {
    if (!from) return () => undefined;
    const oldRecord = this.get(from.missionId);
    if (!oldRecord) return () => undefined;
    const oldByDigest = new Map(oldRecord.authority_set.map((e) => [entryDigest(oldRecord.issuer, e), e]));
    return (entry, condition) => {
      const newDigest = entryDigest(record.issuer, entry);
      const cDigest = conditionDigestOrUndefined(condition);
      if (cDigest === undefined) return undefined;
      const counterparts = from.pairs
        .filter((p) => p.replacement_entry_digest === newDigest)
        .map((p) => p.entry_digest)
        .filter((old) => {
          const oldEntry = oldByDigest.get(old);
          return oldEntry
            ? (terminalWhenOf(oldEntry)?.some((c) => conditionDigestOrUndefined(c) === cDigest) ?? false)
            : false;
        });
      if (counterparts.length === 0) return undefined;
      const pins = counterparts.map((old) => this.dischargePins.find(from.missionId, old, cDigest));
      const first = pins[0];
      if (!first) return null;
      const same = pins.every(
        (p) => p !== undefined && JSON.stringify(p) === JSON.stringify(first),
      );
      return same ? first : null;
    };
  }

  nowDate(): Date {
    return this.now();
  }

  /**
   * @spec expansion#superseded-state: on the successor's first grant
   * redemption, the successor stays active and the predecessor is
   * `terminated` with reason `superseded` atomically. Returns false if
   * already terminated.
   */
  supersedeOnRedemption(successorId: string): boolean {
    return withTransaction(this.db, () => this.supersedeInCallerTx(successorId) !== undefined);
  }

  /**
   * The supersession CAS alone, for a caller that already holds the
   * kernel-db transaction: expansion redemption commits successor creation,
   * idempotency completion, and predecessor supersession as ONE transaction
   * (@spec expansion#superseded-state), and the predecessor check is
   * expiry-aware (@spec mission#lifecycle, the effective-active rule), so an
   * effectively expired predecessor is never superseded and no successor
   * authority survives a predecessor that stopped being effectively active.
   *
   * @spec control-plane#serialization, control-plane#fanout — the supersession
   * CAS, its durable outbox row, its terminal tombstone and the mandatory
   * terminal child cascade all commit in THIS transaction. Publication waits
   * for the outermost commit, so no subscriber can observe a supersession that
   * rolled back, and a crash before publication redelivers every one of those
   * events (the predecessor's AND each cascaded descendant's) from the outbox
   * instead of losing the descendants' committed transitions.
   *
   * @spec mission#termination: the predecessor's `termination` is
   * `{reason: "superseded", terminated_at, successor, version}`, written in
   * the same statement as the state. `terminatedAt` lets a caller that
   * already cascaded the subtree at one instant (Child Mission Carryover)
   * record that same instant here.
   */
  supersedeInCallerTx(
    successorId: string,
    opts: {
      terminatedAt?: string;
      /**
       * D1480 KF3: the authenticated client whose request activates the
       * successor, and the party accountable for the approval decision,
       * recorded with the predecessor's supersession.
       */
      attribution?: { actingParty: TransitionActingParty; authorizedBy: string };
    } = {},
  ): { predecessorId: string } | undefined {
    return this.atDecision(() => this.supersedeInCallerTxAt(successorId, opts));
  }

  private supersedeInCallerTxAt(
    successorId: string,
    opts: {
      terminatedAt?: string;
      /**
       * D1480 KF3: the authenticated client whose request activates the
       * successor, and the party accountable for the approval decision,
       * recorded with the predecessor's supersession.
       */
      attribution?: { actingParty: TransitionActingParty; authorizedBy: string };
    } = {},
  ): { predecessorId: string } | undefined {
    const successor = this.get(successorId);
    if (!successor?.predecessor) return undefined;
    const pred = this.get(successor.predecessor);
    // Read-only effective-active check (@spec mission#lifecycle): the caller
    // may be suppressing emission inside its transaction, so the expired
    // transition is never materialized here; lazy materialization stays with
    // the ordinary gates, and an effectively expired predecessor simply
    // refuses supersession.
    if (!pred || pred.state !== "active" || this.observe(pred).state !== "active") {
      return undefined;
    }
    const committedAt = this.now().toISOString();
    const termination: Termination = {
      reason: "superseded",
      terminated_at: opts.terminatedAt ?? committedAt,
      successor: successorId,
      version: pred.version + 1,
    };
    // This raw UPDATE bypasses setState (the only funnel that skips it); the
    // CAS on (version, state='active') is the belt under the check above.
    const res = this.db
      .prepare(
        "UPDATE missions SET state = 'terminated', termination_json = ?, version = version + 1 WHERE id = ? AND version = ? AND state = 'active'",
      )
      .run(JSON.stringify(termination), pred.id, pred.version);
    if (res.changes !== 1) return undefined;
    if (opts.attribution) {
      this.recordAttribution(pred.id, pred.version + 1, committedAt, {
        cause: "request",
        operation: "supersede",
        actingParty: opts.attribution.actingParty,
        authorizedBy: opts.attribution.authorizedBy,
      });
    }
    const fresh = this.get(pred.id);
    if (fresh) this.emitCommit(fresh, "active", false, committedAt);
    // @spec child-delegation#cascade — `superseded` is a TERMINAL cascade
    // trigger; the successor does NOT inherit the predecessor's children (their
    // strict-subset proof was against the predecessor's Authority Set). This
    // funnel bypasses setState, so the cascade is invoked explicitly here.
    // Inside this transaction: setState nests as a savepoint and holds its own
    // publication until the outermost commit, so the descendants' transitions
    // and their durable outbox rows commit with the supersession.
    this.cascadeChildren(pred.id);
    return { predecessorId: pred.id };
  }

  /**
   * Round-4 (#639 review) recovery lookup: the committed successor created
   * for a predecessor under a specific approval event, if any. Used by
   * expansion redemption to recognize an operation whose activation
   * transaction committed but whose deferral was never marked redeemed, so
   * a committed operation is returned, never converted to access_denied.
   */
  successorByApprovalEvent(predecessorId: string, approvalEventId: string): MissionRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM missions WHERE predecessor = ? AND approval_event_id = ?")
      .get(predecessorId, approvalEventId) as Record<string, unknown> | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  /**
   * Every successor recorded for a predecessor under one approval event. The
   * startup remediation of #1349 requires exactly one, so a duplicate is
   * reported as contradictory provenance rather than resolved to the first.
   */
  successorsByApprovalEvent(predecessorId: string, approvalEventId: string): MissionRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM missions WHERE predecessor = ? AND approval_event_id = ?")
      .all(predecessorId, approvalEventId) as Array<Record<string, unknown>>;
    return rows.map(rowToRecord);
  }

  /** Every Mission whose approval basis is of `type`, oldest first (the startup remediation of #1372 reads `ceiling_drawdown`). */
  missionsByApprovalBasis(type: ApprovalBasis["type"]): MissionRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM missions WHERE json_extract(approval_basis_json, '$.type') = ? ORDER BY created_at, id")
      .all(type) as Array<Record<string, unknown>>;
    return rows.map(rowToRecord);
  }

  /**
   * @spec status#mission-status-anti-oracle, mission-base#management (D1458
   * review): the client a Mission was issued to, by its column alone, so an
   * endpoint can decide who may act on a Mission before it reads the record.
   * A row that cannot be parsed as a record still answers here, so a
   * caller not authorized for that Mission gets the response an unknown one
   * gets.
   */
  clientIdOf(id: string): string | undefined {
    const row = this.db.prepare("SELECT client_id FROM missions WHERE id = ?").get(id) as { client_id: string } | undefined;
    return row?.client_id;
  }

  get(id: string): MissionRecord | undefined {
    const row = this.db.prepare("SELECT * FROM missions WHERE id = ?").get(id) as
      | Record<string, unknown>
      | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  findByGrant(grantId: string): MissionRecord | undefined {
    const row = this.db.prepare("SELECT * FROM missions WHERE grant_id = ?").get(grantId) as
      | Record<string, unknown>
      | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  findByApprovalEvent(approvalEventId: string): MissionRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM missions WHERE approval_event_id = ?")
      .get(approvalEventId) as Record<string, unknown> | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  /**
   * Bind a provider grant to a Mission. @spec
   * issuance-grant#effective-set-projection (#617 review 3) — ALSO records the
   * durable discriminator, so a later token-plane hook can tell "this grant was
   * never Mission-bound" (pass through) from "its Mission no longer resolves"
   * (fail closed), which the `missions.grant_id` column alone cannot do once the
   * row is gone.
   */
  bindGrant(missionId: string, grantId: string): void {
    // @spec mission#approval-event (step 7) (#916): a Mission's grant binding
    // never moves. Binding is compare-and-set: idempotent for the grant it
    // already holds, refused for any other, so a repeated or concurrent
    // decision cannot rebind the Mission and strand its first grant outside
    // the derivation count.
    const changed = this.db
      .prepare("UPDATE missions SET grant_id = ? WHERE id = ? AND (grant_id IS NULL OR grant_id = ?)")
      .run(grantId, missionId, grantId);
    if (changed.changes !== 1) {
      const current = this.get(missionId);
      if (!current) throw new Error(`cannot bind a grant to unknown Mission ${missionId}`);
      throw new Error(`Mission ${missionId} is already bound to another grant; a binding never moves`);
    }
    this.missionBoundGrants.record({ grantId, missionId, kind: "approval" });
  }

  /**
   * @spec mission#approval-event (step 7) (#916) — bind `grantId` to a Mission
   * that holds no grant yet, or adopt the one it already holds. The
   * check-then-bind minting paths (child redemption, template dispatch, the
   * continuation and drawdown mint) race on a Mission's first grant: the
   * loser mints under the winner's grant rather than moving the binding, and
   * its own saved grant stays inert (never bound, never indexed). Returns the
   * grant the Mission is bound to.
   */
  bindFirstGrant(missionId: string, grantId: string): string {
    const changed = this.db
      .prepare("UPDATE missions SET grant_id = ? WHERE id = ? AND grant_id IS NULL")
      .run(grantId, missionId);
    if (changed.changes === 1) {
      this.missionBoundGrants.record({ grantId, missionId, kind: "approval" });
      return grantId;
    }
    const bound = this.get(missionId)?.grant_id;
    if (!bound) throw new Error(`cannot bind a grant to unknown Mission ${missionId}`);
    return bound;
  }

  /** @spec child-delegation#parent-member — the immediate Child Missions of a parent. */
  findChildren(parentId: string): MissionRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM missions WHERE parent_id = ?")
      .all(parentId) as Array<Record<string, unknown>>;
    return rows.map(rowToRecord);
  }

  /**
   * @spec child-delegation#cascade — cascade a TERMINAL parent transition to its
   * transitive descendants: each dependent Child Mission is `terminated` with
   * reason `parent_terminated`. Invoked from the terminal-commit path (the gate
   * at the end of {@link setState}, which covers `transition(revoke/complete)`
   * and `applyExpiry`) and from {@link supersedeOnRedemption} (which bypasses
   * setState). Because each child transition flows through `setState -> emitCommit`,
   * the Status List republisher and Mission Signals propagate the child's
   * commit for free (`stateToBit` maps `terminated` -> INVALID).
   *
   * @spec child-delegation#cascade, mission#termination: the child's
   * termination carries `parent` (this immediate parent), the parent's own
   * `terminated_at` (one instant for the whole cascade, never each
   * generation's commit time), and `origin` / `origin_reason` naming the
   * ancestor whose termination started it. Precedence (D1482): each child
   * commits the ending the shared precedence selects for it at this decision
   * instant ({@link projectEnding}), so an ending of its own (its expiry, an
   * accepted revocation of its lineage, a due revocation schedule) that comes
   * at or before its parent's instant terminates it with that cause, time
   * and attribution, never `parent_terminated`.
   *
   * Transitivity is carried by setState's own terminal gate: terminating a
   * child re-enters this method for its children, in generation order
   * (@spec child-delegation#cascade: "in generation order"). This method
   * therefore does NOT self-recurse.
   *
   * A descendant NOT in `active`/`suspended` is skipped: `setState` throws
   * {@link LifecycleConflictError} on an already-terminal source, so an
   * already-terminal descendant would otherwise abort the whole cascade. Skipping
   * it also makes a repeated cascade over the same subtree a safe no-op (e.g. an
   * expired-then-revoked parent whose stale in-memory record re-runs the cascade).
   *
   * `suspend` is deliberately NOT a cascade trigger: per @spec
   * child-delegation#cascade `suspended` is the one reversible trigger (children
   * are held non-active and restored on parent resume, NOT driven terminal). That
   * reversible projection/restore is handled separately by
   * {@link projectSuspendedChildren} / {@link restoreProjectedChildren}, gated off
   * the non-terminal `suspended`/`active` commits in {@link setState}; only
   * terminal triggers cascade here.
   */
  cascadeChildren(parentId: string): void {
    this.atDecision((at) => {
      const children = this.findChildren(parentId).filter(
        (child) => child.state === "active" || child.state === "suspended",
      );
      if (children.length === 0) return;
      const parent = this.get(parentId);
      if (!parent) return;
      // The parent's recorded termination, or (a cascade recovered for a parent
      // whose own termination is only observed) the one its observation gives.
      const terminated = parent.state === "terminated" ? parent : this.observeAt(parent, at);
      if (terminated.state !== "terminated") return;
      // @spec mission-base#gating (#2095, D1378 ruling 5): a parent whose stored
      // lifecycle cannot be read gives no termination to cascade. Each child
      // reads as unreadable until the parent reads again, then follows it.
      if (terminated.termination?.reason === UNKNOWN_TERMINATION_REASON) return;
      for (const child of children) {
        const ending = this.projectEnding(child, at);
        if (ending === undefined || ending === "unreadable") continue;
        this.setState(child, "terminated", this.endingCommit(ending));
      }
    });
  }

  /**
   * @spec child-delegation#carryover-cas — the WHOLE current subtree rooted at
   * `rootId`, in breadth-first generation order, in EVERY state (terminal rows
   * included). Distinct from {@link findChildren}, which is one generation, and
   * from {@link cascadeChildren}, whose walker visits only `active`/`suspended`
   * rows and so cannot see a live descendant behind a terminal intermediate.
   * Child Mission Carryover compares descendant-set MEMBERSHIP against its
   * committed manifest, which per-row compare-and-set cannot do: a child or
   * grandchild created after rendering has no rendered row to CAS against.
   * Read-only; the root itself is not included.
   */
  descendantsOf(rootId: string): MissionRecord[] {
    const out: MissionRecord[] = [];
    const seen = new Set<string>([rootId]);
    let frontier = [rootId];
    while (frontier.length > 0) {
      const next: string[] = [];
      for (const id of frontier) {
        // Deterministic generation-order enumeration: `created_at` then
        // identifier byte order, the manifest's own row order rule.
        const children = this.findChildren(id).sort((a, b) =>
          a.created_at === b.created_at ? (a.id < b.id ? -1 : 1) : a.created_at < b.created_at ? -1 : 1,
        );
        for (const child of children) {
          if (seen.has(child.id)) continue;
          seen.add(child.id);
          out.push(child);
          next.push(child.id);
        }
      }
      frontier = next;
    }
    return out;
  }

  /**
   * @spec child-delegation#carryover-commit, #carryover-records — the ONE
   * internal terminal-transition entry point Child Mission Carryover owns. It
   * takes the manifest outcome (`carriedTo`, the committed replacement
   * identifier, or nothing for an excluded row) and suppresses ONLY
   * {@link setState}'s automatic {@link cascadeChildren} recursion, so the
   * explicit whole-subtree traversal owns the generation-ordered descent and no
   * terminal intermediate can hide a live descendant.
   *
   * It is not a second emission mechanism: the state write, its `termination`
   * write, its durable outbox row and its terminal tombstone all go through
   * {@link emitCommit} in the CALLER's transaction, exactly as `setState` does.
   * An ALREADY-terminal row keeps its state and gets NO second transition
   * (@spec child-delegation#carryover-cas), returning `undefined`.
   *
   * @spec child-delegation#cascade, child-delegation#carryover-records: the
   * row's termination is `parent_terminated` with its immediate `parent`, the
   * cascade's one instant and `origin` (`cascade`, the ancestor whose
   * supersession started it), plus `carried_to` exactly when `carriedTo` names
   * a committed replacement. Precedence (D1482): the carryover's cascade and
   * the row's own parent's ending are its ancestor endings, and the shared
   * precedence selects among them and the row's own endings at this decision
   * instant ({@link ownEndings}): an own ending at or before the cascade's
   * instant terminates the row with that cause, time and attribution, and a
   * parent that ended first by a cause of its own gives the row its instant
   * and origin (child-delegation#child-state).
   */
  carryTerminalInCallerTx(
    record: MissionRecord,
    outcome: {
      carriedTo?: string;
      cascade: { terminatedAt: string; origin: string; originReason: string };
    },
  ): MissionRecord | undefined {
    if (!this.db.inTransaction) {
      throw new Error("a carried terminal transition must run inside the completion transaction");
    }
    if (TERMINAL_STATES.has(record.state)) return undefined;
    return this.atDecision((at) => {
      const carried: PendingEnding = {
        cause: "ancestor",
        atMs: Date.parse(outcome.cascade.terminatedAt),
        termination: {
          reason: "parent_terminated",
          terminated_at: outcome.cascade.terminatedAt,
          ...(record.parent ? { parent: record.parent.id } : {}),
          origin: outcome.cascade.origin,
          origin_reason: outcome.cascade.originReason,
          ...(outcome.carriedTo ? { carried_to: outcome.carriedTo } : {}),
        },
      };
      // The row's own parent may have ended first, by a cause of its own:
      // then the row takes that parent's instant and origin. At equal
      // instants the carried cascade, listed first, keeps `carried_to`.
      const parentEnding = this.ancestorEnding(record, at, 0);
      const ending =
        earliestEnding([
          ...this.ownEndings(record, at),
          carried,
          ...(parentEnding && parentEnding !== "unreadable" ? [parentEnding] : []),
        ]) ?? carried;
      const termination: Termination = { ...ending.termination, version: record.version + 1 };
      // setState's guarded CAS, verbatim: the transition is admitted from the
      // stored row, never the caller's snapshot, and clears any schedule.
      const changed = this.db
        .prepare(
          "UPDATE missions SET state = 'terminated', termination_json = ?, schedule_json = NULL, version = version + 1 WHERE id = ? AND version = ? AND state = ?",
        )
        .run(JSON.stringify(termination), record.id, record.version, record.state);
      if (changed.changes !== 1) {
        throw new LifecycleConflictError(`stale lifecycle version for ${record.id}`);
      }
      const committedAt = new Date(at).toISOString();
      if (ending.cause === "revocation" && ending.source) {
        this.recordAttribution(record.id, record.version + 1, committedAt, ending.source);
      } else if (ending.cause === "schedule" && ending.schedule) {
        this.recordAttribution(record.id, record.version + 1, committedAt, {
          cause: "schedule",
          operation: ending.schedule.on_expiry,
          authorizedBy: ending.schedule.committing_party,
        });
      }
      const fresh = this.get(record.id);
      if (fresh) {
        this.emitCommit(
          fresh,
          record.state,
          false,
          committedAt,
          ending.cause === "schedule" && ending.schedule
            ? { applied_schedule: { generation: ending.schedule.generation, committing_party: ending.schedule.committing_party } }
            : {},
        );
      }
      return fresh;
    });
  }

  /**
   * @spec child-delegation#carryover-records — re-run the ordinary
   * source-ACTIVATION and source-CEILING checks against an already-RENDERED
   * `authority_source`. A carryover replacement's approval basis is `direct`
   * (its own child-specific approval event), so the drawdown treatment
   * {@link assertInheritedAuthoritySource} applies, which is ceiling-only, is
   * not sufficient: the approver must still be permitted to activate that
   * source, the subject discipline must still hold, and the governed policy
   * digest must still agree.
   */
  assertRenderedAuthoritySource(input: {
    /** The committed root of the rendered origin (#827). */
    binding: AuthoritySourceBinding;
    source: RecordedAuthoritySource;
    subject: { iss: string; sub: string };
    approver: { iss: string; sub: string };
    authoritySet: readonly AuthorityEntry[];
  }): AuthoritySourceResolution {
    // Gate 5 (the policy digest) runs inside the committed-root resolution.
    const resolved = this.resolveCommittedSource(input.binding);
    assertRecordedSourceResolved(input.source, resolved);
    assertApproverMayActivate(this.sourceCatalog, resolved.entry, input.approver);
    assertSubjectDiscipline(this.sourceCatalog, resolved.entry, input.subject);
    assertWithinSourceCeiling(resolved.entry, input.authoritySet, this.opts.deploymentTypes);
    return resolved;
  }

  /**
   * @spec child-delegation#carryover-evidence — the issuer's Status signing
   * material, as a SYNCHRONOUS signer. The completion transaction is
   * synchronous (better-sqlite3), so authenticated Carryover Evidence that must
   * be retained ATOMICALLY with the records cannot be produced by an awaited
   * JWS builder. `KeyObject.from` plus `crypto.sign(..., ieee-p1363)` yields the
   * same ES256 signature the asynchronous Status path produces, over the same
   * key and `kid`, with no second key and no post-commit signing window.
   */
  statusSigner(): { sign: (input: string) => Buffer; kid: string } {
    if (!this.syncStatusKey) this.syncStatusKey = KeyObject.from(this.opts.statusKey);
    const key = this.syncStatusKey;
    return {
      kid: this.opts.statusKid,
      sign: (input: string) => sign("sha256", Buffer.from(input, "utf8"), { key, dsaEncoding: "ieee-p1363" }),
    };
  }
  private syncStatusKey?: KeyObject;

  /**
   * @spec child-delegation#cascade (reversible trigger), #child-state — project a
   * parent SUSPEND onto its transitive descendants. Each currently-`active` child
   * is set to the reversible `suspended` hold and stamped `projected_from =
   * "active"`, recording the state to restore on parent resume. A descendant that
   * is NOT `active` (e.g. one suspended INDEPENDENTLY before the parent) is
   * skipped and gets NO marker, so it is never restored later.
   *
   * Each transition flows through `setState -> emitCommit`, so the Status List
   * republisher and Mission Signals propagate the `suspended` commit (version
   * increments; `stateToBit` maps `suspended` -> SUSPENDED). Transitivity and
   * generation order ride setState's own re-entry (see there): projecting a child
   * to `suspended` re-enters this method for ITS active children. This method
   * therefore does NOT self-recurse. It is the reversible counterpart to
   * {@link cascadeChildren}, invoked only from the non-terminal `suspended` gate.
   *
   * @spec mission#lifecycle, child-delegation#child-state (D1482): a pending
   * terminal transition takes precedence over the projected suspension: a
   * child with an ending that applies now ({@link projectEnding}: its expiry,
   * an accepted revocation of its lineage) is not suspended; its ending is
   * committed instead, as the clock commits it ({@link commitEnding}), and
   * one that cannot be read is left as it is.
   */
  private projectSuspendedChildren(parentId: string): void {
    this.atDecision((at) => {
      for (const child of this.findChildren(parentId)) {
        if (child.state !== "active") continue;
        const ending = this.projectEnding(child, at);
        if (ending === "unreadable") continue;
        if (ending) {
          this.commitEnding(child, ending, at);
          continue;
        }
        this.setState(child, "suspended", { projectedFrom: "active" });
      }
    });
  }

  /**
   * @spec child-delegation#cascade (reversible trigger), #child-state — restore,
   * on parent RESUME, the descendants a suspend projected. A child is restored
   * ONLY if it is still in the `suspended` hold AND carries a `projected_from`
   * marker: an independently-suspended child (no marker) and a child driven
   * terminal while suspended (no longer `suspended`) are both skipped, so neither
   * is revived. Restoring a child to `active` re-enters {@link setState}'s active
   * gate for that child's own projected children (transitive, generation order).
   *
   * @spec child-delegation#child-state (expiry precedence) — the expiry clock is
   * applied FIRST: a child whose `expires_at` passed during the suspension ends
   * `terminated` with reason `expired` (a terminal commit that itself cascades)
   * and is NOT restored to `active`. Only a still-held child is set back to its
   * stored `projected_from`;
   * setState's `to === "active"` rule then clears the marker.
   */
  private restoreProjectedChildren(parentId: string): void {
    for (const found of this.findChildren(parentId)) {
      const held = this.get(found.id);
      if (!held || held.state !== "suspended" || held.projected_from === undefined) continue;
      const priorState = held.projected_from; // narrowed to MissionState by the guard
      // Expiry precedence: an expired-during-suspension child ends terminated `expired`.
      const child = this.applyExpiry(held);
      if (child.state !== "suspended") continue; // expired (now terminal) -> not restored
      this.setState(child, priorState);
    }
  }

  /**
   * @spec status-list#status-list — opt a Mission into the Status List by assigning
   * it an index. @spec status#mission-status-anti-oracle: the index is random
   * (never sequential, never derivable from `id`), allocated into a list sized
   * well above the population and persisted UNIQUE; a collision retries.
   * Idempotent: returns the existing index if already assigned.
   *
   * Enrollment is restricted to `active` Missions. A fresh participant's bit is
   * VALID (0x00), which equals the default for unallocated indices, so a cached
   * list published before enrollment still reads that index correctly until the
   * Mission's next committed transition marks the list dirty. Enrolling a
   * non-active Mission would instead publish VALID for it until an unrelated
   * transition republished the list: a fail-open. (Enrollment persists through
   * later transitions; a re-call on an already-enrolled Mission is idempotent.)
   */
  participateInStatusList(id: string): number {
    const existing = this.mustGet(id);
    if (existing.status_list_idx !== null) return existing.status_list_idx;
    const record = this.applyExpiry(existing);
    if (record.state !== "active") {
      throw new LifecycleConflictError(
        `mission ${id} must be active to join the status list (is ${describeLifecycle(record)})`,
      );
    }
    for (let attempt = 0; attempt < STATUS_INDEX_MAX_ATTEMPTS; attempt++) {
      const idx = this.allocateStatusIndex();
      try {
        withTransaction(this.db, () => {
          this.db.prepare("UPDATE missions SET status_list_idx = ? WHERE id = ?").run(idx, id);
        });
        return idx;
      } catch (e) {
        if (e instanceof UniqueViolationError) continue; // index taken, redraw
        throw e;
      }
    }
    throw new Error(`could not allocate a unique status list index for ${id}`);
  }

  /**
   * @spec status-list#status-list — the participating set as packed entries, expiry
   * applied. Enumerating raw rows would publish VALID for a Mission already
   * past its `expires_at`; each bit maps the OBSERVED state (applyExpiry also
   * tries to commit the `expired` transition and fire the commit hook, and a
   * failed commit leaves the observed `terminated` bit unchanged).
   * supersedeOnRedemption transitions are likewise reflected because the rows
   * are re-read here. The list is one decision (D1482), so a deadline that
   * passes while it is enumerated changes no bit.
   */
  statusListEntries(): StatusEntry[] {
    return this.atDecision((at) => {
      const rows = this.db
        .prepare("SELECT * FROM missions WHERE status_list_idx IS NOT NULL")
        .all() as Array<Record<string, unknown>>;
      return rows.map((row) => {
        const fresh = this.applyExpiry(rowToRecord(row));
        // @spec status-list#status-list Mapping (D1488): a Mission whose
        // lifecycle state cannot be established publishes 0x03, which
        // establishes no transition or termination reason. The list conveys
        // state alone, so one whose termination is established stays INVALID
        // however unreadable its reason; an unrelated entry keeps its own bit.
        const bit =
          fresh.termination?.reason === UNKNOWN_TERMINATION_REASON && !this.terminationEstablished(row, at)
            ? STATUS_UNAVAILABLE
            : stateToBit(fresh.state);
        return { idx: fresh.status_list_idx as number, bit };
      });
    });
  }

  /**
   * D1488: whether a Mission that reads as the unreadable sentinel is
   * nonetheless established as terminated at `atMs`, by its own row or an
   * ancestor's (an ancestor's termination ends every descendant): a row
   * stored `terminated`, or a legacy terminal value, whatever its termination
   * record holds; a readable termination stored beside another state, which
   * the kernel reads as terminated; a row whose lifecycle cannot be read,
   * past its `expires_at` or with a revocation of its grant lineage accepted
   * before it, either of which ends it whatever its stored state; or a
   * readable row with an ending its projection selects ({@link projectEnding}).
   * A row that cannot be hydrated proves nothing, and the walk stops there
   * (fail safe: `0x03`). Read-only, and a function of the stored rows and
   * `atMs` alone, so the order in which the list is enumerated, and the
   * commits it drives, change no bit.
   */
  private terminationEstablished(row: Record<string, unknown>, atMs: number): boolean {
    const seen = new Set<string>();
    let current: Record<string, unknown> | undefined = row;
    for (let depth = 0; current !== undefined && depth <= 64; depth++) {
      if (typeof current.id !== "string" || seen.has(current.id)) return false;
      seen.add(current.id);
      const stored = current.state;
      if (stored === "terminated" || (typeof stored === "string" && LEGACY_TERMINAL_REASONS.has(stored))) return true;
      let record: MissionRecord;
      try {
        record = rowToRecord(current);
      } catch {
        return false;
      }
      if (record.state === "active" || record.state === "suspended") {
        const ending = this.projectEnding(record, atMs);
        if (ending !== undefined && ending !== "unreadable") return true;
      } else if (record.termination?.reason !== UNKNOWN_TERMINATION_REASON) {
        return true;
      } else {
        const expiresMs = Date.parse(record.expires_at);
        const revocation =
          typeof record.grant_id === "string"
            ? (this.db.prepare("SELECT requested_at FROM lineage_revocations WHERE grant_id = ?").get(record.grant_id) as
                | { requested_at: string }
                | undefined)
            : undefined;
        if (expiresMs <= atMs || (revocation !== undefined && Date.parse(revocation.requested_at) < expiresMs)) return true;
      }
      const parentId = record.parent?.id;
      current = parentId
        ? (this.db.prepare("SELECT * FROM missions WHERE id = ?").get(parentId) as Record<string, unknown> | undefined)
        : undefined;
    }
    return false;
  }

  /**
   * @spec status-list#status-list — sign the current Status List Token. Its
   * issue time and its bits are one decision (D1482).
   */
  publishStatusList(): Promise<string> {
    const { now, entries } = this.decide(() => ({ now: this.now(), entries: this.statusListEntries() }));
    return signStatusListToken({
      issuer: this.opts.issuer,
      uri: statusListUri(this.opts.issuer),
      kid: this.opts.statusKid,
      key: this.opts.statusKey,
      now,
      entries,
    });
  }

  /** @spec mission-management: enumerate the full fleet for the operator. */
  allMissions(): MissionRecord[] {
    const rows = this.db.prepare("SELECT * FROM missions ORDER BY created_at").all() as Array<
      Record<string, unknown>
    >;
    return rows.map(rowToRecord);
  }

  /** Active (non-expired) missions for a subject, for catalog status (D9), as one decision (D1482). */
  activeMissionsForSubject(sub: string): MissionRecord[] {
    return this.decide(() => {
      const rows = this.db
        .prepare("SELECT * FROM missions WHERE subject_sub = ? AND state = 'active'")
        .all(sub) as Array<Record<string, unknown>>;
      return rows.map(rowToRecord).map((r) => this.applyExpiry(r)).filter((r) => r.state === "active");
    });
  }

  /**
   * @spec status#legal-transitions, status#idempotency: idempotent success
   * only when the resulting state AND, for `terminated`, the termination
   * reason equal the current ones, except `resume`, which is legal only from
   * `suspended`; anything else is a conflict. So `revoke` on a Mission
   * terminated `revoked` is idempotent, while `revoke` on one terminated
   * `completed` (or `expired`), and `complete` on one terminated `revoked`,
   * are conflicts: the recorded cause never changes.
   *
   * @spec status#idempotency: `expectedVersion`, when given, is checked
   * against the current state version BEFORE that rule, so a stale guard is
   * refused ({@link StaleVersionError}) even where the operation would
   * otherwise be idempotent success, and the Mission is left unchanged.
   *
   * @spec status#mission-lifecycle-endpoint ("Operations"), status#idempotency:
   * `schedule`, valid only on `suspend` and already authorized by the caller,
   * is committed with the transition from `active`. Against a `suspended`
   * Mission it is the one idempotent case that carries metadata: a pair
   * differing from the recorded one, or arming one where none is recorded,
   * replaces it ({@link replaceSchedule}); the same pair, or none, changes
   * nothing, so omission never clears a deadline and never replaces the
   * recorded committing party.
   */
  transition(
    id: string,
    op: LifecycleOperation,
    opts: { expectedVersion?: number; schedule?: ScheduleRequest; actingParty?: TransitionActingParty } = {},
  ): MissionRecord {
    // One decision instant for the clock and the commit (D1482).
    return this.atDecision(() => this.transitionAt(id, op, opts));
  }

  private transitionAt(
    id: string,
    op: LifecycleOperation,
    opts: { expectedVersion?: number; schedule?: ScheduleRequest; actingParty?: TransitionActingParty },
  ): MissionRecord {
    if (opts.schedule && op !== "suspend") {
      throw new Error(`a schedule is valid only on suspend, not ${op}`);
    }
    // @spec control-plane#serialization — the expiry clock may materialize a
    // terminal transition here, so the legality check reads the record that
    // materialization left behind (or, when that write fails, the observed
    // `expired` termination), never the pre-expiry snapshot.
    let record = this.applyExpiry(this.mustGet(id));
    // The stored version reads whatever the ancestor: a stale guard is refused
    // first (status#lifecycle-processing).
    if (opts.expectedVersion !== undefined && opts.expectedVersion !== record.version) {
      throw new StaleVersionError(
        `expected_version ${staleVersionLabel(opts.expectedVersion)} differs from the current state version`,
      );
    }
    // D1482: an unreadable ancestor proves no ending and prevents none. With
    // no ending of the Mission's own due (`applyExpiry` has committed any),
    // an authorized revoke is decided against its stored record and commits;
    // any other operation, whose legality the ancestor decides, is refused as
    // unavailable.
    if (record.termination?.reason === UNKNOWN_TERMINATION_REASON) {
      const stored = this.mustGet(id);
      if (op !== "revoke" || (stored.state !== "active" && stored.state !== "suspended")) {
        throw new MissionStateUnavailableError(`the lifecycle of ${id}, or of an ancestor, could not be read`);
      }
      record = stored;
    }
    const rule = LEGAL_TRANSITIONS[op];
    // @spec status#lifecycle-authorization, mission-base#management (D1478
    // K5): a request's acting party is recorded with the commit it makes, in
    // the same transaction; an idempotent success commits nothing, so it
    // records nothing and the original attribution stands.
    const requested = opts.actingParty ? { cause: "request" as const, operation: op, actingParty: opts.actingParty } : undefined;
    if (op === "suspend" && record.state === "suspended") {
      return opts.schedule && !sameSchedule(record.schedule, opts.schedule)
        ? this.replaceSchedule(record, opts.schedule, requested)
        : record;
    }
    if (
      op !== "resume" &&
      record.state === rule.to &&
      (rule.to !== "terminated" || record.termination?.reason === rule.reason)
    ) {
      return record;
    }
    if (!rule.from.includes(record.state)) {
      throw new LifecycleConflictError(`${op} is not legal from ${describeLifecycle(record)}`);
    }
    return this.setState(record, rule.to, {
      ...(rule.reason ? { termination: { reason: rule.reason } } : {}),
      ...(opts.schedule ? { schedule: opts.schedule } : {}),
      ...(requested ? { requested } : {}),
    });
  }

  /**
   * @spec status#lifecycle-authorization, mission-base#management (D1478 K5):
   * the attribution of each lifecycle transition committed for `id` by a
   * request or by a schedule, in version order. Internal: no endpoint
   * discloses it.
   */
  transitionAttributions(id: string): TransitionAttribution[] {
    const rows = this.db
      .prepare("SELECT * FROM mission_transition_attributions WHERE mission_id = ? ORDER BY version")
      .all(id) as Array<Record<string, unknown>>;
    return rows.map((r): TransitionAttribution => {
      const common = { version: r.version as number, operation: r.operation as AttributedOperation, committedAt: r.committed_at as string };
      if (r.cause === "schedule") return { ...common, cause: "schedule", authorizedBy: r.authorized_by as string };
      if (r.cause === "reuse") return { ...common, cause: "reuse" };
      return {
        ...common,
        cause: "request",
        actingParty: { id: r.acting_party as string, kind: r.acting_party_kind as TransitionActingParty["kind"] },
        ...(typeof r.authorized_by === "string" ? { authorizedBy: r.authorized_by } : {}),
      };
    });
  }

  /** Record one transition's attribution, inside the transaction that commits it. */
  private recordAttribution(missionId: string, version: number, committedAt: string, attribution: AttributionInput): void {
    const party = attribution.cause === "request" ? attribution.actingParty : undefined;
    const authorizedBy = attribution.cause === "reuse" ? undefined : attribution.authorizedBy;
    this.db
      .prepare(
        "INSERT INTO mission_transition_attributions (mission_id, version, operation, cause, acting_party, acting_party_kind, authorized_by, committed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .run(
        missionId,
        version,
        attribution.operation,
        attribution.cause,
        party?.id ?? null,
        party?.kind ?? null,
        authorizedBy ?? null,
        committedAt,
      );
  }

  /**
   * @spec status#idempotency, status#lifecycle-authorization: replace the
   * schedule of a `suspended` Mission: a metadata-only commit (state
   * unchanged, version incremented) recording the new pair, its committing
   * party and its generation (this commit's version), and emitting the change
   * with `prior_state` and `state` both `suspended` and the updated values.
   * The compare-and-set on `(version, state)` admits it from the stored row.
   */
  private replaceSchedule(
    record: MissionRecord,
    schedule: ScheduleRequest,
    requested?: AttributionInput,
  ): MissionRecord {
    return withTransaction(this.db, () => {
      const committedAt = this.now().toISOString();
      const next: SuspensionSchedule = { ...schedule, generation: record.version + 1 };
      const changed = this.db
        .prepare(
          "UPDATE missions SET schedule_json = ?, version = version + 1 WHERE id = ? AND version = ? AND state = 'suspended'",
        )
        .run(JSON.stringify(next), record.id, record.version);
      if (changed.changes !== 1) throw new LifecycleConflictError(`stale lifecycle version for ${record.id}`);
      if (requested) this.recordAttribution(record.id, record.version + 1, committedAt, requested);
      const fresh = this.mustGet(record.id);
      this.emitCommit(fresh, "suspended", false, committedAt, scheduleCommitMembers(fresh.schedule));
      return fresh;
    });
  }

  /**
   * @spec status#mission-lifecycle-endpoint ("Operations"), status#legal-transitions,
   * status#state-machine: a schedule timer's delivery for `generation`.
   *
   * The delivery CLAIMS the generation inside one transaction: it acts only
   * while the stored row is `suspended` under a schedule of exactly that
   * generation, so a stale or replaced timer, a duplicate delivery, and a
   * delivery after any manual transition change nothing. A claimed delivery
   * runs the expiry clock ({@link applyExpiry}), which commits the
   * Mission's earliest ending (D1482): a due `revoke` deadline before
   * `expires_at` ends it `revoked` at that deadline however late the
   * delivery (D1486); otherwise a Mission past its `expires_at` takes the
   * `expired` termination (or one under a terminated parent its
   * `parent_terminated` termination); a due `resume` before `expires_at`
   * commits under the `(version, state)` compare-and-set. Nothing re-checks the committing party's authority: the
   * schedule was authorized when it was committed.
   */
  fireSchedule(id: string, generation: number): ScheduleFire {
    return this.atDecision((at) => withTransaction(this.db, () => {
      const stored = this.get(id);
      if (!stored) return { outcome: "superseded" };
      if (stored.state !== "suspended" || stored.schedule?.generation !== generation) {
        return { outcome: "superseded", record: stored };
      }
      const dueAtMs = scheduleDueAtMs(stored);
      const after = this.applyExpiry(stored);
      if (after.version === stored.version) {
        // Nothing committed: an early delivery waits for its deadline; a due
        // one whose write failed is retried, never dropped.
        return at < dueAtMs ? { outcome: "not-due", record: after, dueAtMs } : { outcome: "retry", record: after, dueAtMs };
      }
      const scheduled = dueScheduleTransition(stored, Number.POSITIVE_INFINITY);
      const applied =
        scheduled !== undefined &&
        after.state === scheduled.to &&
        after.termination?.reason === scheduled.termination?.reason;
      return { outcome: applied ? "applied" : "ended", record: after };
    }));
  }

  /**
   * @spec status#mission-lifecycle-endpoint ("Operations"): every current
   * schedule in the kernel database, for the scheduler to arm at boot. The
   * schedule persists in the Mission's own row, so it is exactly as durable
   * as the record: on the file-backed store it survives a restart.
   */
  currentSchedules(): Array<{ missionId: string; generation: number; dueAtMs: number }> {
    const rows = this.db
      .prepare("SELECT * FROM missions WHERE state = 'suspended' AND schedule_json IS NOT NULL")
      .all() as Record<string, unknown>[];
    return rows.map(rowToRecord).flatMap((r) =>
      r.schedule ? [{ missionId: r.id, generation: r.schedule.generation, dueAtMs: scheduleDueAtMs(r) }] : [],
    );
  }

  /**
   * @spec containment#containment-policy — event-driven containment: apply the
   * ISSUER-HELD ContainmentPolicy DETERMINISTICALLY when a protected event
   * fires. Look the event's `type` up in the configured policy; if NO rule
   * matches (or no policy is configured) FAIL CLOSED with {@link
   * UnknownProtectedEventError} (nothing is committed), otherwise delegate to
   * {@link contain} with the matched rule's `remove` and stamp its `rule_id` as
   * the evidence `policy`. Because a compromised caller supplies only the event
   * (never the `remove`), it cannot shape which capability narrows. Idempotency,
   * monotonicity, and the metadata-only commit are entirely {@link contain}'s.
   */
  containOnEvent(
    id: string,
    event: { type: string; source: string; observed_at: string; event_id: string },
  ): { record: MissionRecord; evidence: ContainmentEvidence } {
    const rule = this.opts.containmentPolicy?.rules.find((r) => r.event_type === event.type);
    if (!rule) {
      throw new UnknownProtectedEventError(
        `no containment rule for protected-event type '${event.type}'`,
      );
    }
    // D1482: one decision. The event type is decided first, above; the
    // expiry clock then runs outside the narrowing's transaction, so a refusal
    // never rolls back the `expired` transition discovering it committed, and
    // an unknown Mission is refused there. The narrowing and its propagation
    // to every Child Mission are one transaction, so a fault anywhere rolls
    // all of it back and the source's retry of the same event_id narrows the
    // whole lineage.
    return this.atDecision(() => {
      this.materializeExpiry(id);
      return withTransaction(this.db, () =>
        // D1480 KF3: the event's source, verified by its signature before this
        // call, is the party that requested the narrowing.
        this.contain(id, {
          event,
          remove: rule.remove,
          policyRule: rule.rule_id,
          actingParty: { id: event.source, kind: "event-source" },
        }),
      );
    });
  }

  /**
   * Mission Containment: apply an issuer-committed, MONOTONIC narrowing of the
   * Mission's effective authority. The approved `authority_set`/`authority_hash`
   * are untouched; the new contained set is the UNION of the prior contained set
   * and `remove` (removal-only; there is no removal API, restore is the
   * Expansion successor path). Legal from `active` and `suspended`; refused from
   * a terminal state. IDEMPOTENT by `event.event_id` (mirrors approve()'s
   * approval_event_id): a repeat returns the current record with no version bump
   * and no extra event row.
   *
   * The commit is metadata-only: `containment_json` and `version = version + 1`
   * are updated atomically, then the lifecycle-commit hook fires from the
   * persisted row with `prior_state` EQUAL to `state` (the fourth commit
   * funnel), so the Status List and Mission Signals propagate the narrowing
   * with no new channels.
   *
   * @spec signals#lifecycle-event — the commit's `authority_changed` is NOT
   * implied by reaching this metadata-only path: idempotency above is keyed
   * by `event.event_id`, not by effect, so a FRESH event whose `remove` is
   * already fully represented in the contained set still commits here
   * (`version`/`containment_version` still advance) with the effective set
   * UNCHANGED. `authority_changed` is computed from the effective set itself
   * (strict narrowing, not merely a new event row) and passed explicitly to
   * `emitCommit`.
   */
  contain(
    id: string,
    input: {
      event: { type: string; source: string; observed_at: string; event_id: string };
      /** Selectors (@spec containment#selector-matching): `exact` by default, `prefix` only by declaration. */
      remove: ContainmentSelector[];
      /**
       * @spec containment#containment-policy — the ContainmentPolicy `rule_id`
       * that drove this narrowing when the event was applied via {@link
       * containOnEvent}; absent for the manual break-glass path. Recorded as the
       * evidence `policy` field (defaulting to "manual"); it does NOT affect the
       * monotonic union, idempotency, or the commit.
       */
      policyRule?: string;
      /**
       * @spec status#idempotency: the Lifecycle request's stale-version guard,
       * compared before the terminal-state refusal and the `event_id`
       * idempotent arm, inside the caller's transaction.
       */
      expectedVersion?: number;
      /**
       * The authenticated party that requested the narrowing, recorded with
       * its commit as reference audit policy (D1480 KF3): the Lifecycle
       * caller, or a protected event's verified source.
       */
      actingParty?: TransitionActingParty;
    },
  ): { record: MissionRecord; evidence: ContainmentEvidence } {
    return this.atDecision(() => this.containAt(id, input));
  }

  private containAt(
    id: string,
    input: {
      event: { type: string; source: string; observed_at: string; event_id: string };
      /** Selectors (@spec containment#selector-matching): `exact` by default, `prefix` only by declaration. */
      remove: ContainmentSelector[];
      /**
       * @spec containment#containment-policy — the ContainmentPolicy `rule_id`
       * that drove this narrowing when the event was applied via {@link
       * containOnEvent}; absent for the manual break-glass path. Recorded as the
       * evidence `policy` field (defaulting to "manual"); it does NOT affect the
       * monotonic union, idempotency, or the commit.
       */
      policyRule?: string;
      /**
       * @spec status#idempotency: the Lifecycle request's stale-version guard,
       * compared before the terminal-state refusal and the `event_id`
       * idempotent arm, inside the caller's transaction.
       */
      expectedVersion?: number;
      /**
       * The authenticated party that requested the narrowing, recorded with
       * its commit as reference audit policy (D1480 KF3): the Lifecycle
       * caller, or a protected event's verified source.
       */
      actingParty?: TransitionActingParty;
    },
  ): { record: MissionRecord; evidence: ContainmentEvidence } {
    const record = this.applyExpiry(this.mustGet(id));
    if (input.expectedVersion !== undefined && input.expectedVersion !== record.version) {
      throw new StaleVersionError(
        `expected_version ${staleVersionLabel(input.expectedVersion)} differs from the current state version`,
      );
    }
    // D1482: an unreadable lifecycle is no terminal state; refused as unavailable.
    if (record.termination?.reason === UNKNOWN_TERMINATION_REASON) {
      throw new MissionStateUnavailableError(`the lifecycle of ${id}, or of an ancestor, could not be read`);
    }
    if (TERMINAL_STATES.has(record.state)) {
      throw new LifecycleConflictError(`contain is not legal from ${describeLifecycle(record)}`);
    }
    if (!Array.isArray(input.remove) || input.remove.length === 0) {
      throw new Error("contain requires a non-empty remove list");
    }
    // @spec containment#selector-matching (#1463): a selector the matcher
    // cannot decide would contain nothing, so it is refused before anything
    // commits, whichever intake supplied it.
    assertContainmentSelectors(input.remove);
    const prior = record.containment;
    const nowIso = this.now().toISOString();
    const evidenceBase = {
      mission: { id: record.id, issuer: record.issuer, authority_hash: resolvedAnchors(record).authority_hash },
      event: input.event,
      // @spec containment#containment-policy — the ContainmentPolicy rule_id that
      // fired (from containOnEvent), or "manual" for the break-glass remove[] path.
      policy: input.policyRule ?? "manual",
      created_at: nowIso,
    };

    // Idempotency by event_id: a repeat returns the current record unchanged
    // (no version bump, no extra event row) with a no-op evidence record
    // (prior_* == new_*), mirroring approve()'s idempotent re-approval.
    const applied = prior?.events.find((e) => e.event_id === input.event.event_id);
    if (applied && prior) {
      return {
        record,
        evidence: buildContainmentEvidence({
          ...evidenceBase,
          prior_version: record.version,
          new_version: record.version,
          prior_containment_version: prior.containment_version,
          new_containment_version: prior.containment_version,
          removed: applied.removed,
        }),
      };
    }

    // New contained set = UNION with the prior (monotonic). Selectors merge
    // only under the same `resource` AND mode (@spec containment#selector-
    // matching, #1463): one with no `actions` absorbs per-action selectors of
    // that key, and an `exact` and a `prefix` selector naming one string stay
    // separate, since they select different resource sets.
    const removed = mergeContainmentSelectors(input.remove);
    const contained = mergeContainmentSelectors(prior?.contained ?? [], removed);
    const eventRecord: ContainmentEventRecord = {
      type: input.event.type,
      source: input.event.source,
      observed_at: input.event.observed_at,
      event_id: input.event.event_id,
      removed,
    };
    const next: MissionContainment = {
      containment_version: (prior?.containment_version ?? 0) + 1,
      contained,
      events: [...(prior?.events ?? []), eventRecord],
    };

    // Belt-and-suspenders: the union construction above makes narrowing
    // structural, but assert it anyway — the new effective set MUST be a subset
    // of the prior effective set (containment only ever narrows).
    const priorEffective = this.effectiveAuthoritySet(record);
    const newEffective = this.effectiveAuthoritySet({ ...record, containment: next });
    if (!isSubsetSet(newEffective, priorEffective)) {
      throw new Error(`containment for ${id} would widen the effective set (monotonicity violated)`);
    }
    // @spec signals#lifecycle-event — authority_changed is true only when the
    // EFFECTIVE set actually narrowed on THIS commit. The assertion above
    // already proves newEffective <= priorEffective (monotonic); it equals
    // priorEffective (no real narrowing, e.g. a fresh event_id re-removing an
    // action another event already removed) exactly when priorEffective is
    // ALSO <= newEffective, i.e. the mutual-subset (equality) case.
    const authorityChanged = !isSubsetSet(priorEffective, newEffective);

    // @spec control-plane#serialization — the containment write and its durable
    // outbox row commit as one unit. Commit from the persisted row; prior ==
    // current state marks the commit metadata-only (state unchanged, version
    // incremented). authorityChanged is passed explicitly (never inferred from
    // prior === state).
    const fresh = withTransaction(this.db, () => {
      this.db
        .prepare("UPDATE missions SET containment_json = ?, version = version + 1 WHERE id = ?")
        .run(JSON.stringify(next), record.id);
      const committed = this.get(record.id);
      if (!committed) throw new Error(`unknown mission: ${id}`);
      // D1480 KF3: the requesting party, with the narrowing it commits.
      if (input.actingParty) {
        this.recordAttribution(committed.id, committed.version, this.now().toISOString(), {
          cause: "request",
          operation: "contain",
          actingParty: input.actingParty,
        });
      }
      this.emitCommit(committed, committed.state, authorityChanged);
      return committed;
    });
    // @spec child-delegation#child-state — containment propagates entry-wise to
    // existing children justified by the now-contained parent entry, so a child
    // cannot keep deriving contained authority while the parent stays `active`.
    // Only the NEWLY removed items, not the whole merged overlay: earlier
    // removals were already propagated when THEY were applied.
    this.propagateContainmentToChildren(fresh, removed, input.event, input.policyRule);
    return {
      record: fresh,
      evidence: buildContainmentEvidence({
        ...evidenceBase,
        prior_version: record.version,
        new_version: fresh.version,
        prior_containment_version: prior?.containment_version ?? 0,
        new_containment_version: next.containment_version,
        removed: eventRecord.removed,
      }),
    };
  }

  /**
   * @spec child-delegation#child-state — propagate a containment narrowing
   * entry-wise to PARENT's existing children. A Child Mission's
   * `authority_set` is proven (at creation, {@link createChildMission}) to be
   * a strict subset of the parent's, so each child entry lies within the
   * parent entries that justify it (@spec child-delegation#fanout-accounting).
   *
   * @spec containment#selector-matching (#1463, D606): the removals are
   * widened onto the parent's approved entries first ({@link
   * containmentAtEntries}), so a child entry justified by a parent entry a
   * selector applies to loses what that parent entry lost, the conservative
   * over-containment included. A fine selector (one invoice) over a broad
   * `prefix` parent entry removes its actions from the whole parent entry, so
   * a child holding a sibling invoice under that entry loses them too, as a
   * child created after the transition could not derive them. The original
   * selectors ride along unchanged. Each child receives the removals whose
   * selector overlaps one of its own entries ({@link selectorOverlapsEntry}),
   * not a fresh subset probe, which fails CLOSED: a subset re-probe here could
   * spuriously fail on an unrelated malformed constraint and silently skip
   * propagation, which containment must not do.
   *
   * A terminal child cannot derive further and is skipped (mirrors {@link
   * cascadeChildren}'s active/suspended-only gate; `contain` itself also
   * refuses a terminal target). Recurses through {@link contain} itself, so a
   * grandchild justified transitively through the child picks up the same
   * narrowing (mirrors {@link cascadeChildren}'s re-entry pattern); the
   * recursive call's own idempotency-by-event_id is scoped to that child's own
   * containment ledger, so replaying the same `event` is safe at every level.
   * The parent's own lifecycle state is never touched here: containment only
   * ever narrows effective authority, never a Mission's state.
   */
  private propagateContainmentToChildren(
    parent: MissionRecord,
    removed: ContainmentSelector[],
    event: { type: string; source: string; observed_at: string; event_id: string },
    policyRule?: string,
  ): void {
    const widened = mergeContainmentSelectors(removed, containmentAtEntries(parent.authority_set, removed));
    for (const child of this.findChildren(parent.id)) {
      const fresh = this.applyExpiry(child);
      const unreadable = fresh.termination?.reason === UNKNOWN_TERMINATION_REASON;
      if (!unreadable && TERMINAL_STATES.has(fresh.state)) continue;
      const applicable = widened.filter((r) =>
        fresh.authority_set.some((ce) => selectorOverlapsEntry(r, ce)),
      );
      if (applicable.length === 0) continue;
      // D1482, D1484: a child whose lifecycle cannot be read is not terminal.
      // One this narrowing reaches, skipped, would stay uncontained once it
      // reads again, so the narrowing is refused as unavailable; the AS's
      // callers (containOnEvent, the Lifecycle contain) hold one transaction,
      // which rolls the parent's narrowing back with it, and the retry narrows
      // both. A child it does not reach blocks nothing.
      if (unreadable) {
        throw new MissionStateUnavailableError(`the lifecycle of ${fresh.id}, or of an ancestor, could not be read`);
      }
      this.contain(fresh.id, {
        event,
        remove: applicable,
        ...(policyRule !== undefined ? { policyRule } : {}),
      });
    }
  }

  /**
   * @spec discharge#discharge-operation, discharge#discharge-commit — the ENTRY
   * DISCHARGE funnel: commit that a `terminal_when` completion condition of one
   * Mission-record entry has fired.
   * It changes NO Mission-level state (a deployment that also tracks all-entry
   * completion invokes `complete` separately) and produces one monotonic latch
   * on the entry's equivalence class, one version increment, one result record,
   * and one notification.
   *
   * TARGET FORMS (@spec discharge#condition-selectors): the request names its
   * target by a `condition_selector` or by the digest pair. A selector is
   * resolved here, first; one that resolves to nothing, or outside `id`, joins
   * the `not_found` collapse, and everything after works on the RESOLVED
   * digests, so both forms share one event tuple and one fingerprint. The
   * result echoes the CURRENT request's form, including on an event replay.
   *
   * VALIDATION ORDER IS NORMATIVE (@spec discharge#discharge-anti-oracle): selector
   * existence (`mission_id`, `entry_digest`, `condition_digest` all resolve, the
   * entry carries `terminal_when`, `event_type` matches the named condition),
   * then condition membership (the condition is looked up INSIDE the named
   * entry, so membership is the same lookup), then target authorization, and
   * only then is a terminal Mission distinguished. Every refusal raises {@link
   * DischargeNotFoundError}, which the endpoint collapses to one `not_found`, so
   * a terminal Mission is never a selector-existence oracle and an unauthorized
   * caller learns nothing about the selectors.
   *
   * The expiry clock runs FIRST (as `contain` does), so a Mission past its
   * `expires_at` reaches `terminal_noop` rather than latching.
   *
   * @spec discharge#discharge-operation ("No `expected_version`") — there is no
   * stale-version guard: a refusal would delay a safety-reducing operation. The
   * digest selectors and the idempotency rules are the guards instead.
   */
  discharge(
    id: string,
    input: DischargeRequest,
    /**
     * The authenticated caller, recorded with the latch it commits as
     * reference audit policy (D1480 KF3), on the Mission whose state changed:
     * a forwarded discharge's replacement.
     */
    opts: { actingParty?: TransitionActingParty } = {},
  ): { record: MissionRecord; result: DischargeResult } {
    return this.atDecision(() => this.dischargeAt(id, input, opts));
  }

  private dischargeAt(
    id: string,
    input: DischargeRequest,
    /**
     * The authenticated caller, recorded with the latch it commits as
     * reference audit policy (D1480 KF3), on the Mission whose state changed:
     * a forwarded discharge's replacement.
     */
    opts: { actingParty?: TransitionActingParty } = {},
  ): { record: MissionRecord; result: DischargeResult } {
    const found = this.get(id);
    if (!found) throw new DischargeNotFoundError("unknown_mission", `unknown mission: ${id}`);
    const record = this.applyExpiry(found);
    const target = this.dischargeTargetIn(record, input);
    // @spec discharge#discharge-result — the echo is the CURRENT request's
    // target form and event_id, whichever form the stored occurrence used.
    const selectors = { ...targetFormOf(input), event_id: input.event_id };
    // --- event-level dedup (@spec discharge#discharge-idempotency) ---
    // Scoped by the five-part tuple of the TARGETED record and qualified by the
    // assertion fingerprint. Looked up BEFORE the terminal check and before any
    // carryover resolution: an at-least-once sender's retry under a fresh nonce
    // must recover the ORIGINAL outcome, versions and resolved target even after
    // the Mission has since gone terminal or been carried again. `nonce` is the
    // endpoint's own retry key and is deliberately outside the fingerprint.
    const eventKey: DischargeEventKey = {
      authority: input.authority,
      missionId: record.id,
      entryDigest: target.entry_digest,
      conditionDigest: target.condition_digest,
      eventId: input.event_id,
    };
    const fingerprint = dischargeAssertionFingerprint({
      mission_id: record.id,
      entry_digest: target.entry_digest,
      condition_digest: target.condition_digest,
      event_type: input.event_type,
      event_id: input.event_id,
      ...(input.evidence_ref !== undefined ? { evidence_ref: input.evidence_ref } : {}),
      ...(input.evidence_digest !== undefined ? { evidence_digest: input.evidence_digest } : {}),
      ...(input.observed_at !== undefined ? { observed_at: input.observed_at } : {}),
    });
    const forwardedFrom = { issuer: record.issuer, id: record.id };
    const recorded = this.dischargeEvents.find(eventKey);
    const route = this.dischargeRoute(record, target, recorded, true);
    // --- target authorization (@spec discharge#discharge-authority) ---
    // Against the target the route names, before any outcome is distinguished
    // (authorizeDischarge decides the same, read-only, before deduplication).
    this.authorizeDischargeTarget(
      route.authorize.missionId,
      route.authorize.entryDigest,
      target.condition_digest,
      input,
    );
    if (recorded) {
      // @spec discharge#discharge-carryover ("Replay") — the target recorded at
      // first processing, never a newly resolved one, decides both the
      // authorization and the record the result describes.
      const resolved = recorded.resolved;
      if (recorded.fingerprint !== fingerprint) {
        throw new DischargeConflictError(
          `event_id ${input.event_id} was already asserted against this target with a different assertion`,
        );
      }
      // No state-changing work: no re-latch, no version increment. The caller
      // signs a FRESH envelope echoing the new nonce and carrying this stored
      // outcome with the versions the original commit produced.
      const stored = {
        ...selectors,
        outcome: recorded.outcome,
        prior_version: recorded.priorVersion,
        new_version: recorded.newVersion,
      };
      if (resolved && resolved.missionId !== record.id) {
        const described = this.get(resolved.missionId);
        if (!described) {
          throw new DischargeNotFoundError("unknown_mission", `unknown mission: ${resolved.missionId}`);
        }
        return { record: described, result: { ...stored, forwarded_from: forwardedFrom } };
      }
      return { record, result: stored };
    }
    const audit = {
      receivedAt: this.now().toISOString(),
      ...(input.evidence_ref !== undefined ? { evidenceRef: input.evidence_ref } : {}),
      ...(input.evidence_digest !== undefined ? { evidenceDigest: input.evidence_digest } : {}),
      ...(input.observed_at !== undefined ? { observedAt: input.observed_at } : {}),
    };
    const event = { eventKey, fingerprint, audit, selectors, input, actingParty: opts.actingParty };

    // --- forwarding after carryover (@spec discharge#discharge-carryover) ---
    // D1484 item 12: the latch, its propagation to every Child Mission and the
    // recorded occurrence are one transaction, so a refusal while propagating
    // (a child whose lifecycle cannot be read) leaves nothing behind, and the
    // source's retry is decided fresh. The expiry clock above stays outside it.
    return withTransaction(this.db, () => {
      switch (route.kind) {
        case "own-latch":
          return this.applyDischarge(record, target, event, undefined, { latchFirst: true });
        case "broken":
          throw new DischargeTraversalError(route.reason);
        case "forwarded":
          return this.applyDischarge(
            route.record,
            { entry_digest: route.entryDigest, condition_digest: target.condition_digest },
            event,
            forwardedFrom,
          );
        default:
          return this.applyDischarge(record, target, event);
      }
    });
  }

  /**
   * @spec discharge#discharge-carryover, discharge#discharge-authority: the route
   * a discharge takes and the target its authorization is checked against, in
   * ONE place for {@link discharge} and {@link authorizeDischarge}, so the
   * check made before deduplication and the one made at commit never differ.
   *
   *  - `recorded`: the occurrence was already recorded; the target recorded at
   *    first processing, never a newly resolved one, is authorized.
   *  - On a carried old child: `own-latch` (the targeted entry's OWN latch in
   *    the old child comes first: an entry it had already discharged answers
   *    already_discharged, unforwarded, since the replacement's effective set
   *    excludes it); `broken` (a traversal failure is a refusal, never an
   *    acknowledgement, and only a caller authorized for the target it named
   *    learns of it); `absent` (no recorded counterpart: the targeted
   *    terminal old child answers terminal_noop once the caller is authorized
   *    for the target it named); `forwarded` (authorized against the
   *    REPLACEMENT's pinned mapping, never the old one).
   *  - `direct`: everything else, authorized for the target named.
   */
  private dischargeRoute(
    record: MissionRecord,
    target: { entry_digest: string; condition_digest: string },
    recorded: StoredDischargeEvent | undefined,
    materialize: boolean,
  ): { authorize: { missionId: string; entryDigest: string } } & (
    | { kind: "recorded" | "own-latch" | "absent" | "direct" }
    | { kind: "broken"; reason: string }
    | { kind: "forwarded"; record: MissionRecord; entryDigest: string }
  ) {
    const named = { missionId: record.id, entryDigest: target.entry_digest };
    if (recorded) return { kind: "recorded", authorize: recorded.resolved ?? named };
    if (!this.carriedRowOf(record)) return { kind: "direct", authorize: named };
    if (record.discharged?.some((d) => d.entry_digest === target.entry_digest)) {
      return { kind: "own-latch", authorize: named };
    }
    const resolution = this.resolveCarriedTarget(record, target.entry_digest, target.condition_digest, materialize);
    if (resolution.kind === "broken") return { kind: "broken", reason: resolution.reason, authorize: named };
    if (resolution.kind === "absent") return { kind: "absent", authorize: named };
    return {
      kind: "forwarded",
      record: resolution.record,
      entryDigest: resolution.entryDigest,
      authorize: { missionId: resolution.record.id, entryDigest: resolution.entryDigest },
    };
  }

  /**
   * @spec status#lifecycle-processing, discharge#discharge-anti-oracle (#1535):
   * the discharge's whole not-found collapse, decided READ-ONLY before the
   * Lifecycle endpoint deduplicates the request: selector existence, then
   * condition membership, then target authorization, against the target
   * {@link discharge} authorizes (an occurrence already recorded authorizes
   * its recorded target, a forwarded discharge the replacement's, any other
   * the named one). It throws the {@link DischargeNotFoundError} discharge()
   * throws at the same step and writes nothing: no expiry or schedule commit,
   * no latch, no event record, no purge. discharge() repeats every check
   * inside its own transaction.
   */
  authorizeDischarge(id: string, input: DischargeRequest): void {
    const record = this.get(id);
    if (!record) throw new DischargeNotFoundError("unknown_mission", `unknown mission: ${id}`);
    const target = this.dischargeTargetIn(record, input);
    const recorded = this.dischargeEvents.find(
      {
        authority: input.authority,
        missionId: record.id,
        entryDigest: target.entry_digest,
        conditionDigest: target.condition_digest,
        eventId: input.event_id,
      },
      { purge: false },
    );
    const { authorize } = this.dischargeRoute(record, target, recorded, false);
    this.authorizeDischargeTarget(authorize.missionId, authorize.entryDigest, target.condition_digest, input);
  }

  /**
   * @spec discharge#condition-selectors, discharge#discharge-anti-oracle: the
   * target a discharge names, resolved and checked in the normative order:
   * a selector resolves to its target (one that resolves to none, or to a
   * target outside this record, joins the collapse as an unknown digest), then
   * selector existence and condition membership. From here on the RESOLVED
   * digests are the target, so the event tuple and the fingerprint are the
   * digest form's exactly.
   */
  private dischargeTargetIn(
    record: MissionRecord,
    input: DischargeRequest,
  ): { entry_digest: string; condition_digest: string } {
    let target: { entry_digest: string; condition_digest: string };
    if (input.condition_selector !== undefined) {
      const resolved = this.dischargeSelectors.resolve(input.condition_selector);
      if (!resolved || resolved.mission_id !== record.id) {
        throw new DischargeNotFoundError(
          "unknown_selector",
          "condition_selector resolves to no target in this Mission",
        );
      }
      target = { entry_digest: resolved.entry_digest, condition_digest: resolved.condition_digest };
    } else {
      target = { entry_digest: input.entry_digest, condition_digest: input.condition_digest };
    }
    // --- selector existence + condition membership ---
    // Every entry resolving to `entry_digest` is byte-identical (that is what
    // the digest means), so the first one carries the conditions of them all.
    const entry = record.authority_set.find(
      (e) => entryDigest(record.issuer, e) === target.entry_digest,
    );
    if (!entry) {
      throw new DischargeNotFoundError("unknown_entry", `no entry with digest ${target.entry_digest}`);
    }
    const conditions = terminalWhenOf(entry);
    if (!conditions) {
      throw new DischargeNotFoundError("no_terminal_when", "entry carries no terminal_when");
    }
    const condition = conditions.find((c) => conditionDigest(c) === target.condition_digest);
    if (!condition) {
      throw new DischargeNotFoundError(
        "unknown_condition",
        `entry has no condition with digest ${target.condition_digest}`,
      );
    }
    if (condition.event_type !== input.event_type) {
      throw new DischargeNotFoundError(
        "event_type_mismatch",
        "event_type does not match the condition condition_digest names",
      );
    }
    return target;
  }

  /**
   * @spec discharge#discharge-authority, discharge#discharge-anti-oracle — target
   * authorization against the mapping PINNED when this condition entered the
   * record (identifier, version, and resolved content), never the live policy:
   * an edit to the policy after approval must not retroactively change who may
   * discharge an already-approved entry. A missing pin fails closed. Both
   * refusals join the `not_found` collapse.
   */
  private authorizeDischargeTarget(
    missionId: string,
    entryDigestValue: string,
    conditionDigestValue: string,
    input: { authority: string; event_type: string },
  ): void {
    const mapping = this.dischargePins.find(missionId, entryDigestValue, conditionDigestValue);
    if (!mapping) {
      throw new DischargeNotFoundError(
        "unpinned_mapping",
        "no discharge-authority mapping was pinned for this condition at record creation",
      );
    }
    if (!mappingPermits(mapping, input.authority, input.event_type)) {
      throw new DischargeNotFoundError(
        "unauthorized_target",
        `${input.authority} is not a discharge authority for '${input.event_type}' on this condition`,
      );
    }
  }

  /**
   * @spec discharge#discharge-commit, discharge#discharge-carryover ("Commit") —
   * the outcome on the record a discharge APPLIES to: the targeted record, or a
   * carryover replacement it was forwarded to (`forwardedFrom` set). Terminal:
   * `terminal_noop`; already latched: `already_discharged`; otherwise one latch
   * under the ordinary commit. Every outcome is recorded under the TARGETED
   * record's event tuple, with the resolved target when forwarded, so a retry
   * recovers this result and never resolves anew.
   */
  private applyDischarge(
    record: MissionRecord,
    target: { entry_digest: string; condition_digest: string },
    event: {
      eventKey: DischargeEventKey;
      fingerprint: string;
      audit: DischargeEventAudit;
      selectors: DischargeTargetForm & { event_id: string };
      input: { event_type: string; event_id: string };
      actingParty?: TransitionActingParty | undefined;
    },
    forwardedFrom?: { issuer: string; id: string },
    /**
     * @spec discharge#discharge-carryover — a carried (so terminal) old child's
     * own latch is checked BEFORE its terminal state: an entry it had already
     * discharged answers `already_discharged`, not `terminal_noop`.
     */
    order: { latchFirst?: boolean } = {},
  ): { record: MissionRecord; result: DischargeResult } {
    const { eventKey, fingerprint, audit, selectors, input } = event;
    // @spec mission-base#gating (#2095, D1482, D1484 item 12): a lifecycle that
    // cannot be read, the Mission's own or an ancestor's, establishes no
    // ending, so it is never answered `terminal_noop`. The outcome depends on
    // the unread state, as a completion's does, so the discharge is refused as
    // unavailable and records nothing; the source's retry is decided once the
    // lifecycle reads again. Issuance is refused meanwhile, so nothing the
    // narrowing would stop is released. Decided after the target's
    // authorization, so an unauthorized caller still learns nothing.
    if (record.termination?.reason === UNKNOWN_TERMINATION_REASON) {
      throw new MissionStateUnavailableError(`the lifecycle of ${record.id}, or of an ancestor, could not be read`);
    }
    const resolved = forwardedFrom
      ? { missionId: record.id, entryDigest: target.entry_digest }
      : undefined;
    const forwarded = forwardedFrom ? { forwarded_from: forwardedFrom } : {};
    const isLatched = record.discharged?.some((d) => d.entry_digest === target.entry_digest) ?? false;
    // --- terminal states: acknowledged, never a transition ---
    if (TERMINAL_STATES.has(record.state) && !(order.latchFirst && isLatched)) {
      const result: DischargeResult = {
        ...selectors,
        outcome: "terminal_noop",
        prior_version: record.version,
        new_version: record.version,
        ...forwarded,
      };
      // Recorded like `already_discharged` below (@spec
      // discharge#discharge-idempotency): a fresh-nonce replay of THIS occurrence
      // must recover this stored outcome and these versions, and the same
      // tuple re-asserted with a DIFFERENT fingerprint must be `conflict` —
      // neither holds if the terminal acknowledgement bypasses the event
      // store.
      this.dischargeEvents.recordStandalone(eventKey, fingerprint, result, audit, resolved);
      return { record, result };
    }
    // --- the monotonic latch: `active` OR `suspended` (a suspended Mission
    // still narrows monotonically). A later delivery presenting any valid
    // condition against an already-latched entry, a sibling condition or the
    // same condition under a different event_id, is acknowledged
    // already_discharged and never re-latches or re-increments.
    if (isLatched) {
      const result: DischargeResult = {
        ...selectors,
        outcome: "already_discharged",
        prior_version: record.version,
        new_version: record.version,
        ...forwarded,
      };
      // Recorded even though it commits no latch: a later replay of THIS
      // occurrence must report the versions this delivery saw, not whatever the
      // Mission's version has since become through unrelated transitions.
      this.dischargeEvents.recordStandalone(eventKey, fingerprint, result, audit, resolved);
      return { record, result };
    }
    let result!: DischargeResult;
    const fresh = this.latchDischarge(
      record,
      [
        {
          entry_digest: target.entry_digest,
          condition_digest: target.condition_digest,
          event_type: input.event_type,
          event_id: input.event_id,
        },
      ],
      (committed) => {
        result = {
          ...selectors,
          outcome: "discharged",
          prior_version: record.version,
          new_version: committed.version,
          ...forwarded,
        };
        // In the SAME transaction as the latch and the version increment
        // (@spec discharge#discharge-commit, "Atomicity").
        this.dischargeEvents.recordInCallerTx(eventKey, fingerprint, result, audit, resolved);
        // D1480 KF3: the caller, on the Mission whose latch this commits.
        if (event.actingParty) {
          this.recordAttribution(committed.id, committed.version, this.now().toISOString(), {
            cause: "request",
            operation: "discharge",
            actingParty: event.actingParty,
          });
        }
      },
    );
    return { record: fresh, result };
  }

  /**
   * @spec discharge#discharge-carryover, child-delegation#carryover-evidence —
   * the carried row Carryover Evidence records for this old child: its
   * replacement and the per-entry pairing. `undefined` when the record was not
   * carried (no committed `termination.carried_to`, or no retained map naming
   * it), and on a deployment that never ran carryover (no carryover tables
   * exist).
   */
  private carriedRowOf(
    record: MissionRecord,
  ): { replacementId: string; pairs: CarryoverEntryPair[] } | undefined {
    const carriedTo = record.termination?.carried_to;
    if (!carriedTo) return undefined;
    const tables = this.db
      .prepare(
        "SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name IN ('carryover_replacements', 'carryover_results')",
      )
      .get() as { n: number };
    if (tables.n !== 2) return undefined;
    const row = this.db
      .prepare(
        `SELECT r.map_json AS map_json FROM carryover_replacements p
         JOIN carryover_results r ON r.plan_id = p.plan_id
         WHERE p.issuer = ? AND p.replacement_id = ? AND p.old_child_id = ?`,
      )
      .get(record.issuer, carriedTo, record.id) as { map_json: string } | undefined;
    if (!row) return undefined;
    const map = JSON.parse(row.map_json) as CarryoverMap;
    for (const r of map) {
      if (r.outcome !== "carried") continue;
      if (r.old_child.issuer !== record.issuer || r.old_child.mission_id !== record.id) continue;
      if (r.replacement_id !== carriedTo) return undefined;
      return { replacementId: r.replacement_id, pairs: r.entry_pairs ?? [] };
    }
    return undefined;
  }

  /**
   * @spec discharge#discharge-carryover ("Resolution") — follow a carried old
   * child's entry to the record that holds its authority now, through each
   * recorded pairing in turn (A to B to C), and ONLY through them: never by
   * matching resource and condition. There is no hop limit: every hop is a
   * fresh replacement record, so a well-formed chain is finite, and a VISITED
   * set detects the cycle only a corrupted map could form.
   *
   * Three answers, kept apart:
   *  - `resolved`: the record and entry the discharge applies to;
   *  - `absent`: a PROVEN absence of authority past some hop (the pairing
   *    records no counterpart for the entry, or the replacement was purged
   *    after reaching a terminal state and left its tombstone);
   *  - `broken`: the traversal itself failed (a cycle, a replacement that is
   *    neither present nor tombstoned, or a pairing naming an entry, or a fired
   *    condition, the replacement does not hold). Never an acknowledgement.
   */
  private resolveCarriedTarget(
    record: MissionRecord,
    entryDigestValue: string,
    conditionDigestValue: string,
    /**
     * Apply each hop's expiry clock (the default). Off for the read-only
     * pre-authorization ({@link authorizeDischarge}): expiry changes a hop's
     * state, never the chain the pairings record, so the resolved record and
     * entry are the same either way.
     */
    materialize = true,
  ):
    | { kind: "resolved"; record: MissionRecord; entryDigest: string }
    | { kind: "absent" }
    | { kind: "broken"; reason: string } {
    const visited = new Set<string>([record.id]);
    let current = record;
    let digest = entryDigestValue;
    for (;;) {
      const carried = this.carriedRowOf(current);
      if (!carried) {
        if (current === record) return { kind: "absent" };
        return { kind: "resolved", record: current, entryDigest: digest };
      }
      const pair = carried.pairs.find((p) => p.entry_digest === digest);
      if (!pair) return { kind: "absent" };
      if (visited.has(carried.replacementId)) {
        return { kind: "broken", reason: `carryover chain revisits ${carried.replacementId}` };
      }
      visited.add(carried.replacementId);
      const next = this.get(carried.replacementId);
      if (!next) {
        // A purged replacement reached a terminal state first (its tombstone
        // proves it); anything else is a map naming a record that never was.
        if (this.tombstones.exists(current.issuer, carried.replacementId)) return { kind: "absent" };
        return { kind: "broken", reason: `carried replacement ${carried.replacementId} does not exist` };
      }
      const nextEntry = next.authority_set.find(
        (e) => entryDigest(next.issuer, e) === pair.replacement_entry_digest,
      );
      if (
        !nextEntry ||
        !terminalWhenOf(nextEntry)?.some((c) => conditionDigestOrUndefined(c) === conditionDigestValue)
      ) {
        return {
          kind: "broken",
          reason: `pairing names an entry of ${next.id} that does not hold the fired condition`,
        };
      }
      current = materialize ? this.applyExpiry(next) : next;
      digest = pair.replacement_entry_digest;
    }
  }

  /**
   * @spec discharge#discharge-commit ("Atomicity"), discharge#determining — commit
   * one or more entry latches on ONE record as a single unit: the latch rows,
   * the version increment, and the durable propagation work (the lifecycle
   * commit the Status List republisher and Mission Signals ride) share one
   * transaction, so no subscriber can observe an enqueue without the latch. The
   * commit is metadata-only (`prior_state` EQUALS `state`, `version`
   * incremented), the same shape `contain` produces.
   *
   * @spec signals#lifecycle-event — `authority_changed` is computed HERE from
   * the effective set before/after and passed explicitly, never inferred from
   * the metadata-only shape: an entry already fully contained contributes
   * nothing to the effective set, so latching it narrows nothing and the
   * discriminator stays absent.
   *
   * Several latches commit together when one propagated narrowing covers more
   * than one of a child's entries: one transition, one version increment, one
   * notification, mirroring the equivalence-class rule for duplicate entries.
   */
  private latchDischarge(
    record: MissionRecord,
    latches: ReadonlyArray<Omit<DischargedEntry, "discharged_at">>,
    /**
     * Runs INSIDE the commit transaction, after the persisted row is read and
     * before the lifecycle fan-out: how the event-dedup row (and any future
     * result record) joins this one unit.
     */
    accompany?: (committed: MissionRecord) => void,
  ): MissionRecord {
    const nowIso = this.now().toISOString();
    const next: DischargedEntry[] = [
      ...(record.discharged ?? []),
      ...latches.map((l) => ({ ...l, discharged_at: nowIso })),
    ];
    // Belt-and-suspenders (the `contain` idiom): the latch is structurally
    // removal-only, but assert the effective set really only narrowed.
    const priorEffective = this.effectiveAuthoritySet(record);
    const newEffective = this.effectiveAuthoritySet({ ...record, discharged: next });
    if (!isSubsetSet(newEffective, priorEffective)) {
      throw new Error(
        `discharge for ${record.id} would widen the effective set (monotonicity violated)`,
      );
    }
    const authorityChanged = !isSubsetSet(priorEffective, newEffective);
    const fresh = withTransaction(this.db, () => {
      this.db
        .prepare("UPDATE missions SET discharged_json = ?, version = version + 1 WHERE id = ?")
        .run(JSON.stringify(next), record.id);
      const committed = this.get(record.id);
      if (!committed) throw new Error(`unknown mission: ${record.id}`);
      accompany?.(committed);
      // Inside the unit deliberately: the signal enqueue commits with the latch
      // (@spec discharge#discharge-commit, "Atomicity"). A propagation refused
      // below rolls the whole discharge back, enqueue included
      // ({@link dischargeAt}); the outbox publishes only after the outermost
      // commit, so the hook never fires on a rollback.
      this.emitCommit(committed, committed.state, authorityChanged);
      return committed;
    });
    // @spec discharge#discharge-commit ("Atomicity", "Propagation") — entry-wise propagation to
    // an already-justified Child Mission. Materialization is not claimed atomic
    // with the commit above; running it synchronously here closes the gap
    // entirely, so no child derivation can fall between the two.
    for (const latch of latches) {
      this.propagateDischargeToChildren(fresh, latch);
    }
    return fresh;
  }

  /**
   * @spec discharge#discharge-commit ("Propagation", "Atomicity"),
   * child-delegation#fanout-accounting, child-delegation#child-state — propagate
   * a committed discharge entry-wise to the parent's existing children, so a
   * Child Mission already justified by the discharged parent entry cannot keep
   * deriving it while both Missions stay `active`.
   *
   * The MATCHING RULE is the child entry's recorded JUSTIFICATION: the parent
   * entry it was derived from, which Child Delegation selects deterministically
   * as the FIRST parent entry, in Authority Set order, that the child entry is
   * a subset of ({@link justifyingIndex}, the same selection fan-out accounting
   * counts against). Both Authority Sets are immutable, so recomputing that
   * selection over the approved sets IS the recorded mapping. A child entry is
   * reached exactly when its justifying parent entry's commitment is the
   * discharged `entry_digest` (so byte-identical parent duplicates, which share
   * the digest, reach it together) AND it carries the fired condition. A child
   * entry justified by a DIFFERENT parent entry carrying an identical
   * condition on the same resource is never reached: the resource is not a key.
   * A child's latch is keyed by the CHILD's own `entry_digest`: the child entry
   * is narrower, so it is a different immutable entry with a different
   * commitment.
   *
   * DOWNWARD ONLY: this walks {@link findChildren} of the record that latched
   * and nothing else, so a child's discharge never reaches its parent or its
   * siblings. A terminal child cannot derive and is skipped (the {@link
   * cascadeChildren} gate). Recursion rides {@link latchDischarge} itself, so a
   * grandchild whose justification is an entry this discharge already reached
   * picks up the same narrowing in generation order; the per-record latch is
   * idempotent by `entry_digest`, so a replay at any level is safe. The
   * parent's and the children's lifecycle states are never touched: discharge
   * only ever narrows effective authority.
   */
  private propagateDischargeToChildren(
    parent: MissionRecord,
    latch: Omit<DischargedEntry, "discharged_at">,
  ): void {
    for (const child of this.findChildren(parent.id)) {
      const fresh = this.applyExpiry(child);
      const unreadable = fresh.termination?.reason === UNKNOWN_TERMINATION_REASON;
      if (!unreadable && TERMINAL_STATES.has(fresh.state)) continue;
      const already = new Set((fresh.discharged ?? []).map((d) => d.entry_digest));
      const seen = new Set<string>();
      const latches: Array<Omit<DischargedEntry, "discharged_at">> = [];
      for (const childEntry of fresh.authority_set) {
        const justifying = parent.authority_set[justifyingIndex(childEntry, parent.authority_set)];
        if (!justifying || entryDigest(parent.issuer, justifying) !== latch.entry_digest) continue;
        const conditions = terminalWhenOf(childEntry);
        if (!conditions?.some((c) => conditionDigest(c) === latch.condition_digest)) continue;
        const digest = entryDigest(fresh.issuer, childEntry);
        if (already.has(digest) || seen.has(digest)) continue;
        seen.add(digest);
        latches.push({
          entry_digest: digest,
          condition_digest: latch.condition_digest,
          event_type: latch.event_type,
          event_id: latch.event_id,
        });
      }
      if (latches.length === 0) continue;
      // D1482, D1484 item 12: a child whose lifecycle cannot be read is not
      // terminal. One holding an entry this discharge reaches, skipped, would
      // stay unlatched once it reads again, with no retry to reach it, so the
      // discharge is refused as unavailable and rolls back whole
      // ({@link dischargeAt}). A child it does not reach blocks nothing.
      if (unreadable) {
        throw new MissionStateUnavailableError(`the lifecycle of ${fresh.id}, or of an ancestor, could not be read`);
      }
      this.latchDischarge(fresh, latches);
    }
  }

  /**
   * @spec discharge#condition-selectors — the `discharge_selectors` member of an
   * introspection `mission` projection, for the `projected` entries the SAME
   * response returns to its caller in `authorization_details` (`entry` indexes
   * that array, `condition` the entry's `terminal_when`). Nothing is disclosed
   * for an entry the caller is not returned, and nothing at all unless this AS
   * is the Mission's `issuer`.
   *
   * MAPPING A PROJECTED ENTRY TO ITS RECORD TARGET: by ORIGIN, never by bytes.
   * Each projected entry carries the approved record entries it was derived
   * from through the effective set ({@link effectiveEntriesWithOrigin}) and the
   * projection ({@link projectThroughEffectiveWithOrigin}); a discharged entry
   * is never an origin, since the effective set excludes it. The target entry
   * is that origin when it is UNAMBIGUOUS (one distinct `entry_digest`;
   * byte-identical duplicates share one) and carries the condition, by
   * `condition_digest`. Otherwise the condition gets no selector: more than one
   * origin (fragments from different record entries folded together), no
   * origin, or a condition the origin does not carry (one a projection added).
   * Matching the projected bytes against the record is never used: a contained
   * entry can project to another, already discharged, entry's exact bytes.
   */
  dischargeSelectorsFor(
    record: MissionRecord,
    projected: ReadonlyArray<OriginProjection<AuthorityEntry>>,
  ): Array<{ entry: number; condition: number; selector: string }> {
    // @spec discharge#condition-selectors — only the Mission issuer reports them.
    if (record.issuer !== this.opts.issuer) return [];
    const carries = (e: AuthorityEntry, cDigest: string): boolean =>
      terminalWhenOf(e)?.some((c) => conditionDigestOrUndefined(c) === cDigest) ?? false;
    const out: Array<{ entry: number; condition: number; selector: string }> = [];
    projected.forEach((p, i) => {
      const conditions = terminalWhenOf(p.entry);
      if (!conditions) return;
      const originDigests = new Map(p.origins.map((o) => [entryDigest(record.issuer, o), o]));
      if (originDigests.size !== 1) return; // no origin, or an ambiguous one
      const [[targetDigest, origin]] = [...originDigests.entries()] as [[string, AuthorityEntry]];
      conditions.forEach((c, j) => {
        const cDigest = conditionDigestOrUndefined(c);
        if (cDigest === undefined || !carries(origin, cDigest)) return;
        out.push({
          entry: i,
          condition: j,
          selector: this.dischargeSelectors.selectorFor({
            mission_id: record.id,
            entry_digest: targetDigest,
            condition_digest: cDigest,
          }),
        });
      });
    });
    return out;
  }

  /**
   * @spec discharge#condition-selectors — the projection a token-bound
   * surface returns, with each fragment's record-entry origins: the credential's
   * own authority intersected with the Mission's current effective set, exactly
   * as {@link projectThroughEffective} computes it for introspection.
   */
  projectCredentialWithOrigin(
    record: MissionRecord,
    credentialAuthority: readonly AuthorityEntry[],
  ): Array<OriginProjection<AuthorityEntry>> {
    return projectThroughEffectiveWithOrigin(
      credentialAuthority,
      this.effectiveEntriesWithOrigin(record),
      this.opts.deploymentTypes,
    );
  }

  /**
   * @spec discharge#visibility, runtime#input-authority — the committed discharge
   * latches as entry commitments, for a consumer that materializes a policy view
   * from this AS (a PDP's `discharged` input). Empty when nothing is discharged.
   */
  dischargedEntryDigests(record: MissionRecord): string[] {
    return (record.discharged ?? []).map((d) => d.entry_digest);
  }

  /**
   * @spec containment#selector-matching, runtime#input-authority (#1463): the
   * containment overlay resolved onto the approved entries, one removal per
   * affected entry naming that entry's own `resource` and mode
   * ({@link containmentAtEntries}). For a consumer that materializes a policy
   * view from this AS and pairs a contained capability with the approved
   * entry it relies on by that entry's `resource` (a PDP's `containment`
   * delta), so a `prefix` selector or a fine selector over a broad entry
   * reaches it exactly as it reaches the effective set. Empty when nothing is
   * contained.
   */
  containedEntryRemovals(record: MissionRecord): ContainmentSelector[] {
    return containmentAtEntries(record.authority_set, record.containment?.contained ?? []);
  }

  /**
   * The Mission's EFFECTIVE Authority Set: the approved set minus the issuer-held
   * narrowing overlays, which are TWO (#569: this method is the single
   * composition point every derivation, projection, and Status surface draws on):
   *  - DISCHARGE (@spec discharge#discharge, discharge#visibility): an entry whose
   *    `entry_digest` carries a committed latch is dropped outright. The digest
   *    is computed over the APPROVED entry, before any containment rewrite, both
   *    because `entry_digest` is defined over the immutable Mission-record entry
   *    and because a partially-contained entry's narrowed `actions` would digest
   *    to something else. This is also what makes the latch an equivalence-class
   *    latch: every byte-identical entry shares the digest and vanishes together.
   *  - CONTAINMENT: an entry whose actions are all contained (or whose resource
   *    is contained with no `actions` member) is dropped; otherwise the contained
   *    actions are filtered out.
   * FAST PATH: a Mission with NEITHER overlay returns the approved set as-is
   * (byte-identical behavior). `authority_hash` always commits the approved set;
   * both overlays are evaluated state, never a new hash.
   */
  effectiveAuthoritySet(record: MissionRecord): AuthorityEntry[] {
    if (!record.containment && !record.discharged?.length) return record.authority_set;
    return this.effectiveEntriesWithOrigin(record).map((e) => e.entry);
  }

  /**
   * The effective set with each entry's ORIGIN: the approved record entry it
   * was computed from. The same composition as {@link effectiveAuthoritySet}
   * (that method maps this one), so the two can never disagree. A contained
   * entry's effective bytes differ from its record entry's, which is why the
   * origin is kept rather than recomputed: Carryover Evidence pairs the OLD
   * RECORD entry's `entry_digest` (@spec child-delegation#carryover-evidence).
   */
  effectiveEntriesWithOrigin(record: MissionRecord): Array<{ origin: AuthorityEntry; entry: AuthorityEntry }> {
    const containment = record.containment;
    const discharged = record.discharged;
    const dischargedDigests = new Set((discharged ?? []).map((d) => d.entry_digest));
    const out: Array<{ origin: AuthorityEntry; entry: AuthorityEntry }> = [];
    for (const entry of record.authority_set) {
      if (dischargedDigests.size > 0 && dischargedDigests.has(entryDigest(record.issuer, entry))) {
        continue; // discharged -> no longer derivable, and omitted from every report
      }
      if (!containment) {
        out.push({ origin: entry, entry });
        continue;
      }
      // @spec containment#selector-matching (#1463, D606): a contained
      // capability is a selector, applied to this entry when their resource
      // sets overlap under Resource Access matching, and every overlapping
      // selector contributes (a union, never the first match or a string key).
      // A selector finer than the entry (one invoice under a `prefix` entry)
      // removes its actions across the whole entry: an entry cannot express
      // "this prefix except that resource", so this conservative
      // over-containment removes more authority, never less.
      const removal = containmentRemovalFor(entry, containment.contained);
      if (!removal) {
        out.push({ origin: entry, entry });
        continue;
      }
      if (removal.whole) continue; // a selector with no actions -> entry dropped
      // @spec mission#other-types (D1494, D1497): an entry naming no action
      // under the one rule (another type's may omit `actions`, RFC 9396
      // Section 2.2) cannot show which of its authority the selector leaves,
      // so it is dropped as contained, never kept whole and never a throw.
      if (!namesActions(entry)) continue;
      const actions = entry.actions.filter((a) => !removal.actions.has(a));
      if (actions.length === 0) continue; // every action contained -> entry dropped
      if (actions.length === entry.actions.length) {
        out.push({ origin: entry, entry }); // no action of this entry contained -> unchanged
        continue;
      }
      // @spec containment#visibility: the uncontained remainder is kept, whatever
      // the narrowing declaration; which entries issuance may carry is decided
      // separately ({@link issuableEntriesWithOrigin}).
      out.push({ origin: entry, entry: { ...entry, actions } });
    }
    return out;
  }

  /**
   * @spec mission#transformation-capabilities, resource-access#qualified-narrowing
   * (#1377, D1025): the effective entries issuance may carry, each with its
   * origin. The effective set is reported as it stands; issuance carries an
   * effective entry only where it equals its approved origin, or where the
   * narrowing declaration permits narrowing the origin to it. An entry the
   * overlays modified otherwise is not carried, never issued as if approved.
   */
  issuableEntriesWithOrigin(record: MissionRecord): Array<{ origin: AuthorityEntry; entry: AuthorityEntry }> {
    return this.effectiveEntriesWithOrigin(record).filter((e) => this.issuable(e));
  }

  /** Whether issuance may carry an effective entry computed from `origin` ({@link issuableEntriesWithOrigin}). */
  issuable(e: { origin: AuthorityEntry; entry: AuthorityEntry }): boolean {
    return e.entry === e.origin || isSubsetEntryUnder(this.narrowingDeclaration(), e.entry, e.origin);
  }

  /** {@link issuableEntriesWithOrigin}'s entries: the effective set issuance may carry. */
  issuableAuthoritySet(record: MissionRecord): AuthorityEntry[] {
    if (!record.containment && !record.discharged?.length) return record.authority_set;
    return this.issuableEntriesWithOrigin(record).map((e) => e.entry);
  }

  /**
   * @spec resource-access#delegate-eligibility (#1275, D457): the Mission's
   * effective entries as delegation candidates, each naming the approved
   * record entry it was computed from, optionally limited by `include` (for
   * example to one audience). The candidates resolve against this same
   * `record` object.
   */
  effectiveDelegationCandidates(
    record: MissionRecord,
    include: (entry: AuthorityEntry) => boolean = () => true,
  ): Array<OriginProjection<AuthorityEntry>> {
    return this.effectiveEntriesWithOrigin(record)
      .filter((e) => include(e.entry))
      .map((e) => ({ entry: e.entry, origins: [e.origin] }));
  }

  /**
   * @spec resource-access#delegate-eligibility, mission#delegation-constraints
   * (#1275, D457): decide, for each candidate, whether `delegate` may carry it
   * in a token issued at accounted delegation depth `depth`.
   *
   * A candidate is an entry with the approved Mission Record entries it
   * derives from, as {@link effectiveDelegationCandidates} or
   * {@link projectCredentialWithOrigin} produce them over this same `record`
   * object. Each origin resolves, by position in `authority_set`, to the
   * provenance retained with the Mission at its derivation; an origin that is
   * not an entry of `record`, or whose provenance is absent, is unresolved and
   * narrows the candidate out. The delegation-authorization policy is read and
   * asked afresh at every call: a permit at an earlier exchange is never
   * reused.
   */
  delegationEligibility(
    record: MissionRecord,
    candidates: ReadonlyArray<OriginProjection<AuthorityEntry>>,
    delegate: DelegateCandidate,
    depth: number,
  ): Array<{ entry: AuthorityEntry; outcome: EligibilityOutcome }> {
    const origins = retainedOrigins(record.authority_set, record.eligibility_provenance);
    const policy = this.opts.delegationPolicy ?? DENY_ALL_DELEGATION_POLICY;
    const mission = {
      id: record.id,
      issuer: record.issuer,
      client_id: record.client_id,
      subject: record.subject,
    };
    const permits = (approved: AuthorityEntry, entry: AuthorityEntry): boolean =>
      policy({ mission, approved, entry, delegate, depth }) === true;
    return candidates.map((candidate) => {
      const resolved: DelegationCandidate = {
        entry: candidate.entry,
        approved: candidate.origins.map((origin) => {
          const index = record.authority_set.indexOf(origin);
          return { entry: origin, origin: index < 0 ? null : (origins[index] ?? null) };
        }),
      };
      return { entry: candidate.entry, outcome: delegateEligibility(resolved, delegate, depth, permits) };
    });
  }

  /**
   * The candidates `delegate` may carry at accounted depth `depth`
   * ({@link delegationEligibility}'s `eligible` ones), in candidate order.
   */
  delegableEntries(
    record: MissionRecord,
    candidates: ReadonlyArray<OriginProjection<AuthorityEntry>>,
    delegate: DelegateCandidate,
    depth: number,
  ): AuthorityEntry[] {
    // @spec mission#transformation-capabilities (#1377, D1037): "The AS MUST
    // NOT ... delegate ... an entry of a type for which it has not declared the
    // corresponding capability": no entry of such a type is delegable, on any
    // of the four delegation paths, which each refuse an empty result.
    return this.delegationEligibility(record, candidates, delegate, depth)
      .filter((d) => d.outcome === "eligible" && this.delegationDeclared(d.entry.type))
      .map((d) => d.entry);
  }

  /**
   * @spec resource-access#delegate-eligibility: each approved entry of
   * `record`'s effective set with the eligibility origin retained for the
   * approved entry it was computed from. A surface deriving a new Mission
   * within this one inherits these origins ({@link inheritOrigins}).
   */
  /**
   * @spec mission#transformation-capabilities (#1503 finding 7, D733): the
   * audiences the trusted mapping assigns each of `entries` now, for an
   * approval or consent event to retain; undefined where this kernel has no
   * mapping, so the event retains no association.
   */
  mappedEntryAudiences(entries: readonly AuthorityEntry[]): string[][] | undefined {
    const entryAudiences = this.opts.entryAudiences;
    return entryAudiences ? entries.map((entry) => [...entryAudiences(entry)]) : undefined;
  }

  effectiveEntriesWithRetainedOrigin(record: MissionRecord): Array<{ entry: AuthorityEntry; origin: RetainedOrigin }> {
    const origins = retainedOrigins(record.authority_set, record.eligibility_provenance);
    return this.effectiveEntriesWithOrigin(record).map((e) => {
      const index = record.authority_set.indexOf(e.origin);
      return { entry: e.entry, origin: index < 0 ? null : (origins[index] ?? null) };
    });
  }

  /**
   * @spec child-delegation#fanout (#1304, D486): each approved entry of
   * `record`'s effective set with the child-actor origin retained for the
   * approved entry it was computed from. A surface deriving a new Mission
   * within this one inherits these origins ({@link inheritChildActorOrigins}).
   */
  effectiveEntriesWithRetainedChildActorOrigin(
    record: MissionRecord,
  ): Array<{ entry: AuthorityEntry; origin: RetainedOrigin }> {
    const origins = retainedOrigins(record.authority_set, record.child_actor_provenance);
    return this.effectiveEntriesWithOrigin(record).map((e) => {
      const index = record.authority_set.indexOf(e.origin);
      return { entry: e.entry, origin: index < 0 ? null : (origins[index] ?? null) };
    });
  }

  /**
   * @spec child-delegation#fanout (#1304, D486): `record` as a parent the
   * child-actor gate evaluates: its approved Authority Set (the
   * justifying-index basis) with each entry's retained child-actor origin,
   * read fail-closed (absent, unreadable or misaligned resolves nothing).
   */
  childActorParent(record: MissionRecord): ChildActorParent {
    return {
      mission: { id: record.id, issuer: record.issuer, client_id: record.client_id, subject: record.subject },
      approved: record.authority_set,
      origins: retainedOrigins(record.authority_set, record.child_actor_provenance),
    };
  }

  /**
   * @spec child-delegation#fanout (#1304, D486): the child-creation policy as
   * installed now, read at each call ({@link KernelOptions.childCreationPolicy}),
   * deny-all when none is installed.
   */
  childCreationPolicy(): ChildCreationAuthorizationPolicy {
    return this.opts.childCreationPolicy ?? DENY_ALL_CHILD_CREATION_POLICY;
  }

  /**
   * @spec mission#lifecycle, child-delegation#child-state, status#state-machine
   * (#2095, D1482): the record as every decision at this instant sees it, with
   * no write. A recorded termination is kept as recorded. Otherwise the
   * Mission's ending is the one {@link projectEnding} selects among those that
   * apply now: its own expiry; an accepted revocation of its grant lineage
   * made before `expires_at`; a due `on_expiry=revoke` schedule, at its
   * deadline, whenever it is first decided (D1486: a deadline at or after
   * `expires_at` loses to expiry by instant and rank); and an ancestor's
   * termination, recorded or itself observed, as `parent_terminated` at the
   * ancestor's instant. The earliest effective instant wins; equal instants
   * go to expiry, then the accepted revocation, then the schedule, then the
   * ancestor (reference policy). An observed termination has no `version`
   * until it commits.
   *
   * @spec mission-base#gating (#2095, D1378 ruling 5, D1482): an ancestor
   * whose stored lifecycle cannot be read establishes no ending, and none is
   * invented from it. A Mission with an applicable ending of its own takes
   * it; one with none reads as the {@link UNKNOWN_TERMINATION_REASON}
   * sentinel, which every gate answers as an unreadable lifecycle, until the
   * ancestor reads again.
   */
  observe(record: MissionRecord): MissionRecord {
    return this.atDecision((at) => this.observeAt(record, at));
  }

  private observeAt(record: MissionRecord, atMs: number): MissionRecord {
    const projected = this.projectEnding(record, atMs);
    if (projected === undefined) return record;
    if (projected === "unreadable") {
      return { ...record, state: "terminated", termination: { reason: UNKNOWN_TERMINATION_REASON } };
    }
    return { ...record, state: "terminated", termination: projected.termination };
  }

  /**
   * @spec mission#lifecycle, child-delegation#child-state, status#state-machine
   * (#2095, D1482): the ending of `record` at `atMs` that no commit has
   * applied: the earliest of the endings that apply to it ({@link ownEndings}
   * and {@link ancestorEnding}), equal instants by {@link ENDING_RANK};
   * `"unreadable"` when none of its own applies and an ancestor cannot be
   * read; undefined when none applies. A recorded termination is immutable,
   * so a record not `active` or `suspended` has none. A pure function of the
   * stored rows and `atMs`: it writes nothing, so the order in which a
   * lineage is decided cannot change what it selects.
   */
  private projectEnding(record: MissionRecord, atMs: number, depth = 0): PendingEnding | "unreadable" | undefined {
    if (record.state !== "active" && record.state !== "suspended") return undefined;
    const ancestor = depth > 64 ? undefined : this.ancestorEnding(record, atMs, depth);
    const winner = earliestEnding([...this.ownEndings(record, atMs), ...(ancestor && ancestor !== "unreadable" ? [ancestor] : [])]);
    return winner ?? (ancestor === "unreadable" ? "unreadable" : undefined);
  }

  /**
   * The endings of `record`'s own that apply at `atMs` (D1482): its expiry,
   * from `expires_at`; an accepted revocation of its grant lineage made
   * before `expires_at`, at the request's instant, with the source staged
   * with it; and its current `on_expiry=revoke` schedule, at its deadline,
   * once the deadline has passed, however late it is first decided
   * (status#mission-lifecycle-endpoint, D1486: the committed schedule
   * records the decision and its deadline, so the outcome does not depend
   * on when the AS processes or persists it; D649's late-delivery exception
   * no longer applies to `revoke`). A deadline at or after `expires_at`
   * loses to expiry in {@link earliestEnding}.
   */
  private ownEndings(record: MissionRecord, atMs: number): PendingEnding[] {
    const endings: PendingEnding[] = [];
    const expiresMs = Date.parse(record.expires_at);
    if (expiresMs <= atMs) {
      endings.push({ cause: "expiry", atMs: expiresMs, termination: { reason: "expired", terminated_at: record.expires_at } });
    }
    const revocation = this.stagedRevocation(record);
    if (revocation && Date.parse(revocation.requestedAt) < expiresMs) {
      endings.push({
        cause: "revocation",
        atMs: Date.parse(revocation.requestedAt),
        termination: { reason: "revoked", terminated_at: revocation.requestedAt },
        ...(revocation.source ? { source: revocation.source } : {}),
      });
    }
    const schedule = record.schedule;
    if (record.state === "suspended" && schedule?.on_expiry === "revoke") {
      const deadline = Date.parse(schedule.suspend_until);
      if (deadline <= atMs) {
        endings.push({
          cause: "schedule",
          atMs: deadline,
          termination: { reason: "revoked", terminated_at: new Date(deadline).toISOString() },
          schedule,
        });
      }
    }
    return endings;
  }

  /**
   * `record`'s parent's ending as `record` takes it (D1482): the parent's
   * recorded termination, or the one {@link projectEnding} gives it at the
   * same instant, as `parent_terminated` at the parent's `terminated_at`
   * (ranked just before the decision's instant when the parent retained none).
   * `"unreadable"` when the parent's stored lifecycle cannot be read, or
   * reads unreadable through its own ancestor.
   */
  private ancestorEnding(record: MissionRecord, atMs: number, depth: number): PendingEnding | "unreadable" | undefined {
    const parentId = record.parent?.id;
    if (!parentId) return undefined;
    const parent = this.get(parentId);
    if (!parent) return undefined;
    let termination: Termination | undefined;
    if (parent.state === "terminated") {
      termination = parent.termination;
    } else {
      const projected = this.projectEnding(parent, atMs, depth + 1);
      if (projected === undefined) return undefined;
      if (projected === "unreadable") return "unreadable";
      termination = projected.termination;
    }
    if (termination?.reason === UNKNOWN_TERMINATION_REASON) return "unreadable";
    const at = termination?.terminated_at;
    // D1482: an ancestor's termination recorded without its time took effect
    // before this decision, so it ranks just before the decision's instant:
    // after any earlier ending of the Mission's own, before any ending this
    // decision makes. Only the comparison uses the rank; the time stays unknown.
    return {
      cause: "ancestor",
      atMs: at ? Date.parse(at) : atMs - 0.5,
      termination: parentTerminatedTermination({ id: parent.id, ...(termination ? { termination } : {}) }),
    };
  }

  /**
   * @spec (D1482): run `operation` as one decision of this kernel: every
   * ending it decides, every commit it drives and every timestamp it reads
   * take one instant. For an operation that spans several kernel calls, such
   * as a completion that applies Child Mission Carryover and the
   * predecessor's supersession.
   */
  decide<T>(operation: () => T): T {
    return this.atDecision(() => operation());
  }

  /**
   * @spec (D1482): one authoritative instant per decision. Every reading of
   * the ending precedence, and every commit it drives, inside `decide` uses
   * the instant the outermost call took, so a deadline that passes while a
   * lineage is being decided does not change the outcome.
   */
  private atDecision<T>(decide: (atMs: number) => T): T {
    if (this.decisionAtMs !== undefined) return decide(this.decisionAtMs);
    const at = this.now().getTime();
    this.decisionAtMs = at;
    try {
      return decide(at);
    } finally {
      this.decisionAtMs = undefined;
    }
  }
  private decisionAtMs: number | undefined;

  /**
   * @spec mission-base#lifecycle, mission-base#gating (#2095, D1383 P0, D1480
   * KF1, D1482): accept the revocation of the grant lineage `grantId`, at one
   * decision instant, recorded before the Mission's `revoked` transition
   * commits, so the end holds when that commit fails ({@link observe}). The
   * report is an ending at that instant under the shared precedence
   * ({@link projectEnding}): when an ending that applies to the Mission comes
   * first (its expiry, an accepted revocation, a due suspension schedule, or
   * an ancestor's), that ending is committed now, with its own cause, time
   * and attribution, and nothing is recorded; a due schedule that cannot be
   * written raises {@link MissionStateUnavailableError}, so the report is not
   * answered as done. Otherwise a due `resume` is applied first, then the
   * request is recorded, with its source, in one statement, no
   * compare-and-set: a write that fails throws. An unreadable ancestor proves
   * no ending, so the request is recorded, failing closed.
   */
  requestLineageRevocation(grantId: string, source?: LineageRevocationSource): void {
    this.atDecision((at) => {
      const found = this.findByGrant(grantId);
      if (found?.state === "terminated" && found.termination?.reason !== UNKNOWN_TERMINATION_REASON) return;
      if (found && found.state !== "terminated") {
        const report: PendingEnding = {
          cause: "revocation",
          atMs: at,
          termination: { reason: "revoked", terminated_at: new Date(at).toISOString() },
        };
        const prior = this.projectEnding(found, at);
        if (prior !== undefined && prior !== "unreadable" && earliestEnding([prior, report]) === prior) {
          this.applyExpiry(found);
          return;
        }
        if (prior === undefined) this.applyExpiry(found);
      }
      // The request's source is staged with it, in the same statement. The
      // first request stands: a repeat changes neither its time nor its source.
      const party = source?.cause === "request" ? source.actingParty : undefined;
      this.db
        .prepare(
          "INSERT OR IGNORE INTO lineage_revocations (grant_id, requested_at, cause, operation, acting_party, acting_party_kind) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .run(grantId, new Date(at).toISOString(), source?.cause ?? null, source?.operation ?? null, party?.id ?? null, party?.kind ?? null);
    });
  }

  /**
   * @spec mission-base#lifecycle, mission-base#gating (#2095, D1383 P0, D1480
   * KF1, D1482): the accepted revocation of `record`'s grant lineage
   * ({@link requestLineageRevocation}), with the source staged with it, while
   * `record` is `active` or `suspended`; undefined for none, and the source
   * absent for one staged before sources were recorded. Whether it ends the
   * Mission, and whether it is the ending that wins, is the shared
   * precedence's ({@link ownEndings}): a revocation that does not win
   * attributes nothing.
   */
  private stagedRevocation(record: MissionRecord): { requestedAt: string; source?: LineageRevocationSource } | undefined {
    if ((record.state !== "active" && record.state !== "suspended") || !record.grant_id) return undefined;
    const row = this.db
      .prepare("SELECT requested_at, cause, operation, acting_party, acting_party_kind FROM lineage_revocations WHERE grant_id = ?")
      .get(record.grant_id) as
      | {
          requested_at: string;
          cause: string | null;
          operation: string | null;
          acting_party: string | null;
          acting_party_kind: string | null;
        }
      | undefined;
    if (!row) return undefined;
    let source: LineageRevocationSource | undefined;
    if (row.cause === "reuse") source = { cause: "reuse", operation: "revoke" };
    else if (row.cause === "request" && row.operation === "token-revocation" && row.acting_party && row.acting_party_kind) {
      source = {
        cause: "request",
        operation: "token-revocation",
        actingParty: { id: row.acting_party, kind: row.acting_party_kind as TransitionActingParty["kind"] },
      };
    }
    return { requestedAt: row.requested_at, ...(source ? { source } : {}) };
  }

  /**
   * @spec mission-base#approval (#2095): whether the kernel is kept in a file
   * across restarts. Such a kernel keeps each approval decision's recorded
   * authorization response until its interaction's original deadline, though
   * the provider's code in it does not survive a restart.
   */
  get keptAcrossRestarts(): boolean {
    return Boolean(this.opts.store?.file);
  }

  /**
   * @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409): the
   * renewal form Mission `missionId` was created with, and for a form other
   * than `refresh` the ending authorization recorded for its client. Fixed at
   * creation; no member of the record. Undefined for an unknown Mission.
   */
  renewalOf(missionId: string): MissionRenewal | undefined {
    const row = this.db.prepare("SELECT renewal_form, ending_authorization_json FROM missions WHERE id = ?").get(missionId) as
      | { renewal_form: string | null; ending_authorization_json: string | null }
      | undefined;
    return row ? renewalFromColumns(row.renewal_form, row.ending_authorization_json) : undefined;
  }

  /**
   * @spec mission-base#lineage (#2095, D1411): claim the first token response
   * of Mission `missionId`, whose renewal form is not `refresh`, on `channel`,
   * for a presentation of a creating credential that redeems it. The claim is
   * one insert, so of any presentations racing, exactly one claims and mints;
   * every other one learns that the first response is being minted, or
   * receives the delivered one to replay. The mint is fenced on the claim at
   * its count ({@link fenceFirstDelivery}). A claim whose minting fails is
   * released ({@link releaseFirstDelivery}), so a refused first presentation
   * strands nothing. A claim still uncounted after
   * {@link FIRST_DELIVERY_CLAIM_STALE_S} seconds, left by a process that
   * stopped before counting, is taken over; its holder's count then fails,
   * so it neither counts nor issues. A counted claim is never taken over.
   */
  claimFirstDelivery(
    missionId: string,
    channel: FirstDeliveryChannel = "client",
  ):
    | { kind: "claimed"; claim: string }
    | { kind: "in-progress" }
    | { kind: "delivered"; response: Record<string, unknown>; jkt: string; exp: number } {
    const claim = randomBytes(16).toString("base64url");
    const nowS = Math.floor(this.now().getTime() / 1000);
    const inserted = this.db
      .prepare(
        "INSERT INTO none_first_deliveries (mission_id, channel, claim, claimed_at) VALUES (?, ?, ?, ?) ON CONFLICT (mission_id, channel) DO NOTHING",
      )
      .run(missionId, channel, claim, nowS).changes;
    if (inserted === 1) return { kind: "claimed", claim };
    const takenOver = this.db
      .prepare(
        "UPDATE none_first_deliveries SET claim = ?, claimed_at = ? WHERE mission_id = ? AND channel = ? AND counted = 0 AND response_json IS NULL AND claimed_at <= ?",
      )
      .run(claim, nowS, missionId, channel, nowS - FIRST_DELIVERY_CLAIM_STALE_S).changes;
    if (takenOver === 1) return { kind: "claimed", claim };
    const row = this.db
      .prepare("SELECT response_json, jkt, exp FROM none_first_deliveries WHERE mission_id = ? AND channel = ?")
      .get(missionId, channel) as { response_json: string | null; jkt: string | null; exp: number | null } | undefined;
    if (!row || row.response_json === null || row.jkt === null || row.exp === null) return { kind: "in-progress" };
    return { kind: "delivered", response: JSON.parse(row.response_json) as Record<string, unknown>, jkt: row.jkt, exp: row.exp };
  }

  /**
   * Fence a first-response mint on its claim: mark the claim counted, in the
   * transaction that counts the mint's derivation. Throws
   * {@link FirstDeliveryClaimLostError} where the claim is no longer held, so
   * that count, and the token it pays for, never happen.
   */
  fenceFirstDelivery(missionId: string, channel: FirstDeliveryChannel, claim: string): void {
    const fenced = this.db
      .prepare(
        "UPDATE none_first_deliveries SET counted = 1 WHERE mission_id = ? AND channel = ? AND claim = ? AND counted = 0 AND response_json IS NULL",
      )
      .run(missionId, channel, claim).changes;
    if (fenced !== 1) throw new FirstDeliveryClaimLostError(`mission ${missionId}: the first response's claim is not held`);
  }

  /** Record the first response the claim `claim` delivered: what a later presentation replays while `exp` has not passed. */
  recordFirstDelivery(
    missionId: string,
    channel: FirstDeliveryChannel,
    claim: string,
    delivered: { response: Record<string, unknown>; jkt: string; exp: number },
  ): void {
    const changed = this.db
      .prepare(
        "UPDATE none_first_deliveries SET response_json = ?, jkt = ?, exp = ? WHERE mission_id = ? AND channel = ? AND claim = ? AND response_json IS NULL",
      )
      .run(JSON.stringify(delivered.response), delivered.jkt, delivered.exp, missionId, channel, claim).changes;
    if (changed !== 1) throw new Error(`mission ${missionId}: the first response's claim is not held`);
  }

  /**
   * Release the claim `claim` whose mint delivered nothing, so a later
   * presentation may claim the first response. A mint that failed after its
   * count returns that count (#935, D772), so a counted claim is released too.
   */
  releaseFirstDelivery(missionId: string, channel: FirstDeliveryChannel, claim: string): void {
    this.db
      .prepare("DELETE FROM none_first_deliveries WHERE mission_id = ? AND channel = ? AND claim = ? AND response_json IS NULL")
      .run(missionId, channel, claim);
  }

  /**
   * @spec mission-base#lineage, child-delegation#creation-idempotency (#2095,
   * D1413): whether the first response of Mission `missionId` on `channel` is
   * claimed or recorded, so a credential that creates it has been redeemed.
   * Read only: it claims nothing. A released claim is gone, so a first
   * presentation that minted nothing does not count.
   */
  firstDeliveryClaimed(missionId: string, channel: FirstDeliveryChannel = "client"): boolean {
    return (
      this.db.prepare("SELECT 1 FROM none_first_deliveries WHERE mission_id = ? AND channel = ?").get(missionId, channel) !==
      undefined
    );
  }

  /**
   * @spec mission-base#lineage, mission-base#lifecycle,
   * mission-base#creation-paths (#2095, D1411): the renewal form a Mission of
   * `clientId` created now would receive, or undefined where it can receive
   * none. With `predecessorId`, the Mission is a successor that replaces that
   * one and keeps its renewal constraints: a successor of a Mission that
   * does not renew by refresh tokens never does. The form, and the ending
   * authorization a `none` Mission records, are decided for this client and
   * built anew; nothing is copied from the predecessor. This server defines
   * no renewal grant, so no path decides `grant`.
   */
  renewalFor(clientId: string, predecessorId?: string): MissionRenewal | undefined {
    let predecessor: RenewalForm | undefined;
    if (predecessorId !== undefined) {
      const prior = this.renewalOf(predecessorId);
      if (!prior) throw new Error(`unknown predecessor mission ${predecessorId}`);
      predecessor = prior.form;
    }
    if (this.opts.renewal) return this.opts.renewal(clientId, predecessor);
    return predecessor === undefined || predecessor === "refresh" ? REFRESH_RENEWAL : undefined;
  }

  /**
   * {@link renewalFor}, refused where no form is available: the creating
   * path creates no Mission (`unauthorized_client`). Each creating path calls
   * it before it writes, and hands the result to {@link insertRecord}.
   */
  renewalForCreation(clientId: string, predecessorId?: string): MissionRenewal {
    const renewal = this.renewalFor(clientId, predecessorId);
    if (!renewal) {
      throw new IntentError(
        "unauthorized_client",
        predecessorId === undefined
          ? `client ${clientId} receives no refresh token and cannot end a Mission at the Mission Record endpoint`
          : `client ${clientId} cannot end a successor of a Mission that does not renew by refresh tokens at the Mission Record endpoint`,
      );
    }
    return renewal;
  }


  /**
   * @spec mission-base#approval (#2095): what decided the approval that
   * created Mission `missionId`, committed with it: the channel the decision
   * was made on and, for a headless decision, the approval service whose
   * authenticated request made it. The record names the Approver and the
   * Subject; this names the deciding party where no person was at the
   * decision. It is kept for the Mission's life, apart from the approval
   * interaction's outcome, which is erased when the interaction's lifetime
   * ends, and is no member of the record. Undefined for a Mission no direct
   * approval decision created.
   */
  approvalDecisionProvenance(missionId: string): ApprovalDecisionProvenance | undefined {
    const row = this.db
      .prepare("SELECT approval_event_id, channel, service_principal, decided_at FROM approval_decision_provenance WHERE mission_id = ?")
      .get(missionId) as
      | { approval_event_id: string; channel: "interactive" | "service"; service_principal: string | null; decided_at: string }
      | undefined;
    if (!row) return undefined;
    return {
      approval_event_id: row.approval_event_id,
      channel: row.channel,
      ...(row.service_principal !== null ? { service: row.service_principal } : {}),
      decided_at: row.decided_at,
    };
  }

  /** The observed record for `id` ({@link observe}), or undefined when unknown. */
  observedRecord(id: string): MissionRecord | undefined {
    const record = this.get(id);
    return record ? this.observe(record) : undefined;
  }

  /**
   * @spec status#mission-lifecycle-endpoint ("Operations"), mission#issuance-gating
   * (#1659, D771, D1482): the record as the release fence decides on it,
   * which is as every decision does ({@link observe}): a due
   * `on_expiry=revoke` schedule of the Mission or an ancestor whose deadline
   * precedes `expires_at` reads as its `revoked` termination at
   * `suspend_until`, before or after `expires_at` (D1486). A due `resume`
   * projects nothing: the suspension it ends was
   * committed after the gate, which still releases. Nothing is written, no
   * version advances, no event is emitted and no derivation is refunded.
   */
  observedForRelease(id: string): MissionRecord | undefined {
    const record = this.get(id);
    return record ? this.observe(record) : undefined;
  }

  /**
   * @spec mission#lifecycle, status#state-machine, child-delegation#child-state
   * (#2095, D1482): the clock, at one decision instant. When an ending applies
   * that no commit has applied ({@link projectEnding}), commit it with its
   * own cause, time and attribution: a revocation's staged source, a due
   * schedule's committing party, nothing for expiry or an ancestor. An
   * ancestor's ending is decided at the same instant: it is committed first,
   * and its cascade commits this Mission with it, so a descendant never
   * records an ancestor ending that the ancestor's own later commit would
   * contradict. Otherwise a due `resume` is applied
   * ({@link applyDueSchedule}).
   *
   * A commit that fails does not change the result: an expiry, accepted
   * revocation or ancestor ending is still reported, re-observed from the
   * current row. A due schedule is never only reported: when its write fails
   * and the row did not move, {@link MissionStateUnavailableError} is raised,
   * so the operation answers unavailable and the timer retries the commit.
   * A scheduled revocation is decided by its stored schedule alone (D1486),
   * so a retry after `expires_at` still commits it `revoked` at its
   * deadline.
   *
   * @spec mission-base#gating (#2095, D1378 ruling 5): an observation that
   * reads as unreadable because an ancestor's stored lifecycle cannot be
   * read is never persisted: the record keeps its stored state, no version
   * advances and nothing is emitted.
   */
  applyExpiry(record: MissionRecord): MissionRecord {
    return this.atDecision((at) => this.applyEndingAt(record, at, true));
  }

  private applyEndingAt(record: MissionRecord, atMs: number, decideAncestor: boolean): MissionRecord {
    const projected = this.projectEnding(record, atMs);
    if (projected === undefined) return this.applyDueSchedule(record, atMs);
    if (projected === "unreadable") return this.observeAt(record, atMs);
    if (projected.cause === "ancestor" && decideAncestor && record.parent?.id) {
      const parent = this.get(record.parent.id);
      if (parent) this.applyEndingAt(parent, atMs, true);
      const current = this.get(record.id);
      if (!current) return this.observeAt(record, atMs);
      if (current.state === "terminated") return current;
      return this.applyEndingAt(current, atMs, false);
    }
    return this.commitEnding(record, projected, atMs);
  }

  /** What committing `ending` writes beside the state: its termination and attribution (D1482). */
  private endingCommit(ending: PendingEnding): {
    termination: Termination;
    appliedSchedule?: SuspensionSchedule;
    lineageSource?: LineageRevocationSource;
  } {
    return {
      termination: ending.termination,
      ...(ending.cause === "schedule" && ending.schedule ? { appliedSchedule: ending.schedule } : {}),
      ...(ending.cause === "revocation" && ending.source ? { lineageSource: ending.source } : {}),
    };
  }

  private commitEnding(record: MissionRecord, ending: PendingEnding, atMs: number): MissionRecord {
    try {
      return this.setState(record, "terminated", this.endingCommit(ending));
    } catch {
      let current: MissionRecord | undefined;
      try {
        current = this.get(record.id);
      } catch {
        current = undefined;
      }
      if (ending.cause === "schedule") {
        if (current && (current.version !== record.version || current.state !== record.state)) {
          return this.applyEndingAt(current, atMs, true);
        }
        throw new MissionStateUnavailableError(`mission ${record.id}: its due schedule could not be applied`);
      }
      const reported: MissionRecord = { ...record, state: "terminated", termination: ending.termination };
      try {
        return current ? this.observeAt(current, atMs) : reported;
      } catch {
        return reported;
      }
    }
  }

  /**
   * @spec status#mission-lifecycle-endpoint ("Operations"): commit the
   * transition a due schedule owes at `atMs` ({@link dueScheduleTransition})
   * under the `(version, state)` compare-and-set, which clears the schedule
   * with it. Only a `resume` reaches here: a due revocation is an ending
   * ({@link applyEndingAt}). Whichever path reaches it (a read, a request, or
   * the timer), the commit names the schedule it applied, so every effect
   * outside the kernel follows that commit through the durable fan-out.
   *
   * @spec status#mission-lifecycle-endpoint ("Operations") (#1659, D771): a
   * failed write is re-read. When the row moved (another request committed the
   * transition or replaced the schedule), the clock runs on the row as it now
   * stands. When it did not, the write failed in storage, and
   * {@link MissionStateUnavailableError} is raised rather than reporting the
   * pre-deadline state: the Status operation answers `unavailable`, issuance
   * fails closed, and the timer retries.
   */
  private applyDueSchedule(record: MissionRecord, atMs: number): MissionRecord {
    const due = dueScheduleTransition(record, atMs);
    if (!due || !record.schedule) return record;
    try {
      return this.setState(record, due.to, {
        ...(due.termination ? { termination: due.termination } : {}),
        appliedSchedule: record.schedule,
      });
    } catch {
      let current: MissionRecord | undefined;
      try {
        current = this.get(record.id);
      } catch {
        current = undefined;
      }
      if (current && (current.version !== record.version || current.state !== record.state)) {
        return this.applyEndingAt(current, atMs, true);
      }
      throw new MissionStateUnavailableError(`mission ${record.id}: its due schedule could not be applied`);
    }
  }

  /**
   * @spec control-plane#serialization, mission#lifecycle — materialize the
   * expiry clock in ITS OWN transaction, for a caller about to open the
   * transaction its own operation commits in.
   *
   * The expiry clock MATERIALIZES a narrowing transition, and a refusal must
   * never roll that back. {@link gateDerivable} already keeps the clock outside
   * the counter's transaction for exactly this reason; a caller that wraps a
   * requested transition in a transaction of its own needs the same discipline,
   * because the transition it then asks for may be illegal FROM the state the
   * expiry just committed, and rolling that refusal back would leave an expired
   * Mission `active` with neither the transition nor its publication.
   *
   * Call it BEFORE opening that transaction, never inside one: a nested
   * `withTransaction` is a savepoint, so an inner commit here would still
   * unwind with the outer rollback.
   */
  materializeExpiry(id: string): MissionRecord {
    return withTransaction(this.db, () => this.applyExpiry(this.mustGet(id)));
  }

  /**
   * @spec mission#lifecycle, child-delegation#child-state, mission-substrate#basic-gate: the shared active
   * gate for BOTH {@link gateDerivation} and {@link gateActive}: apply the expiry
   * clock, require the Mission itself `active`, and walk `parent` upward refusing
   * if ANY ancestor is non-active. Returns the expiry-fresh record. It does NOT
   * touch `derivation_count` nor the `derivation_limit` cap; consuming a derivation
   * is {@link gateDerivation}'s alone, layered on top of this.
   */
  private gateActiveLineage(id: string): MissionRecord {
    // One decision instant for the Mission and every ancestor (D1482).
    return this.atDecision(() => this.gateActiveLineageAt(id));
  }

  private gateActiveLineageAt(id: string): MissionRecord {
    const record = this.applyExpiry(this.mustGet(id));
    if (record.state === "terminated" && record.termination?.reason === "expired") {
      throw new GateError("mission_expired", `mission ${id} is terminated (expired)`);
    }
    if (record.state !== "active") {
      throw new GateError("mission_not_active", `mission ${id} is ${describeLifecycle(record)}`);
    }
    // @spec child-delegation#child-state — the ancestor-active gate: action
    // under a Child Mission is refused while ANY ancestor is non-active. This is
    // belt-and-suspenders with suspend-projection (which already holds the child),
    // but the profile requires the explicit lineage check: walk `parent` upward,
    // applying the expiry clock to each ancestor, and refuse if one is not active.
    for (let ancestor = record.parent; ancestor?.id; ) {
      const parent = this.get(ancestor.id);
      if (!parent) break;
      const fresh = this.applyExpiry(parent);
      if (fresh.state !== "active") {
        throw new GateError(
          "mission_not_active",
          `mission ${id} has a non-active ancestor ${fresh.id} (${describeLifecycle(fresh)})`,
        );
      }
      ancestor = fresh.parent;
    }
    // @spec runtime#input-authority-dependency (#830, D798): beside the
    // `active` check, the Mission's declared authority dependency, before any
    // count is written.
    const dependency = this.opts.authorityDependencyGate?.(
      {
        mission: { id: record.id, issuer: record.issuer },
        subject: record.subject,
        clientId: record.client_id,
        authoritySource: record.authority_source.type,
      },
      "derivation",
    );
    if (dependency) {
      throw new GateError(
        "authority_dependency",
        `mission ${id}: its declared authority dependency is not established`,
        dependency.failure,
      );
    }
    return record;
  }

  /**
   * @spec mission#lifecycle — state-gated derivation: only `active` derives,
   * bounded by expires_at and derivation_limit. Increments the derivation
   * count on success.
   */
  gateDerivation(id: string, fence?: () => void): MissionRecord {
    this.gateDerivable(id);
    if (!fence) return this.countDerivationInCallerTx(id);
    // @spec mission-base#lineage (#2095, D1411): a fenced count commits with
    // its fence, or not at all.
    return withTransaction(this.db, () => {
      fence();
      return this.countDerivationInCallerTx(id);
    });
  }

  /**
   * @spec mission-base#lineage, mission-base#gating (#2095, D1411): the state
   * half of the issuance gate ({@link gateDerivable}), with no count and no
   * cap, for replaying a first response a Mission that does not renew by
   * refresh tokens already delivered. A replay issues nothing new, so it
   * counts nothing, but it answers only where a token could issue now: the
   * Mission, its lineage and its ancestors active, its authority not
   * exhausted.
   */
  gateReplay(id: string): MissionRecord {
    return this.gateDerivable(id);
  }

  /**
   * @spec mission#issuance-gating — {@link gateDerivation} WITHOUT the
   * count: the same state half ({@link gateDerivable}: expiry clock, lineage
   * walk, effective-set gate) and the same cap rule read against the stored
   * count, with NO counter write (Derivation Limits: a refused derivation is
   * never counted). A refresh pre-check runs it before oidc-provider consumes
   * and rotates the presented refresh token (#914).
   *
   * Non-consuming, not read-only: an expiry it discovers commits, exactly as
   * the gate's does. It is advisory: the counted gate stays authoritative, and
   * a suspension or a concurrent derivation between this check and that gate
   * is still refused there (the window #250 owns).
   */
  checkDerivation(id: string): MissionRecord {
    const record = this.gateDerivable(id);
    if (!withinDerivationCap(record)) throw derivationCapExhausted(id);
    return record;
  }

  /**
   * The state half of the derivation gate: the expiry clock, the lineage walk
   * and the effective-set gate, with NO counter write.
   *
   * Deliberately NOT inside the counter's transaction. The expiry clock
   * MATERIALIZES a narrowing transition, and a refusal must never roll that
   * back: fail closed means an expiry the gate discovered stays committed even
   * though the operation it refused did not.
   */
  private gateDerivable(id: string): MissionRecord {
    const record = this.gateActiveLineage(id);
    // Effective Authority Set gate (#589): token derivation draws on the
    // EFFECTIVE set, so a Mission with nothing left in its current effective
    // set has nothing left to derive. Never gated on `record.containment`
    // presence: effectiveAuthoritySet already yields the approved set unchanged
    // when nothing narrows it, and the mechanism that emptied it need not be
    // containment for the gate to apply.
    //
    // @spec issuance-grant#effective-set-projection (#617 review 2) — refuse BY
    // CAUSE. Recompute the effective set with the containment overlay REMOVED:
    // if that is empty too, containment is not what removed the authority
    // (`authority_exhausted`); only a non-empty no-overlay set collapsing under
    // the overlay is `authority_contained`, which is the condition Containment's
    // `authority_contained` denial reason may be attributed to. Today
    // containment is the only overlay effectiveAuthoritySet composes, so the
    // exhausted branch means an empty approved set; the branch is structural for
    // the next mechanism (discharge), which will not live in `containment`.
    //
    // @spec resource-access#qualified-narrowing (#1377, D1025): derivation
    // issues only what issuance may carry, so the gate reads the issuable set.
    // A Mission whose remaining entries the containment left modified, where
    // the declaration does not permit narrowing them, has nothing left to
    // derive; its Status still reports their remainder.
    if (this.issuableAuthoritySet(record).length === 0) {
      const { containment: _overlay, ...withoutOverlay } = record;
      if (this.issuableAuthoritySet(withoutOverlay).length === 0) {
        throw new GateError("authority_exhausted", `mission ${id} has no effective authority to derive`);
      }
      throw new GateError("authority_contained", `mission ${id} effective authority is fully contained`);
    }
    return record;
  }

  /**
   * @spec control-plane#serialization — the counter write, conditional on the
   * STORED count so a caller's stale snapshot can never overshoot the cap. Runs
   * in the caller's transaction when there is one, so a reservation ({@link
   * reserveDerivation}) commits with the count it pays for.
   *
   * A caller with a durable operation identity couples the count to its
   * artifact through {@link reserveDerivation}; a caller without one (the
   * synchronous provider token hook) leaves the count uncoupled, and this
   * conditional write alone does not complete that broader atomic domain.
   */
  private countDerivationInCallerTx(id: string): MissionRecord {
    const changed = this.db
      .prepare("UPDATE missions SET derivation_count = derivation_count + 1 WHERE id = ? AND (derivation_limit IS NULL OR derivation_count < derivation_limit)")
      .run(id);
    if (changed.changes !== 1) throw derivationCapExhausted(id);
    return this.mustGet(id);
  }

  /**
   * @spec control-plane#serialization — admit one derivation AGAINST A DURABLE
   * OPERATION IDENTITY: the counter increment and the reservation that names
   * the operation and its artifact commit in one transaction.
   *
   * A repeat of a recorded operation identity is recognized BEFORE the state
   * and cap gates and replays that reservation, so a retry never counts twice
   * and never converts a committed operation into a refusal. Callers release
   * the reservation ({@link releaseDerivation}) when the artifact is accepted;
   * an unreleased reservation is ambiguous, never refunded, and settled only by
   * {@link reconcileDerivation}.
   *
   * A REFUNDED operation identity is TERMINAL and is refused here: see the
   * `refunded` branch below.
   */
  reserveDerivation(
    id: string,
    operation: { operationId: string; artifactId?: string },
  ): { record: MissionRecord; reservation: DerivationReservationResult } {
    const current = this.mustGet(id);
    const recorded = this.derivationReservations.find(current.issuer, id, operation.operationId);
    // @spec control-plane#serialization (issue #250, owner review) — a REFUNDED
    // identity is TERMINAL, refused before every other branch. An authoritative
    // non-acceptance returned this operation's count, so nothing is held to
    // mint against: admitting the retry would either hand back an artifact the
    // authority said was never accepted, or re-reserve and count again under
    // one operation identity, which is how one operation ends up with two
    // signed artifacts. The settlement is final; a genuinely new attempt needs
    // a new operation identity.
    if (recorded?.state === "refunded") {
      throw new GateError(
        "operation_refunded",
        `operation ${operation.operationId} on mission ${id} was refunded and cannot be retried`,
      );
    }
    if (recorded?.completion) {
      // A COMMITTED operation whose artifact was retained is recognized before
      // the state gate: it already succeeded, and the caller replays that exact
      // artifact rather than producing a new one. This is the only ungated
      // branch, and it produces nothing new.
      return { record: current, reservation: { kind: "replay", reservation: recorded } };
    }
    // The state gate runs BEFORE the transaction opens, for the same reason
    // {@link gateDerivable} is not inside it: a refusal must not roll back an
    // expiry the gate materialized.
    const gated = this.gateDerivable(id);
    if (recorded) {
      // Counted once already, with nothing retained to replay: the caller mints
      // against the count it spent. It is GATED first, so a Mission that has
      // since been revoked, expired or fully contained refuses here rather than
      // signing a fresh artifact off an unvalidated record (fail closed).
      return { record: gated, reservation: { kind: "replay", reservation: recorded } };
    }
    return withTransaction(this.db, () => {
      const record = this.countDerivationInCallerTx(id);
      const reservation = this.derivationReservations.reserveInCallerTx({
        issuer: record.issuer,
        missionId: record.id,
        operationId: operation.operationId,
        ...(operation.artifactId ? { artifactId: operation.artifactId } : {}),
      });
      return { record, reservation };
    });
  }

  /**
   * @spec control-plane#serialization — a PENDING RESERVATION IS EXCLUSIVE
   * (issue #250, owner review).
   *
   * {@link reserveDerivation} is synchronous, but the artifact it admits is
   * signed asynchronously, so two callers presenting ONE operation identity
   * could both be admitted while neither had released: the second found a
   * reservation with nothing retained to replay, minted against the count the
   * first had already spent, and one counted derivation became two distinct
   * signed artifacts. The count was never wrong; the artifact identity was.
   *
   * At most one caller per (mission, operation) runs here. A caller arriving
   * while that owner is in flight AWAITS ITS OUTCOME and returns it, so both
   * callers receive the same artifact; a caller arriving after the owner
   * finished finds nothing in flight and recovers the recorded artifact through
   * {@link reserveDerivation}'s replay branch. If the owner FAILS it produced
   * no artifact, so the next caller takes ownership and mints against the count
   * that attempt already spent.
   *
   * `mint` MUST reserve the derivation itself: it is invoked synchronously, so
   * its reservation commits before any other caller can interleave. This is
   * instance-level serialization for the declared one-process, one-writer
   * topology (the {@link LifecycleOutbox.drain} precedent); it is no
   * distributed lease, and multi-process claiming stays behind #641.
   */
  async exclusiveDerivation<T>(
    missionId: string,
    operationId: string,
    mint: () => Promise<T>,
  ): Promise<T> {
    const key = `${missionId}\u0000${operationId}`;
    for (;;) {
      const owner = this.derivationsInFlight.get(key) as Promise<T> | undefined;
      if (!owner) break;
      try {
        return await owner;
      } catch {
        // The owner produced nothing. Clear its slot (its own cleanup may not
        // have run yet) and take ownership rather than await a settled failure
        // forever.
        if (this.derivationsInFlight.get(key) === owner) this.derivationsInFlight.delete(key);
      }
    }
    const attempt = mint();
    this.derivationsInFlight.set(key, attempt);
    try {
      return await attempt;
    } finally {
      if (this.derivationsInFlight.get(key) === attempt) this.derivationsInFlight.delete(key);
    }
  }

  /**
   * @spec control-plane#serialization — the artifact was accepted: settle the
   * reservation the count paid for.
   */
  releaseDerivation(
    reservationId: string,
    accepted: { artifactId: string; completion?: string },
  ): void {
    this.derivationReservations.release(reservationId, accepted);
  }

  /**
   * @spec control-plane#serialization — settle an ambiguous reservation from an
   * AUTHORITATIVE observation of the issuance outcome. Only an authoritative
   * non-acceptance returns a counted derivation.
   */
  reconcileDerivation(
    reservationId: string,
    observation: { accepted: boolean; authority: string; artifactId?: string; completion?: string },
  ): boolean {
    return this.derivationReservations.reconcile(reservationId, observation);
  }

  /**
   * @spec derivation-limits#counted-operations (#935, D772): return one
   * derivation counted WITHOUT a reservation (the provider token hook, the
   * delegated exchange, the delegation handle) when the process that counted
   * it observed the derivation fail before any artifact left: an authoritative
   * in-process non-acceptance. Only the request that spent the count calls
   * this, once per count; an ambiguous outcome (a crash or a lost response)
   * never reaches it and stays counted.
   */
  refundDerivation(id: string): void {
    this.db
      .prepare("UPDATE missions SET derivation_count = derivation_count - 1 WHERE id = ? AND derivation_count > 0")
      .run(id);
  }

  /**
   * @spec control-plane#serialization — boot recovery for the reservation
   * ledger. Reservations this process left unreleased become `unacknowledged`
   * and KEEP their count: a missing local acknowledgement is not evidence that
   * no artifact was accepted. Returns the rows still owed an authoritative
   * answer.
   */
  recoverDerivationReservations(): DerivationReservation[] {
    return this.derivationReservations.recoverAtBoot();
  }

  /**
   * @spec mission#lifecycle — the SAME active gate as {@link gateDerivation}
   * (expiry clock, `active`-state requirement, and ancestor-active lineage walk)
   * WITHOUT consuming a derivation: no `derivation_limit` cap check and no
   * `derivation_count` increment. For a path that requires the Mission (and its
   * lineage) live but is not itself a derivation.
   * Throws {@link GateError} on refusal, with the same reasons as gateDerivation.
   */
  gateActive(id: string): MissionRecord {
    return this.gateActiveLineage(id);
  }

  /**
   * @spec mission#the-mission-claim (#702) — the baseline claim is exactly
   * `{id, issuer}`. `authority_hash`, `expires_at`, and `approval_basis` are
   * NOT added here: a companion profile that needs one of them adds it as
   * its own extension member at its own call site (see
   * {@link childMissionClaim}, whose `parent` member omits the Parent's
   * `authority_hash`), and only the attenuation chain's tokens carry
   * `authority_hash` (@spec commitments#disclosure, #2095). Introspection
   * discloses `authority_hash`/
   * `approval_basis` separately under the caller's disclosure privilege
   * ({@link introspectionProjection}), never by widening this method.
   */
  missionClaim(record: MissionRecord): MissionClaim {
    return {
      id: record.id,
      issuer: record.issuer,
    };
  }

  /**
   * @spec mission#introspection — the FULL, ungated mission introspection
   * projection: every issuer-held fact, with no caller-scoped disclosure
   * privilege applied. Unlike {@link introspectionProjection} (the real,
   * caller-gated adapter surface), this is the issuer's own unrestricted
   * view and is used internally (e.g. by tests asserting record-level
   * state); it explicitly carries `authority_hash` and `approval_basis`
   * (#702 moved them off the baseline {@link missionClaim}) since an
   * ungated issuer view has no reason to withhold them.
   */
  introspectionMission(record: MissionRecord): Record<string, unknown> {
    const fresh = this.applyExpiry(record);
    const anchors = resolvedAnchors(fresh);
    return {
      ...this.missionClaim(fresh),
      authority_hash: anchors.authority_hash,
      approval_basis: { type: fresh.approval_basis.type },
      // @spec mission#authority-sources — an ungated issuer view withholds
      // nothing: the source rides beside `approval_basis`.
      authority_source: fresh.authority_source,
      state: fresh.state,
      // @spec mission#introspection, mission#termination: beside `state`,
      // present exactly when it is `terminated`.
      ...(fresh.termination ? { termination: fresh.termination } : {}),
      version: fresh.version,
      // @spec mission#introspection — issuer-only, like `state`: when the
      // Mission records an authority proposal, its `proposal_hash` is surfaced
      // for audit. Approval-time provenance, never carried on the `mission`
      // token claim (missionClaim above deliberately omits it).
      ...(anchors.proposal_hash !== undefined ? { proposal_hash: anchors.proposal_hash } : {}),
      // Absent means no containment was ever applied (absent-means-none).
      ...(fresh.containment ? { containment_version: fresh.containment.containment_version } : {}),
      ...this.statusListRef(fresh),
    };
  }

  /**
   * @spec mission#introspection + mission#caller-authorization-and-minimization
   * — the core Mission projection for an AUTHENTICATED, authorized
   * introspection caller: the claim set plus `state` and `version`;
   * `derivations_remaining` when `derivation_limit` is in force
   * (committed issuances counted); `containment_version` whenever containment
   * applies. Issuer-only audit members are authority to assert, not
   * authorization to disclose: `proposal_hash` requires the caller's
   * `provenance` privilege and the Status List reference its `status_list`
   * privilege.
   *
   * Deliberately carries NO `authorization_details`: {@link
   * MissionKernel.effectiveAuthoritySet} is the Mission's FULL effective
   * authority, never the presented credential's OWN (possibly narrower)
   * authority, so folding it in here would let a narrowed/attenuated token
   * introspect as though it held the Mission's entire authority (the P1-1
   * fix, issue #541). The top-level RFC 9396 `authorization_details` member
   * is the adapter's job: intersect the credential's own authority with
   * {@link MissionKernel.effectiveAuthoritySet} (see
   * kernel/derive.ts#projectThroughEffective) and audience-minimize that
   * result, never this method's return value.
   *
   * @spec status#introspection-projection (#1724 C4): the issuer's projection
   * carries `fresh_until`, the point until which the consumer may rely on the
   * reported `state` without re-checking. This kernel answers only for the
   * Missions it issued, so every projection it builds is the issuer's. The
   * horizon is `freshnessSeconds` or the default, capped at the advertised
   * `mission_max_stale_seconds` from the time of the response
   * ({@link MissionKernel.statusFreshnessSeconds}).
   */
  introspectionProjection(
    record: MissionRecord,
    caller: { disclose: ReadonlySet<string> },
    options: { freshnessSeconds?: number } = {},
  ): Record<string, unknown> {
    return this.atDecision(() => this.introspectionProjectionAt(record, caller, options));
  }

  private introspectionProjectionAt(
    record: MissionRecord,
    caller: { disclose: ReadonlySet<string> },
    options: { freshnessSeconds?: number } = {},
  ): Record<string, unknown> {
    const fresh = this.applyExpiry(record);
    const nowS = Math.floor(this.now().getTime() / 1000);
    // @spec mission#integrity-anchors (#1917, D1061): the member-scoped
    // disclosure emits the record's anchors, recorded or implied, and only
    // to a caller holding "provenance"; a recorded anchor that differs from
    // its implied value refuses the projection rather than emitting a fresh
    // value.
    const anchors = caller.disclose.has("provenance") ? resolvedAnchors(fresh) : undefined;
    return {
      ...this.missionClaim(fresh),
      state: fresh.state,
      // @spec mission#introspection, status#introspection-projection: the
      // `termination` beside `state`, present exactly when it is `terminated`;
      // a carried child's `carried_to` rides inside it, never top-level
      // (@spec child-delegation#carryover-evidence).
      ...(fresh.termination ? { termination: fresh.termination } : {}),
      version: fresh.version,
      fresh_until: new Date((nowS + this.statusFreshnessSeconds(options.freshnessSeconds)) * 1000).toISOString(),
      ...(caller.disclose.has("budget") && fresh.derivation_limit !== null
        ? { derivations_remaining: Math.max(0, fresh.derivation_limit - fresh.derivation_count) }
        : {}),
      ...(anchors?.proposal_hash !== undefined ? { proposal_hash: anchors.proposal_hash } : {}),
      // @spec mission#caller-authorization-and-minimization (#702) —
      // `authority_hash` and `approval_basis` moved off the baseline claim;
      // introspection discloses them to a caller holding the deployment's
      // audit-and-correlation disclosure privilege, reusing the same
      // "provenance" grant `proposal_hash` above already gates on.
      ...(anchors
        ? {
            authority_hash: anchors.authority_hash,
            approval_basis: { type: fresh.approval_basis.type },
            // @spec mission#authority-sources, mission#introspection — the
            // source rides the SAME audit-and-correlation privilege
            // `approval_basis.type` already gates on: `type` always, plus the
            // governed policy's `id` and `version` for `organizational`. The
            // policy `digest` stays off introspection and belongs to record
            // access. An unrecognized `type` (#1503) is echoed alone: its
            // other members are opaque, so none of them is projected.
            authority_source: {
              type: fresh.authority_source.type,
              ...(isRecognizedAuthoritySource(fresh.authority_source) &&
              fresh.authority_source.type === "organizational" &&
              fresh.authority_source.policy
                ? {
                    policy: {
                      id: fresh.authority_source.policy.id,
                      version: fresh.authority_source.policy.version,
                    },
                  }
                : {}),
            },
          }
        : {}),
      ...(fresh.containment
        ? { containment_version: fresh.containment.containment_version }
        : {}),
      ...(caller.disclose.has("status_list") ? this.statusListRef(fresh) : {}),
    };
  }

  /**
   * @spec status-list#status-list — the referenced-token status object (`idx`,
   * `uri`) for a participating Mission; empty for a non-participant so the
   * member is absent.
   */
  private statusListRef(record: MissionRecord): Record<string, unknown> {
    if (record.status_list_idx === null) return {};
    return { status_list: { idx: record.status_list_idx, uri: statusListUri(this.opts.issuer) } };
  }

  /**
   * @spec status#mission-status-response — JWS, typ
   * mission-status-response+jwt, mission object mirroring the claim plus
   * state/version/fresh_until; audience-scoped authorization_details.
   */
  /**
   * @spec status#mission-status-caching — "When the AS advertises
   * `mission_max_stale_seconds` ({{as-metadata}}), it MUST NOT set
   * `mission.fresh_until` later than the response `iat` plus that value."
   * The cap lives here, at the one place that stamps `fresh_until` and
   * `exp`, so no caller can publish a longer horizon than the metadata
   * document advertises (`@spec status#as-metadata`), and the advertised
   * and the enforced ceiling are the same number.
   */
  async signedStatus(
    id: string,
    opts: StatusObservationOptions,
  ): Promise<string> {
    return this.signObservation(this.statusObservation(id, opts));
  }

  /**
   * @spec control-plane#fresh-observation — the OBSERVATION POINT of a signed
   * state observation: one authoritative transactional read of the stored row,
   * the expiry clock materialized inside that same transaction, and the clock
   * read once, before the payload is built. Everything the response asserts
   * about state is fixed here, and {@link signObservation} adds only a
   * signature.
   *
   * The captured `watermark` is the justification the invariant asks for: the
   * `(version, commit)` pair the observation was taken at, where `commit` is
   * the kernel's durable lifecycle-commit sequence. A later commit advances the
   * watermark; it does NOT re-date this observation, whose `iat`, `exp` and
   * `fresh_until` stay tied to the point they were taken at. That is what makes
   * a delayed delivery an OLDER observation rather than a manufactured one, and
   * it is why the strict policy below is a deployment choice rather than a
   * correctness requirement.
   */
  statusObservation(id: string, opts: StatusObservationOptions): StatusObservation {
    return withTransaction(this.db, () => this.observeInCallerTx(id, opts));
  }

  /**
   * @spec status#mission-status-caching, status#introspection-projection:
   * the reliance horizon, in seconds from the response, of a report of Mission
   * state: the requested lifetime or the default, never more than the
   * advertised `mission_max_stale_seconds`. The ONE cap for both surfaces that
   * stamp `fresh_until`, the signed Mission Status Response and the
   * introspection projection, so neither publishes a longer horizon than the
   * metadata document advertises.
   */
  private statusFreshnessSeconds(requested?: number): number {
    return Math.min(requested ?? DEFAULT_STATUS_FRESHNESS_SECONDS, Number(MISSION_MAX_STALE_SECONDS));
  }

  /**
   * The observation body, for a caller that already holds the kernel
   * transaction: the committed operation and its observation are then one
   * atomic domain, so no response can report an outcome that did not commit
   * and no committed outcome can be reported at a state it never had.
   */
  observeInCallerTx(id: string, opts: StatusObservationOptions): StatusObservation {
    return this.atDecision(() => this.observeInCallerTxAt(id, opts));
  }

  private observeInCallerTxAt(id: string, opts: StatusObservationOptions): StatusObservation {
    const record = this.applyExpiry(this.mustGet(id));
    // @spec status#mission-status-response (`state`: the current Mission
    // lifecycle state), mission-base#gating (D1486 item 2): a lifecycle that
    // cannot be read, the Mission's own or an ancestor's, establishes no
    // state and no termination, so no observation signs the sentinel it
    // reads as: the operation answers unavailable until the state reads
    // again. A recorded termination whose reason this AS does not recognize
    // is an established ending and is reported as recorded.
    if (record.termination?.reason === UNKNOWN_TERMINATION_REASON) {
      throw new MissionStateUnavailableError(`the lifecycle of ${id}, or of an ancestor, could not be read`);
    }
    const nowS = Math.floor(this.now().getTime() / 1000);
    const freshness = this.statusFreshnessSeconds(opts.freshnessSeconds);
    // Audience-scoped entries project the EFFECTIVE set (approved minus
    // containment); a contained entry never appears on the Status surface.
    // @spec resource-access#resource-matching (#1440): an entry is scoped to
    // the audience when its resource tree overlaps it, through the shared
    // matcher, as at token emission: a finer or `prefix` entry the audience
    // serves appears, and a sibling sharing its characters does not. An entry
    // of a deployment-defined type is read by its registration, as at
    // emission (mission-base#subset condition 3, Stage 3 W1a review).
    const audience = opts.audience;
    const scoped = audience
      ? this.effectiveAuthoritySet(record).filter((e) => entryOverlapsResource(e, audience, this.deploymentTypes()))
      : undefined;
    const payload: Record<string, unknown> = {
      sub: opts.actingParty ?? opts.caller ?? record.client_id,
      mission: {
        ...this.missionClaim(record),
        // @spec authority-server#join-disclosure (#818): the Mission's
        // Subject and client, for an enrolled joining PDP only. Entries keep
        // their recorded `delegation` member on every audience-scoped
        // response, so nothing else changes for the enrolled caller.
        ...(opts.joinDisclosure
          ? { subject: { iss: record.subject.iss, sub: record.subject.sub }, client_id: record.client_id }
          : {}),
        // @spec status#mission-status-response (#702; #1682, D795): OPTIONAL,
        // disclosed only to a caller the AS authorizes for audit or
        // correlation use, on the issuance profile's introspection
        // disclosure footing.
        ...(opts.discloseProvenance ? { authority_hash: resolvedAnchors(record).authority_hash } : {}),
        state: record.state,
        // @spec status#mission-status-response: CONDITIONAL `termination`,
        // present exactly when `state` is `terminated`: its `reason`,
        // `terminated_at`, the members its reason defines (`successor`;
        // `parent`, and `carried_to` exactly when a Carryover replacement
        // committed) and `version`, the committing transition's state version,
        // absent only while an `expired` or `parent_terminated` termination is
        // observed but not yet committed.
        ...(record.termination ? { termination: record.termination } : {}),
        // @spec status#mission-status-response, status#mission-lifecycle-endpoint:
        // CONDITIONAL, present only while the Mission is `suspended` under a
        // deadline, so a consumer sees the pending outcome.
        ...(record.state === "suspended" && record.schedule
          ? { suspend_until: record.schedule.suspend_until, on_expiry: record.schedule.on_expiry }
          : {}),
        version: record.version,
        expires_at: record.expires_at,
        // @spec status#mission-status-caching freshness cap: never later
        // than the response's `exp` (below, the same instant) nor its `iat`
        // plus the advertised ceiling (`freshness` is capped at it above).
        fresh_until: new Date((nowS + freshness) * 1000).toISOString(),
        ...(record.containment
          ? { containment_version: record.containment.containment_version }
          : {}),
        ...this.statusListRef(record),
      },
    };
    if (opts.nonce) payload.nonce = opts.nonce;
    if (scoped) payload.authorization_details = scoped;
    if (opts.dischargeResult) payload.discharge_result = opts.dischargeResult;
    return {
      mission_id: record.id,
      audience: opts.audience ?? opts.requester,
      iat: nowS,
      exp: nowS + freshness,
      watermark: { version: record.version, commit: this.outbox.commitSequence() },
      payload,
    };
  }

  /**
   * The kernel's current observation watermark for a Mission: the committed
   * `(version, commit)` pair an observation taken now would carry.
   */
  observationWatermark(id: string): ObservationWatermark {
    return {
      version: this.mustGet(id).version,
      commit: this.outbox.commitSequence(),
    };
  }

  /**
   * @spec control-plane#fresh-observation — sign an observation WITHOUT
   * re-dating it: `iat` and `exp` come from the observation point, never from
   * the clock at signature time, so the envelope reports the moment its state
   * was observed. Signature validity proves producer and integrity, not
   * recency, and this method adds no recency it did not receive.
   *
   * OPTIONAL STRICTER POLICY (`strictObservationWatermark`, default off). A
   * deployment may require that no commit landed between the observation point
   * and delivery, and refuse rather than deliver a still-valid older
   * observation. The invariant does not require it: an authenticated
   * authoritative observation may be delivered inside its own validity. The
   * cost is churn on a busy Mission and, under sustained writes, starvation of
   * the reader, so it is a declared deployment choice.
   */
  async signObservation(observation: StatusObservation): Promise<string> {
    const jws = await new SignJWT(observation.payload)
      .setProtectedHeader({ alg: STATUS_SIGNING_ALG, kid: this.opts.statusKid, typ: "mission-status-response+jwt" })
      .setIssuer(this.opts.issuer)
      .setAudience(observation.audience)
      .setIssuedAt(observation.iat)
      .setExpirationTime(observation.exp)
      .sign(this.opts.statusKey);
    if (this.opts.strictObservationWatermark) {
      const now = this.observationWatermark(observation.mission_id);
      if (now.version !== observation.watermark.version || now.commit !== observation.watermark.commit) {
        throw new ObservationWatermarkError(
          `state advanced past the observation point for ${observation.mission_id}`,
        );
      }
    }
    return jws;
  }

  /**
   * @spec discharge#discharge-receipt — the receipt a caller NOT authorized for
   * the Mission Status operation on the replacement receives for a forwarded
   * discharge. `aud` is the authenticated requester and `nonce` the request's
   * own; `exp` is the Status response lifetime. The `discharge_receipt` names
   * only what the request targeted (the old child's `mission_id`, the echoed
   * target form and `event_id`) and `outcome: forwarded`: no `mission` member,
   * no versions, and never the replacement.
   */
  dischargeReceiptObservation(opts: {
    requester: string;
    nonce: string;
    targetedMissionId: string;
    result: DischargeResult;
  }): DischargeReceiptObservation {
    const nowS = Math.floor(this.now().getTime() / 1000);
    const lifetime = Math.min(DEFAULT_STATUS_FRESHNESS_SECONDS, Number(MISSION_MAX_STALE_SECONDS));
    const {
      forwarded_from: _forwardedFrom,
      outcome: _outcome,
      prior_version: _prior,
      new_version: _new,
      ...echo
    } = opts.result;
    return {
      audience: opts.requester,
      iat: nowS,
      exp: nowS + lifetime,
      payload: {
        nonce: opts.nonce,
        discharge_receipt: { mission_id: opts.targetedMissionId, ...echo, outcome: "forwarded" },
      },
    };
  }

  /**
   * @spec discharge#discharge-receipt — sign a receipt with the Status signing
   * key and algorithm, `typ` {@link DISCHARGE_RECEIPT_TYP} and the Status `kid`,
   * without re-dating it.
   */
  async signDischargeReceipt(receipt: DischargeReceiptObservation): Promise<string> {
    return new SignJWT(receipt.payload)
      .setProtectedHeader({ alg: STATUS_SIGNING_ALG, kid: this.opts.statusKid, typ: DISCHARGE_RECEIPT_TYP })
      .setIssuer(this.opts.issuer)
      .setAudience(receipt.audience)
      .setIssuedAt(receipt.iat)
      .setExpirationTime(receipt.exp)
      .sign(this.opts.statusKey);
  }

  /**
   * @spec authority-server#join-assertion-artifact (#1454): sign a Mission
   * Join Assertion with the Status signing key, `typ` `mission-join+jwt`, and
   * {@link STATUS_SIGNING_ALG}, the algorithm the AS lists in
   * `mission_status_signing_alg_values_supported` ("The MAS MUST sign the
   * assertion with an algorithm listed in its
   * `mission_status_signing_alg_values_supported` metadata member").
   */
  async signJoinAssertion(claims: Record<string, unknown>, at: { audience: string; iat: number; exp: number }): Promise<string> {
    return new SignJWT(claims)
      .setProtectedHeader({ alg: STATUS_SIGNING_ALG, kid: this.opts.statusKid, typ: "mission-join+jwt" })
      .setIssuer(this.opts.issuer)
      .setAudience(at.audience)
      .setIssuedAt(at.iat)
      .setExpirationTime(at.exp)
      .sign(this.opts.statusKey);
  }

  /**
   * @spec authority-server#join-assertion-request (#1454): the Mission as it
   * stands now, its expiry materialized, for the join-assertion endpoint's
   * checks; `undefined` for an unknown Mission.
   */
  currentRecord(id: string): MissionRecord | undefined {
    const record = this.get(id);
    return record ? this.applyExpiry(record) : undefined;
  }

  private setState(
    record: MissionRecord,
    to: MissionState,
    opts: {
      projectedFrom?: MissionState;
      termination?: Termination;
      schedule?: ScheduleRequest;
      /** The schedule whose deadline this transition applies ({@link applyDueSchedule}). */
      appliedSchedule?: SuspensionSchedule;
      /** The request committing this transition, and its acting party ({@link transition}). */
      requested?: AttributionInput;
      /**
       * @spec mission-base#lifecycle (D1480 KF1): the staged source of the
       * lineage revocation this transition commits ({@link applyExpiry}).
       */
      lineageSource?: LineageRevocationSource;
    } = {},
  ): MissionRecord {
    const { projectedFrom } = opts;
    // @spec status#mission-lifecycle-endpoint ("Operations"): the schedule is
    // written in the SAME statement as the state. Only a `suspend` commits
    // one, under this commit's version as its generation; every other
    // transition clears it, since a schedule is current only for the
    // suspension it was armed for.
    const schedule: SuspensionSchedule | undefined =
      to === "suspended" && opts.schedule ? { ...opts.schedule, generation: record.version + 1 } : undefined;
    const scheduleJson = schedule ? JSON.stringify(schedule) : null;
    // @spec control-plane#serialization — state/version and descendant
    // projection commit together, and the CAS on (version, state) admits the
    // transition from the stored row rather than the caller's snapshot.
    // emitCommit queues publication until the OUTERMOST transaction commits.
    return withTransaction(this.db, () => {
      if (TERMINAL_STATES.has(record.state)) {
        throw new LifecycleConflictError(`mission ${record.id} is ${describeLifecycle(record)}`);
      }
      const committedAt = this.now().toISOString();
      if (to === "terminated") {
        if (!opts.termination) throw new Error(`a transition of ${record.id} to terminated needs its termination`);
        // @spec mission#termination: written once, in the SAME statement
        // that sets the state, and never updated afterwards. `version` is the
        // committing transition's state version (the CAS pins the source
        // version, so it is that plus one); `terminated_at` is the cause's
        // own instant when it has one (`expires_at`, the parent's
        // `terminated_at`), else this commit's, but only for a reason whose
        // commit IS its effect. A `parent_terminated` termination under a
        // parent recorded without `terminated_at` keeps it unknown: the
        // materialization time is this commit's `committed_at`, never the
        // termination's effective instant (#705 review P2).
        const effectiveAt =
          opts.termination.terminated_at ??
          (COMMIT_IS_EFFECT_REASONS.has(opts.termination.reason) ? committedAt : undefined);
        const termination: Termination = {
          ...opts.termination,
          ...(effectiveAt !== undefined ? { terminated_at: effectiveAt } : {}),
          version: record.version + 1,
        };
        const changed = this.db
          .prepare(
            "UPDATE missions SET state = 'terminated', termination_json = ?, schedule_json = NULL, version = version + 1 WHERE id = ? AND version = ? AND state = ?",
          )
          .run(JSON.stringify(termination), record.id, record.version, record.state);
        if (changed.changes !== 1) throw new LifecycleConflictError(`stale lifecycle version for ${record.id}`);
      } else if (projectedFrom !== undefined || to === "active") {
        // @spec child-delegation#child-state: the `projected_from` marker records a
        // child's pre-suspension state while it is held under a suspended parent. It
        // is SET when a suspend projection passes `projectedFrom` (always the held-from
        // `active`), and CLEARED (`NULL`) whenever a Mission returns to `active` (a
        // resume or a restore), so it is present only for the duration of the hold.
        const changed = this.db
          .prepare(
            "UPDATE missions SET state = ?, version = version + 1, projected_from = ?, schedule_json = ? WHERE id = ? AND version = ? AND state = ?",
          )
          .run(to, projectedFrom ?? null, scheduleJson, record.id, record.version, record.state);
        if (changed.changes !== 1) throw new LifecycleConflictError(`stale lifecycle version for ${record.id}`);
      } else {
        const changed = this.db
          .prepare(
            "UPDATE missions SET state = ?, version = version + 1, schedule_json = ? WHERE id = ? AND version = ? AND state = ?",
          )
          .run(to, scheduleJson, record.id, record.version, record.state);
        if (changed.changes !== 1) throw new LifecycleConflictError(`stale lifecycle version for ${record.id}`);
      }
      // @spec status#lifecycle-authorization (D1478 K5): who committed it, in
      // this transaction: the request's acting party, or, for a due schedule,
      // the schedule itself, authorized by the party that committed it.
      if (opts.requested) {
        this.recordAttribution(record.id, record.version + 1, committedAt, opts.requested);
      } else if (opts.appliedSchedule) {
        this.recordAttribution(record.id, record.version + 1, committedAt, {
          cause: "schedule",
          operation: opts.appliedSchedule.on_expiry,
          authorizedBy: opts.appliedSchedule.committing_party,
        });
      } else if (opts.lineageSource) {
        // @spec mission-base#lifecycle (D1480 KF1): the source the revocation
        // staged, in the transaction that commits its `revoked` transition,
        // whenever that commit happens: at once, or at a later read after a
        // failed write or a restart.
        this.recordAttribution(record.id, record.version + 1, committedAt, opts.lineageSource);
      }
      // Commit from the persisted row, not the in-memory spread: transition()
      // discards applyExpiry()'s return, so the spread `version` can be off by one.
      const fresh = this.get(record.id);
      if (fresh) {
        this.emitCommit(fresh, record.state, false, committedAt, {
          ...(schedule ? scheduleCommitMembers(fresh.schedule) : {}),
          ...(opts.appliedSchedule
            ? {
                applied_schedule: {
                  generation: opts.appliedSchedule.generation,
                  committing_party: opts.appliedSchedule.committing_party,
                },
              }
            : {}),
        });
      }
      // @spec child-delegation#cascade — a terminal transition cascades to
      // dependent Child Missions. Gating here (inside the transaction) covers every
      // terminal funnel that flows through setState: transition(revoke/complete)
      // and applyExpiry(-> expired). It also carries cascade transitivity:
      // terminating a child re-enters this gate for the grandchildren.
      if (TERMINAL_STATES.has(to)) {
        this.cascadeChildren(record.id);
      } else if (to === "suspended") {
        // @spec child-delegation#cascade (reversible trigger) — a SUSPEND projects
        // active descendants to a reversible `suspended` hold. Transitivity rides
        // the same re-entry as the terminal cascade, in generation order.
        this.projectSuspendedChildren(record.id);
      } else if (to === "active") {
        // @spec child-delegation#cascade (reversible trigger) — a RESUME restores
        // the descendants this parent's suspend projected; re-entry carries the
        // restore down the tree.
        this.restoreProjectedChildren(record.id);
      }
      return this.mustGet(record.id);
    });
  }

  /**
   * @spec control-plane#fanout — register a DURABLE retryable subscriber (one
   * whose effect leaves this process). Must be called before any commit: the
   * required subscriber set is snapshotted when an event is enqueued, so a
   * later registration cannot silently complete pending work and a removal
   * cannot orphan it.
   */
  registerDurableSubscriber<P>(subscriber: DurableCommitSubscriber<P>): void {
    this.outbox.register(subscriber);
  }

  /**
   * @spec control-plane#fanout — replay every committed-but-unpublished
   * transition to the synchronous subscriber chain, from its persisted payload.
   * Synchronous, so a synchronous request path can recover the crash window
   * without launching a promise from a commit chain. It publishes nothing new:
   * every event it delivers was already committed.
   */
  publishPendingCommits(): number {
    return this.outbox.publishPending();
  }

  /**
   * @spec control-plane#fanout — the promise-returning drain: replay pending
   * publications, then attempt every runnable durable subscriber delivery,
   * awaiting each one. Invoked from BOOT and from request paths, never from
   * `afterCommit`: an awaited drain launched from a commit chain would be a
   * floating promise.
   *
   * SCOPE. Durable acceptance is not exactly-once external delivery. A crash
   * after a downstream accepted but before this process acknowledged may
   * redeliver; the payload, its identity and its `committed_at` are unchanged,
   * so an idempotent consumer produces one effect. Multi-process claiming and
   * fencing stay behind #641's deployment trigger.
   */
  async drainLifecycleOutbox(): Promise<void> {
    await this.outbox.drain();
  }

  /**
   * @spec control-plane#fanout, control-plane#tombstones,
   * control-plane#serialization — boot recovery. Marks every pending delivery
   * whose subscriber is no longer registered with the terminal
   * `subscriber_removed` disposition, replays committed-but-unpublished
   * transitions, drains runnable deliveries, prunes settled outbox rows past
   * the composed retention horizon, prunes tombstone DETAIL past that same
   * horizon while keeping each identity row as the permanent nonreuse marker,
   * prunes activation policy snapshots and join evidence events past their
   * audit horizon, and moves every unreleased derivation reservation to `unacknowledged`
   * WITHOUT refunding its count.
   */
  async recoverAtBoot(): Promise<void> {
    this.outbox.reconcileRemovedSubscribers();
    await this.outbox.drain();
    this.outbox.pruneSettled(this.tombstones.retentionSeconds);
    this.tombstones.pruneDetails();
    // @spec approval-governance#activation-policy-commitment: only snapshots past their audit
    // horizon are deleted.
    this.activationPolicySnapshots.pruneExpired();
    // @spec authority-server#join-assertion-artifact (#1560): only join
    // evidence events past their Mission's audit horizon are deleted.
    this.joinEvidence.pruneExpired();
    // @spec control-plane#serialization — an unreleased reservation is
    // ambiguous, not evidence that no artifact was accepted, so recovery
    // records the ambiguity and leaves the count spent. Only an authoritative
    // reconciliation ({@link reconcileDerivation}) can return it.
    this.derivationReservations.recoverAtBoot();
  }

  /**
   * @spec status-list#status-list — enqueue the committed transition for the
   * lifecycle-commit subscribers. `record` MUST be the post-commit persisted
   * row so `state`/`version` are authoritative, and the caller MUST hold the
   * state write's transaction: the durable outbox row commits with the state
   * it describes (@spec control-plane#serialization), and publication waits for
   * the outermost commit.
   *
   * @spec control-plane#fanout — the event identity is minted HERE, for every
   * commit kind. It was previously set only by the expansion finalization
   * outbox, so a redelivered ordinary commit reached the Signals emitter with
   * no identity, got a fresh one, and became a new SET with a new `jti`,
   * defeating both the same-event-identity redelivery rule and the emitter's
   * `UNIQUE(event_id, audience)` no-op.
   *
   * @spec control-plane#tombstones — a TERMINAL commit also writes the terminal
   * tombstone here, in this same transaction, which is the one point every
   * terminal funnel passes through (`setState`, the supersession CAS, and each
   * cascaded descendant).
   *
   * @spec containment#propagation — also carries `record.containment`'s
   * current `containment_version` (absent-means-none), so a `contain` commit
   * (metadata-only: `prior_state` equals `state`) still surfaces the
   * narrowing to a subscriber comparing only `state`.
   *
   * @spec signals#lifecycle-event — `authorityChanged` is an EXPLICIT
   * argument, never inferred: the caller alone knows whether THIS commit
   * actually narrowed effective authority, and must compute that (typically
   * by comparing the effective set before/after) before calling. A
   * metadata-only commit (`prior === record.state`) does NOT by itself imply
   * a narrowing (`contain()`'s fresh-event_id/already-represented-removal
   * case is metadata-only yet narrows nothing). Defaults to `false`, so every
   * funnel that never narrows (`insertRecord`'s activating commit, `setState`,
   * `supersedeInCallerTx`) simply omits the argument. `contain` and the
   * discharge latch are the callers that ever pass `true`, and only after
   * proving the effective set strictly narrowed. Rides the wire
   * absent-means-false, mirroring `containment_version`'s absent-means-none
   * convention.
   *
   * @spec mission#termination, signals#lifecycle-event: a terminal commit
   * carries the `termination` it wrote (read from the persisted row, so its
   * `version` is this commit's `version`), and with it every reference the
   * termination holds (`successor`, `parent`, `carried_to`); a commit carries
   * no top-level reference member. `committedAt` is the instant the caller
   * already stamped on the termination, so the two never drift.
   *
   * @spec signals#lifecycle-event, status#idempotency: `schedule` is passed
   * EXPLICITLY by the two funnels that commit a schedule (a `suspend` that
   * arms one, {@link replaceSchedule}), never inferred from the record, so a
   * metadata-only commit that leaves the schedule as it was carries none; and
   * by the funnel that applies a due schedule, which names it.
   */
  private emitCommit(
    record: MissionRecord,
    prior?: MissionState,
    authorityChanged = false,
    committedAt?: string,
    schedule: ScheduleCommitMembers = {},
  ): void {
    const event: LifecycleCommit = {
      id: record.id,
      issuer: record.issuer,
      state: record.state,
      ...(record.state === "terminated" && record.termination ? { termination: record.termination } : {}),
      version: record.version,
      committed_at: committedAt ?? this.now().toISOString(),
      expires_at: record.expires_at,
      // @spec control-plane#fanout — creation facts on the PAYLOAD, so a
      // subscriber acting on the activating commit never re-reads live state
      // that a restart can have advanced or removed.
      created_at: record.created_at,
      client_id: record.client_id,
      ...(prior ? { prior_state: prior } : {}),
      ...(authorityChanged ? { authority_changed: true } : {}),
      ...(record.containment
        ? { containment_version: record.containment.containment_version }
        : {}),
      ...schedule,
    };
    const persisted: PersistedLifecycleCommit = this.outbox.enqueueInCallerTx(event);
    // @spec id-continuation-assertion, control-plane#serialization (#250) — the
    // approval-time root is written HERE, with the activating transition, for
    // every Mission that reaches insertRecord (approval, expansion successors,
    // Child Missions). Rooting on the publish path instead would let a retried
    // publication of the activation, replayed after the Mission terminated,
    // root an active lineage for a dead Mission: each commit is published on
    // its own, so a failed activation never holds back a later revoke.
    if (isActivatingCommit(persisted)) {
      this.continuations.rootGrantInCallerTx({
        missionId: persisted.id,
        issuer: persisted.issuer,
        clientId: persisted.client_id,
        createdAt: persisted.created_at,
      });
    }
    if (TERMINAL_STATES.has(record.state)) {
      this.tombstones.recordInCallerTx({
        issuer: record.issuer,
        missionId: record.id,
        terminalState: record.state,
        ...(record.termination
          ? { terminationReason: record.termination.reason, termination: record.termination }
          : {}),
        finalVersion: record.version,
        transitionAt: persisted.committed_at,
        commitEventId: persisted.event_id,
      });
      // @spec control-plane#serialization (#250) — terminal propagation in the
      // same transaction as the tombstone: no lineage rooted in a terminated
      // Mission resolves, whether or not the commit is ever published.
      this.continuations.terminateMissionInCallerTx(record.id);
    }
  }

  /**
   * Close the kernel's database, and with it every store that lives on it
   * (the continuation tables among them). The kernel
   * owns that handle: a caller that opened a file-backed kernel closes it
   * here before another kernel opens the same file. The scheduled sweep stops
   * first, so no sweep runs on a closed database.
   */
  close(): void {
    this.stopSweep();
    this.db.close();
    // @spec control-plane#rollback (#250 step 3): and the witness's lock.
    this.recovery?.release();
  }

  /**
   * @spec control-plane#rollback (#250 step 3): the uncertainty a witnessed
   * kernel ran into at run time, if any. While it is set, every write refuses,
   * and state-dependent service must refuse too.
   */
  recoveryUncertainty(): RecoveryUncertainError | undefined {
    return this.recovery?.uncertainty;
  }

  private mustGet(id: string): MissionRecord {
    const record = this.get(id);
    if (!record) throw new MissionNotFoundError(`unknown mission: ${id}`);
    return record;
  }
}

/** A record's lifecycle for a message: its state, with the reason when terminated. */
function describeLifecycle(record: Pick<MissionRecord, "state" | "termination">): string {
  return record.state === "terminated" ? `terminated (${record.termination?.reason ?? "unknown"})` : record.state;
}

/**
 * @spec status#mission-lifecycle-endpoint ("Operations"), status#legal-transitions,
 * status#state-machine: one delivery of a schedule timer.
 *
 *  - `applied`: the deadline passed before `expires_at` and `on_expiry`
 *    committed;
 *  - `ended`: the expiry clock ended the Mission first (its own `expires_at`,
 *    or an ancestor's termination) and that termination committed; the
 *    schedule never applies;
 *  - `superseded`: the generation is not the stored row's current schedule
 *    (replaced, ended by a transition, or already applied), so nothing
 *    changed;
 *  - `not-due`: delivered before its deadline; nothing changed;
 *  - `retry`: due, but the commit did not land; nothing changed.
 */
export type ScheduleFire =
  | { outcome: "applied" | "ended"; record: MissionRecord }
  | { outcome: "superseded"; record?: MissionRecord }
  | { outcome: "not-due" | "retry"; record: MissionRecord; dueAtMs: number };

/** The schedule members a commit carries ({@link LifecycleCommit}). */
type ScheduleCommitMembers = Pick<
  LifecycleCommit,
  "suspend_until" | "on_expiry" | "schedule_committing_party" | "applied_schedule"
>;

function scheduleCommitMembers(schedule: SuspensionSchedule | undefined): ScheduleCommitMembers {
  return schedule
    ? {
        suspend_until: schedule.suspend_until,
        on_expiry: schedule.on_expiry,
        schedule_committing_party: schedule.committing_party,
      }
    : {};
}

/**
 * @spec status#idempotency: whether a supplied pair is the recorded one. The
 * deadline compares as an instant, so two spellings of one RFC 3339 instant
 * are the same deadline.
 */
function sameSchedule(recorded: SuspensionSchedule | undefined, supplied: ScheduleRequest): boolean {
  return (
    recorded !== undefined &&
    recorded.on_expiry === supplied.on_expiry &&
    Date.parse(recorded.suspend_until) === Date.parse(supplied.suspend_until)
  );
}

/**
 * @spec status#legal-transitions: when a schedule's timer next has work: its
 * deadline, or the Mission's `expires_at` when that comes first, since expiry
 * then governs and the deadline never applies.
 */
function scheduleDueAtMs(record: Pick<MissionRecord, "schedule" | "expires_at">): number {
  const until = Date.parse(record.schedule?.suspend_until ?? record.expires_at);
  return Math.min(until, Date.parse(record.expires_at));
}

/**
 * @spec status#mission-lifecycle-endpoint ("Operations"): the transition a
 * record's current schedule owes at `nowMs`, or undefined. Only a `suspended`
 * record under a schedule whose deadline has passed owes one. Expiry
 * precedence is the caller's ({@link MissionKernel.applyExpiry} runs the
 * expiry clock first), which is why a deadline at or after `expires_at`
 * never applies: by then the Mission is `expired`.
 */
function dueScheduleTransition(
  record: MissionRecord,
  nowMs: number,
): { to: MissionState; termination?: Termination } | undefined {
  const schedule = record.schedule;
  if (record.state !== "suspended" || !schedule) return undefined;
  const until = Date.parse(schedule.suspend_until);
  if (until > nowMs) return undefined;
  return schedule.on_expiry === "resume"
    ? { to: "active" }
    : { to: "terminated", termination: { reason: "revoked", terminated_at: new Date(until).toISOString() } };
}

/**
 * @spec mission-base#lifecycle, status#legal-transitions, child-delegation#child-state
 * (#2095, D1482): the reference order of ending causes that take effect at
 * the same instant: the Mission's own expiry, its own accepted revocation,
 * its own applicable scheduled revocation, then an ancestor's termination.
 * Reference policy, consulted only for equal effective instants.
 */
const ENDING_RANK = { expiry: 1, revocation: 2, schedule: 3, ancestor: 4 } as const;
type EndingCause = keyof typeof ENDING_RANK;

/**
 * @spec (D1482): an ending of a Mission that no commit has applied: its
 * cause, its effective instant (for an ancestor recorded without one,
 * just before the decision's instant), the termination it commits, and
 * what its commit is attributed to.
 */
interface PendingEnding {
  cause: EndingCause;
  atMs: number;
  termination: Termination;
  /** For `schedule`: the schedule whose deadline it is. */
  schedule?: SuspensionSchedule;
  /** For `revocation`: the source staged with it, when one was. */
  source?: LineageRevocationSource;
}

/** The earliest effective instant wins; equal instants by {@link ENDING_RANK} (D1482). */
function earliestEnding(candidates: readonly PendingEnding[]): PendingEnding | undefined {
  let best: PendingEnding | undefined;
  for (const c of candidates) {
    if (!best || c.atMs < best.atMs || (c.atMs === best.atMs && ENDING_RANK[c.cause] < ENDING_RANK[best.cause])) best = c;
  }
  return best;
}

/**
 * Hydrate a stored row. @spec mission#lifecycle, mission#termination: the
 * lifecycle is normalized ON READ, fail closed, and never rewritten in place
 * ({@link normalizeStoredLifecycle}): a legacy terminal state reads as
 * `terminated` with that reason, folding the legacy `successor` /
 * `carried_to` columns (and, for `cascaded`, the lineage `parent.id`) into
 * the termination, and inventing no member the row never retained; an
 * unrecognized state, and a missing or malformed `termination_json`, read as
 * the unreadable sentinel, `terminated` with reason `unknown`.
 * Persisted truth only: no clock is applied here ({@link MissionKernel.observe}).
 * The `approver_*` columns are never read: the Approver is
 * `approval_basis.consent_principal`.
 */
function rowToRecord(row: Record<string, unknown>): MissionRecord {
  const lifecycle = normalizeStoredLifecycle({
    state: row.state,
    terminationJson: row.termination_json,
    successor: row.successor,
    carriedTo: row.carried_to,
    parentId: row.parent_id,
    // A terminated row admits no further transition, so its version is the
    // committing transition's; `expires_at` is an `expired` row's instant.
    version: row.version,
    expiresAt: row.expires_at,
  });
  return {
    // @spec mission#mission-record (#1923): the members this store does not
    // recognize, unchanged. Spread first and stripped of every recognized
    // name, so none overwrites or supplies a recognized member.
    ...storedExtensionMembers(row.extensions_json),
    id: row.id as string,
    issuer: row.issuer as string,
    state: lifecycle.state,
    ...(lifecycle.termination ? { termination: lifecycle.termination } : {}),
    // @spec intent#record (#2095, D1415): a NULL column is an absent member,
    // never `intent: null`, so no anchor is implied for it.
    ...(typeof row.intent_json === "string" ? { intent: JSON.parse(row.intent_json) as MissionIntent } : {}),
    ...(row.proposed_authority_json
      ? { proposed_authority: JSON.parse(row.proposed_authority_json as string) as AuthorityEntry[] }
      : {}),
    authority_set: JSON.parse(row.authority_set_json as string) as AuthorityEntry[],
    // @spec resource-access#delegate-eligibility: absent when the row retains
    // none or what it retains is unreadable; an unrecognized value reads as
    // unresolved. Read fail-closed, never widened.
    ...provenanceMemberOf(row.eligibility_provenance_json),
    // @spec child-delegation#fanout (#1304): the child-actor origins, read
    // the same fail-closed way, with no fallback to the delegate origins.
    ...childActorProvenanceMemberOf(row.child_actor_provenance_json),
    // @spec mission#transformation-capabilities (#1503 finding 7): absent
    // when the row retains none or it cannot be read; never re-derived.
    ...approvedAudiencesMemberOf(row.approved_audiences_json),
    // @spec derivation-limits#effective-limit (#2026, D1249): absent when the
    // row retains none or it cannot be read; never re-derived from policy.
    ...childDerivationMaximaMemberOf(row.child_derivation_maxima_json),
    // @spec mission#integrity-anchors (#1917, D1061): a NULL anchor column is
    // an absent member, whose implied value readers resolve; a stored value
    // is the member, held to its implied value by `resolvedAnchors`.
    ...anchorMemberOf("intent_hash", row.intent_hash),
    ...anchorMemberOf("proposal_hash", row.proposal_hash),
    ...(row.submission_evidence_json
      ? {
          submission_evidence: JSON.parse(
            row.submission_evidence_json as string,
          ) as IntentSubmissionEvidenceFact[],
        }
      : {}),
    ...anchorMemberOf("authority_hash", row.authority_hash),
    subject: { iss: row.subject_iss as string, sub: row.subject_sub as string },
    // @spec approval-ceremony#record, approval-ceremony#principals (#2095):
    // the one accountable Approver, from the columns written at creation.
    approver: { iss: row.approver_iss as string, sub: row.approver_sub as string },
    ...approverAuthenticationMemberOf(row.approver_authentication_json),
    approval_basis: JSON.parse(row.approval_basis_json as string) as ApprovalBasis,
    // @spec mission#mission-record (#1503): a stored row carrying an
    // unrecognized `authority_source.type` hydrates with the member unchanged
    // as opaque provenance, and the Mission keeps its state; a recognized type
    // is still held to its member rules.
    authority_source: parseRecordedAuthoritySource(
      JSON.parse(row.authority_source_json as string),
      `mission ${String(row.id)}`,
    ),
    client_id: row.client_id as string,
    policy_version: row.policy_version as string,
    approval_event_id: row.approval_event_id as string,
    created_at: row.created_at as string,
    expires_at: row.expires_at as string,
    version: row.version as number,
    derivation_limit: (row.derivation_limit as number | null) ?? null,
    derivation_count: row.derivation_count as number,
    grant_id: (row.grant_id as string | null) ?? null,
    status_list_idx: (row.status_list_idx as number | null) ?? null,
    ...(row.predecessor ? { predecessor: row.predecessor as string } : {}),
    ...(row.related_to ? { related_to: row.related_to as string } : {}),
    ...(row.parent_json ? { parent: JSON.parse(row.parent_json as string) as ParentRef } : {}),
    ...(row.template_json
      ? { template: JSON.parse(row.template_json as string) as TemplateRef }
      : {}),
    // Only the held-from `active` is ever recorded; anything else is dropped.
    ...(row.projected_from === "active" ? { projected_from: "active" as const } : {}),
    // @spec status#mission-lifecycle-endpoint ("Operations"): absent means no
    // current schedule; only a `suspended` row ever holds one.
    ...(row.schedule_json && lifecycle.state === "suspended"
      ? { schedule: JSON.parse(row.schedule_json as string) as SuspensionSchedule }
      : {}),
    // Absent means no containment was ever applied; written only by contain().
    ...(row.containment_json
      ? { containment: JSON.parse(row.containment_json as string) as MissionContainment }
      : {}),
    // @spec discharge#discharge — absent means nothing was ever discharged;
    // written only by the discharge funnel (`latchDischarge`).
    ...(row.discharged_json
      ? { discharged: JSON.parse(row.discharged_json as string) as DischargedEntry[] }
      : {}),
    // @spec progressive#progressive-authorization: absent means no ceiling.
    ...ceilingMembersOf(row.ceiling_json),
  };
}

/**
 * @spec mission#integrity-anchors (#1917, D1061): a stored anchor column as
 * the record member, or no member for NULL. Any stored value becomes the
 * member as read, so `resolvedAnchors` compares it rather than a reader
 * silently treating it as omitted.
 */
function anchorMemberOf<K extends "intent_hash" | "authority_hash" | "proposal_hash">(
  member: K,
  value: unknown,
): Partial<Record<K, string>> {
  if (value === null || value === undefined) return {};
  return { [member]: value as string } as Partial<Record<K, string>>;
}

/**
 * @spec resource-access#delegate-eligibility: the stored provenance column as
 * the record member, or no member where none is stored or it cannot be read.
 */
function provenanceMemberOf(text: unknown): { eligibility_provenance?: RetainedOrigin[] } {
  if (typeof text !== "string" || text === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {};
  }
  return Array.isArray(parsed) ? { eligibility_provenance: parsed.map(readOrigin) } : {};
}

/**
 * @spec child-delegation#fanout (#1304): the stored child-actor provenance
 * column as the record member, or no member where none is stored or it cannot
 * be read; an unrecognized value reads as unresolved.
 */
function childActorProvenanceMemberOf(text: unknown): { child_actor_provenance?: RetainedOrigin[] } {
  if (typeof text !== "string" || text === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {};
  }
  return Array.isArray(parsed) ? { child_actor_provenance: parsed.map(readOrigin) } : {};
}

/**
 * @spec mission#transformation-capabilities (#1503 finding 7): the stored
 * original approved audiences as the record member, or no member where none is
 * stored or it is not an array of string arrays.
 */
function approvedAudiencesMemberOf(text: unknown): { approved_audiences?: string[][] } {
  if (typeof text !== "string" || text === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {};
  }
  const valid =
    Array.isArray(parsed) &&
    parsed.every((a) => Array.isArray(a) && a.every((aud) => typeof aud === "string"));
  return valid ? { approved_audiences: parsed as string[][] } : {};
}

/**
 * @spec derivation-limits#effective-limit (#2026, D1249): the stored per-child
 * figures as the record member, or no member where none is stored or any
 * element is not `null`, `{ finite: null }` or `{ finite: n }` with `n` an
 * integer of at least 1. An unreadable column retains no figure, which
 * refuses a child under an entry that takes one, rather than reading as no
 * finite maximum.
 */
function childDerivationMaximaMemberOf(text: unknown): { child_derivation_maxima?: ({ finite: number | null } | null)[] } {
  if (typeof text !== "string" || text === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {};
  }
  const element = (m: unknown): boolean => {
    if (m === null) return true;
    if (typeof m !== "object" || Array.isArray(m) || Object.keys(m as object).length !== 1 || !Object.hasOwn(m as object, "finite")) {
      return false;
    }
    const finite = (m as { finite: unknown }).finite;
    return finite === null || (typeof finite === "number" && Number.isInteger(finite) && finite >= 1);
  };
  return Array.isArray(parsed) && parsed.every(element)
    ? { child_derivation_maxima: parsed as ({ finite: number | null } | null)[] }
    : {};
}

/** `condition_digest`, or undefined for a structurally invalid condition (never throws). */
function conditionDigestOrUndefined(condition: unknown): string | undefined {
  return conditionCanonicalBytes(condition) === undefined
    ? undefined
    : conditionDigest(condition as TerminalWhenCondition);
}

/**
 * @spec approval-ceremony#record (#2095): the stored achieved authentication,
 * or no member when the row records none or what it records cannot be read.
 * Never reconstructed from a later login or from the client's request.
 */
function approverAuthenticationMemberOf(text: unknown): { approver_authentication?: ApproverAuthentication } {
  if (typeof text !== "string" || text === "") return {};
  try {
    const value = JSON.parse(text) as unknown;
    return isApproverAuthentication(value) ? { approver_authentication: value } : {};
  } catch {
    return {};
  }
}
