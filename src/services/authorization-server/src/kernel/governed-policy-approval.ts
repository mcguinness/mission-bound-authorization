/**
 * @spec approval-governance#governed-policy, approval-governance#governed-policy-root,
 * approval-governance#governed-policy-record, approval-governance#governed-policy-activation
 *: the `governed_policy` standing-consent basis. An accountable human approves
 * a bounded policy version (the consented root) once; that policy then
 * activates eligible Mission proposals with no fresh human decision per
 * instance, each activation committing a signed Approval Governance Record
 * with the Mission.
 *
 * Not to be confused with an `organizational` authority source's
 * `authority_source.policy` (typ `mission-governed-policy`), which bounds
 * WHOSE authority a Mission draws on. The root here decides WHETHER an
 * instance activates, and commits under typ `mission-approval-policy`.
 *
 * Default off: a kernel constructed without
 * {@link GovernedPolicyApprovalConfig} records no consent and activates
 * nothing under this basis.
 *
 * Three kinds of state, each from trusted sources only:
 * - CONFIGURATION ({@link GovernedPolicyApprovalConfig}): the roots this
 *   issuer currently holds (eligibility, like the activation policy registry)
 *   and the humans authorized to approve each.
 * - RETAINED GOVERNANCE STATE ({@link GovernedPolicyConsentStore}): each
 *   human approval of an exact root version, with the root's bytes and an
 *   issuer attestation over the consent (the human, the root digest, and the
 *   approval instant), so a row edited at rest no longer verifies.
 * - RECORDED INPUTS: what the deciding policy evaluated for each activation,
 *   retained with the Mission so re-evaluating the recorded version over them
 *   reproduces the decision.
 *
 * A model's output is only ever a recorded input: it can refuse an
 * activation or narrow the authority activated, never supply authority or
 * decide the approval.
 */

import { createHash, type KeyObject, randomBytes, verify } from "node:crypto";
import {
  type ActivationPolicyRef,
  approvalPolicyDigest,
  authorityHash,
  canonicalize,
  entryOverlapsResource,
  intentHash,
  isActivationPolicyRef,
  isAuthorityEntry,
  isSubsetSetUnder,
  type JsonValue,
  actionsOf,
  namesActions,
  proposalHash,
} from "@mission/core";
import { openStoreReadOnly, UniqueViolationError, withTransaction, type Database } from "@mission/store";
import { type RegisteredActivationPolicy, verifiedActivationPolicy } from "./activation-policy.js";
import { audienceReferences, inheritedAudiences } from "./approved-audience.js";
import { resolvedAnchors } from "./anchors.js";
import {
  type AgrAssertion,
  type ApprovalGovernanceRecord,
  assertAccountableApprover,
  assertGovernedPolicyRecord,
  signApprovalGovernanceRecord,
  type UnsignedApprovalGovernanceRecord,
  verifyApprovalGovernanceRecord,
} from "./approval-governance.js";
import { AUTHORITY_SOURCE_TYPES, isAuthoritySourceType } from "./authority-source.js";
import {
  type CapabilitySourceResolution,
  type CapabilitySourceResolver,
  resolveFreshCapabilitySources,
} from "./capability-binding.js";
import { deriveAuthoritySetWithProvenance, isSubsetEntry, isSubsetSet } from "./derive.js";
import { isRecognizedApprovalBasisType } from "./approval-basis.js";
import { recheckDirectApprovalRecord } from "./direct-approval-record.js";
import { recheckDrawdownApprovalRecord } from "./drawdown-approval-record.js";
import { inheritChildActorOrigins } from "./child-actor-eligibility.js";
import { inheritOrigins, type RetainedOrigin } from "./eligibility-provenance.js";
import { IntentError } from "./intent.js";
import type { MissionKernel } from "./kernel.js";
import { newMissionId } from "./mission-id.js";
import { assembleResourceContracts } from "./resource-contract.js";
import {
  type ChildGrantDisclosure,
  childGrantDisclosures,
  childMaximumReferences,
  committedPerChildMaximum,
  inheritedChildMaxima,
  NO_FINITE_MAXIMUM,
  type RetainedChildMaximum,
  retainedChildMaximaOf,
  standingConsentLines,
} from "./standing-consent-limit.js";
import type {
  ApprovalBasisGovernedPolicy,
  AuthorityEntry,
  AuthoritySourceType,
  IntentSubmissionEvidenceFact,
  MissionIntent,
  MissionRecord,
} from "./types.js";

// ---------------------------------------------------------------------------
// The consented root and the deterministic rules.
// ---------------------------------------------------------------------------

/**
 * @spec mission#approval-authentication, approval-governance#policy-approval-recency:
 * the high-risk action classes, under the deployment's classification. The
 * fourth high-risk class, a consumption bound, is carried by a Mission Intent
 * member this Authorization Server's closed Intent does not admit, so no
 * activation here can carry one.
 */
export type HighRiskClass = "irreversible_action" | "external_commitment" | "privileged_administration";
export const HIGH_RISK_CLASSES: readonly HighRiskClass[] = [
  "irreversible_action",
  "external_commitment",
  "privileged_administration",
];

/** The classification an action the root positively classifies as not high-risk carries. */
export const STANDARD_CLASS = "standard";

/**
 * The deterministic decision rules a deciding policy carries: the root's own
 * `rules`, or a separate evaluator's whole snapshot. Pure over the recorded
 * inputs, so the same version over the same inputs reproduces the decision.
 */
export interface GovernedPolicyRules {
  /** Refuse when the activated set has more entries than this. */
  max_entries?: number;
  /** Refuse when the activated set carries any of these actions. */
  refuse_actions?: string[];
  /** Refuse an Intent without a `purpose`. */
  require_purpose?: boolean;
  /**
   * The model outputs this policy consults, each by model `id` and `version`.
   * Each is REQUIRED: an activation without exactly one bound output from each
   * is refused. An output from any other model is not an input.
   */
  models?: Array<{ id: string; version: string }>;
}

/**
 * @spec approval-governance#governed-policy-root: the consented root's
 * content: the eligible clients, Subjects and sources, the authority ceiling
 * and lifetime limit, the decision rules (or the separate evaluator that
 * decides), the recency ceilings, clock skew and class-named exceptions, and
 * the deployment's complete classification of actions: each action is
 * `standard` or one or more high-risk classes. A closed JSON object; the
 * snapshot bytes are what `approval_policy.digest` commits.
 */
export interface GovernedPolicyRoot {
  admits: {
    clients: string[];
    /** Subjects, as subject strings of this kernel's principal namespace. */
    subjects: string[];
    authority_sources: AuthoritySourceType[];
  };
  authority_ceiling: AuthorityEntry[];
  lifetime: { max_lifetime_s: number };
  /** Present exactly when the root itself decides. */
  rules?: GovernedPolicyRules;
  /** Present exactly when a separate evaluator decides: its activation policy reference. */
  evaluator?: ActivationPolicyRef;
  recency: {
    /** Per consequence class; `default` applies to every activation. */
    ceilings: { default: number } & Partial<Record<HighRiskClass, number>>;
    clock_skew_s: number;
    /** Class-named exceptions admitting a `policy` accountable assertion for that high-risk class. */
    exceptions?: Partial<Record<HighRiskClass, { max_age_s: number }>>;
  };
  /**
   * REQUIRED and complete: every action an activation proposes or derives is
   * listed under `standard` or under a high-risk class. An unlisted action is
   * refused, never treated as low-risk.
   */
  classification: Partial<Record<typeof STANDARD_CLASS | HighRiskClass, string[]>>;
}

/** Bounded so a root cannot declare an unbounded clock skew. */
const MAX_CLOCK_SKEW_S = 300;

/** A configuration or document fault, never a request refusal. */
export class GovernedPolicyConfigError extends Error {}

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v);
const isStrings = (v: unknown, nonEmpty = true): v is string[] =>
  Array.isArray(v) && (!nonEmpty || v.length > 0) && v.every((s) => typeof s === "string" && s.length > 0);
const isPosInt = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v > 0;

function closed(where: string, o: Record<string, unknown>, allowed: readonly string[]): void {
  for (const k of Object.keys(o)) {
    if (!allowed.includes(k)) throw new GovernedPolicyConfigError(`${where}: unknown member '${k}'`);
  }
}

/** Validate the deterministic rules object (a root's `rules`, or an evaluator snapshot). */
export function parseGovernedPolicyRules(raw: unknown, where = "rules"): GovernedPolicyRules {
  if (!isObj(raw)) throw new GovernedPolicyConfigError(`${where} must be an object`);
  closed(where, raw, ["max_entries", "refuse_actions", "require_purpose", "models"]);
  if (raw.max_entries !== undefined && !isPosInt(raw.max_entries)) {
    throw new GovernedPolicyConfigError(`${where}.max_entries must be a positive integer`);
  }
  if (raw.refuse_actions !== undefined && !isStrings(raw.refuse_actions, false)) {
    throw new GovernedPolicyConfigError(`${where}.refuse_actions must be an array of strings`);
  }
  if (raw.require_purpose !== undefined && typeof raw.require_purpose !== "boolean") {
    throw new GovernedPolicyConfigError(`${where}.require_purpose must be a boolean`);
  }
  if (raw.models !== undefined) {
    if (
      !Array.isArray(raw.models) ||
      !raw.models.every(
        (m) => isObj(m) && Object.keys(m).length === 2 && typeof m.id === "string" && m.id.length > 0 &&
          typeof m.version === "string" && m.version.length > 0,
      )
    ) {
      throw new GovernedPolicyConfigError(`${where}.models must be an array of {id, version}`);
    }
  }
  return raw as GovernedPolicyRules;
}

/**
 * @spec approval-governance#governed-policy-root: parse and validate a root
 * snapshot's content. Exactly one of `rules` and `evaluator`: the deciding
 * policy is the root itself or the one evaluator it commits, never another.
 */
export function parseGovernedPolicyRoot(content: string | Uint8Array): GovernedPolicyRoot {
  let raw: unknown;
  try {
    raw = JSON.parse(typeof content === "string" ? content : Buffer.from(content).toString("utf8"));
  } catch {
    throw new GovernedPolicyConfigError("root snapshot is not JSON");
  }
  if (!isObj(raw)) throw new GovernedPolicyConfigError("root must be an object");
  closed("root", raw, ["admits", "authority_ceiling", "lifetime", "rules", "evaluator", "recency", "classification"]);
  const admits = raw.admits;
  if (!isObj(admits)) throw new GovernedPolicyConfigError("root.admits must be an object");
  closed("root.admits", admits, ["clients", "subjects", "authority_sources"]);
  if (!isStrings(admits.clients) || !isStrings(admits.subjects)) {
    throw new GovernedPolicyConfigError("root.admits.clients and subjects must be non-empty string arrays");
  }
  if (!Array.isArray(admits.authority_sources) || admits.authority_sources.length === 0 ||
      !admits.authority_sources.every(isAuthoritySourceType)) {
    throw new GovernedPolicyConfigError(
      `root.admits.authority_sources must be a non-empty array of ${AUTHORITY_SOURCE_TYPES.join(", ")}`,
    );
  }
  if (!Array.isArray(raw.authority_ceiling) || raw.authority_ceiling.length === 0 ||
      !raw.authority_ceiling.every(isAuthorityEntry)) {
    throw new GovernedPolicyConfigError("root.authority_ceiling must be a non-empty Authority Set");
  }
  if (!isObj(raw.lifetime) || !isPosInt(raw.lifetime.max_lifetime_s) || Object.keys(raw.lifetime).length !== 1) {
    throw new GovernedPolicyConfigError("root.lifetime must be {max_lifetime_s} with a positive integer");
  }
  if ((raw.rules === undefined) === (raw.evaluator === undefined)) {
    throw new GovernedPolicyConfigError("root carries exactly one of rules and evaluator");
  }
  if (raw.rules !== undefined) parseGovernedPolicyRules(raw.rules, "root.rules");
  if (raw.evaluator !== undefined && !isActivationPolicyRef(raw.evaluator)) {
    throw new GovernedPolicyConfigError("root.evaluator must be an activation policy reference");
  }
  const recency = raw.recency;
  if (!isObj(recency)) throw new GovernedPolicyConfigError("root.recency must be an object");
  closed("root.recency", recency, ["ceilings", "clock_skew_s", "exceptions"]);
  const ceilings = recency.ceilings;
  if (!isObj(ceilings) || !isPosInt(ceilings.default)) {
    throw new GovernedPolicyConfigError("root.recency.ceilings.default must be a positive integer");
  }
  closed("root.recency.ceilings", ceilings, ["default", ...HIGH_RISK_CLASSES]);
  for (const c of HIGH_RISK_CLASSES) {
    if (ceilings[c] !== undefined && !isPosInt(ceilings[c])) {
      throw new GovernedPolicyConfigError(`root.recency.ceilings.${c} must be a positive integer`);
    }
  }
  const skew = recency.clock_skew_s;
  if (typeof skew !== "number" || !Number.isInteger(skew) || skew < 0 || skew > MAX_CLOCK_SKEW_S) {
    throw new GovernedPolicyConfigError(`root.recency.clock_skew_s must be an integer from 0 to ${MAX_CLOCK_SKEW_S}`);
  }
  if (recency.exceptions !== undefined) {
    if (!isObj(recency.exceptions)) throw new GovernedPolicyConfigError("root.recency.exceptions must be an object");
    closed("root.recency.exceptions", recency.exceptions, HIGH_RISK_CLASSES);
    for (const [c, e] of Object.entries(recency.exceptions)) {
      if (!isObj(e) || !isPosInt(e.max_age_s) || Object.keys(e).length !== 1) {
        throw new GovernedPolicyConfigError(`root.recency.exceptions.${c} must be {max_age_s}`);
      }
    }
  }
  // The classification is REQUIRED: an action it does not name is unknown,
  // and an activation never treats an unknown action as low-risk. An action
  // named both `standard` and high-risk is ambiguous and refused here.
  if (!isObj(raw.classification)) throw new GovernedPolicyConfigError("root.classification must be an object");
  closed("root.classification", raw.classification, [STANDARD_CLASS, ...HIGH_RISK_CLASSES]);
  for (const [c, actions] of Object.entries(raw.classification)) {
    if (!isStrings(actions)) throw new GovernedPolicyConfigError(`root.classification.${c} must list actions`);
  }
  const standard = new Set((raw.classification[STANDARD_CLASS] as string[] | undefined) ?? []);
  for (const c of HIGH_RISK_CLASSES) {
    const both = ((raw.classification[c] as string[] | undefined) ?? []).find((a) => standard.has(a));
    if (both !== undefined) {
      throw new GovernedPolicyConfigError(`root.classification names ${both} both standard and ${c}`);
    }
  }
  return raw as unknown as GovernedPolicyRoot;
}

/**
 * @spec approval-governance#governed-policy: the deployment's governed
 * policy configuration. Trusted configuration, never assembled from a request.
 */
export interface GovernedPolicyApprovalConfig {
  /**
   * The roots this issuer currently holds, keyed by root `id`: the CURRENT
   * eligibility source, like the activation policy registry. A changed version
   * or changed bytes under an unchanged version is no longer the root a human
   * approved, and removing an `id` retires it.
   */
  roots: Readonly<Record<string, RegisteredActivationPolicy>>;
  /**
   * Per root `id`, the humans (subject strings of the kernel's principal
   * namespace) authorized to approve that root. Read at consent and again at
   * every activation, so revoking an approver's authority stops later
   * activations under their consent.
   */
  approvers: Readonly<Record<string, readonly string[]>>;
}

/** Validate the configuration at kernel construction: every root parses and has approvers. */
export function validateGovernedPolicyApprovalConfig(config: GovernedPolicyApprovalConfig): void {
  if (!isObj(config) || !isObj(config.roots) || !isObj(config.approvers)) {
    throw new GovernedPolicyConfigError("governed policy configuration needs roots and approvers");
  }
  for (const [id, root] of Object.entries(config.roots)) {
    if (!isObj(root) || typeof root.version !== "string" || root.version.length === 0 ||
        typeof root.content_type !== "string" || typeof root.content !== "string") {
      throw new GovernedPolicyConfigError(`governed policy root '${id}' must carry version, content_type, and content`);
    }
    parseGovernedPolicyRoot(root.content);
    if (!isStrings(config.approvers[id])) {
      throw new GovernedPolicyConfigError(`governed policy root '${id}' declares no authorized approver`);
    }
  }
}

/**
 * @spec approval-governance#governed-policy-activation, approval-governance#policy-adjudication
 *: one model's output, recorded with the model's identifier and version and
 * bound to the activation it was produced for: the approval event, the Intent
 * commitment, and the commitment over the Authority Set it evaluated. It can
 * refuse, or narrow by removal; it has no member that adds authority.
 */
export interface RecordedModelOutput {
  model: { id: string; version: string };
  approval_event_id: string;
  intent_hash: string;
  /** `authority_hash` over the bounded set the model evaluated. */
  authority_hash: string;
  verdict: "no_objection" | "refuse";
  /** Narrowing by removal: a whole resource (no `actions`), or those actions. */
  remove?: Array<{ resource: string; actions?: string[] }>;
  reason?: string;
}

/** The inputs a deciding policy evaluates, recorded with the activation. */
export interface GovernedPolicyInputs {
  client_id: string;
  subject: { iss: string; sub: string };
  authority_source: AuthoritySourceType;
  intent_hash: string;
  purpose_present: boolean;
  /** The set bounded by the deployment policy, the root ceiling, and the source. */
  authority: AuthorityEntry[];
  /** Only the outputs bound to this activation that the policy consults. */
  model_outputs: RecordedModelOutput[];
}

export type GovernedPolicyDecision =
  | { decision: "approve"; authority: AuthorityEntry[] }
  | { decision: "deny"; reason: string };

/**
 * Remove the named resources or actions; never adds an entry or an action.
 *
 * @spec resource-access#resource-matching, resource-access#subset (#1440): a
 * removal pairs with every entry whose resource set overlaps the resource it
 * names, through the shared matcher ({@link entryOverlapsResource}): an entry
 * naming it, an entry within its tree, and a `prefix` entry whose base
 * contains it. An entry containing the removed resource cannot be split, so
 * the removal applies to the whole entry. That over-removes, which only
 * narrows, where pairing by string equality would leave a descendant's
 * authority standing.
 */
function removeAuthority(
  set: readonly AuthorityEntry[],
  removals: ReadonlyArray<{ resource: string; actions?: string[] }>,
): AuthorityEntry[] {
  const out: AuthorityEntry[] = [];
  for (const entry of set) {
    const hits = removals.filter((r) => entryOverlapsResource(entry, r.resource));
    if (hits.some((r) => r.actions === undefined)) continue;
    // @spec mission#other-types (D1497 F4): an entry naming no action cannot
    // be split by action, so any removal overlapping it removes it whole,
    // which only narrows.
    const named = actionsOf(entry);
    if (named === undefined) {
      if (hits.length === 0) out.push(entry);
      continue;
    }
    const drop = new Set(hits.flatMap((r) => r.actions ?? []));
    const actions = named.filter((a) => !drop.has(a));
    if (actions.length === 0) continue;
    out.push(actions.length === named.length ? entry : { ...entry, actions });
  }
  return out;
}

const sameModel = (a: { id: string; version: string }, b: { id: string; version: string }): boolean =>
  a.id === b.id && a.version === b.version;

/**
 * @spec approval-governance#governed-policy-activation (step 6): evaluate the
 * deciding policy's rules over the recorded inputs. Pure: no clock, no
 * request, no state, so the recorded version over the recorded inputs always
 * reproduces the decision. Every consulted model must have contributed
 * exactly one output; a `refuse` verdict denies; a `remove` narrows. The
 * result is never wider than the input set.
 */
export function evaluateGovernedPolicyRules(
  rules: GovernedPolicyRules,
  inputs: GovernedPolicyInputs,
): GovernedPolicyDecision {
  let authority = inputs.authority;
  for (const model of rules.models ?? []) {
    const outputs = inputs.model_outputs.filter((o) => sameModel(o.model, model));
    if (outputs.length !== 1) return { decision: "deny", reason: "model_input_missing" };
    const [output] = outputs as [RecordedModelOutput];
    if (output.verdict !== "no_objection") return { decision: "deny", reason: "model_refused" };
    if (output.remove?.length) authority = removeAuthority(authority, output.remove);
  }
  if (authority.length === 0) return { decision: "deny", reason: "nothing_activated" };
  if (rules.require_purpose && !inputs.purpose_present) return { decision: "deny", reason: "purpose_required" };
  const refused = new Set(rules.refuse_actions ?? []);
  // @spec mission#other-types (D1497 F4): an entry naming no action may carry
  // a refused action, so where any action is refused it refuses.
  const carriesRefused = (e: AuthorityEntry): boolean => {
    const named = actionsOf(e);
    return named === undefined ? refused.size > 0 : named.some((a) => refused.has(a));
  };
  if (authority.some(carriesRefused)) {
    return { decision: "deny", reason: "refused_action" };
  }
  if (rules.max_entries !== undefined && authority.length > rules.max_entries) {
    return { decision: "deny", reason: "too_many_entries" };
  }
  return { decision: "approve", authority };
}

/**
 * The high-risk classes an Authority Set carries under the root's
 * classification. Only meaningful over a set {@link unclassifiedActions}
 * found complete: an action no class names is unknown, not low-risk.
 */
export function classifyHighRisk(
  set: readonly AuthorityEntry[],
  classification: GovernedPolicyRoot["classification"],
): HighRiskClass[] {
  return HIGH_RISK_CLASSES.filter((c) => {
    const actions = new Set(classification[c] ?? []);
    // @spec mission#other-types (D1497 F4): an entry naming no action may
    // carry an action of any class, so it counts as every high-risk class.
    return set.some((e) => actionsOf(e)?.some((a) => actions.has(a)) ?? true);
  });
}

/**
 * @spec approval-governance#recency-evaluation: the strictest maximum
 * policy-approval age that applies to a Mission carrying these high-risk
 * classes: the default ceiling, lowered for each class to the smaller of the
 * class's ceiling and its exception's age (an exception never lengthens the
 * ceiling). A class with no committed exception admits no policy decision.
 */
function applicableRecencyMaxAge(
  root: GovernedPolicyRoot,
  classes: readonly HighRiskClass[],
): { maxAgeS: number } | { missing: HighRiskClass } {
  let maxAgeS = root.recency.ceilings.default;
  for (const c of classes) {
    const exception = root.recency.exceptions?.[c];
    if (!exception) return { missing: c };
    maxAgeS = Math.min(maxAgeS, exception.max_age_s, root.recency.ceilings[c] ?? Number.POSITIVE_INFINITY);
  }
  return { maxAgeS };
}

/**
 * @spec approval-governance#policy-approval-recency: the actions of these
 * sets the root's classification does not name, under `standard` or a
 * high-risk class. An activation refuses any, rather than reading an unknown
 * action as one that needs no exception.
 */
export function unclassifiedActions(
  sets: ReadonlyArray<readonly AuthorityEntry[]>,
  classification: GovernedPolicyRoot["classification"],
): string[] {
  const known = new Set(Object.values(classification).flatMap((actions) => actions ?? []));
  const unknown = new Set<string>();
  for (const set of sets) {
    for (const e of set) {
      // An entry naming no action under the one rule (another type's may omit
      // `actions`, RFC 9396 Section 2.2) states authority no classification
      // names: unclassified, never one with no unknown action (D1494, D1497).
      if (!namesActions(e)) {
        unknown.add(`an entry of type ${String(e.type)} naming no action`);
        continue;
      }
      for (const a of e.actions) if (!known.has(a)) unknown.add(a);
    }
  }
  return [...unknown].sort();
}

// ---------------------------------------------------------------------------
// Retained governance state.
// ---------------------------------------------------------------------------

/**
 * Why an activation (or a consent) is refused. LOCAL to this module: none is
 * a protocol error code, and none is added to any draft's enumeration.
 */
export type GovernedPolicyRefusal =
  | "not_configured"
  | "approver_not_authorized"
  | "root_not_held"
  | "consent_unavailable"
  | "consent_withdrawn"
  | "consent_unauthenticated"
  | "root_changed"
  | "root_digest_mismatch"
  | "evaluator_changed"
  | "client_not_admitted"
  | "subject_not_admitted"
  | "source_not_admitted"
  | "out_of_root_ceiling"
  | "policy_refused"
  | "approval_in_future"
  | "recency_exceeded"
  | "high_risk_without_exception"
  | "approval_event_used"
  | "unclassified_action"
  | "narrowing_not_permitted"
  // @spec derivation-limits#approval-rendering (#2040, D1278 ruling 1): a
  // consent recorded without the commitment of the disclosure it rendered,
  // with one that no longer matches the root, policy state and per-child
  // figures, or with a per-child figure that could not be shown.
  | "disclosure_required"
  | "disclosure_changed"
  | "per_child_undisclosable";

export class GovernedPolicyError extends Error {
  constructor(
    readonly code: GovernedPolicyRefusal,
    message: string,
    /** The deciding policy's own reason, for `policy_refused`. */
    readonly reason?: string,
  ) {
    super(message);
  }
}

/** A retained human approval of one exact root version. */
export interface GovernedPolicyConsent {
  consent_id: string;
  issuer: string;
  /** The consented root: `id`, `version`, and its `mission-approval-policy` digest. */
  root: ActivationPolicyRef;
  approver: { iss: string; sub: string };
  /** The issuer's own instant at the human's approval, never a caller's value. */
  approved_at: string;
  /** The governance event the human approved the root at; never a Mission's approval event. */
  consent_event_id: string;
  /** Issuer-signed JWS over the consent members above. */
  attestation: string;
  withdrawn_at?: string;
  /**
   * @spec mission#transformation-capabilities (#1503 finding 7, D733): each
   * root ceiling entry's original approved audience, index-aligned with the
   * root's `authority_ceiling`: the audiences the trusted mapping assigned it
   * at this consent, which every activation's entries inherit.
   * Authorization-server state outside the attestation's fixed shape, never
   * on the wire. Absent (a consent recorded before it was retained), it
   * associates no audience with any entry.
   */
  ceiling_audiences?: string[][];
  /**
   * @spec derivation-limits#approval-rendering, derivation-limits#effective-limit
   * (#2040, D1278 ruling 1): each root ceiling entry's per-child derivation
   * figure, index-aligned with the root's `authority_ceiling`, as the
   * disclosure this consent committed rendered it: for an entry whose
   * policy-created children take the deployment's figure, that figure at the
   * consent (`{ finite: n }` or `{ finite: null }`), `null` otherwise. Every
   * activation's entries take it, never a figure read at activation.
   * Authorization-server state outside the attestation's fixed shape, never on
   * the wire. Absent (a consent recorded before it was retained), it retains
   * no figure, and no child is created under an activated entry that takes
   * one until a fresh consent retains it.
   */
  ceiling_child_derivation_maxima?: RetainedChildMaximum[];
}

/** The members an attestation commits, in a fixed shape. */
const attested = (c: Omit<GovernedPolicyConsent, "attestation" | "withdrawn_at">): JsonValue => ({
  consent_id: c.consent_id,
  issuer: c.issuer,
  root: { id: c.root.id, version: c.root.version, digest: c.root.digest },
  approver: { iss: c.approver.iss, sub: c.approver.sub },
  approved_at: c.approved_at,
  consent_event_id: c.consent_event_id,
});

const CONSENT_ATTESTATION_TYP = "mission-governed-policy-consent+jws";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS governed_policy_roots (
  issuer TEXT NOT NULL,
  policy_id TEXT NOT NULL,
  version TEXT NOT NULL,
  digest TEXT NOT NULL,
  content_type TEXT NOT NULL,
  content BLOB NOT NULL,
  PRIMARY KEY (issuer, policy_id, version, digest)
) STRICT;
CREATE TABLE IF NOT EXISTS governed_policy_consents (
  consent_id TEXT PRIMARY KEY,
  issuer TEXT NOT NULL,
  policy_id TEXT NOT NULL,
  version TEXT NOT NULL,
  digest TEXT NOT NULL,
  approver_iss TEXT NOT NULL,
  approver_sub TEXT NOT NULL,
  approved_at TEXT NOT NULL,
  consent_event_id TEXT NOT NULL UNIQUE,
  attestation TEXT NOT NULL,
  withdrawn_at TEXT,
  ceiling_audiences_json TEXT,
  ceiling_child_derivation_maxima_json TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS governed_policy_activations (
  approval_event_id TEXT PRIMARY KEY,
  mission_id TEXT NOT NULL UNIQUE,
  consent_id TEXT NOT NULL,
  deciding_json TEXT NOT NULL,
  inputs_json TEXT NOT NULL,
  capability_resolutions_json TEXT
) STRICT;
`;

/**
 * @spec approval-governance#governed-policy-root: the retained, authenticated
 * governance state on the kernel database: the consented roots' bytes (under
 * their `mission-approval-policy` digest, kept with no pruning, so every
 * Mission's audit horizon is covered), the human consents to them, and each
 * activation's recorded inputs. Rows are written only through the functions
 * below; nothing here reads a request.
 */
export class GovernedPolicyConsentStore {
  constructor(private readonly db: Database) {
    this.db.exec(SCHEMA);
    // @spec mission#transformation-capabilities (#1503 finding 7, D733): a
    // file-backed store created before the ceiling association was retained
    // gains the column with no default and no backfill, so its consents
    // associate no audience (D733 ruling 4) rather than today's mapping.
    const columns = new Set(
      (this.db.prepare("PRAGMA table_info(governed_policy_consents)").all() as Array<{ name: string }>).map((c) => c.name),
    );
    if (!columns.has("ceiling_audiences_json")) {
      this.db.exec("ALTER TABLE governed_policy_consents ADD COLUMN ceiling_audiences_json TEXT");
    }
    // @spec derivation-limits#effective-limit (#2040, D1278 ruling 1): likewise
    // the per-child figures, with no default and no backfill: a consent
    // recorded before them retains no figure, so no child is created under an
    // activated entry that takes one until a fresh consent retains it.
    if (!columns.has("ceiling_child_derivation_maxima_json")) {
      this.db.exec("ALTER TABLE governed_policy_consents ADD COLUMN ceiling_child_derivation_maxima_json TEXT");
    }
  }

  /** A consent by identifier, or undefined. */
  get(consentId: string): GovernedPolicyConsent | undefined {
    const row = this.db.prepare("SELECT * FROM governed_policy_consents WHERE consent_id = ?").get(consentId) as
      | Record<string, unknown>
      | undefined;
    return row ? consentOf(row) : undefined;
  }

  /** The consent recorded for a governance event, or undefined. */
  byConsentEvent(consentEventId: string): GovernedPolicyConsent | undefined {
    const row = this.db
      .prepare("SELECT * FROM governed_policy_consents WHERE consent_event_id = ?")
      .get(consentEventId) as Record<string, unknown> | undefined;
    return row ? consentOf(row) : undefined;
  }

  /** Consents not withdrawn, in a fixed order (latest approval first, then identifier). */
  standing(): GovernedPolicyConsent[] {
    return (
      this.db
        .prepare(
          "SELECT * FROM governed_policy_consents WHERE withdrawn_at IS NULL ORDER BY approved_at DESC, consent_id",
        )
        .all() as Record<string, unknown>[]
    ).map(consentOf);
  }

  /** The retained bytes of a consented root, or undefined. */
  rootSnapshot(issuer: string, root: ActivationPolicyRef): { content_type: string; content: Uint8Array } | undefined {
    const row = this.db
      .prepare(
        "SELECT content_type, content FROM governed_policy_roots WHERE issuer = ? AND policy_id = ? AND version = ? AND digest = ?",
      )
      .get(issuer, root.id, root.version, root.digest) as { content_type: string; content: Buffer } | undefined;
    return row ? { content_type: row.content_type, content: new Uint8Array(row.content) } : undefined;
  }

  /**
   * The recorded inputs and deciding policy of a governed activation, or
   * undefined. `capability_resolutions` is the trusted capability resolution
   * the activation applied to the decided set (null when the deployment
   * configured no resolver), retained so a re-check replays it.
   */
  activation(missionId: string):
    | {
        approval_event_id: string;
        consent_id: string;
        deciding: ActivationPolicyRef;
        inputs: GovernedPolicyInputs;
        capability_resolutions: CapabilitySourceResolution[] | null;
      }
    | undefined {
    const row = this.db.prepare("SELECT * FROM governed_policy_activations WHERE mission_id = ?").get(missionId) as
      | Record<string, string>
      | undefined;
    if (!row) return undefined;
    return {
      approval_event_id: row.approval_event_id as string,
      consent_id: row.consent_id as string,
      deciding: JSON.parse(row.deciding_json as string) as ActivationPolicyRef,
      inputs: JSON.parse(row.inputs_json as string) as GovernedPolicyInputs,
      capability_resolutions: row.capability_resolutions_json
        ? (JSON.parse(row.capability_resolutions_json) as CapabilitySourceResolution[])
        : null,
    };
  }

  insertConsent(c: GovernedPolicyConsent, snapshot: { content_type: string; content: string }): void {
    withTransaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO governed_policy_roots (issuer, policy_id, version, digest, content_type, content)
           VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
        )
        .run(c.issuer, c.root.id, c.root.version, c.root.digest, snapshot.content_type, Buffer.from(snapshot.content, "utf8"));
      this.db
        .prepare(
          `INSERT INTO governed_policy_consents (consent_id, issuer, policy_id, version, digest, approver_iss,
             approver_sub, approved_at, consent_event_id, attestation, ceiling_audiences_json,
             ceiling_child_derivation_maxima_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          c.consent_id,
          c.issuer,
          c.root.id,
          c.root.version,
          c.root.digest,
          c.approver.iss,
          c.approver.sub,
          c.approved_at,
          c.consent_event_id,
          c.attestation,
          c.ceiling_audiences ? JSON.stringify(c.ceiling_audiences) : null,
          c.ceiling_child_derivation_maxima ? JSON.stringify(c.ceiling_child_derivation_maxima) : null,
        );
    });
  }

  withdraw(consentId: string, at: string): boolean {
    return (
      this.db
        .prepare("UPDATE governed_policy_consents SET withdrawn_at = ? WHERE consent_id = ? AND withdrawn_at IS NULL")
        .run(at, consentId).changes === 1
    );
  }

  retainActivationInCallerTx(row: {
    approval_event_id: string;
    mission_id: string;
    consent_id: string;
    deciding: ActivationPolicyRef;
    inputs: GovernedPolicyInputs;
    capability_resolutions: CapabilitySourceResolution[] | null;
  }): void {
    if (!this.db.inTransaction) {
      throw new Error("governed activation inputs are retained only inside the Mission's creation transaction");
    }
    this.db
      .prepare(
        `INSERT INTO governed_policy_activations (approval_event_id, mission_id, consent_id, deciding_json, inputs_json,
           capability_resolutions_json)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        row.approval_event_id,
        row.mission_id,
        row.consent_id,
        JSON.stringify(row.deciding),
        JSON.stringify(row.inputs),
        row.capability_resolutions ? JSON.stringify(row.capability_resolutions) : null,
      );
  }
}

function consentOf(row: Record<string, unknown>): GovernedPolicyConsent {
  return {
    consent_id: row.consent_id as string,
    issuer: row.issuer as string,
    root: { id: row.policy_id as string, version: row.version as string, digest: row.digest as string },
    approver: { iss: row.approver_iss as string, sub: row.approver_sub as string },
    approved_at: row.approved_at as string,
    consent_event_id: row.consent_event_id as string,
    attestation: row.attestation as string,
    ...(row.withdrawn_at ? { withdrawn_at: row.withdrawn_at as string } : {}),
    ...ceilingAudiencesOf(row.ceiling_audiences_json),
    // @spec derivation-limits#effective-limit (#2040): absent where none is
    // stored or it cannot be read (fail closed), never re-derived.
    ...ceilingChildMaximaOf(row.ceiling_child_derivation_maxima_json),
  };
}

/** @spec derivation-limits#effective-limit (#2040): the stored per-child figures, or no member. */
function ceilingChildMaximaOf(text: unknown): { ceiling_child_derivation_maxima?: RetainedChildMaximum[] } {
  const figures = retainedChildMaximaOf(text);
  return figures ? { ceiling_child_derivation_maxima: figures } : {};
}

/**
 * @spec mission#transformation-capabilities (D733): the stored ceiling
 * association, or no member where none is stored or it is not an array of
 * string arrays (fail closed: never re-derived from a later mapping).
 */
function ceilingAudiencesOf(text: unknown): { ceiling_audiences?: string[][] } {
  if (typeof text !== "string" || text === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {};
  }
  const valid = Array.isArray(parsed) && parsed.every((a) => Array.isArray(a) && a.every((aud) => typeof aud === "string"));
  return valid ? { ceiling_audiences: parsed as string[][] } : {};
}

const b64 = (s: string): string => Buffer.from(s, "utf8").toString("base64url");

function signConsent(kernel: MissionKernel, c: Omit<GovernedPolicyConsent, "attestation" | "withdrawn_at">): string {
  const signer = kernel.statusSigner();
  const input = `${b64(canonicalize({ alg: "ES256", kid: signer.kid, typ: CONSENT_ATTESTATION_TYP }))}.${b64(canonicalize(attested(c)))}`;
  return `${input}.${signer.sign(input).toString("base64url")}`;
}

/** The `kid` an attestation's protected header names, or undefined. */
function attestationKid(attestation: string): unknown {
  try {
    return (JSON.parse(Buffer.from(attestation.split(".")[0] as string, "base64url").toString("utf8")) as Record<string, unknown>).kid;
  } catch {
    return undefined;
  }
}

/**
 * @spec #831 B2: how many governed-policy consents not withdrawn carry an
 * attestation under `kid`, in the kernel store at `file`, read without
 * writing. Retiring that Status generation would leave them unverifiable,
 * so retirement refuses while any stands. A store with no consent table
 * holds none.
 */
export function standingConsentsAttestedUnder(file: string, kid: string): number {
  const db = openStoreReadOnly(file);
  try {
    const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'governed_policy_consents'").get();
    if (!table) return 0;
    const rows = db.prepare("SELECT attestation FROM governed_policy_consents WHERE withdrawn_at IS NULL").all() as Array<{
      attestation: string;
    }>;
    return rows.filter((r) => attestationKid(r.attestation) === kid).length;
  } finally {
    db.close();
  }
}

/** True when the consent row still carries the issuer's attestation over exactly its members. */
function consentAuthentic(kernel: MissionKernel, c: GovernedPolicyConsent): boolean {
  const parts = c.attestation.split(".");
  if (parts.length !== 3) return false;
  const [h, p, s] = parts as [string, string, string];
  // @spec #831 B2: the key the header names, among the Status generations
  // the AS still accepts, so a consent signed before a rotation still verifies.
  const kid = attestationKid(c.attestation);
  const key = typeof kid === "string" ? kernel.statusVerificationKeyFor(kid) : undefined;
  if (!key) return false;
  const ok = verify("sha256", Buffer.from(`${h}.${p}`, "utf8"), { key, dsaEncoding: "ieee-p1363" }, Buffer.from(s, "base64url"));
  return ok && Buffer.from(p, "base64url").toString("utf8") === canonicalize(attested(c));
}

function requireConfig(kernel: MissionKernel): GovernedPolicyApprovalConfig {
  const config = kernel.governedPolicyApproval();
  if (!config) throw new GovernedPolicyError("not_configured", "governed policy approval is not configured");
  return config;
}

/** Whether `approver` is a human this deployment authorizes to approve root `id`, now. */
function approverAuthorized(
  kernel: MissionKernel,
  config: GovernedPolicyApprovalConfig,
  rootId: string,
  approver: { iss: string; sub: string },
): boolean {
  const issuer = kernel.authoritySourceOptions().authoritySourceCatalog.principalIssuer;
  return approver.iss === issuer && (config.approvers[rootId] ?? []).includes(approver.sub);
}

/**
 * @spec derivation-limits#approval-rendering, derivation-limits#effective-limit,
 * child-delegation#subtree-rendering (#2040, D1278 ruling 1): what the
 * deployment's governance surface renders at the human approval of an exact
 * root version, before the human approves, and the commitment that approval
 * hands back to {@link recordGovernedPolicyConsent}. A read: nothing is
 * written.
 * - `instance`: the rule that establishes the `derivation_limit` of each
 *   Mission the root activates: its own request under the deployment's
 *   ceiling; the root commits no maximum, so no finite maximum is guaranteed.
 * - `child_grants`: for each delegable root ceiling entry, the subtree
 *   figures and the per-child rule and maximum, from the reader every
 *   approval surface uses: the maximum its `child_creation_policy` states, or,
 *   for an entry committing none, the deployment's per-child figure now,
 *   which the consent retains; or why it cannot be shown.
 * - `child_derivation_maxima`: the figures the consent retains, index-aligned
 *   with the root's `authority_ceiling`.
 * - `commitment`: over the exact root (its `id`, `version` and the digest of
 *   the bytes held), whether Derivation Limits is implemented, and, for each
 *   delegable entry, the committed policy state its figure comes from (the
 *   maximum a held policy states, why one cannot be read, or the deployment
 *   figure shown). The lines are a rendering of exactly these.
 */
export interface GovernedPolicyConsentDisclosure {
  root: ActivationPolicyRef;
  instance: string[];
  child_grants: ChildGrantDisclosure[];
  child_derivation_maxima: RetainedChildMaximum[];
  commitment: string;
}

/** The disclosure of `root` as this issuer holds it now. Throws `not_configured` or `root_not_held`. */
export function governedPolicyConsentDisclosure(
  kernel: MissionKernel,
  root: { id: string; version: string },
): GovernedPolicyConsentDisclosure {
  const config = requireConfig(kernel);
  const held = Object.hasOwn(config.roots, root.id) ? config.roots[root.id] : undefined;
  if (!held || held.version !== root.version) {
    throw new GovernedPolicyError("root_not_held", `governed policy ${root.id} version ${root.version} is not a root this issuer holds`);
  }
  return disclosureOf(kernel, root.id, held);
}

function disclosureOf(kernel: MissionKernel, id: string, held: RegisteredActivationPolicy): GovernedPolicyConsentDisclosure {
  const issuer = kernel.issuerId();
  const { authority_ceiling: ceiling } = parseGovernedPolicyRoot(held.content);
  const ref: ActivationPolicyRef = { id, version: held.version, digest: approvalPolicyDigest(issuer, held) };
  const derivationLimits = kernel.derivationLimitsEnabled();
  const figures = kernel.establishedChildMaxima(ceiling);
  const policyHeld = (r: ActivationPolicyRef) => verifiedActivationPolicy(issuer, kernel.activationPolicies(), r);
  const child_grants = childGrantDisclosures(ceiling, {
    ...(derivationLimits ? {} : { derivationLimits: false }),
    figures,
    held: policyHeld,
  });
  const perChild = ceiling.map((entry, i) => {
    const grant = entry.delegation?.children as { child_creation_policy?: ActivationPolicyRef } | undefined;
    if (!grant) return null;
    const committed = committedPerChildMaximum(grant, policyHeld);
    return committed.source === "deployment" ? { source: "deployment", maximum: figures[i] ?? null } : committed;
  });
  const committed = canonicalize({ root: ref, derivation_limits: derivationLimits, per_child: perChild } as unknown as JsonValue);
  return {
    root: ref,
    instance: derivationLimits ? standingConsentLines(NO_FINITE_MAXIMUM, "governed Mission") : [],
    child_grants,
    child_derivation_maxima: figures,
    commitment: `sha-256:${createHash("sha256").update(committed).digest("base64url")}`,
  };
}

/**
 * @spec approval-governance#governed-policy-root: record a human's approval
 * of an exact root version, from the deployment's authenticated governance
 * surface: the caller has authenticated `approver` and hands over the
 * principal, the root it approved by `id` and `version`, and the governance
 * event. The issuer refuses an approver not authorized for that root and a
 * root it does not hold at that version, mints the root's
 * `mission-approval-policy` digest over the bytes it holds, retains those
 * bytes, and stamps the approval instant from its own clock. Idempotent on
 * `consentEventId`.
 */
export function recordGovernedPolicyConsent(
  kernel: MissionKernel,
  input: {
    root: { id: string; version: string };
    approver: { iss: string; sub: string };
    consentEventId: string;
    /**
     * @spec derivation-limits#approval-rendering (#2040, D1278 ruling 1): the
     * `commitment` of the {@link governedPolicyConsentDisclosure} the
     * governance surface rendered to this approver. REQUIRED: a consent is
     * recorded only for the root, policy state and per-child figures it
     * commits, and they are the ones retained.
     */
    disclosure: string;
  },
): GovernedPolicyConsent {
  const config = requireConfig(kernel);
  const approver = kernel.assertDeploymentPrincipal(input.approver, "approver");
  const existing = kernel.governedPolicyConsents.byConsentEvent(input.consentEventId);
  if (existing) return existing;
  if (!approverAuthorized(kernel, config, input.root.id, approver)) {
    throw new GovernedPolicyError(
      "approver_not_authorized",
      `${approver.sub} is not authorized to approve governed policy ${input.root.id}`,
    );
  }
  const held = Object.hasOwn(config.roots, input.root.id) ? config.roots[input.root.id] : undefined;
  if (!held || held.version !== input.root.version) {
    throw new GovernedPolicyError(
      "root_not_held",
      `governed policy ${input.root.id} version ${input.root.version} is not a root this issuer holds`,
    );
  }
  const heldRoot = parseGovernedPolicyRoot(held.content);
  // @spec derivation-limits#approval-rendering, derivation-limits#effective-limit
  // (#2040, D1278 ruling 1): the human approved what the governance surface
  // rendered. The consent is recorded only with the commitment of that
  // disclosure, and only while it still matches the exact root, the policy
  // state it commits and the per-child figures, read now; otherwise it is
  // refused before anything is written. A per-child figure that could not be
  // shown refuses it too, as at every other approval surface (#2047), where
  // the deployment implements Derivation Limits.
  if (typeof input.disclosure !== "string" || input.disclosure.length === 0) {
    throw new GovernedPolicyError(
      "disclosure_required",
      `a consent to governed policy ${input.root.id} carries the commitment of the disclosure rendered to its approver`,
    );
  }
  const disclosure = disclosureOf(kernel, input.root.id, held);
  if (disclosure.commitment !== input.disclosure) {
    throw new GovernedPolicyError(
      "disclosure_changed",
      `the disclosure of governed policy ${input.root.id} changed since it was rendered; render it again`,
    );
  }
  const undisclosed = kernel.derivationLimitsEnabled()
    ? disclosure.child_grants.find((g) => g.undisclosed)?.undisclosed
    : undefined;
  if (undisclosed) throw new GovernedPolicyError("per_child_undisclosable", undisclosed);
  const issuer = kernel.issuerId();
  const unsigned = {
    consent_id: `gpc_${randomBytes(16).toString("base64url")}`,
    issuer,
    root: { id: input.root.id, version: held.version, digest: approvalPolicyDigest(issuer, held) },
    approver,
    approved_at: kernel.nowDate().toISOString(),
    consent_event_id: input.consentEventId,
  };
  // @spec mission#transformation-capabilities (D733 ruling 2): the human's
  // approval of the root is the approval event every activation draws on, so
  // the root ceiling's association is retained here, beside the attestation.
  const ceilingAudiences = kernel.mappedEntryAudiences(heldRoot.authority_ceiling);
  const consent: GovernedPolicyConsent = {
    ...unsigned,
    attestation: signConsent(kernel, unsigned),
    ...(ceilingAudiences ? { ceiling_audiences: ceilingAudiences } : {}),
    // @spec derivation-limits#effective-limit (#2040, D1278 ruling 1): the
    // per-child figures the committed disclosure rendered, retained.
    ceiling_child_derivation_maxima: disclosure.child_derivation_maxima,
  };
  try {
    kernel.governedPolicyConsents.insertConsent(consent, held);
  } catch (e) {
    if (e instanceof UniqueViolationError) {
      const winner = kernel.governedPolicyConsents.byConsentEvent(input.consentEventId);
      if (winner) return winner;
    }
    throw e;
  }
  return consent;
}

/**
 * @spec approval-governance#governed-policy-activation: withdraw a standing
 * consent: every later activation under it is refused at step 1. A Mission
 * already activated keeps its ordinary lifecycle; nothing here touches one.
 */
export function withdrawGovernedPolicyConsent(kernel: MissionKernel, consentId: string): boolean {
  return kernel.governedPolicyConsents.withdraw(consentId, kernel.nowDate().toISOString());
}

// ---------------------------------------------------------------------------
// Activation.
// ---------------------------------------------------------------------------

/** One governed activation request, as the issuer hands it over (never the client). */
export interface GovernedActivationInput {
  /** The standing consent the issuer selected; a client never names one. */
  consentId: string;
  /** This instance's approval event, allocated once per pending proposal. */
  approvalEventId: string;
  intent: MissionIntent;
  proposedAuthority?: AuthorityEntry[];
  /** The authenticated client that requested this activation. */
  clientId: string;
  /** Model outputs gathered for this activation: recorded inputs only. */
  modelOutputs?: readonly RecordedModelOutput[];
  /**
   * @spec mission#intent-submission-evidence, mission#submission-processing
   * (step 8): the Intent Submission Evidence facts the issuer verified for
   * this activation, recorded on the Mission as `submission_evidence`
   * (provenance outside every anchor), as a direct approval records them.
   */
  submissionEvidence?: readonly IntentSubmissionEvidenceFact[];
}

export interface GovernedActivation {
  mission: MissionRecord;
  record: ApprovalGovernanceRecord;
}

/** The deciding policy and its rules, resolved for a consented root. */
interface Deciding {
  ref: ActivationPolicyRef;
  rules: GovernedPolicyRules;
  /** The evaluator snapshot to retain, when a separate evaluator decides. */
  evaluator?: RegisteredActivationPolicy;
}

/**
 * @spec approval-governance#governed-policy-activation: steps 1 to 3: the
 * standing consent from retained, authenticated state; the human's authority
 * over the exact root version and its approval instant; the root's digest
 * recomputed over the retained snapshot and matched against the root this
 * issuer currently holds; and a separate evaluator's digest over the exact
 * snapshot evaluated.
 */
function resolveConsentedRoot(
  kernel: MissionKernel,
  config: GovernedPolicyApprovalConfig,
  consentId: string,
): { consent: GovernedPolicyConsent; root: GovernedPolicyRoot; deciding: Deciding } {
  const issuer = kernel.issuerId();
  // Step 1.
  const consent = kernel.governedPolicyConsents.get(consentId);
  if (!consent || consent.issuer !== issuer) {
    throw new GovernedPolicyError("consent_unavailable", "no retained standing consent by that identifier");
  }
  if (consent.withdrawn_at !== undefined) {
    throw new GovernedPolicyError("consent_withdrawn", `standing consent ${consentId} was withdrawn`);
  }
  // Step 2: the retained bytes reproduce the committed digest, under the
  // root's own `mission-approval-policy` domain; the retained consent is the
  // issuer's own, unaltered (its human, root, and approval instant); its human
  // is still authorized for this root; and the root this issuer holds now is
  // exactly that root.
  const retained = kernel.governedPolicyConsents.rootSnapshot(issuer, consent.root);
  if (!retained || approvalPolicyDigest(issuer, retained) !== consent.root.digest) {
    throw new GovernedPolicyError("root_digest_mismatch", `the retained root ${consent.root.id} does not reproduce its digest`);
  }
  if (!consentAuthentic(kernel, consent)) {
    throw new GovernedPolicyError("consent_unauthenticated", `standing consent ${consentId} does not verify`);
  }
  if (!approverAuthorized(kernel, config, consent.root.id, consent.approver)) {
    throw new GovernedPolicyError(
      "approver_not_authorized",
      `${consent.approver.sub} is no longer authorized to approve governed policy ${consent.root.id}`,
    );
  }
  const held = Object.hasOwn(config.roots, consent.root.id) ? config.roots[consent.root.id] : undefined;
  if (!held || held.version !== consent.root.version || approvalPolicyDigest(issuer, held) !== consent.root.digest) {
    throw new GovernedPolicyError(
      "root_changed",
      `governed policy ${consent.root.id} is no longer the version and bytes the human approved`,
    );
  }
  const root = parseGovernedPolicyRoot(retained.content);
  // Step 3: the deciding policy is the root itself or the one evaluator it
  // commits, verified under the evaluator's own digest domain.
  if (root.evaluator) {
    const snapshot = verifiedActivationPolicy(issuer, kernel.activationPolicies(), root.evaluator);
    if (!snapshot) {
      throw new GovernedPolicyError(
        "evaluator_changed",
        `evaluator ${root.evaluator.id} no longer matches the digest the root commits`,
      );
    }
    let rules: GovernedPolicyRules;
    try {
      rules = parseGovernedPolicyRules(JSON.parse(snapshot.content), "evaluator");
    } catch {
      throw new GovernedPolicyError("evaluator_changed", `evaluator ${root.evaluator.id} is not a rules document`);
    }
    return { consent, root, deciding: { ref: root.evaluator, rules, evaluator: snapshot } };
  }
  return { consent, root, deciding: { ref: consent.root, rules: root.rules as GovernedPolicyRules } };
}

/**
 * @spec approval-governance#governed-policy-activation (step 4): the Subject
 * is established by the issuer, never taken from the client: the one Subject
 * the root admits for which this client resolves a trusted source. None, or
 * more than one, establishes nothing.
 */
function establishSubject(kernel: MissionKernel, root: GovernedPolicyRoot, clientId: string): { iss: string; sub: string } {
  const iss = kernel.authoritySourceOptions().authoritySourceCatalog.principalIssuer;
  const resolvable = root.admits.subjects.filter((sub) => {
    try {
      kernel.resolveAuthoritySource({ clientId, subject: { iss, sub } });
      return true;
    } catch {
      return false;
    }
  });
  if (resolvable.length !== 1) {
    throw new GovernedPolicyError(
      "subject_not_admitted",
      resolvable.length === 0
        ? `no Subject the root admits resolves a source for client ${clientId}`
        : `the root admits several Subjects for client ${clientId}`,
    );
  }
  return { iss, sub: resolvable[0] as string };
}

/** Steps 1 to 5, resolved once for an activation (or a preview of one). */
interface PreparedActivation {
  consent: GovernedPolicyConsent;
  root: GovernedPolicyRoot;
  deciding: Deciding;
  actor: { iss: string; sub: string };
  subject: { iss: string; sub: string };
  resolvedSource: ReturnType<MissionKernel["establishAuthoritySource"]>;
  proposal?: AuthorityEntry[];
  /** The set bounded by the deployment policy, the root ceiling, and the source. */
  bounded: AuthorityEntry[];
  /**
   * @spec resource-access#delegate-eligibility: each bounded entry's
   * eligibility origin from both derivations, index-aligned with `bounded`.
   */
  boundedProvenance: RetainedOrigin[];
  /**
   * @spec child-delegation#fanout (#1304): each bounded entry's child-actor
   * origin from both derivations, kept apart, index-aligned with `bounded`.
   */
  boundedChildActorProvenance: RetainedOrigin[];
  intentHash: string;
  boundedHash: string;
}

/**
 * @spec approval-governance#governed-policy-activation: steps 1 to 5: the
 * consented root and deciding policy (steps 1 to 3); the requesting client,
 * the issuer-established Subject, and the source, each admitted by the root,
 * with the source gates run for the consenting human as activator (step 4);
 * and the Authority Set derived under the deployment policy and the proposal,
 * then bounded by the root's authority ceiling (the template double
 * intersection), with the source ceiling refusing rather than narrowing
 * (step 5).
 */
/** The entry without its `resource_contract`. */
const unpinned = ({ resource_contract: _ref, ...entry }: AuthorityEntry): AuthorityEntry => entry as AuthorityEntry;

/**
 * @spec resource-access#resource-contract (#249, D875): whether every
 * bounded entry falls within a root ceiling entry. A root entry carrying a
 * reference requires the same one, fixed by the root's consent; a root entry
 * carrying none bounds authority irrespective of reference, as a policy
 * ceiling does, since the adjudication is a new approval that assembled the
 * reference from configuration.
 */
function withinRootCeiling(bounded: readonly AuthorityEntry[], ceiling: readonly AuthorityEntry[]): boolean {
  return bounded.every((b) => ceiling.some((c) => isSubsetEntry(c.resource_contract === undefined ? unpinned(b) : b, c)));
}

function prepareGovernedActivation(
  kernel: MissionKernel,
  config: GovernedPolicyApprovalConfig,
  input: Pick<GovernedActivationInput, "consentId" | "intent" | "proposedAuthority" | "clientId">,
): PreparedActivation {
  const issuer = kernel.issuerId();
  // Steps 1 to 3.
  const { consent, root, deciding } = resolveConsentedRoot(kernel, config, input.consentId);
  // The activation actor is the requesting client, never the consenting human.
  const actor = { iss: issuer, sub: input.clientId };
  if (actor.iss === consent.approver.iss && actor.sub === consent.approver.sub) {
    throw new GovernedPolicyError("client_not_admitted", "the activation actor cannot be the consenting human");
  }

  // Step 4.
  if (!root.admits.clients.includes(input.clientId)) {
    throw new GovernedPolicyError("client_not_admitted", `client ${input.clientId} is not admitted by root ${consent.root.id}`);
  }
  const subject = establishSubject(kernel, root, input.clientId);
  const resolvedSource = kernel.establishAuthoritySource({ clientId: input.clientId, subject, approver: consent.approver });
  if (!root.admits.authority_sources.includes(resolvedSource.provenance.type)) {
    throw new GovernedPolicyError(
      "source_not_admitted",
      `authority source ${resolvedSource.provenance.type} is not admitted by root ${consent.root.id}`,
    );
  }

  // Step 5.
  const proposal = input.proposedAuthority?.length ? input.proposedAuthority : undefined;
  const first = kernel.deriveWithProvenance(input.intent, proposal);
  const derived = first.entries;
  // Step 7 classifies the whole derived Mission from trusted, complete
  // classification: every action proposed or derived must be one the root
  // classifies, so no unknown action reaches the activation as low-risk.
  const unknown = unclassifiedActions([proposal ?? [], derived], root.classification);
  if (unknown.length > 0) {
    throw new GovernedPolicyError(
      "unclassified_action",
      `root ${consent.root.id} does not classify ${unknown.join(", ")}`,
    );
  }
  let bounded: AuthorityEntry[];
  // @spec resource-access#delegate-eligibility: the root-ceiling derivation
  // keeps the policy derivation's origins and adds the root ceiling's.
  let boundedProvenance: RetainedOrigin[];
  let boundedChildActorProvenance: RetainedOrigin[];
  try {
    ({
      entries: bounded,
      provenance: boundedProvenance,
      childActorProvenance: boundedChildActorProvenance,
    } = deriveAuthoritySetWithProvenance(
      input.intent,
      { policy_version: consent.root.version, ceiling: root.authority_ceiling },
      derived,
      first.provenance,
      first.childActorProvenance,
      undefined,
      kernel.narrowingDeclaration(),
      kernel.deploymentTypes(),
    ));
  } catch (e) {
    if (e instanceof IntentError) {
      throw new GovernedPolicyError("out_of_root_ceiling", `the proposal yields no authority within root ${consent.root.id}`);
    }
    throw e;
  }
  // @spec resource-access#resource-contract (#249, D875): governed
  // adjudication is a new approval, so the bounded set's references are
  // assembled from configuration BEFORE anything evaluates it: the governing
  // policy and any model judge the referenced entries, and `boundedHash`, the
  // committed Authority Set and every re-check carry the same reference. A
  // carried reference configuration does not name as current refuses: a new
  // approval meets the current-reference rule.
  bounded = assembleResourceContracts(bounded, kernel.resourceContracts());
  // The policy-derived half compares without references (a policy ceiling
  // need not carry one); the root ceiling half per withinRootCeiling.
  if (!isSubsetSet(bounded.map(unpinned), derived.map(unpinned)) || !withinRootCeiling(bounded, root.authority_ceiling)) {
    throw new Error("governed activation violated the root-ceiling intersection invariant");
  }
  kernel.assertAuthorityWithinSource(resolvedSource, bounded);
  return {
    consent,
    root,
    deciding,
    actor,
    subject,
    resolvedSource,
    ...(proposal ? { proposal } : {}),
    bounded,
    boundedProvenance,
    boundedChildActorProvenance,
    intentHash: intentHash(issuer, input.intent as never),
    boundedHash: authorityHash(issuer, bounded as never),
  };
}

/**
 * @spec approval-governance#governed-policy-activation: what a model is
 * asked to evaluate for one activation: the approval event, the Intent
 * commitment, and the bounded Authority Set with its commitment. A model
 * output counts at activation only when it is bound to exactly these.
 * Running steps 1 to 5 here also refuses early what the activation would.
 */
export function previewGovernedActivation(
  kernel: MissionKernel,
  input: Pick<GovernedActivationInput, "consentId" | "approvalEventId" | "intent" | "proposedAuthority" | "clientId">,
): { approval_event_id: string; intent_hash: string; authority: AuthorityEntry[]; authority_hash: string } {
  const prepared = prepareGovernedActivation(kernel, requireConfig(kernel), input);
  return {
    approval_event_id: input.approvalEventId,
    intent_hash: prepared.intentHash,
    authority: prepared.bounded,
    authority_hash: prepared.boundedHash,
  };
}

/**
 * @spec approval-governance#governed-policy-activation: activate one Mission
 * under `governed_policy`, running the nine checks in order at the atomic
 * creation commit. A refusal at any step creates no Mission and no record.
 * Retried or concurrent activations of one approval event resolve to the one
 * Mission and the one record that event committed.
 */
export function activateGovernedPolicy(kernel: MissionKernel, input: GovernedActivationInput): GovernedActivation {
  const config = requireConfig(kernel);
  const issuer = kernel.issuerId();
  // A committed activation of this event is returned as committed: the one
  // Mission and the one record, never a second evaluation.
  const committed = committedActivation(kernel, input.approvalEventId);
  if (committed) return committed;

  // Steps 1 to 5.
  const prepared = prepareGovernedActivation(kernel, config, input);
  const { consent, root, deciding, actor, subject, resolvedSource, proposal, bounded } = prepared;
  const iHash = prepared.intentHash;
  const boundedHash = prepared.boundedHash;

  // Step 6: evaluate the deciding policy over recorded inputs. Only model
  // outputs bound to THIS approval event, Intent, and evaluated set count; an
  // output captured for another activation is not an input here.
  const createdAt = kernel.nowDate().toISOString();
  const consulted = deciding.rules.models ?? [];
  const inputs: GovernedPolicyInputs = {
    client_id: input.clientId,
    subject,
    authority_source: resolvedSource.provenance.type,
    intent_hash: iHash,
    purpose_present: typeof input.intent.purpose === "string" && input.intent.purpose.length > 0,
    authority: bounded,
    model_outputs: (input.modelOutputs ?? []).filter(
      (o) =>
        o.approval_event_id === input.approvalEventId &&
        o.intent_hash === iHash &&
        o.authority_hash === boundedHash &&
        consulted.some((m) => sameModel(m, o.model)),
    ),
  };
  const decision = evaluateGovernedPolicyRules(deciding.rules, inputs);
  if (decision.decision !== "approve") {
    throw new GovernedPolicyError("policy_refused", `the deciding policy refused: ${decision.reason}`, decision.reason);
  }
  // A model input narrows or refuses; it never widens. Structural, not trusted.
  if (!isSubsetSet(decision.authority, bounded)) {
    throw new Error("governed policy evaluation widened the bounded set");
  }
  // @spec mission#transformation-capabilities, resource-access#qualified-narrowing
  // (#1377, D1025): a model input that removes some of an entry's actions
  // modifies it, which only a declared `narrowing` permits. Where the
  // declaration does not permit it for the pair, every entry the policy
  // activates must equal its bounded entry, or nothing is committed.
  if (!isSubsetSetUnder(kernel.narrowingDeclaration(), decision.authority, bounded)) {
    throw new GovernedPolicyError(
      "narrowing_not_permitted",
      "the deciding policy narrowed an entry the narrowing declaration does not let the issuer narrow",
    );
  }
  // The trusted capability resolution runs against CURRENT trusted state, and
  // what it returned is retained with the activation so a re-check replays
  // it rather than resolving again.
  const capability = recordingResolution(kernel.authoritySourceOptions().capabilityResolver);
  const final = resolveFreshCapabilitySources(decision.authority, capability.resolver);
  // @spec resource-access#delegate-eligibility: the deciding policy may narrow
  // the bounded set, so each final entry keeps the origin of every bounded
  // entry it falls within.
  const finalProvenance = inheritOrigins(
    final,
    final.map((): RetainedOrigin => "list"),
    bounded.map((entry, i) => ({ entry, origin: prepared.boundedProvenance[i] ?? null })),
  );
  // @spec child-delegation#fanout (#1304): the child-actor origins the same way.
  const finalChildActorProvenance = inheritChildActorOrigins(
    final,
    final.map((): RetainedOrigin => "list"),
    bounded.map((entry, i) => ({ entry, origin: prepared.boundedChildActorProvenance[i] ?? null })),
  );
  const expiresAt = kernel.resolveEffectiveExpiry({
    requested: input.intent.expires_at,
    createdAt,
    ceilings: { governedPolicy: { maxLifetimeS: root.lifetime.max_lifetime_s } },
  });

  // Step 7: policy-approval recency across the whole derived Mission. The
  // evaluation instant is this creation instant.
  const nowMs = Date.parse(createdAt);
  const approvedMs = Date.parse(consent.approved_at);
  const skewMs = root.recency.clock_skew_s * 1000;
  if (approvedMs > nowMs + skewMs) {
    throw new GovernedPolicyError("approval_in_future", "the root approval instant is later than the evaluation instant");
  }
  const applicable = applicableRecencyMaxAge(root, classifyHighRisk(final, root.classification));
  if ("missing" in applicable) {
    throw new GovernedPolicyError(
      "high_risk_without_exception",
      `the Mission carries ${applicable.missing} and root ${consent.root.id} commits no exception admitting a policy decision for it`,
    );
  }
  const { maxAgeS } = applicable;
  if (nowMs - approvedMs > maxAgeS * 1000) {
    throw new GovernedPolicyError(
      "recency_exceeded",
      `the root approval is older than the applicable ${maxAgeS}s ceiling`,
    );
  }

  // Step 8: the record and every assertion bind to this approval event and
  // these anchors.
  const aHash = authorityHash(issuer, final as never);
  const basis: ApprovalBasisGovernedPolicy = {
    type: "governed_policy",
    consent_principal: consent.approver,
    approved_at: consent.approved_at,
    root_commitment: consent.root.digest,
    activation: { approval_event_id: input.approvalEventId, policy: deciding.ref },
    activation_actor: actor,
    adjudication: {
      kind: "policy",
      policy: { id: deciding.ref.id, version: deciding.ref.version },
      governance_record: true,
    },
  };
  const id = newMissionId();
  const record: MissionRecord = {
    id,
    issuer,
    state: "active",
    intent: input.intent,
    ...(proposal ? { proposed_authority: proposal } : {}),
    authority_set: final,
    eligibility_provenance: finalProvenance,
    child_actor_provenance: finalChildActorProvenance,
    // @spec derivation-limits#effective-limit, derivation-limits#approval-rendering
    // (#2026, #2040, D1278 ruling 1): an activation carries no earlier
    // Mission's authority; all of it is added from the root ceiling, so each
    // entry whose policy-created children take the deployment's figure takes
    // the strictest figure the consent rendered and retained for the root
    // ceiling entries it falls in, never one read at this activation. Under a
    // consent recorded before the figure was retained it is unknown, so no
    // child is created under it until a fresh consent.
    child_derivation_maxima: inheritedChildMaxima(final, [], {
      references: childMaximumReferences(root.authority_ceiling, consent.ceiling_child_derivation_maxima),
    }),
    intent_hash: iHash,
    ...(proposal ? { proposal_hash: proposalHash(issuer, proposal as never) } : {}),
    authority_hash: aHash,
    subject,
    approval_basis: basis,
    authority_source: resolvedSource.provenance,
    client_id: input.clientId,
    policy_version: kernel.policyVersion(),
    approval_event_id: input.approvalEventId,
    created_at: createdAt,
    expires_at: expiresAt,
    version: 1,
    derivation_limit: kernel.resolveDerivationLimit(input.intent.requested_derivation_limit),
    ...(input.submissionEvidence?.length ? { submission_evidence: [...input.submissionEvidence] } : {}),
    derivation_count: 0,
    grant_id: null,
    status_list_idx: null,
  };
  const assertions: AgrAssertion[] = [
    {
      assertion_id: "ast_policy",
      principal: consent.approver,
      kind: "policy",
      decision: "approve",
      decided_at: createdAt,
      authority: { policy_id: deciding.ref.id, version: deciding.ref.version, approved_at: consent.approved_at },
    },
    ...inputs.model_outputs.map(
      (o, i): AgrAssertion => ({
        assertion_id: `ast_model_${i + 1}`,
        principal: { iss: issuer, sub: `model:${o.model.id}` },
        kind: "service",
        decision: "approve",
        decided_at: createdAt,
        // The model is the whole logic here, so the logic pair names it too.
        authority: {
          logic_id: o.model.id,
          logic_version: o.model.version,
          model_id: o.model.id,
          model_version: o.model.version,
        },
        ...(o.remove?.length ? { reason: "narrowed" } : {}),
      }),
    ),
  ];
  const unsigned: UnsignedApprovalGovernanceRecord = {
    approval_event_id: input.approvalEventId,
    mission: { issuer, intent_hash: iHash, authority_hash: aHash },
    approval_policy: consent.root,
    assertions,
    evaluation: { decision: "approved", evaluated_at: createdAt, contributing: assertions.map((a) => a.assertion_id) },
  };
  assertGovernedPolicyRecord(unsigned, basis);

  // @spec mission-base#creation-paths, mission-base#lineage (#2095, D1411):
  // an activation has no predecessor, so the ordinary rules for its client
  // now, before anything is signed or written.
  const renewal = kernel.renewalForCreation(input.clientId);

  // Step 9: sign, then persist the record with the active Mission in ONE
  // commit. Any failure rolls back the Mission with it.
  let signed: ApprovalGovernanceRecord | undefined;
  try {
    withTransaction(kernel.db, () => {
      signed = signApprovalGovernanceRecord(unsigned, kernel.statusSigner());
      kernel.insertRecord(record, undefined, {
        renewal,
        source: resolvedSource,
        ...(deciding.evaluator ? { activationPolicies: [{ ref: deciding.ref, snapshot: deciding.evaluator }] } : {}),
        // @spec mission#transformation-capabilities (#1503 finding 7, D733
        // ruling 2): an activation is no human approval of its own: each
        // entry keeps the association the root ceiling retained at the
        // consent it activates under, never the mapping current now.
        audiences: {
          inherited: inheritedAudiences(final, audienceReferences(root.authority_ceiling, consent.ceiling_audiences)),
        },
      });
      kernel.governanceRecords.retainInCallerTx(id, signed);
      kernel.governedPolicyConsents.retainActivationInCallerTx({
        approval_event_id: input.approvalEventId,
        mission_id: id,
        consent_id: consent.consent_id,
        deciding: deciding.ref,
        inputs,
        capability_resolutions: capability.recorded,
      });
    });
  } catch (e) {
    if (e instanceof UniqueViolationError) {
      const winner = committedActivation(kernel, input.approvalEventId);
      if (winner) return winner;
    }
    throw e;
  }
  return { mission: record, record: signed as ApprovalGovernanceRecord };
}

/**
 * The Mission and record an approval event already committed under this
 * basis, if any. An event that already committed a Mission under another
 * basis (a `direct` approval of the same pending proposal) is refused: it
 * never becomes a `governed_policy` activation.
 */
function committedActivation(kernel: MissionKernel, approvalEventId: string): GovernedActivation | undefined {
  const mission = kernel.findByApprovalEvent(approvalEventId);
  if (!mission) return undefined;
  const record = kernel.governanceRecords.forMission(mission.id);
  if (mission.approval_basis.type !== "governed_policy" || !record) {
    throw new GovernedPolicyError(
      "approval_event_used",
      `approval event ${approvalEventId} already committed a ${mission.approval_basis.type} Mission`,
    );
  }
  return { mission, record };
}

/**
 * @spec approval-governance#governed-policy-activation (step 6): the
 * auditor's re-check: re-evaluate the recorded deciding policy version, from
 * its retained snapshot, over the recorded inputs. Reproduced when the
 * re-evaluation approves exactly the committed Authority Set.
 */
export function recheckGovernedActivation(
  kernel: MissionKernel,
  missionId: string,
): { reproduced: boolean; decision?: GovernedPolicyDecision } {
  const mission = kernel.get(missionId);
  const activation = kernel.governedPolicyConsents.activation(missionId);
  if (!mission || mission.approval_basis.type !== "governed_policy" || !activation) return { reproduced: false };
  const issuer = mission.issuer;
  const basis = mission.approval_basis;
  let rules: GovernedPolicyRules;
  if (activation.deciding.digest === basis.root_commitment) {
    const snapshot = kernel.governedPolicyConsents.rootSnapshot(issuer, activation.deciding);
    if (!snapshot || approvalPolicyDigest(issuer, snapshot) !== basis.root_commitment) return { reproduced: false };
    rules = parseGovernedPolicyRoot(snapshot.content).rules as GovernedPolicyRules;
  } else {
    const check = kernel.activationPolicySnapshots.verify(issuer, activation.deciding);
    if (check.status !== "verified") return { reproduced: false };
    rules = parseGovernedPolicyRules(JSON.parse(Buffer.from(check.snapshot.content).toString("utf8")), "evaluator");
  }
  const decision = evaluateGovernedPolicyRules(rules, activation.inputs);
  // The historical comparison replays the capability resolution retained at
  // activation; the resolver's current answer is for new activations only.
  let replayed: AuthorityEntry[] | undefined;
  if (decision.decision === "approve") {
    try {
      replayed = resolveFreshCapabilitySources(decision.authority, replayResolution(activation.capability_resolutions));
    } catch {
      replayed = undefined;
    }
  }
  const reproduced =
    replayed !== undefined && authorityHash(issuer, replayed as never) === resolvedAnchors(mission).authority_hash;
  return { reproduced, decision };
}

/** Where a re-check stopped: the step of approval-governance#re-check that failed. */
export type ApprovalGovernanceRecheck = { rechecked: true } | { rechecked: false; step: 1 | 2 | 3 | 4 | 5 | 6; reason: string };

/**
 * @spec approval-governance#re-check: a Relying Auditor's re-check of a
 * committed record from retained evidence; a recorded `direct` approval
 * replays its direct approval rule (`recheckDirectApprovalRecord`). For a
 * `governed_policy` record, in the six steps
 * the section gives: (1) verify the record; (2) recompute
 * `approval_policy.digest` over the retained root snapshot; (3) where the root
 * commits a separate evaluator, verify that evaluator's retained snapshot
 * under its own digest; (4) obtain the recorded inputs, each bound to this
 * approval event, the Mission's Intent and the set recorded as evaluated, with
 * every contributing `service` assertion matching one; (5) re-run the deciding
 * policy over them: it approves the committed Authority Set (after the
 * retained capability resolution) and counts exactly `contributing`, which is
 * the accountable policy assertion plus one service assertion per consulted
 * model output; (6) re-apply recency at `evaluation.evaluated_at` to the
 * accountable policy approval. Step 1 also binds `evaluated_at` to the
 * Mission's creation, the atomic-commitment instant, for every basis, so
 * each replay and recency check runs at the actual decision time. Any
 * missing evidence or mismatch leaves the evaluation not re-checked.
 */
export function recheckApprovalGovernanceRecord(
  kernel: MissionKernel,
  missionId: string,
  opts: { resolveKey: (kid: string) => KeyObject | undefined },
): ApprovalGovernanceRecheck {
  const no = (step: 1 | 2 | 3 | 4 | 5 | 6, reason: string): ApprovalGovernanceRecheck => ({ rechecked: false, step, reason });
  const mission = kernel.get(missionId);
  const record = mission ? kernel.governanceRecords.forMission(missionId) : undefined;
  if (!mission || !record) return no(1, "no committed record");
  // Step 1: the record verifies against the Mission it is retained with.
  try {
    verifyApprovalGovernanceRecord(record, { resolveKey: opts.resolveKey, mission });
  } catch (e) {
    return no(1, (e as Error).message);
  }
  // @spec approval-governance#recency-evaluation: the evaluation instant is
  // the atomic-commitment instant, the Mission's creation, never a
  // re-signable value of its own.
  if (record.evaluation.evaluated_at !== mission.created_at) {
    return no(1, "evaluation.evaluated_at is not the Mission's creation instant");
  }
  // A recorded direct approval replays the direct approval rule (#1470).
  if (mission.approval_basis.type === "direct") {
    return recheckDirectApprovalRecord(kernel.directApprovalRecords, kernel.sourceBindings.get(missionId), mission, record);
  }
  // A recorded ceiling drawdown replays its decision, gate and recency (#1470 slice 2).
  if (mission.approval_basis.type === "ceiling_drawdown") return recheckDrawdownApprovalRecord(kernel, mission, record);
  // @spec mission#record-principal-members (#1936): a basis type this issuer
  // does not define is named as the cause, not reported as missing inputs.
  // The step and the outcome are unchanged.
  const basisType: unknown = mission.approval_basis.type;
  if (!isRecognizedApprovalBasisType(basisType)) {
    return no(4, `approval_basis.type '${String(basisType)}' is not one this issuer defines; nothing is replayed`);
  }
  const activation = kernel.governedPolicyConsents.activation(missionId);
  if (mission.approval_basis.type !== "governed_policy" || !activation) {
    return no(4, "no recorded inputs to replay");
  }
  const issuer = mission.issuer;
  // Step 2: the root snapshot reproduces the record's approval_policy.digest.
  const rootSnapshot = kernel.governedPolicyConsents.rootSnapshot(issuer, record.approval_policy);
  if (!rootSnapshot) return no(2, "the root snapshot the record names is not retained");
  if (approvalPolicyDigest(issuer, rootSnapshot) !== record.approval_policy.digest) {
    return no(2, "the retained root snapshot does not reproduce approval_policy.digest");
  }
  let root: GovernedPolicyRoot;
  try {
    root = parseGovernedPolicyRoot(rootSnapshot.content);
  } catch {
    return no(2, "the retained root snapshot is not a governed policy root");
  }
  // Step 3: the deciding policy is the root, or the evaluator it commits,
  // verified under the evaluator's own digest.
  let rules: GovernedPolicyRules;
  if (root.evaluator) {
    const ev = root.evaluator;
    const recorded = activation.deciding;
    if (recorded.id !== ev.id || recorded.version !== ev.version || recorded.digest !== ev.digest) {
      return no(3, "the recorded deciding policy is not the evaluator the root commits");
    }
    const check = kernel.activationPolicySnapshots.verify(issuer, ev);
    if (check.status !== "verified") return no(3, "the retained evaluator snapshot does not verify");
    try {
      rules = parseGovernedPolicyRules(JSON.parse(Buffer.from(check.snapshot.content).toString("utf8")), "evaluator");
    } catch {
      return no(3, "the retained evaluator snapshot is not a rules document");
    }
  } else {
    if (activation.deciding.digest !== record.approval_policy.digest) {
      return no(3, "the recorded deciding policy is not the root");
    }
    rules = root.rules as GovernedPolicyRules;
  }
  // Step 4: the recorded inputs are bound to this event, Intent and evaluated
  // set, and every contributing service assertion matches one of them.
  const inputs = activation.inputs;
  if (activation.approval_event_id !== record.approval_event_id || inputs.intent_hash !== record.mission.intent_hash) {
    return no(4, "the recorded inputs are not bound to this approval event and Intent");
  }
  const evaluatedHash = authorityHash(issuer, inputs.authority as never);
  for (const o of inputs.model_outputs) {
    if (
      o.approval_event_id !== record.approval_event_id ||
      o.intent_hash !== record.mission.intent_hash ||
      o.authority_hash !== evaluatedHash
    ) {
      return no(4, "a recorded input is not bound to this approval event, Intent and evaluated set");
    }
  }
  const matchesInput = (a: AgrAssertion): boolean =>
    inputs.model_outputs.some((o) => o.model.id === a.authority.model_id && o.model.version === a.authority.model_version);
  const contributing = new Set(record.evaluation.contributing);
  for (const a of record.assertions) {
    if (a.kind === "service" && contributing.has(a.assertion_id) && !matchesInput(a)) {
      return no(4, `service assertion ${a.assertion_id} matches no recorded input`);
    }
  }
  // Step 5: the replay approves the committed Authority Set and counts exactly
  // the contributing assertions.
  const decision = evaluateGovernedPolicyRules(rules, inputs);
  if (decision.decision !== "approve") return no(5, "the replay does not approve");
  let replayed: AuthorityEntry[];
  try {
    replayed = resolveFreshCapabilitySources(decision.authority, replayResolution(activation.capability_resolutions));
  } catch {
    return no(5, "the retained capability resolution does not replay");
  }
  if (authorityHash(issuer, replayed as never) !== resolvedAnchors(mission).authority_hash) {
    return no(5, "the replay approves a different Authority Set");
  }
  // The replay counts what the rules count: the consent principal's policy
  // assertion naming the deciding policy, and one service assertion per
  // consulted model output. The record's own assertion list sets neither.
  let accountable: AgrAssertion;
  try {
    assertGovernedPolicyRecord(record, mission.approval_basis);
    accountable = assertAccountableApprover(record, mission.approval_basis) as AgrAssertion;
  } catch (e) {
    return no(5, (e as Error).message);
  }
  const counted: AgrAssertion[] = [accountable];
  for (const o of inputs.model_outputs) {
    const matched = record.assertions.filter(
      (a) =>
        a.kind === "service" &&
        a.decision === "approve" &&
        a.authority.model_id === o.model.id &&
        a.authority.model_version === o.model.version,
    );
    if (matched.length !== 1) return no(5, `model output ${o.model.id}@${o.model.version} has no single recorded service assertion`);
    counted.push(matched[0] as AgrAssertion);
  }
  if (counted.length !== contributing.size || !counted.every((a) => contributing.has(a.assertion_id))) {
    return no(5, "contributing is not the set the replay counts");
  }
  // Step 6: recency at evaluated_at, as the root declares it, for the
  // accountable policy approval the replay counted.
  const applicable = applicableRecencyMaxAge(root, classifyHighRisk(mission.authority_set, root.classification));
  if ("missing" in applicable) return no(6, `the Mission carries ${applicable.missing} and the root commits no exception for it`);
  const evaluatedMs = Date.parse(record.evaluation.evaluated_at);
  const skewMs = root.recency.clock_skew_s * 1000;
  const approvedMs = Date.parse(String(accountable.authority.approved_at));
  const decidedMs = Date.parse(accountable.decided_at);
  if (!(approvedMs <= decidedMs + skewMs && decidedMs <= evaluatedMs + skewMs)) {
    return no(6, `assertion ${accountable.assertion_id} is out of order against evaluated_at`);
  }
  if (evaluatedMs - approvedMs > applicable.maxAgeS * 1000) {
    return no(6, `assertion ${accountable.assertion_id} is older than the applicable ${applicable.maxAgeS}s maximum at evaluated_at`);
  }
  return { rechecked: true };
}

/**
 * The deployment's trusted capability resolver, wrapped to record what it
 * returned for this activation (null when none is configured).
 */
function recordingResolution(resolver: CapabilitySourceResolver | undefined): {
  resolver: CapabilitySourceResolver | undefined;
  recorded: CapabilitySourceResolution[] | null;
} {
  if (!resolver) return { resolver: undefined, recorded: null };
  const recorded: CapabilitySourceResolution[] = [];
  return {
    recorded,
    resolver: {
      resolve: (entries) => {
        const out = resolver.resolve(entries);
        recorded.push(...out);
        return out;
      },
    },
  };
}

/**
 * A resolver that answers from a retained resolution, for each entry only
 * the resolutions naming that entry's resource and actions; null replays no
 * resolver at all, as at an activation that had none. A resolution names the
 * resolved entry's own `resource`, so string equality pairs it exactly (#1440).
 */
function replayResolution(recorded: CapabilitySourceResolution[] | null): CapabilitySourceResolver | undefined {
  if (!recorded) return undefined;
  const distinct = [...new Map(recorded.map((r) => [JSON.stringify(r), r])).values()];
  return {
    resolve: (entries) =>
      distinct.filter((r) => entries.some((e) => e.resource === r.resource && e.actions.includes(r.action))),
  };
}

/**
 * @spec deferred-approval#policy-completion: the issuer's selection for a
 * pending proposal: the standing consents, latest first, whose root this
 * issuer still holds unchanged and admits the requesting client. A client
 * never names one. Eligibility only; the activation runs every check again.
 */
export function eligibleGovernedPolicyConsents(kernel: MissionKernel, clientId: string): GovernedPolicyConsent[] {
  const config = kernel.governedPolicyApproval();
  if (!config) return [];
  const issuer = kernel.issuerId();
  return kernel.governedPolicyConsents.standing().filter((c) => {
    const held = Object.hasOwn(config.roots, c.root.id) ? config.roots[c.root.id] : undefined;
    if (!held || held.version !== c.root.version || approvalPolicyDigest(issuer, held) !== c.root.digest) return false;
    try {
      return parseGovernedPolicyRoot(held.content).admits.clients.includes(clientId);
    } catch {
      return false;
    }
  });
}
