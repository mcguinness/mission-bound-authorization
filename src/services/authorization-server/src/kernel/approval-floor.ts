/**
 * @spec mission#approval-authentication (#826, D425) — the published
 * approval-authentication floor, evaluated over the complete derived
 * Authority Set at the approval decision.
 *
 * Every action of every derived entry is classified through the AS-owned
 * classification ({@link ApprovalFloorPolicy}), keyed by authority type,
 * resource and action; nothing the client sends (its goal, a proposal's
 * labels, the token projection) classifies authority. An admitted action the
 * classification does not name refuses: unclassified authority fails closed.
 * A class a floor `applies_to` invokes that floor, and every invoked floor
 * must hold (they are conjunctive).
 *
 * A floor is satisfied only by the achieved context of an Approver who
 * authenticated on the trusted browser approval surface: an `acr` the floor
 * accepts by exact match (no ordering among values) and an authentication
 * time that is not in the future and no older than the floor allows. A
 * headless approval service's registration is not an authentication of the
 * Approver, so a headless approval of floor-invoking authority refuses.
 *
 * Consumption bounds (#2032): a cumulative consumption bound is carried in the
 * Mission Intent, not in a derived entry (`derive()` refuses every constraint
 * key outside `SUPPORTED_CONSTRAINT_KEYS`, none of which is one). The caller
 * states whether the Intent carries one (`ctx.consumptionBound`), and that
 * invokes every floor whose `applies_to` names `consumption_bound`. A bound no
 * published floor names refuses: like unclassified authority, it fails closed.
 */

import { actionsOf, entryOverlapsResource, namesActions, resourceWithin } from "@mission/core";
import { MISSION_RESOURCE_ACCESS_TYPE } from "./authorization-details-metadata.js";
import {
  CONSUMPTION_BOUND_CLASS,
  type ApprovalFloor,
  type ApprovalFloorClassification,
  type ApprovalFloorPolicy,
} from "@mission/demo-data";
import type { AuthorityEntry } from "./types.js";

/**
 * @spec resource-access#subset, resource-access#resource-matching (#1440): the
 * classifications that apply to one derived entry, through the shared
 * matcher. A classification names a service identifier and classifies the
 * resource tree rooted there. An entry is classified only when one
 * classification contains its whole resource set: the entry is within the
 * classification's resource read as a `prefix` base, or, for an identifier
 * that is not a `//` base, names it exactly ({@link resourceWithin}). Every
 * classification whose tree overlaps the entry ({@link entryOverlapsResource})
 * then applies, so a `prefix` entry that reaches a finer classified resource
 * meets that classification as well. Undefined when no classification
 * contains the entry: its authority is unclassified.
 *
 * @spec mission-base#subset (W1a RC2, D1424): an entry of a type another
 * specification defines can name its audiences by `locations` (RFC 9396
 * Section 2.2) and carry no `resource`. Each location is then classified as
 * an exact resource of its own, and every location must be: an entry with an
 * unclassified location is unclassified as a whole and refused, as today.
 * The classifications of all its locations apply together, so every action
 * must be named at each location, and every class named anywhere invokes its
 * floors, which are conjunctive: the entry meets the strictest floor any of
 * its locations invokes. An entry that also carries a `resource` is
 * classified at it as well.
 */
function classificationsFor(
  policy: WriteClassification,
  entry: AuthorityEntry,
): ApprovalFloorClassification[] | undefined {
  const sameType = policy.classification.filter((c) => c.type === entry.type);
  const targets = classifiedTargets(entry);
  if (targets.length === 0) return undefined;
  const applicable = new Set<ApprovalFloorClassification>();
  for (const target of targets) {
    const contains = (c: ApprovalFloorClassification) =>
      resourceWithin(target, { resource: c.resource, resource_match: "prefix" }) ||
      resourceWithin(target, { resource: c.resource });
    if (!sameType.some(contains)) return undefined;
    for (const c of sameType) if (entryOverlapsResource(target, c.resource)) applicable.add(c);
  }
  return sameType.filter((c) => applicable.has(c));
}

/**
 * The resource sets an entry's authority reaches, each classified on its
 * own: its `resource`, with its `resource_match`, and each of its
 * `locations` as an exact resource. Empty where the entry names neither, or
 * names a location that is not a non-empty string, so it is unclassified.
 */
function classifiedTargets(entry: AuthorityEntry): { resource: string; resource_match?: unknown }[] {
  const targets: { resource: string; resource_match?: unknown }[] = [];
  if (typeof entry.resource === "string") {
    targets.push({ resource: entry.resource, ...(entry.resource_match !== undefined ? { resource_match: entry.resource_match } : {}) });
  } else if (entry.resource !== undefined) {
    return [];
  }
  const locations = (entry as { locations?: unknown }).locations;
  if (locations !== undefined) {
    if (!Array.isArray(locations) || locations.length === 0) return [];
    for (const location of locations) {
      if (typeof location !== "string" || location.length === 0) return [];
      targets.push({ resource: location });
    }
  }
  return targets;
}

/** Where an entry's authority is, for a refusal: its `resource`, else its `locations`. */
function placeOf(entry: AuthorityEntry): string {
  if (typeof entry.resource === "string") return entry.resource;
  const locations = (entry as { locations?: unknown }).locations;
  return Array.isArray(locations) ? `locations ${JSON.stringify(locations)}` : "an entry with no resource or locations";
}

/**
 * @spec mission-template#prohibited-classes (#813): the classes the published
 * classification gives one action of one entry, through the same matcher the
 * floor uses: every applicable classification must name the action, and each
 * class any of them names applies. Undefined when the action is unclassified
 * there (no classification contains the entry, or one is silent on it).
 */
export function actionClassesAt(
  policy: ApprovalFloorPolicy,
  entry: AuthorityEntry,
  action: string,
): string[] | undefined {
  const applicable = classificationsFor(policy, entry) ?? [];
  const classes = applicable.map((c) => (Object.hasOwn(c.actions, action) ? c.actions[action] : undefined));
  if (classes.length === 0 || classes.includes(undefined)) return undefined;
  return [...new Set(classes as string[])];
}

/**
 * @spec mission-template#prohibited-classes (#1710, D877): whether the
 * published classification states authority at one entry's resource is
 * cross-domain, through the same matcher: any applicable classification
 * stating `cross_domain: true` makes it so. False when none applies.
 */
export function crossDomainAt(policy: ApprovalFloorPolicy, entry: AuthorityEntry): boolean {
  return (classificationsFor(policy, entry) ?? []).some((c) => c.cross_domain === true);
}

/**
 * @spec mission#approval-authentication, mission-template#prohibited-classes,
 * progressive#fresh-approval, mission#other-types (D1497): how the published
 * classification classifies one entry. An entry naming actions
 * ({@link namesActions}) is classified per action, and every action must be
 * classified. An entry of another type whose `actions` is absent or empty
 * (RFC 9396 Section 2.2 lets a type define its own members) takes the class
 * the deployment declares for its type at its resource (`entry_class`, the
 * Template and Progressive drafts' "equivalent declared classification"):
 * every applicable classification must declare one. Anything else, including
 * an operation-based entry naming no action, is unclassifiable.
 */
export type EntryClassification =
  | { by: "actions"; classes: string[] }
  | { by: "declared"; classes: string[] }
  | { by: "none"; reason: string };

export function classifyEntry(policy: WriteClassification, entry: AuthorityEntry): EntryClassification {
  const applicable = classificationsFor(policy, entry) ?? [];
  if (namesActions(entry)) {
    const classes = new Set<string>();
    for (const action of entry.actions) {
      // Every applicable classification must name the action, and each class
      // it names applies: two classes for one action both bind, and a
      // classification silent on it leaves that authority unclassified.
      const named = applicable.map((c) => (Object.hasOwn(c.actions, action) ? c.actions[action] : undefined));
      if (named.length === 0 || named.includes(undefined)) {
        return { by: "none", reason: `the approval-authentication floor's classification does not name ${action} at ${placeOf(entry)}; unclassified authority is refused` };
      }
      for (const cls of named) classes.add(cls as string);
    }
    return { by: "actions", classes: [...classes] };
  }
  const actions = (entry as { actions?: unknown }).actions;
  const noAction = actions === undefined || (Array.isArray(actions) && actions.length === 0);
  if (entry.type !== MISSION_RESOURCE_ACCESS_TYPE && noAction && applicable.length > 0 && applicable.every((c) => c.entry_class !== undefined)) {
    return { by: "declared", classes: [...new Set(applicable.map((c) => c.entry_class as string))] };
  }
  return {
    by: "none",
    reason: `the approval-authentication floor's classification names no action of the entry at ${placeOf(entry)}; unclassified authority is refused`,
  };
}

/** The classes that write nothing: an entry classified only in these is read-only (D37). */
const READ_CLASSES: ReadonlySet<string> = new Set(["non_consequential", "consequential_read"]);

/**
 * The classification the write test reads: the approval-authentication
 * floor's `classification` list, its only member the test reads.
 */
export type WriteClassification = Pick<ApprovalFloorPolicy, "classification">;

/**
 * @spec mission#approval-authentication (Governance D37, D1498): whether
 * authority is write-bearing, so its approval needs an Approver distinct from
 * the Subject who may approve writes. An entry is read-only only when
 * `classification` classifies it ({@link classifyEntry}: by its actions, or
 * by the class declared for its type) and every class is a read. Anything
 * else is write-bearing: an unclassifiable entry, an entry of any other
 * class, and every entry when no classification is given. Unclassified
 * authority never obtains a less restrictive approval path.
 */
export function isWriteBearing(entries: readonly { actions?: unknown }[], classification: WriteClassification | undefined): boolean {
  return entries.some((e) => {
    if (!classification) return true;
    const c = classifyEntry(classification, e as AuthorityEntry);
    return c.by === "none" || c.classes.some((k) => !READ_CLASSES.has(k));
  });
}

/**
 * @spec approval-governance#re-check (Governance D37, D1498): the write test a
 * rule version recorded under the write list enforced, kept only to evaluate
 * such a version by its own bytes (no stored rule is rewritten). An entry
 * naming actions is write-bearing when it names one of `writes`; an entry
 * naming no action is unless `floor` declares it a read. Never a live site's
 * test: those read {@link isWriteBearing}.
 */
export function isWriteBearingUnderRecordedWriteList(
  entries: readonly { actions?: unknown }[],
  writes: ReadonlySet<string>,
  floor?: WriteClassification,
): boolean {
  return entries.some((e) => {
    const actions = actionsOf(e);
    if (actions) return actions.some((a) => writes.has(a));
    const c = floor ? classifyEntry(floor, e as AuthorityEntry) : undefined;
    return c?.by !== "declared" || c.classes.some((k) => !READ_CLASSES.has(k));
  });
}

/**
 * @spec mission#approval-authentication (Governance D37, D1497, D1498): the
 * one write-separation rule every approval site reads (a Mission approval, a
 * ceiling consent, a deferral, a template consent, a Dispatch, a drawdown,
 * and the governance gates). An approval by `approver` for `subjects` breaks
 * it when the authority is write-bearing (`writeBearing`: {@link
 * isWriteBearing} over the floor classification, or the test a recorded rule
 * version enforced) and the Approver is one of the Subjects or does not hold
 * the approver role. Read-only authority may be self-approved.
 */
export function violatesWriteSeparation(args: {
  approver: string;
  subjects: readonly string[];
  /** Whether the authority approved is write-bearing: {@link isWriteBearing}, or a recorded rule's own test. */
  writeBearing: boolean;
  approverHoldsRole: boolean;
}): boolean {
  return args.writeBearing && (args.subjects.includes(args.approver) || !args.approverHoldsRole);
}

/**
 * @spec mission#approval-authentication, mission-metering (#2032): the
 * cumulative consumption bounds Mission Metering defines as Mission Intent
 * members. Any of them makes the Intent carry high-risk authority.
 */
export const CONSUMPTION_BOUND_MEMBERS = ["max_budget", "max_calls", "max_duration", "max_egress_volume"] as const;

/** Whether a Mission Intent carries a cumulative consumption bound. */
export function carriesConsumptionBound(intent: unknown): boolean {
  if (!intent || typeof intent !== "object" || Array.isArray(intent)) return false;
  return CONSUMPTION_BOUND_MEMBERS.some((m) => Object.hasOwn(intent, m));
}

/** The achieved authentication context the approval surface supplied. */
export interface AchievedApproverContext {
  acr?: unknown;
  auth_time?: unknown;
}

export type ApprovalFloorOutcome =
  /** No derived action invokes a floor. */
  | { outcome: "not_applicable" }
  /** Every invoked floor holds. */
  | { outcome: "satisfied"; floors: string[] }
  /**
   * Refused before any Mission, Grant or code exists. `unclassified` marks a
   * refusal no Approver's authentication can lift (#1802): the classification
   * does not name admitted authority.
   */
  | { outcome: "refused"; reason: string; unclassified?: true };

/**
 * Classify every action of the derived entries, then evaluate each floor the
 * classes invoke against the Approver's achieved context. `consumptionBound`
 * states that the Mission Intent carries a cumulative consumption bound
 * ({@link carriesConsumptionBound}), which invokes the `consumption_bound`
 * floors (#2032).
 */
export function evaluateApprovalFloor(
  policy: ApprovalFloorPolicy,
  derived: readonly AuthorityEntry[],
  achieved: AchievedApproverContext,
  ctx: { interactive: boolean; nowSeconds: number; consumptionBound?: boolean },
): ApprovalFloorOutcome {
  const invoked = new Set<string>();
  for (const entry of derived) {
    // One classifier (D1497): per action, or the class declared for another
    // type's entry naming no action; anything else is unclassified and
    // refused. Each class invokes its floors, which are conjunctive.
    const classified = classifyEntry(policy, entry);
    if (classified.by === "none") return { outcome: "refused", reason: classified.reason, unclassified: true };
    for (const cls of classified.classes) {
      for (const floor of policy.floors) {
        if ((floor.applies_to as readonly string[]).includes(cls)) invoked.add(floor.id);
      }
    }
  }
  if (ctx.consumptionBound === true) {
    // @spec mission#approval-authentication (#2032): the floor covers
    // high-risk authority the Mission Intent carries, not only the derived
    // Authority Set; a bound no published floor names fails closed.
    const boundFloors = policy.floors.filter((f) => f.applies_to.includes(CONSUMPTION_BOUND_CLASS));
    if (boundFloors.length === 0) {
      return {
        outcome: "refused",
        reason: "the Mission Intent carries a cumulative consumption bound, a high-risk class no published approval-authentication floor names; it is refused",
        unclassified: true,
      };
    }
    for (const floor of boundFloors) invoked.add(floor.id);
  }
  if (invoked.size === 0) return { outcome: "not_applicable" };
  if (!ctx.interactive) {
    return {
      outcome: "refused",
      reason: "this authority invokes the approval-authentication floor, which only an Approver authenticated on the browser approval surface can satisfy; a headless approval service's registration is not that authentication",
    };
  }
  const acr = achieved.acr;
  const authTime = achieved.auth_time;
  if (typeof acr !== "string" || acr.length === 0 || typeof authTime !== "number" || !Number.isSafeInteger(authTime)) {
    return { outcome: "refused", reason: "the Approver's achieved authentication context is missing or malformed" };
  }
  if (authTime > ctx.nowSeconds) {
    return { outcome: "refused", reason: "the Approver's authentication time is in the future" };
  }
  const floors = policy.floors.filter((f) => invoked.has(f.id));
  for (const floor of floors) {
    const reason = floorRefusal(floor, acr, authTime, ctx.nowSeconds);
    if (reason) return { outcome: "refused", reason };
  }
  return { outcome: "satisfied", floors: floors.map((f) => f.id) };
}

/**
 * @spec mission#approval-authentication (#826, #2032): whether one floor holds
 * for an achieved context judged at `atSeconds`: the `acr` is one the floor
 * accepts by exact match, and the authentication is neither later than
 * `atSeconds` nor older at that instant than the floor allows. Returns the
 * refusal reason, or undefined when the floor holds. The approval decision
 * judges at its own instant; dispatch re-judges a retained consent at the
 * instant it was decided, under the floor's current definition.
 */
export function floorRefusal(floor: ApprovalFloor, acr: string, authTime: number, atSeconds: number): string | undefined {
  if (authTime > atSeconds) return "the Approver's authentication time is in the future";
  if (!floor.accepted_acr.includes(acr)) return `the Approver's achieved acr does not satisfy the ${floor.id} floor`;
  if (atSeconds - authTime > floor.max_authentication_age_seconds) {
    return `the Approver's authentication is older than the ${floor.id} floor allows`;
  }
  return undefined;
}
