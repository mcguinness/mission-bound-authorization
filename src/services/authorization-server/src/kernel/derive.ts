/**
 * @spec mission#authorization-derivation
 * @spec mission#subset
 * Mechanical derivation of the Authority Set from the Intent (and the
 * authority proposal, where one was submitted on the standard
 * `authorization_details` parameter, @spec mission#authority-proposal) under
 * the derivation policy ceiling. Intent and proposal are untrusted: nothing
 * they propose can widen past the ceiling (the compromised-shaper property).
 */

import {
  actionFamilyRefusal,
  canonicalize,
  capabilitySourceIdentity,
  compareAmounts,
  delegateMatcherListViolation,
  entriesEqual,
  IMPLEMENTED_COMMON_CONSTRAINTS,
  intersectCommonConstraints,
  carriesHttpUserinfo,
  isAbsoluteUri,
  isValidAmount,
  isSubsetEntry,
  isSubsetSet,
  isSubsetEntryUnder,
  isSubsetSetIgnoringCapabilitySources,
  NARROWING_IN_FULL,
  actionsOf,
  namesActions,
  type NarrowingDeclaration,
  narrowingPermits,
  type RegisteredEntryTypes,
  refusedEntryMember,
  registeredSubset,
  registeredTypeOf,
  resourceMatchViolation,
  resourceWithin,
  sameResourceContract,
  SUPPORTED_CONSTRAINT_KEYS,
  unsupportedActionFamily,
  unsupportedDelegationMember,
  unsupportedEntryMember,
} from "@mission/core";
export { isSubsetEntry, isSubsetSet } from "@mission/core";
import type { CapabilitySourceBinding, JsonValue } from "@mission/core";
import { type DeploymentDefinedTypes, MISSION_RESOURCE_ACCESS_TYPE } from "./authorization-details-metadata.js";
import { unionConditions } from "./discharge.js";
import { childActorCeilingOrigin } from "./child-actor-eligibility.js";
import { ceilingOrigin, combineOrigins, type RetainedOrigin } from "./eligibility-provenance.js";
import { IntentError } from "./intent.js";
import type { AuthorityEntry, DelegateMatcher, MissionIntent, MissionRecord } from "./types.js";

/**
 * @spec mission#common-constraints — FAIL CLOSED (refuse the derivation) when
 * any entry's `constraints` carries a key outside {@link SUPPORTED_CONSTRAINT_KEYS},
 * the single supported-key declaration this derivation engine shares with the
 * typed config loader (`demo-data`'s `parseCeilingEntry`/`loadCeilingEntries`)
 * and PAR intake (`authorization-details-metadata.ts`, `intent.ts`), so the
 * three admission boundaries cannot drift apart (issue #784). This spans both
 * a specification-defined Common Constraint this engine does not implement
 * narrowing for (one registered by Mission Resource Access but outside
 * `IMPLEMENTED_COMMON_CONSTRAINTS`, #1266) and any other unregistered key
 * (registration is not the test; support is). Silently dropping the key
 * (the prior behavior: `intersect` below rebuilt only its known members)
 * would widen effective authority: the entry's narrowing intent would vanish
 * from the derived entry with no trace.
 *
 * Called over the FULL `policy.ceiling` array and the FULL submitted
 * `proposal` array, before any resource/action filtering narrows either down
 * (@spec mission#authorization-derivation, review on PR #803): an entry the
 * filter would discard because it targets a different resource, or shares no
 * action with its counterpart, still carries an unsupported key and must
 * still refuse. This is the defense-in-depth boundary for a caller that
 * builds or supplies a `DerivationPolicy`/proposal programmatically, bypassing
 * the config loader and PAR intake gates entirely.
 */
/**
 * @spec resource-access#resource-access-type, resource-access#entry-validation
 * (#1264, D446, #1276): derivation implements both `resource_match` values,
 * and `intersect` carries `prefix` onto the derived entry. An entry naming
 * any other value, or a `prefix` entry whose `resource` the shared matcher
 * cannot enforce (a query, or no `//` authority), is refused here, over the
 * full ceiling and proposal, so a programmatic caller that bypasses intake
 * and the config loader cannot have it derived as an exact entry.
 */
function assertSupportedResourceMatch(entries: readonly AuthorityEntry[]): void {
  for (const entry of entries) {
    const violation = resourceMatchViolation(entry);
    if (violation !== undefined) {
      throw new IntentError("invalid_authorization_details", violation);
    }
  }
}

/**
 * @spec resource-access#subset step 1, mission#derivation-modes (#1276): the
 * `resource` and `resource_match` an entry derived from `proposal` under
 * `ceiling` carries, or null when the pair derives nothing. The derived
 * resource set is the narrower of the two, so it is "a same-type subset of a
 * proposed entry" and of the ceiling entry, and its `resource` is always the
 * proposal's own string, which intake held to the Intent's
 * `target_resources` by exact equality:
 *
 * - the proposal within the ceiling ({@link resourceWithin}): the proposal's
 *   resource set (an `exact` proposal under a `prefix` ceiling admitting it,
 *   or a `prefix` proposal within a `prefix` ceiling);
 * - the ceiling within the proposal under the same string (a `prefix`
 *   proposal over an `exact` ceiling naming its base): the ceiling's `exact`
 *   resource.
 *
 * A ceiling narrower than the proposal under a different string derives
 * nothing from this pair: its `resource` is not one intake checked against
 * `target_resources`.
 */
function derivedResource(
  proposal: AuthorityEntry,
  ceiling: AuthorityEntry,
): Pick<AuthorityEntry, "resource" | "resource_match"> | null {
  const carried = (e: AuthorityEntry) =>
    e.resource_match === "prefix"
      ? { resource: e.resource, resource_match: "prefix" as const }
      : { resource: e.resource };
  if (resourceWithin(proposal, ceiling)) return carried(proposal);
  if (ceiling.resource === proposal.resource && resourceWithin(ceiling, proposal)) return carried(ceiling);
  return null;
}

/**
 * @spec resource-access#entry-validation (#1278, D457): this type does not
 * use the RFC 9396 common `locations` field, and `intersect` rebuilds each
 * entry member by member, so an admitted `locations` would vanish from the
 * derived entry. An entry carrying it, whatever its value, is refused here,
 * over the full ceiling and proposal, so a programmatic caller that bypasses
 * intake and the config loader cannot have it silently dropped.
 *
 * @spec mission#subset (#1399, D538): the same holds for any member outside
 * the supported set ({@link unsupportedEntryMember}): `intersect` would drop
 * it and erase a restriction it may express, so it is refused here too.
 *
 * @spec resource-access#resource-access-type (D634): and for a `delegation`
 * member this authorization server does not implement
 * ({@link unsupportedDelegationMember}), whose processing obligations it
 * cannot fulfill: derivation from, or of, an entry carrying one is refused,
 * never carried unchanged from the ceiling.
 */
function assertNoRefusedMembers(entries: readonly AuthorityEntry[]): void {
  for (const entry of entries) {
    const member = refusedEntryMember(entry);
    if (member !== undefined) {
      throw new IntentError(
        "invalid_authorization_details",
        `authorization_details entry carries ${member}, which the mission_resource_access type does not use; refusing rather than silently dropping it`,
      );
    }
    const unsupported = unsupportedEntryMember(entry);
    if (unsupported !== undefined) {
      throw new IntentError(
        "invalid_authorization_details",
        `authorization_details entry carries ${unsupported}, which is not a supported member of the mission_resource_access type; refusing rather than silently dropping it`,
      );
    }
    const delegationMember = unsupportedDelegationMember(entry);
    if (delegationMember !== undefined) {
      throw new IntentError(
        "invalid_authorization_details",
        `authorization_details entry carries ${delegationMember}, which is not a supported delegation member; refusing rather than carrying it unchanged`,
      );
    }
    // @spec resource-access#subset (#1377, D538, D684): an action family is
    // unsupported input, in the ceiling or the proposal: derivation compares
    // actions literally and implements none of the family clauses.
    const family = unsupportedActionFamily(entry);
    if (family !== undefined) {
      throw new IntentError("invalid_authorization_details", actionFamilyRefusal(family));
    }
  }
}

/**
 * @spec resource-access#entry-validation (#1310, D480): every entry's
 * `resource` is one RFC 3986 absolute URI under the shared check, over the
 * full ceiling and proposal, so a programmatic caller that bypasses intake
 * and the config loader cannot derive from a malformed identifier.
 */
function assertWellFormedResources(entries: readonly AuthorityEntry[]): void {
  for (const entry of entries) {
    if (!isAbsoluteUri(entry.resource)) {
      throw new IntentError(
        "invalid_authorization_details",
        `authorization_details entry resource ${JSON.stringify(entry.resource)} is not an RFC 3986 absolute URI`,
      );
    }
    // @spec resource-access#entry-validation (#1376): nor an http(s) URI carrying userinfo.
    if (carriesHttpUserinfo(entry.resource)) {
      throw new IntentError(
        "invalid_authorization_details",
        `authorization_details entry resource ${JSON.stringify(entry.resource)} carries a userinfo subcomponent`,
      );
    }
  }
}

/**
 * @spec resource-access#matching-allowed-delegates, child-delegation#fanout
 * (#1373): `narrowMatchers` and `narrowChildren` rebuild each matcher from
 * `sub` and `sub_profile` alone, so an admitted matcher carrying any other
 * member would lose it and widen the eligibility the entry commits. Every
 * `allowed_delegates` and `allowed_child_actors` matcher is checked under the
 * shared rule here, over the full ceiling and proposal, so a programmatic
 * caller that bypasses intake and the config loader cannot have a member
 * silently dropped.
 */
function assertWellFormedMatchers(entries: readonly AuthorityEntry[]): void {
  for (const entry of entries) {
    const delegation = asJsonObject(entry.delegation as JsonValue | undefined);
    if (!delegation) continue;
    const children = asJsonObject(delegation.children);
    const violation =
      (delegation.allowed_delegates !== undefined
        ? delegateMatcherListViolation(delegation.allowed_delegates, "delegation.allowed_delegates")
        : undefined) ??
      (children?.allowed_child_actors !== undefined
        ? delegateMatcherListViolation(children.allowed_child_actors, "delegation.children.allowed_child_actors")
        : undefined);
    if (violation !== undefined) {
      throw new IntentError(
        "invalid_authorization_details",
        `authorization_details entry ${violation}; refusing rather than silently dropping it`,
      );
    }
  }
}

/**
 * @spec mission#other-types (#2019 review): whether `entry` is of a
 * deployment-defined type `types` configures. Such an entry is held to its own
 * type's documented definition; every other entry to the built-in
 * `mission_resource_access` rules.
 */
export function ofDeploymentType(entry: AuthorityEntry, types: DeploymentDefinedTypes | undefined): boolean {
  const type = (entry as { type?: unknown }).type;
  return types !== undefined && typeof type === "string" && Object.hasOwn(types, type);
}

/**
 * `entries` split by the rules each is held to: the built-in ones, then those
 * of a deployment-defined type. With no deployment-defined type configured,
 * every entry is held to the built-in rules.
 */
function byOwnType(
  entries: readonly AuthorityEntry[],
  types: DeploymentDefinedTypes | undefined,
): [AuthorityEntry[], AuthorityEntry[]] {
  const builtIn: AuthorityEntry[] = [];
  const own: AuthorityEntry[] = [];
  for (const entry of entries) (ofDeploymentType(entry, types) ? own : builtIn).push(entry);
  return [builtIn, own];
}

/**
 * @spec mission#proposal-validation, mission#other-types (#2019 review): each
 * entry of a deployment-defined type, ceiling or proposal, meets that type's
 * documented definition, over the full arrays as the built-in checks are.
 */
function assertOwnDefinitions(entries: readonly AuthorityEntry[], types: DeploymentDefinedTypes | undefined): void {
  for (const entry of entries) {
    const definition = types?.[(entry as { type: string }).type];
    const violation = definition?.validate(entry as unknown as Record<string, unknown>);
    if (violation !== undefined) {
      throw new IntentError(
        "invalid_authorization_details",
        `authorization_details entry fails the definition of its type: ${violation}`,
      );
    }
  }
}

function assertSupportedConstraints(entries: readonly AuthorityEntry[]): void {
  for (const entry of entries) {
    if (!entry.constraints) continue;
    for (const key of Object.keys(entry.constraints)) {
      if (!(SUPPORTED_CONSTRAINT_KEYS as readonly string[]).includes(key)) {
        throw new IntentError(
          "invalid_authorization_details",
          `constraints carries unsupported key '${key}'; refusing rather than silently dropping it`,
        );
      }
    }
  }
}

export interface DerivationPolicy {
  policy_version: string;
  ceiling: readonly AuthorityEntry[];
  /**
   * @spec mission#derivation-issuance-policy — the deployment's own ceiling on
   * `derivation_limit`, independent of any client `requested_derivation_limit`.
   * `null`/absent means the deployment imposes no ceiling of its own, so the
   * effective value is the client's request unchanged (or `null`, unbounded,
   * if the client requested nothing either). See {@link resolveDerivationLimit}.
   */
  derivation_limit_ceiling?: number | null;
  /**
   * @spec mission#mission-record — the deployment's own ceiling on a Mission's
   * granted lifetime, in seconds from the creation instant, independent of any
   * requested `intent.expires_at`. `null`/absent means the deployment imposes
   * no ceiling of its own. See {@link resolveEffectiveExpiry}.
   */
  max_mission_lifetime_s?: number | null;
}

/**
 * @spec mission#derivation-issuance-policy — resolve the immutable, effective
 * `derivation_limit` a Mission Record commits: `min(policy ceiling, client
 * request)` when both are present, whichever alone is present when only one
 * is, and `null` (no ceiling: not "unbounded by omission" as a special case,
 * simply the absence of any established ceiling) when neither is. A request
 * can only narrow the policy ceiling, never widen past it.
 */
export function resolveDerivationLimit(
  requested: number | null | undefined,
  policyCeiling: number | null | undefined,
): number | null {
  const req = requested ?? null;
  const ceil = policyCeiling ?? null;
  if (req === null) return ceil;
  if (ceil === null) return req;
  return Math.min(req, ceil);
}

/**
 * @spec mission#mission-record — the ceilings a Mission-creating surface
 * contributes beyond the requested `intent.expires_at` and this deployment's
 * own policy ceiling. Every member is a bound, never a grant: an absent member
 * contributes nothing, and no member can move the effective value later than
 * the requested ceiling.
 */
export interface ExpiryCeilings {
  /** Maximum seconds from approval, independent of any absolute Intent expiry. */
  requestedLifetimeS?: number;
  /** @spec child-delegation#attenuation — child creation: the parent's `expires_at`. */
  parent?: string;
  /**
   * @spec child-delegation#carryover-no-reset — Child Mission Carryover: the
   * OLD child's `expires_at`. It composes with `parent` (the successor's own
   * effective expiry) rather than replacing it, which is what makes a
   * successor's separately approved extension unable to extend a replacement:
   * the old child's horizon is an independent bound and the earliest wins.
   */
  carriedFrom?: string;
  /** @spec expansion#successor-expiry — expansion: the predecessor's `expires_at`. */
  predecessor?: string;
  /**
   * @spec expansion#successor-expiry — the exact extension ceiling recorded at
   * the expansion consent event. Present ONLY where the Mission Issuer's policy
   * explicitly permits extension AND the extension was disclosed to the
   * Approver, which is what allows a successor to outlive its predecessor. It
   * REPLACES `predecessor` as the lineage bound and is itself a bound: the
   * requested ceiling, the approval expiry, and the deployment ceiling all
   * still apply.
   */
  approvedExtensionUntil?: string;
  /** @spec expansion#successor-expiry — the recorded approval expiry (`approved_until`). */
  approvedUntil?: string;
  /** @spec mission-template#dispatch — the template's own expiry and per-instance lifetime. */
  template?: { expiresAt: string; instanceLifetimeS: number };
  /**
   * @spec approval-governance#governed-policy-activation (step 5): the
   * consented root's lifetime limit, measured from the creation instant.
   */
  governedPolicy?: { maxLifetimeS: number };
  /**
   * @spec mission#approval-context-changes (#1446, D583): direct approval, the
   * effective `expires_at` the approval rendering showed, so the decision
   * commits no expiry later than the one its Approver saw.
   */
  rendered?: string;
}

/** The earliest of several {ms, iso} candidates, returning the winner's iso
 *  VERBATIM (never re-serialized, so a clamp preserves the exact input string). */
function earliestIso(candidates: Array<{ ms: number; iso: string }>): string {
  return candidates.reduce((a, b) => (b.ms < a.ms ? b : a)).iso;
}

/**
 * @spec mission#mission-record, mission#approval-event (step 4) — establish the
 * effective Mission `expires_at` every Mission-creating surface commits: the
 * earliest applicable bound, never the requested value copied verbatim.
 *
 * The requested `intent.expires_at` is always a candidate, so the result is
 * never later than the requested ceiling; extension beyond the submitted
 * request is not expressible here. Every other candidate is a ceiling an
 * applicable policy or an already-approved parent, predecessor, template, or
 * approval contributes, which is ordinary narrowing of the granted lifetime,
 * not Authority Set derivation.
 *
 * `createdAt` is SUPPLIED, never read from a clock inside this function: the
 * caller passes the exact instant it commits as `created_at`, so a lifetime
 * addend (the deployment ceiling, a template's `per_instance_lifetime_s`) is
 * measured from the committed creation instant rather than from a second,
 * later clock read.
 */
export function resolveEffectiveExpiry(input: {
  /**
   * The requested ceiling: `intent.expires_at`. Absent for a base-only
   * Mission (#2095, D1415), whose request bounds it by
   * `ceilings.requestedLifetimeS` alone; with neither, nothing bounds the
   * expiry the request asked for, and the call is refused.
   */
  requested?: string;
  /** The instant the record commits, as its `created_at`. */
  createdAt: string;
  /** This deployment's own ceiling, in seconds; `null`/absent imposes none. */
  policyMaxLifetimeS: number | null | undefined;
  /** The creating surface's own ceilings, where it has any. */
  ceilings?: ExpiryCeilings;
}): string {
  const createdMs = Date.parse(input.createdAt);
  const requested = input.requested;
  const candidates: Array<{ ms: number; iso: string }> =
    requested !== undefined ? [{ ms: Date.parse(requested), iso: requested }] : [];
  if (requested === undefined && input.ceilings?.requestedLifetimeS === undefined) {
    throw new RangeError("no requested Mission lifetime");
  }
  const addIso = (iso: string | undefined): void => {
    if (iso !== undefined) candidates.push({ ms: Date.parse(iso), iso });
  };
  const addLifetime = (seconds: number): void => {
    const ms = createdMs + seconds * 1000;
    candidates.push({ ms, iso: new Date(ms).toISOString() });
  };
  if (input.policyMaxLifetimeS != null) addLifetime(input.policyMaxLifetimeS);
  const c = input.ceilings;
  if (c) {
    if (c.requestedLifetimeS !== undefined) {
      if (!Number.isSafeInteger(c.requestedLifetimeS) || c.requestedLifetimeS <= 0) throw new RangeError("invalid Mission lifetime");
      // A bound beyond the finite absolute expiry cannot shorten it.
      if (requested === undefined || c.requestedLifetimeS * 1000 < Date.parse(requested) - createdMs) addLifetime(c.requestedLifetimeS);
    }
    addIso(c.parent);
    // @spec child-delegation#carryover-no-reset — an INDEPENDENT bound beside
    // the new parent's, never a replacement for it: a successor's approved
    // extension moves `parent` later, and the old child's own horizon still
    // wins.
    addIso(c.carriedFrom);
    // @spec expansion#successor-expiry — the disclosed, policy-permitted
    // extension ceiling REPLACES the predecessor bound; absent one the
    // predecessor's own expiry binds, so a successor never silently outlives
    // the Mission it replaced.
    addIso(c.approvedExtensionUntil ?? c.predecessor);
    addIso(c.approvedUntil);
    if (c.template) {
      addIso(c.template.expiresAt);
      addLifetime(c.template.instanceLifetimeS);
    }
    if (c.governedPolicy) addLifetime(c.governedPolicy.maxLifetimeS);
    addIso(c.rendered);
  }
  return earliestIso(candidates);
}

/**
 * @spec mission#authority-proposal — `proposal` is the client-submitted
 * `authorization_details` array (the standard request parameter pushed
 * alongside `mission_intent`), already validated at intake
 * (validateAuthorityProposal). Narrowing mode (RECOMMENDED) applies when a
 * proposal is present; template mode (no proposal) derives from task + policy
 * alone. Semantics are unchanged from the retired Intent-carried member: the
 * proposal is untrusted and can never widen past the policy ceiling.
 */
export function deriveAuthoritySet(
  intent: MissionIntent | undefined,
  policy: DerivationPolicy,
  proposal?: readonly AuthorityEntry[],
): AuthorityEntry[] {
  return deriveAuthoritySetWithProvenance(intent, policy, proposal).entries;
}

/**
 * A derived Authority Set and, index-aligned with it, each entry's delegate
 * eligibility origin (@spec resource-access#delegate-eligibility) and, kept
 * separately, its child-actor eligibility origin (@spec
 * child-delegation#fanout, #1304).
 */
export interface DerivedAuthority {
  entries: AuthorityEntry[];
  provenance: RetainedOrigin[];
  childActorProvenance: RetainedOrigin[];
}

/**
 * {@link deriveAuthoritySet}, also recording each derived entry's eligibility
 * origin from the ceiling entry it was intersected with (@spec
 * resource-access#delegate-eligibility, #1275): `policy` where that ceiling
 * entry's `delegation` carries no `allowed_delegates`, even when the proposal
 * added a list, which the derived entry keeps as a restriction. The entries
 * are exactly deriveAuthoritySet's.
 *
 * `proposalProvenance`, index-aligned with `proposal`, is given when the
 * proposal is itself an already-derived set re-derived under a further
 * ceiling (a template's or a governed root's): each derived entry then keeps
 * its proposal entry's origin as well ({@link combineOrigins}), so a second
 * derivation never drops an obligation the first one recorded. Such a
 * proposal has settled its grants, so a `delegation` or `children` grant it
 * does not carry is never taken from the further ceiling (#2096, D1407).
 *
 * The child-actor origin is recorded the same way and kept apart (@spec
 * child-delegation#fanout, #1304, D486): `policy` where the ceiling entry's
 * `children` grant carries no `allowed_child_actors`, even when the proposal
 * added one, which the derived entry keeps as a restriction.
 * `proposalChildActorProvenance` plays `proposalProvenance`'s role for it.
 */
export function deriveAuthoritySetWithProvenance(
  intent: MissionIntent | undefined,
  policy: DerivationPolicy,
  proposal?: readonly AuthorityEntry[],
  proposalProvenance?: readonly RetainedOrigin[],
  proposalChildActorProvenance?: readonly RetainedOrigin[],
  requestedScope?: readonly AuthorityEntry[],
  narrowing: NarrowingDeclaration = NARROWING_IN_FULL,
  deploymentTypes?: DeploymentDefinedTypes,
): DerivedAuthority {
  // @spec mission#other-types (#2019 review): each entry is held to its own
  // type's rules, so a valid entry of one type never refuses a derivation for
  // another type's request: an entry of a deployment-defined type to that
  // type's documented definition, every other entry to the built-in
  // mission_resource_access checks below.
  const [ceilingBuiltIn, ceilingOwn] = byOwnType(policy.ceiling, deploymentTypes);
  const [proposalBuiltIn, proposalOwn] = proposal ? byOwnType(proposal, deploymentTypes) : [undefined, []];
  const [scopeBuiltIn, scopeOwn] = requestedScope ? byOwnType(requestedScope, deploymentTypes) : [undefined, []];
  assertOwnDefinitions([...ceilingOwn, ...proposalOwn, ...scopeOwn], deploymentTypes);
  // @spec mission#common-constraints (issue #784, review on PR #803) — every
  // ceiling entry and every submitted proposal entry is checked for an
  // unsupported `constraints` key BEFORE the resource/action filtering below
  // narrows either array down, so an entry the filter would otherwise discard
  // untouched still cannot carry one past this function. `policy.ceiling` is
  // validated in full regardless of mode; `proposal`, when submitted, is the
  // client's full unfiltered array (a ceiling entry never sharing a resource
  // with any proposal element would otherwise never reach `intersect` below).
  assertSupportedConstraints(ceilingBuiltIn);
  if (proposalBuiltIn) assertSupportedConstraints(proposalBuiltIn);
  assertSupportedResourceMatch(ceilingBuiltIn);
  if (proposalBuiltIn) assertSupportedResourceMatch(proposalBuiltIn);
  assertNoRefusedMembers(ceilingBuiltIn);
  if (proposalBuiltIn) assertNoRefusedMembers(proposalBuiltIn);
  assertWellFormedResources(ceilingBuiltIn);
  if (proposalBuiltIn) assertWellFormedResources(proposalBuiltIn);
  assertWellFormedMatchers(ceilingBuiltIn);
  if (proposalBuiltIn) assertWellFormedMatchers(proposalBuiltIn);
  if (scopeBuiltIn) {
    assertSupportedConstraints(scopeBuiltIn);
    assertSupportedResourceMatch(scopeBuiltIn);
    assertNoRefusedMembers(scopeBuiltIn);
    assertWellFormedResources(scopeBuiltIn);
  }

  // @spec mission#error-mapping — captured BEFORE the template-mode fallback
  // below reassigns `proposals`: whether the client actually submitted an
  // `authorization_details` proposal is the sole discriminator between the
  // two empty-result error codes this function can throw.
  const hasProposal = Boolean(proposal?.length);
  // @spec mission#derivation-modes, mission#scope-projection: configured-
  // mapping mode keyed on the requested `scope` values of a `scope`-only
  // target. The entries those values stand for ({@link requestedScopeEntries})
  // come from the trusted mapping but are not ceiling entries: each is
  // narrowed against every ceiling entry governing it, as a proposal is,
  // while no proposal was submitted, so the empty result stays access_denied.
  const scopeKeyed = !hasProposal && Boolean(requestedScope?.length);
  // @spec child-delegation#fanout (#2096, D1407): an already-derived proposal,
  // given with its provenance, has settled its grants. A `delegation` or
  // `children` grant it does not carry is one its first derivation left out,
  // a child-less grant included, so a further ceiling never restores it. A
  // client proposal's omission still inherits the ceiling's grant.
  const settled = hasProposal && proposalProvenance !== undefined;
  // @spec child-delegation#fanout (#2096, D1406): a ceiling `children` grant
  // that permits no child is read as no grant, before any path below reads
  // the ceiling: the inheriting returns of narrowDelegation and narrowChildren,
  // their lesser-value calculation, and the equality that retains an entry
  // where narrowing is not permitted. Index-aligned with `policy.ceiling`.
  const ceilingEntries = policy.ceiling.map(withoutChildlessGrant);
  // @spec intent#ceiling, derivation#mapping, mission-base#requesting
  // (#2095, D1415): a Mission Intent's target_resources bound the entries a
  // request without a proposal derives. A request without an Intent is keyed
  // on its own `scope` and `resource` values alone, whose mapping already
  // names the audience, and derives nothing in template mode, which only an
  // Intent's resources key.
  const proposals = hasProposal
    ? (proposal as readonly AuthorityEntry[])
    : scopeKeyed
      ? intent !== undefined
        ? (requestedScope as readonly AuthorityEntry[]).filter((c) => intent.target_resources.includes(c.resource))
        : (requestedScope as readonly AuthorityEntry[])
      : // Template mode / configured-mapping: no concrete proposal derives the
        // full policy ceiling narrowed to the Intent's target_resources.
        intent !== undefined
        ? ceilingEntries.filter((c) => intent.target_resources.includes(c.resource))
        : [];

  // @spec mission#authorization-derivation (#743, review #745 P2) — a
  // SUBMITTED proposal element is intersected against EVERY ceiling entry
  // sharing its resource, not just the first (`Array.prototype.find`, the
  // prior shape): a single resource MAY be governed by more than one ceiling
  // entry (e.g. a money-carrying group and a non-money group split along the
  // actions each carries genuinely different constraints for), and one
  // proposal element MAY legitimately span several of them, each
  // contributing its own narrowed fragment. NOT de-duplicated: two
  // byte-identical proposal entries (the discharge equivalence-class case,
  // @spec discharge#terminal-when) must still derive two separate entries,
  // exactly as the prior single-`find` shape did for each proposal element in
  // turn. For any ceiling with exactly one entry per resource (every
  // deployment before #743's split), this is a no-op: one matching entry is
  // exactly what `find` already returned.
  //
  // In CONFIGURED-MAPPING mode (no submitted proposal) `proposal` here is
  // already one of the ceiling entries selected by the `proposals` fallback
  // above, not untrusted client input. Fanning it across every same-resource
  // ceiling entry AGAIN would cross-multiply: two same-resource entries whose
  // constraints partially overlap would derive not the two mapped entries but
  // up to four, including synthetic cross-fragments neither entry ever
  // proposed (review #745). That does not widen the semantic union (each
  // cross-fragment is still a subset of both ceiling entries), but it changes
  // the rendered/committed Authority Set and therefore `authority_hash`,
  // which is load-bearing across this family. Configured-mapping instead
  // validates/self-intersects each mapped candidate once: `[proposal]` is the
  // sole "ceiling" it fans across, so `intersect(entry, entry)` reconstructs
  // the entry unchanged rather than pairing it with its siblings.
  const derived: AuthorityEntry[] = [];
  const provenance: RetainedOrigin[] = [];
  const childActorProvenance: RetainedOrigin[] = [];
  proposals.forEach((proposal, p) => {
    // @spec resource-access#subset step 1 (#1276): a ceiling entry governs a
    // proposal entry when the pair derives a resource set
    // ({@link derivedResource}): the same `exact` string, a `prefix` ceiling
    // admitting the proposal, or an `exact` ceiling naming a `prefix`
    // proposal's base.
    //
    // @spec mission#proposal-derivation (#2019 review): only a ceiling entry
    // of the proposal's own type governs it, and for a deployment-defined
    // type, which the built-in resource rules do not describe, every such
    // entry does: equality alone decides below.
    const matchingCeilings =
      hasProposal || scopeKeyed
        ? ceilingEntries.filter(
            (c) =>
              c.type === proposal.type &&
              (ofDeploymentType(proposal, deploymentTypes) || derivedResource(proposal, c) !== null),
          )
        : [proposal];
    // An already-derived proposal entry contributes the origin it carries; a
    // client proposal contributes none of its own.
    const inherited: RetainedOrigin =
      hasProposal && proposalProvenance ? (proposalProvenance[p] ?? null) : "list";
    const inheritedChildActor: RetainedOrigin =
      hasProposal && proposalChildActorProvenance ? (proposalChildActorProvenance[p] ?? null) : "list";
    for (const ceiling of matchingCeilings) {
      // @spec mission#transformation-capabilities, resource-access#qualified-narrowing
      // (#1720 item 7, #1377, D1025): "The `narrowing` capability also
      // governs Authority Set derivation". Where the declaration does not
      // permit narrowing this pair, the candidate is retained unchanged only
      // when it equals the ceiling entry, and is never modified under a
      // claimed subset relation.
      const entry = narrowingPermits(narrowing, proposal, ceiling)
        ? intersect(proposal, ceiling, settled)
        : entriesEqual(proposal, ceiling)
          ? proposal
          : null;
      if (!entry) continue;
      derived.push(entry);
      // @spec resource-access#delegate-eligibility: the origin is recorded
      // here, from the exact ceiling entry this one was derived from, and
      // retained with the Mission, never inferred later from the entry's list.
      provenance.push(combineOrigins(ceilingOrigin(ceiling), inherited));
      // @spec child-delegation#fanout (#1304): the child-actor origin, from
      // the same ceiling entry, retained apart from the delegate origin.
      childActorProvenance.push(combineOrigins(childActorCeilingOrigin(ceiling), inheritedChildActor));
    }
  });
  if (derived.length === 0) {
    // @spec mission#error-mapping: a submitted RAR proposal that derives
    // nothing is invalid_authorization_details (an actual proposal was
    // invalid against the ceiling); a configured-mapping result that derives
    // nothing is access_denied (no proposal existed to be invalid — the
    // request was well-formed and AS policy alone yields no authority).
    throw new IntentError(
      hasProposal ? "invalid_authorization_details" : "access_denied",
      hasProposal
        ? "Intent yields no valid Authority Set from the submitted proposal"
        : "Intent yields no valid Authority Set under configured-mapping policy",
    );
  }
  return { entries: derived, provenance, childActorProvenance };
}

/**
 * Narrow proposal by ceiling; the result is a subset of both.
 *
 * @spec capability-binding#capability-source-binding — `capability_sources` is
 * NEVER read from either operand here. The derived entry is built member by
 * member below, so a proposal carrying the member cannot inject a binding (the
 * compromised-shaper property this function already applies to `delegation`),
 * and a ceiling entry cannot pre-seed one either: bindings originate only in
 * the validating server's trusted catalog resolution and are attached in
 * `approve`, before `authority_hash`.
 */
function intersect(proposal: AuthorityEntry, ceiling: AuthorityEntry, settled: boolean): AuthorityEntry | null {
  const resource = derivedResource(proposal, ceiling);
  if (resource === null) return null;
  // @spec mission-base#subset (D1497): an entry naming no action under the one
  // rule (a stored ceiling entry consent no longer admits) grants nothing by
  // name, so the pair derives nothing rather than fail.
  if (!namesActions(proposal) || !namesActions(ceiling)) return null;
  const actions = proposal.actions.filter((a) => ceiling.actions.includes(a));
  if (actions.length === 0) return null;
  // @spec mission#common-constraints — both operands already passed
  // `assertSupportedConstraints` in `deriveAuthoritySet` above (over the FULL
  // ceiling and proposal arrays, before this filtering), so neither can carry
  // an unsupported key here. Not re-checked per pair: this function is only
  // ever called from that loop, over entries it already validated.
  const entry: AuthorityEntry = { type: "mission_resource_access", ...resource, actions };
  const constraints: NonNullable<AuthorityEntry["constraints"]> = {};
  const ceilCap = ceiling.constraints?.max_amount;
  const propCap = proposal.constraints?.max_amount;
  const cap = minAmount(propCap, ceilCap);
  if (cap) constraints.max_amount = cap;
  const ceilVendors = ceiling.constraints?.vendors;
  const propVendors = proposal.constraints?.vendors;
  const vendors = ceilVendors
    ? propVendors
      ? propVendors.filter((v) => ceilVendors.includes(v))
      : [...ceilVendors]
    : propVendors;
  if (vendors) {
    if (vendors.length === 0) return null;
    constraints.vendors = vendors;
  }
  // @spec txn-authorization#applicability — monotonic OR: `true` on EITHER
  // operand narrows, so a ceiling that requires action-bound approval cannot be
  // shed by a proposal that omits the member (and `false` is just omission).
  if (ceiling.constraints?.requires_action_approval === true || proposal.constraints?.requires_action_approval === true) {
    constraints.requires_action_approval = true;
  }
  // @spec discharge#terminal-when, discharge#subset-extension — monotonic UNION: the
  // derived entry carries every completion condition either operand names, so a
  // ceiling condition cannot be shed by a proposal that omits it and a proposal
  // MAY add its own (an added condition only discharges sooner, a narrowing).
  // Deduplicated by condition identity and sorted by canonical bytes, so the
  // derived array is reproducible.
  const conditions = unionConditions(
    proposal.constraints?.terminal_when,
    ceiling.constraints?.terminal_when,
  );
  if (conditions) constraints.terminal_when = conditions;
  // @spec resource-access#common-constraints, resource-access#initial-common-constraints
  // (#1266): each implemented Common Constraint by its own intersection rule
  // (common-constraints.ts): a key on one operand is carried, a key on both
  // narrows. An empty intersection fails the combination, as differing
  // `max_amount` currencies do (D446): the submitted proposal is refused,
  // never answered with the ceiling's value or silently omitted.
  const common = intersectCommonConstraints(proposal.constraints, ceiling.constraints);
  if (!common.ok) {
    throw new IntentError(
      "invalid_authorization_details",
      `${common.reason}: no intersection between the proposal and the ceiling`,
    );
  }
  Object.assign(constraints, common.values);
  if (Object.keys(constraints).length > 0) entry.constraints = constraints;
  const delegation = narrowDelegation(proposal.delegation, ceiling.delegation, settled);
  if (delegation) entry.delegation = delegation;
  // @spec resource-access#resource-contract, resource-access#subset step 4
  // (#249, D553): the reference is carried, never narrowed or intersected. A
  // policy ceiling "need not carry one", so the proposal's (validated against
  // configuration by the kernel) is kept; an approved ceiling's (a template's
  // or governed root's) is preserved exactly, and a proposal naming another
  // replaces it, which is never narrowing.
  if (
    proposal.resource_contract !== undefined &&
    ceiling.resource_contract !== undefined &&
    !sameResourceContract(proposal.resource_contract, ceiling.resource_contract)
  ) {
    throw new IntentError(
      "invalid_authorization_details",
      "resource_contract differs from the approved entry's; replacing a reference is never narrowing",
    );
  }
  const contract = proposal.resource_contract ?? ceiling.resource_contract;
  if (contract !== undefined) entry.resource_contract = contract;
  return entry;
}

function minAmount(
  a: { amount: string; currency: string } | undefined,
  b: { amount: string; currency: string } | undefined,
): { amount: string; currency: string } | undefined {
  if (!a) return b;
  if (!b) return a;
  // @spec resource-access#initial-common-constraints (#1263, D446): two
  // `max_amount` values naming different currencies have no intersection, and
  // the combination fails; there is no conversion and no "ceiling wins"
  // exception (the architecture's Derivation Policy Properties). The submitted
  // proposal is refused, never answered with the ceiling's cap or silently
  // omitted. intersectForProjection below drops the fragment instead: a
  // projection intersects two already-derived entries, where no submitted
  // proposal exists to refuse.
  if (a.currency !== b.currency) {
    throw new IntentError(
      "invalid_authorization_details",
      `max_amount currencies differ (${JSON.stringify(a.currency)} proposed, ${JSON.stringify(b.currency)} in the ceiling): no intersection`,
    );
  }
  // @spec mission#max-amount — exact decimal-value comparison (never
  // IEEE-754 float): a malformed amount on either side refuses the
  // derivation rather than comparing as a silently-coerced NaN.
  if (!isValidAmount(a.amount) || !isValidAmount(b.amount)) {
    const bad = !isValidAmount(a.amount) ? a.amount : b.amount;
    throw new IntentError("invalid_authorization_details", `malformed max_amount value: ${JSON.stringify(bad)}`);
  }
  return compareAmounts(a.amount, b.amount) <= 0 ? a : b;
}

// ---------------------------------------------------------------------------
// @spec attenuation#delegation, child-delegation#fanout — delegation narrowing.
//
// `delegation` is a GRANT, not a restriction, so its carry rules INVERT the
// constraints (max_amount/vendors) idiom on the ceiling-absent branch:
//   - ceiling absent  -> result absent  (a capability the ceiling never granted
//     CANNOT be introduced by the untrusted proposal; the compromised-shaper
//     property). This is the DELIBERATE OPPOSITE of the vendors ceiling-absent
//     branch, which takes the proposal's.
//   - ceiling present, proposal omits -> INHERIT the ceiling's delegation
//     unchanged (exactly like `[...ceilVendors]` / minAmount(undefined,cap)=cap;
//     how a base mission acquires the delegable `children` on-switch). Not
//     where the proposal is an already-derived set (`settled`, #2096, D1407):
//     its omission is a decided absence, so the result is absent.
//   - both present -> narrow. `max_depth` -> min. `allowed_delegates` is a
//     RESTRICTION *inside* an already-granted delegation, so it mirrors
//     `constraints.vendors` EXACTLY (ceiling-absent takes the proposal's; a
//     proposal volunteering a narrower delegate list is safe) — NOT the grant
//     flip. `children` is itself a GRANT (its PRESENCE is the child-creation
//     on-switch, {{child-delegation#fanout}}), so it takes the SAME flip one
//     level down.
// A member outside SUPPORTED_DELEGATION_MEMBERS (inside `children`,
// SUPPORTED_CHILDREN_MEMBERS) never reaches these functions: derivation
// refuses it first (assertNoRefusedMembers,
// @spec resource-access#resource-access-type, D634), so each rebuilds the
// supported members only.
// ---------------------------------------------------------------------------

type Delegation = NonNullable<AuthorityEntry["delegation"]>;
type JsonObject = { [k: string]: JsonValue };

function asJsonObject(v: JsonValue | undefined): JsonObject | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as JsonObject) : undefined;
}

function asNum(v: JsonValue | undefined): number | undefined {
  return typeof v === "number" ? v : undefined;
}

function matcherKey(m: DelegateMatcher): string {
  return JSON.stringify([m.sub ?? null, m.sub_profile ?? null]);
}

function cloneMatcher(m: DelegateMatcher): DelegateMatcher {
  const out: DelegateMatcher = {};
  if (m.sub !== undefined) out.sub = m.sub;
  if (m.sub_profile !== undefined) out.sub_profile = m.sub_profile;
  return out;
}

function readMatchers(v: JsonValue | undefined): DelegateMatcher[] | undefined {
  if (!Array.isArray(v)) return undefined;
  return v.map((el) => {
    const o = asJsonObject(el);
    const m: DelegateMatcher = {};
    if (o && typeof o.sub === "string") m.sub = o.sub;
    if (o && typeof o.sub_profile === "string") m.sub_profile = o.sub_profile;
    return m;
  });
}

function matchersToJson(ms: DelegateMatcher[]): JsonValue {
  return ms.map((m) => cloneMatcher(m) as JsonObject);
}

/** min that inherits by default from the ceiling (mirrors minAmount). */
function minNum(a: number | undefined, b: number | undefined): number | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return Math.min(a, b);
}

/**
 * Narrow a matcher list as a RESTRICTION, mirroring `constraints.vendors`:
 * ceiling-absent takes the proposal's; proposal-absent inherits the ceiling's;
 * both present -> proposal ∩ ceiling on the (sub, sub_profile) identity. Unlike
 * vendors an empty intersection does NOT kill the entry: delegation is a policy
 * on an otherwise-valid entry, so an empty delegate list just means "delegable
 * to nobody", never "the authority is void".
 *
 * Structural only. A list taken where the ceiling has none restricts the
 * delegation-authorization policy decision that ceiling defers to and never
 * replaces it: the caller records the entry's `policy` origin
 * ({@link deriveAuthoritySetWithProvenance}), and eligibility is decided at
 * each delegated issuance (@spec resource-access#delegate-eligibility, #1275).
 */
function narrowMatchers(
  proposal: DelegateMatcher[] | undefined,
  ceiling: DelegateMatcher[] | undefined,
): DelegateMatcher[] | undefined {
  if (!ceiling) return proposal?.map(cloneMatcher);
  if (!proposal) return ceiling.map(cloneMatcher);
  const ceilKeys = new Set(ceiling.map(matcherKey));
  return proposal.filter((m) => ceilKeys.has(matcherKey(m))).map(cloneMatcher);
}

/**
 * Narrow the `children` GRANT member-wise (both objects present).
 *
 * Structural only, like {@link narrowMatchers}: an `allowed_child_actors`
 * taken where the ceiling's `children` carries none restricts the
 * child-creation policy decision that ceiling defers to and never replaces
 * it. The caller records the entry's child-actor `policy` origin
 * ({@link deriveAuthoritySetWithProvenance}), and eligibility is decided at
 * each creation (@spec child-delegation#fanout, #1304).
 */
function narrowChildren(
  proposal: JsonObject | undefined,
  ceiling: JsonObject | undefined,
  settled: boolean,
): JsonObject | undefined {
  if (!ceiling) return undefined; // GRANT flip: no children on-switch in the ceiling
  // A client proposal inherits the ceiling's children; an already-derived one
  // keeps the absence its first derivation decided (#2096, D1407).
  if (!proposal) return settled ? undefined : structuredClone(ceiling);
  const out: JsonObject = {};
  // @spec child-delegation#fanout, approval-governance#activation-policy-commitment: the
  // ceiling's `child_creation_policy` reference is carried, never taken from
  // the proposal.
  if (ceiling.child_creation_policy !== undefined) {
    out.child_creation_policy = structuredClone(ceiling.child_creation_policy);
  }
  const maxChildren = minNum(asNum(proposal.max_children), asNum(ceiling.max_children));
  if (maxChildren !== undefined) out.max_children = maxChildren;
  const maxChildDepth = minNum(asNum(proposal.max_child_depth), asNum(ceiling.max_child_depth));
  if (maxChildDepth !== undefined) out.max_child_depth = maxChildDepth;
  const actors = narrowMatchers(
    readMatchers(proposal.allowed_child_actors),
    readMatchers(ceiling.allowed_child_actors),
  );
  if (actors) out.allowed_child_actors = matchersToJson(actors);
  // @spec child-delegation#fanout (#2096, D1406): the lesser value of a
  // proposal's zero (one an already-derived set re-derived here carries) and
  // the ceiling's limit permits no child, so the grant is left out.
  return permitsChild(out) ? out : undefined;
}

/**
 * @spec child-delegation#fanout (#2096, D1406): whether a `children` grant
 * permits a child. A `max_children` or `max_child_depth` of 0 permits none.
 */
function permitsChild(children: JsonObject): boolean {
  return asNum(children.max_children) !== 0 && asNum(children.max_child_depth) !== 0;
}

/**
 * @spec child-delegation#fanout (#2096, D1406): a `mission_resource_access`
 * entry whose `children` grant permits no child, without that grant, as an
 * entry at the depth limit carries none. Its other delegation members are
 * kept, so it is still delegable. A configured limit of 0 stays an internal
 * restriction that derivation never records, presents, commits or issues as
 * a value; child creation under the entry is refused `delegation_not_permitted`.
 * Any other entry, a deployment-defined type's included, is returned as given
 * (@spec mission#other-types). Never mutates its argument, which may be the
 * policy's own entry.
 */
function withoutChildlessGrant(entry: AuthorityEntry): AuthorityEntry {
  if (entry.type !== MISSION_RESOURCE_ACCESS_TYPE || !entry.delegation) return entry;
  const children = asJsonObject(entry.delegation.children);
  if (!children || permitsChild(children)) return entry;
  const { children: _none, ...delegation } = entry.delegation;
  return { ...entry, delegation: delegation as Delegation };
}

function narrowDelegation(
  proposal: AuthorityEntry["delegation"],
  ceiling: AuthorityEntry["delegation"],
  settled: boolean,
): AuthorityEntry["delegation"] | undefined {
  if (!ceiling) return undefined; // GRANT flip (see block comment above)
  // Inherit unchanged, except under an already-derived proposal (#2096, D1407).
  if (!proposal) return settled ? undefined : structuredClone(ceiling);
  const out: Delegation = { max_depth: Math.min(proposal.max_depth, ceiling.max_depth) };
  const delegates = narrowMatchers(proposal.allowed_delegates, ceiling.allowed_delegates);
  if (delegates) out.allowed_delegates = delegates;
  const children = narrowChildren(asJsonObject(proposal.children), asJsonObject(ceiling.children), settled);
  if (children) out.children = children;
  return out;
}

/** Canonical bytes used by the projection as well as strict lineage checks. */
function bindingKey(binding: CapabilitySourceBinding): string | null {
  try { return capabilitySourceIdentity(binding); } catch { return null; }
}

/**
 * The `constraints` keys this PROJECTION can intersect. Everything else (a
 * Common Constraint registered after this implementation, or a
 * deployment-defined key this code does not model) makes a pairing unprojectable: see
 * {@link projectThroughEffective}, which drops such a fragment rather than
 * guessing at, or silently discarding, a narrowing it cannot evaluate.
 */
const PROJECTABLE_CONSTRAINTS = new Set([
  "max_amount",
  "vendors",
  "requires_action_approval",
  // @spec discharge#terminal-when — projectable: the fragment carries the UNION of
  // both sides' conditions, which is no broader than either.
  "terminal_when",
  // @spec resource-access#common-constraints (#1266): each by its own
  // intersection rule; an empty intersection drops the fragment.
  ...IMPLEMENTED_COMMON_CONSTRAINTS,
]);

function onlyProjectableConstraints(constraints: AuthorityEntry["constraints"]): boolean {
  if (!constraints) return true;
  return Object.keys(constraints).every((k) => PROJECTABLE_CONSTRAINTS.has(k));
}

/** min of two matcher RESTRICTION lists: absent means unconstrained on that side. */
function intersectMatchers(
  a: DelegateMatcher[] | undefined,
  b: DelegateMatcher[] | undefined,
): DelegateMatcher[] | undefined {
  if (!a) return b?.map(cloneMatcher);
  if (!b) return a.map(cloneMatcher);
  const bKeys = new Set(b.map(matcherKey));
  return a.filter((m) => bKeys.has(matcherKey(m))).map(cloneMatcher);
}

/**
 * `children` is a GRANT nested inside `delegation`: the intersection carries it
 * only where BOTH sides do (omitting is a subset of both, {@link
 * isSubsetEntry}'s childrenNoBroader). A pairing either side of which carries
 * an unsupported member yields no fragment ({@link intersectForProjection}).
 */
function intersectChildren(a: JsonObject | undefined, b: JsonObject | undefined): JsonObject | undefined {
  if (!a || !b) return undefined;
  const out: JsonObject = {};
  // @spec child-delegation#fanout, approval-governance#activation-policy-commitment (#1119): the
  // `child_creation_policy` reference is compared for identity, never
  // intersected. It is carried where both sides commit the same reference, so
  // a token projected from an entry that commits one still carries the
  // children grant a child entry is a subset of; where only one side commits
  // it, or they differ, no fragment is a subset of both, and the grant drops.
  if (a.child_creation_policy !== undefined || b.child_creation_policy !== undefined) {
    if (a.child_creation_policy === undefined || b.child_creation_policy === undefined) return undefined;
    if (canonicalize(a.child_creation_policy) !== canonicalize(b.child_creation_policy)) return undefined;
    out.child_creation_policy = a.child_creation_policy;
  }
  const maxChildren = minNum(asNum(a.max_children), asNum(b.max_children));
  if (maxChildren !== undefined) out.max_children = maxChildren;
  const maxChildDepth = minNum(asNum(a.max_child_depth), asNum(b.max_child_depth));
  if (maxChildDepth !== undefined) out.max_child_depth = maxChildDepth;
  const actors = intersectMatchers(
    readMatchers(a.allowed_child_actors),
    readMatchers(b.allowed_child_actors),
  );
  if (actors) out.allowed_child_actors = matchersToJson(actors);
  return out;
}

/**
 * `delegation` is a GRANT, so the SUBSET-OF-BOTH intersection is the
 * conservative one: carried only where both sides grant it (a candidate that
 * omits delegation, or an effective side that does, yields a fragment WITHOUT
 * it, which {@link isSubsetEntry} accepts against both). `max_depth` takes the
 * min; `allowed_delegates` is a restriction, so it takes the intersection of
 * the present lists (an empty one means "delegable to nobody", never a void
 * entry). A pairing either side of which carries an unsupported member yields
 * no fragment ({@link intersectForProjection}), so none reaches here.
 */
function intersectDelegation(
  a: AuthorityEntry["delegation"],
  b: AuthorityEntry["delegation"],
): AuthorityEntry["delegation"] | undefined {
  if (!a || !b) return undefined;
  const out: Delegation = { max_depth: Math.min(a.max_depth, b.max_depth) };
  const delegates = intersectMatchers(a.allowed_delegates, b.allowed_delegates);
  if (delegates) out.allowed_delegates = delegates;
  const children = intersectChildren(asJsonObject(a.children), asJsonObject(b.children));
  if (children) out.children = children;
  return out;
}

/**
 * @spec expansion#reconciliation check 3 (#1177) — whether some operation
 * could be authorized by both entries. `false` only where the two are
 * provably disjoint: no shared action, resources neither of which lies within
 * the other, `vendors` lists with no common member, `max_amount` caps in
 * different currencies, or Common Constraints with an empty intersection. A
 * member or constraint key this cannot evaluate only narrows its entry, so it
 * never makes two entries overlap; but nothing else proves them disjoint, and
 * the caller refuses rather than restore authority it cannot show is
 * untouched.
 */
export function entriesMayOverlap(a: AuthorityEntry, b: AuthorityEntry): boolean {
  // @spec mission#other-types (D1497 F2): an entry naming no action may carry
  // any action, so no shared action proves the two disjoint: they are
  // compared by resource and constraints alone.
  const aActions = actionsOf(a);
  const bActions = actionsOf(b);
  if (aActions !== undefined && bActions !== undefined && !aActions.some((action) => bActions.includes(action))) return false;
  if (!resourceWithin(a, b) && !resourceWithin(b, a)) return false;
  const aVendors = a.constraints?.vendors;
  const bVendors = b.constraints?.vendors;
  if (aVendors && bVendors && !aVendors.some((v) => bVendors.includes(v))) return false;
  const aCap = a.constraints?.max_amount;
  const bCap = b.constraints?.max_amount;
  if (aCap && bCap && aCap.currency !== bCap.currency) return false;
  const common = intersectCommonConstraints(a.constraints, b.constraints);
  if (!common.ok && !common.reason.startsWith("malformed")) return false;
  return true;
}

/**
 * One candidate x effective pairing: the non-empty intersection FRAGMENT, or
 * null where no fragment can be a subset of both. Fail-closed-by-DROPPING and
 * total (never throws), unlike {@link intersect}, which is the derivation-time
 * GRANT narrowing and refuses loudly.
 */
function intersectForProjection(
  candidate: AuthorityEntry,
  effective: AuthorityEntry,
): AuthorityEntry | null {
  if (candidate.type !== effective.type) return null;
  // @spec resource-access#subset step 1 (#1276): the fragment's resource set
  // is the narrower of the two sides, so it stays a subset of both: the
  // candidate's when it lies within the effective entry, the effective
  // entry's when that lies within the candidate. Two disjoint sets yield no
  // fragment. A `prefix` side keeps its `resource_match`; `exact` stays absent.
  const narrower = resourceWithin(candidate, effective)
    ? candidate
    : resourceWithin(effective, candidate)
      ? effective
      : undefined;
  if (narrower === undefined) return null;
  // @spec mission#subset (#1399, D538): a top-level member outside the
  // supported set, `locations` included, makes the pairing unprovable: the
  // member-by-member rebuild below would drop it and erase a restriction it
  // may express. Drop the fragment, as for an unprojectable constraint key.
  if (unsupportedEntryMember(candidate) !== undefined) return null;
  if (unsupportedEntryMember(effective) !== undefined) return null;
  // @spec resource-access#resource-access-type (D634): likewise a `delegation`
  // member this authorization server does not implement, on either side. The
  // pairing yields no fragment, rather than one rebuilt without the member or
  // without `delegation`.
  if (unsupportedDelegationMember(candidate) !== undefined) return null;
  if (unsupportedDelegationMember(effective) !== undefined) return null;
  // @spec resource-access#subset (#1377, D538): likewise an action family on
  // either side, which the literal action intersection below cannot narrow.
  if (unsupportedActionFamily(candidate) !== undefined) return null;
  if (unsupportedActionFamily(effective) !== undefined) return null;
  // @spec resource-access#subset step 4 (#249, D553): "A carries
  // `resource_contract` exactly when B does": a pairing whose sides differ in
  // the reference, or where one side has none, yields no fragment, since no
  // fragment is a subset of both. The common reference is carried below.
  if (!sameResourceContract(candidate.resource_contract, effective.resource_contract)) return null;
  // @spec mission#other-types (D1497 F4): a side naming no action has no
  // action to intersect, so the pairing yields no fragment.
  const candidateActions = actionsOf(candidate);
  const effectiveActions = actionsOf(effective);
  if (candidateActions === undefined || effectiveActions === undefined) return null;
  const actions = candidateActions.filter((a) => effectiveActions.includes(a));
  if (actions.length === 0) return null;
  // A constraint key this projection cannot intersect makes the pairing
  // unprovable in BOTH directions: keeping it could widen past the effective
  // side, dropping it could widen past the candidate. Drop the fragment.
  if (!onlyProjectableConstraints(candidate.constraints)) return null;
  if (!onlyProjectableConstraints(effective.constraints)) return null;
  const constraints: NonNullable<AuthorityEntry["constraints"]> = {};
  const cCap = candidate.constraints?.max_amount;
  const eCap = effective.constraints?.max_amount;
  if (cCap || eCap) {
    if (cCap && eCap) {
      // Different currencies are incomparable: no value is at or below both,
      // so no fragment can be a subset of both sides. Drop the whole
      // fragment here rather than picking a side, unlike minAmount's
      // ceiling-wins rule above (issue #784): neither side here is a
      // ceiling, so there is nothing to fall back to.
      if (cCap.currency !== eCap.currency) return null;
      if (!isValidAmount(cCap.amount) || !isValidAmount(eCap.amount)) return null;
      constraints.max_amount = compareAmounts(cCap.amount, eCap.amount) <= 0 ? cCap : eCap;
    } else {
      const only = (cCap ?? eCap) as { amount: string; currency: string };
      if (!isValidAmount(only.amount)) return null;
      constraints.max_amount = only;
    }
  }
  const cVendors = candidate.constraints?.vendors;
  const eVendors = effective.constraints?.vendors;
  if (cVendors && eVendors) {
    const vendors = cVendors.filter((v) => eVendors.includes(v));
    if (vendors.length === 0) return null; // no vendor is permitted by both
    constraints.vendors = vendors;
  } else if (cVendors || eVendors) {
    constraints.vendors = [...((cVendors ?? eVendors) as string[])];
  }
  // @spec txn-authorization#applicability — monotonic OR: `true` on EITHER side
  // narrows, and `false` is equivalent to omission.
  if (
    candidate.constraints?.requires_action_approval === true ||
    effective.constraints?.requires_action_approval === true
  ) {
    constraints.requires_action_approval = true;
  }
  // @spec discharge#terminal-when — the union of both sides' completion
  // conditions: the fragment stays a subset of both (each side's conditions are
  // all present). A malformed condition makes the pairing unprovable, and this
  // projection is fail-closed-by-DROPPING rather than throwing.
  let conditions: NonNullable<AuthorityEntry["constraints"]>["terminal_when"];
  try {
    conditions = unionConditions(
      candidate.constraints?.terminal_when,
      effective.constraints?.terminal_when,
    );
  } catch {
    return null;
  }
  if (conditions) constraints.terminal_when = conditions;
  // @spec resource-access#common-constraints (#1266): the shared intersection
  // rule; a pairing with no intersection yields no fragment (nothing to refuse
  // here: both sides are already-derived entries).
  const common = intersectCommonConstraints(candidate.constraints, effective.constraints);
  if (!common.ok) return null;
  Object.assign(constraints, common.values);
  // @spec capability-binding#capability-source-binding — the fragment must
  // preserve effective-side issuer provenance even when the candidate came
  // from a binding-free wire projection. Two recorded sides must still agree;
  // a candidate cannot introduce a binding the effective side does not carry.
  const sources = projectCapabilitySources(candidate, effective, actions);
  if (sources === null) return null;
  const entry: AuthorityEntry = {
    type: candidate.type,
    resource: narrower.resource,
    ...(narrower.resource_match === "prefix" ? { resource_match: "prefix" as const } : {}),
    actions,
  };
  if (Object.keys(constraints).length > 0) entry.constraints = constraints;
  if (sources) entry.capability_sources = sources;
  if (effective.resource_contract !== undefined) entry.resource_contract = effective.resource_contract;
  const delegation = intersectDelegation(candidate.delegation, effective.delegation);
  if (delegation) entry.delegation = delegation;
  return entry;
}

/**
 * Effective-side retained-action bindings, inherited by a bare wire candidate.
 * `undefined` where neither side records any; `null` where unprovable (the two sides
 * disagree, or a binding cannot be canonicalized). Total, like the rest of
 * this projection, which is fail-closed-by-DROPPING rather than throwing.
 */
function projectCapabilitySources(
  candidate: AuthorityEntry,
  effective: AuthorityEntry,
  actions: string[],
): CapabilitySourceBinding[] | null | undefined {
  const retained = new Set(actions);
  const forRetained = (e: AuthorityEntry) =>
    (e.capability_sources ?? []).filter((b) => retained.has(b.action));
  const cSources = forRetained(candidate);
  const eSources = forRetained(effective);
  if (cSources.length === 0 && eSources.length === 0) return undefined;
  if (cSources.length === 0) {
    const keyed = eSources.map(b => [bindingKey(b), b] as const);
    if (keyed.some(([key]) => key === null)) return null;
    return keyed.sort(([a], [b]) => a! < b! ? -1 : a! > b! ? 1 : 0).map(([, b]) => b);
  }
  const byKey = new Map<string, CapabilitySourceBinding>();
  for (const b of cSources) {
    const key = bindingKey(b);
    if (key === null) return null;
    byKey.set(key, b);
  }
  const eKeys = new Set<string>();
  for (const b of eSources) {
    const key = bindingKey(b);
    if (key === null) return null;
    eKeys.add(key);
  }
  if (byKey.size !== eKeys.size) return null;
  for (const key of byKey.keys()) if (!eKeys.has(key)) return null;
  return [...byKey.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, b]) => b);
}

/**
 * @spec mission#introspection, containment#containment-plane,
 * issuance-grant#effective-set-projection — project a candidate Authority Set
 * through a TARGET's current effective set: ENTRY-WISE INTERSECTION. Each
 * candidate entry is paired against EVERY effective entry sharing its `type`
 * whose resource set contains its own or lies within it (#1276: the same
 * `resource` for two `exact` entries), and each pairing contributes its
 * non-empty intersection fragment, over the narrower resource set: actions
 * intersected, `max_amount` the smaller (exact decimal
 * comparison), `vendors` intersected, `requires_action_approval` OR-ed,
 * `delegation` carried only where both sides grant it and then narrowed. The
 * result satisfies BOTH authority-only comparisons via
 * `isSubsetSetIgnoringCapabilitySources`, and stays a strict subset of the
 * effective issuer-derived set. It is the
 * authority the credential still holds under the Mission's current narrowing.
 *
 * The prior implementation matched only the FIRST effective entry per resource
 * and carried the candidate's `constraints`/`delegation` through UNCHANGED.
 * That was sound while containment (whose `remove` shape is `{resource,
 * actions}` only) was the sole narrowing mechanism, since containment cannot
 * narrow a `max_amount`, and it is WRONG for any mechanism that can: a
 * discharged `pay` entry capped at 1000 projected through a surviving entry
 * capped at 100 kept 1000. Constraint values are therefore intersected now,
 * which means a narrowing the EFFECTIVE side carries is inherited where the
 * candidate has none: that is not a widening, because the effective set is by
 * construction the Mission's own current authority, and the fragment stays a
 * subset of the candidate too (a constraint the candidate omits is a
 * constraint it was unbounded by).
 *
 * Total and fail-closed-by-DROPPING, never by throwing (unlike {@link
 * deriveAuthoritySet}, correct at derivation time): a pairing this code cannot
 * prove is dropped, including one whose sides carry a constraint key outside
 * {@link PROJECTABLE_CONSTRAINTS}, a malformed `max_amount`, or mismatched
 * currencies. Identical fragments are de-duplicated and the result follows
 * `candidate` order. Shared by the refresh/code rar re-projection (provider.ts
 * rarThroughEffectiveSet, continuation-grant.ts) and the introspection
 * credential/Mission-authority intersection (@spec
 * mission#caller-authorization-and-minimization).
 */
export function projectThroughEffective(
  candidate: readonly AuthorityEntry[],
  effective: readonly AuthorityEntry[],
  types?: RegisteredEntryTypes,
): AuthorityEntry[] {
  return projectThroughEffectiveWithOrigin(
    candidate,
    effective.map((entry) => ({ entry, origin: entry })),
    types,
  ).map((p) => p.entry);
}

/**
 * @spec mission#subset, mission#refresh-tokens (#1508, #1513): whether
 * {@link projectThroughEffective} issues every requested entry whole. Each
 * entry is checked against its own fragments, so an entry the projection drops
 * is not covered by a sibling's fragment. The comparison sets
 * `capability_sources` aside, since a fragment carries the effective side's
 * bindings where the entry names none; a fragment that covers the entry keeps
 * every binding the entry names for its actions, because the projection drops
 * a pairing whose named bindings differ from the effective side's.
 */
export function issuedWhole(
  requested: readonly AuthorityEntry[],
  effective: readonly AuthorityEntry[],
  types?: RegisteredEntryTypes,
): boolean {
  return requested.every((entry) =>
    isSubsetSetIgnoringCapabilitySources([entry], projectThroughEffective([entry], effective, types), types),
  );
}

/**
 * One projected fragment and the ORIGINS it was derived from: the origin of
 * every effective entry whose intersection with a candidate produced these
 * exact fragment bytes (de-duplication folds such pairings into one fragment,
 * so more than one origin means the fragment's source is ambiguous).
 */
export interface OriginProjection<O> {
  entry: AuthorityEntry;
  origins: O[];
}

/**
 * {@link projectThroughEffective}, keeping each fragment's origin (for
 * example the approved record entry an effective entry was computed from,
 * MissionKernel.effectiveEntriesWithOrigin). The fragments, their order and
 * their de-duplication are exactly projectThroughEffective's, which is this
 * function with each effective entry as its own origin.
 *
 * @spec discharge#condition-selectors — a selector names a target on the
 * record entry a projected entry was ACTUALLY derived from; matching fragment
 * bytes against the record cannot establish that (a contained entry can
 * project to another, discharged entry's exact bytes), so the origin is
 * carried through the projection instead.
 *
 * @spec mission-base#subset (Stage 3 W1a RC1, D1424): a candidate entry of a
 * type `types` registers is never rebuilt member by member. It is carried
 * whole, as it stands, from each effective entry it is within under
 * {@link registeredSubset}, and dropped where it is within none. No fragment
 * is ever combined from two entries.
 */
export function projectThroughEffectiveWithOrigin<O>(
  candidate: readonly AuthorityEntry[],
  effective: ReadonlyArray<{ entry: AuthorityEntry; origin: O }>,
  types?: RegisteredEntryTypes,
): Array<OriginProjection<O>> {
  const out: Array<OriginProjection<O>> = [];
  const byKey = new Map<string, OriginProjection<O>>();
  for (const detail of candidate) {
    const registered = registeredTypeOf(detail, types) !== undefined;
    for (const eff of effective) {
      const fragment = registered
        ? registeredSubset(detail, eff.entry, types) === true
          ? detail
          : null
        : intersectForProjection(detail, eff.entry);
      if (!fragment) continue;
      // Field construction is order-stable (intersectForProjection builds every
      // fragment the same way), so the serialization is a usable identity.
      const key = JSON.stringify(fragment);
      const seen = byKey.get(key);
      if (seen) {
        if (!seen.origins.includes(eff.origin)) seen.origins.push(eff.origin);
        continue;
      }
      const projected = { entry: fragment, origins: [eff.origin] };
      byKey.set(key, projected);
      out.push(projected);
    }
  }
  return out;
}

/**
 * @spec issuance-grant#effective-set-projection (#617 review 1) — the
 * Mission-state / Effective Authority Set RESOLUTION SEAM. The projection's
 * input is "the Mission's current Effective Authority Set", resolved through
 * the Mission Status operation or an equivalent authenticated, audience-scoped
 * source. In this deployment the local kernel IS that source (it structurally
 * satisfies this interface), but the seam is explicit so a consuming AS can
 * inject a remote one, which owns its own caching and published staleness
 * bound.
 */
export interface EffectiveAuthoritySource {
  effectiveAuthoritySet(record: MissionRecord): AuthorityEntry[];
}

/**
 * @spec issuance-grant#effective-set-projection (#617 review 1) — a TRANSIENT
 * authority-source failure: the source is unavailable, failed verification, or
 * reported a rolled-back state `version`. It is NEVER authority exhaustion, so
 * it must not surface as `invalid_grant` (which tells a client its
 * authorization is gone) and must not consume a single-use credential: the
 * profile maps it to `temporarily_unavailable` with HTTP 503 at the token
 * endpoint, leaving the presented grant or refresh token retryable. A source
 * raises this instead of returning an empty set, which would be
 * indistinguishable from a fully narrowed Mission.
 */
export class SourceUnavailableError extends Error {}

/**
 * @spec containment#derivation-gating, status#conformance,
 * issuance-grant#effective-set-projection (issue #589) — the Effective
 * Authority Set projection PRIMITIVE for an already-issued credential's
 * `rar`: project it through the Mission's CURRENT effective set (resolved
 * through the {@link EffectiveAuthoritySource} passed in, the local kernel
 * unless a deployment injects a remote one; a {@link SourceUnavailableError}
 * from it propagates to the caller as the TRANSIENT class, never as a
 * collapse),
 * which composes every issuer-held narrowing mechanism the kernel runs
 * (today: containment; structured so discharge and future mechanisms slot
 * in there without a caller-side change). NEVER bypassed on an absent
 * containment record: `effectiveAuthoritySet` already returns the approved
 * set unchanged when nothing narrows it, so calling through unconditionally
 * is a no-op for an unnarrowed Mission and stays live for every future
 * mechanism that computation composes. A caller MUST resolve `record` first
 * (a grant with no resolvable Mission carries no narrowing mechanism, which
 * is a different case from a Mission with nothing currently narrowed) and
 * MUST NOT special-case that resolution on `record.containment` presence.
 *
 * `collapsed` is true exactly when a non-empty `rar` projects to an empty
 * one: the credential's authority is now entirely contained (or otherwise
 * narrowed away). Reported rather than thrown, so callers on different
 * surfaces (a throwing OAuth grant hook vs. a reporting delivery path)
 * choose their own failure shape; both current call sites (provider.ts's
 * code/refresh rar projection, continuation-grant.ts's resumed-delivery
 * projection) treat a `collapsed` result as `invalid_grant`.
 *
 * The output is gated by `declaration` ({@link projectThroughEffectiveUnder}),
 * whatever source supplied the effective set: a remote source's set is gated
 * here as the kernel's is.
 */
export function projectRarThroughMission(
  source: EffectiveAuthoritySource,
  record: MissionRecord,
  rar: readonly AuthorityEntry[],
  declaration: NarrowingDeclaration,
): { projected: AuthorityEntry[]; collapsed: boolean } {
  const projected = projectThroughEffectiveUnder(declaration, rar, source.effectiveAuthoritySet(record));
  return { projected, collapsed: rar.length > 0 && projected.length === 0 };
}

/**
 * @spec mission#transformation-capabilities, resource-access#qualified-narrowing
 * (#1377, D1025): {@link projectThroughEffective} with its final output gated
 * by `declaration`. For each candidate entry:
 *  - its fragments, where the declaration permits narrowing each of them
 *    against the entry (always, in full: the ungated projection);
 *  - otherwise the entry itself, as it stands, where an effective entry
 *    equals it: the projection rebuilds every fragment, so an entry the
 *    Mission still holds unchanged would otherwise be issued normalized (an
 *    explicit `resource_match: "exact"` dropped);
 *  - otherwise only its permitted fragments. An entry the effective set
 *    modified, where narrowing it is not permitted, is never issued as if
 *    approved.
 * The result follows `candidate` order with identical entries de-duplicated,
 * as projectThroughEffective's does.
 */
export function projectThroughEffectiveUnder(
  declaration: NarrowingDeclaration,
  candidate: readonly AuthorityEntry[],
  effective: readonly AuthorityEntry[],
): AuthorityEntry[] {
  const out: AuthorityEntry[] = [];
  const seen = new Set<string>();
  const add = (entry: AuthorityEntry): void => {
    const key = JSON.stringify(entry);
    if (seen.has(key)) return;
    seen.add(key);
    out.push(entry);
  };
  for (const entry of candidate) {
    // @spec mission-base#subset (Stage 3 W1a, D1424): an entry of a type the
    // declaration registers is issued as it stands where it is within an
    // effective entry under its type's relation, and otherwise not at all.
    if (registeredTypeOf(entry, declaration.types) !== undefined) {
      if (effective.some((e) => isSubsetEntryUnder(declaration, entry, e))) add(entry);
      continue;
    }
    const fragments = projectThroughEffective([entry], effective);
    const permitted = fragments.filter((f) => narrowingPermits(declaration, f, entry));
    // @spec mission#transformation-capabilities (#2019 review): an entry the
    // AS may not narrow is carried as it stands wherever the effective set
    // still holds it, even where the built-in rebuild yields no fragment of
    // it (an entry of a deployment-defined type with a member of its own).
    const unnarrowable = !narrowingPermits(declaration, entry, entry);
    if ((permitted.length < fragments.length || unnarrowable) && effective.some((e) => entriesEqual(e, entry))) {
      add(entry);
      continue;
    }
    for (const f of permitted) add(f);
  }
  return out;
}
