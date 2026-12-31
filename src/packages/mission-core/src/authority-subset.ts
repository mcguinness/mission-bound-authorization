/** Shared strict lineage comparisons and binding-neutral wire/config boundaries. */

import { isActivationPolicyRef } from "./anchors.js";
import type { AuthorityEntry, DelegateMatcher, TerminalWhenCondition } from "./authority-entry.js";
import { canonicalize, type JsonValue } from "./canonicalize.js";
import { type CapabilitySourceBinding, capabilitySourceIdentity } from "./capability-binding.js";
import {
  commonConstraintsNoBroader,
  IMPLEMENTED_COMMON_CONSTRAINTS,
  isImplementedCommonConstraint,
  validCommonConstraint,
} from "./common-constraints.js";
import { compareAmounts, isCurrencyCode, isValidAmount } from "./decimal-amount.js";
import { namesActions } from "./entry-actions.js";
import {
  carriesHttpUserinfo,
  isAbsoluteUri,
  isEnforceablePrefixBase,
  prefixAdmits,
} from "./operation-target.js";
import {
  type RegisteredEntryTypes,
  registeredSubset,
  registeredTypeOf,
} from "./registered-entry-types.js";
import { resourceContractViolation, sameResourceContract } from "./resource-contract.js";

/**
 * Provenance is compared between issuer-derived lineage sets, not config
 * ceilings. `capability_sources` is the ONLY member set aside at a config
 * boundary: every other recorded member, `delegation.children`'s
 * `child_creation_policy` included, is compared and carried by the caller.
 */
export function withoutCapabilitySources(
  entries: readonly AuthorityEntry[],
  types?: RegisteredEntryTypes,
): AuthorityEntry[] {
  // @spec mission-base#subset (Stage 3 W1a, D1424): an entry of a type
  // `types` registers keeps every member, each its own type's to define.
  return entries.map((entry) => {
    if (registeredTypeOf(entry, types) !== undefined) return entry;
    const { capability_sources: _bindings, ...authority } = entry;
    return authority;
  });
}

/**
 * Authority-only comparisons at wire/config boundaries; lineage stays strict.
 *
 * @spec mission-base#subset (Stage 3 W1a, D1424): an entry of a type
 * `types` registers is compared as it stands.
 */
export function isSubsetSetIgnoringCapabilitySources(
  candidate: readonly AuthorityEntry[],
  granted: readonly AuthorityEntry[],
  types?: RegisteredEntryTypes,
): boolean {
  return isSubsetSet(
    withoutCapabilitySources(candidate, types),
    withoutCapabilitySources(granted, types),
    types,
  );
}

/**
 * @spec resource-access#resource-contract (#249, D553): "The reference is
 * assembled from configuration, not narrowed: a policy ceiling a proposal is
 * narrowed against need not carry one, and step 4 of {{subset}} applies to
 * entries derived from an approved entry." A ceiling comparison sets the
 * member aside on both sides; the caller keeps the entry's own reference.
 */
function withoutResourceContract(entries: readonly AuthorityEntry[]): AuthorityEntry[] {
  return entries.map(({ resource_contract: _assembled, ...authority }) => authority);
}

/**
 * Assertion, never a narrowing operation: every action must fit one config
 * entry. A configured ceiling carries no contract reference to compare
 * ({@link withoutResourceContract}).
 */
export function entryWithinCeiling(
  entry: AuthorityEntry,
  ceiling: readonly AuthorityEntry[],
): boolean {
  return isSubsetSet(
    withoutResourceContract(withoutCapabilitySources([entry])),
    withoutResourceContract(ceiling),
  );
}

/**
 * @spec mission#common-constraints, mission#subset — the
 * `constraints` member names this engine accepts on an `AuthorityEntry`,
 * config ceiling and client proposal alike (issue #784). This spans the
 * Common Constraint keys the engine implements narrowing for (`max_amount`,
 * `requires_action_approval`, `terminal_when`, and the
 * {@link IMPLEMENTED_COMMON_CONSTRAINTS} of `common-constraints.ts`, #1266)
 * and `vendors`, a deployment-defined key the common registry does not carry
 * at all. Neither direction of the registration/support distinction is
 * automatic: a key registered by the Common Constraints registry is not
 * supported here until every path retains and enforces it, and `vendors`
 * being unregistered does not exempt it from the same obligation. This is
 * the SINGLE declaration of that supported set; every boundary that admits
 * an `AuthorityEntry` (typed config load, PAR intake) reuses it rather than
 * keeping a parallel list that can drift.
 */
export const SUPPORTED_CONSTRAINT_KEYS: readonly string[] = Object.freeze([
  "max_amount",
  "vendors",
  "requires_action_approval",
  "terminal_when",
  ...IMPLEMENTED_COMMON_CONSTRAINTS,
]);

/**
 * @spec resource-access#entry-validation (#1278, D454, D457): the RFC 9396
 * common fields a `mission_resource_access` entry does not use: `resource`
 * identifies where an entry applies, so an entry carrying `locations` is
 * refused. This is the SINGLE declaration every boundary that admits an
 * entry of this type consults (PAR and the other proposal intakes, the typed
 * config loaders, and derivation), so none admits the member and then drops
 * it in a member-by-member rebuild. Refused by name, so it keeps its own
 * refusal; every other member outside {@link SUPPORTED_ENTRY_MEMBERS} is
 * refused by {@link unsupportedEntryMember} at the same boundaries.
 */
export const REFUSED_ENTRY_MEMBERS = ["locations"] as const;

/**
 * The first {@link REFUSED_ENTRY_MEMBERS} member `entry` carries, or
 * undefined. Decided by property presence, never by value: `locations: []`,
 * `null`, `""` or any malformed value is refused exactly as a populated array
 * is. The caller applies it to an entry of this type and maps a hit to its
 * boundary's own error (`invalid_authorization_details` on a protocol
 * surface, the loader's configuration error at load).
 */
export function refusedEntryMember(entry: unknown): string | undefined {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return undefined;
  return REFUSED_ENTRY_MEMBERS.find((member) => Object.hasOwn(entry, member));
}

/**
 * @spec mission#subset, resource-access#entry-validation (#1399, D538): the
 * top-level members a `mission_resource_access` entry may carry: the members
 * the type defines (`type`, `resource`, `resource_match`, `actions`,
 * `constraints`, `delegation`, and `resource_contract`, #249) and
 * `capability_sources`, which Capability Binding defines for the type. This
 * is the SINGLE declaration of that set.
 * Every boundary that consults {@link refusedEntryMember} also consults
 * {@link unsupportedEntryMember}, so none admits another member and then drops
 * it in a member-by-member rebuild, erasing a restriction it may express:
 * where the comparison cannot decide a member, the posture is conservative
 * refusal. Nested members are each structure's own rule (closed `constraints`
 * keys, delegate matchers); this set is the top level only.
 */
export const SUPPORTED_ENTRY_MEMBERS: readonly string[] = Object.freeze([
  "type",
  "resource",
  "resource_match",
  "actions",
  "constraints",
  "delegation",
  "capability_sources",
  // @spec resource-access#resource-contract (#249, D553): admitted with its
  // shape ({@link isAuthorityEntry}) and compared by subset step 4
  // ({@link isSubsetEntry}), so no boundary drops it.
  "resource_contract",
]);

/**
 * The first member `entry` carries outside {@link SUPPORTED_ENTRY_MEMBERS},
 * or undefined. Decided by property presence, never by value. A boundary
 * applies {@link refusedEntryMember} first, so `locations` keeps its own
 * refusal, and maps a hit here to its own error, exactly as for a refused
 * member.
 */
export function unsupportedEntryMember(entry: unknown): string | undefined {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return undefined;
  return Object.keys(entry).find((member) => !SUPPORTED_ENTRY_MEMBERS.includes(member));
}

/**
 * @spec resource-access#subset, resource-access#resource-access-type (#1377,
 * D538, D684): this implementation compares action values literally and
 * implements none of the subset rule's action-family clauses, nor a family's
 * consent rendering or breadth handling, so an action family (an identifier
 * followed by `.*`) is unsupported input: refused before approval or
 * transformation, never admitted as an opaque string. The first family
 * `entry`'s `actions` carries, or undefined. This is the SINGLE declaration
 * every boundary that consults {@link unsupportedEntryMember} also consults,
 * each mapping a hit to its own error.
 */
export function unsupportedActionFamily(entry: unknown): string | undefined {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return undefined;
  const actions = (entry as { actions?: unknown }).actions;
  if (!Array.isArray(actions)) return undefined;
  return actions.find((a): a is string => typeof a === "string" && a.endsWith(".*"));
}

/**
 * @spec resource-access#resource-access-type, resource-access#entry-validation
 * (#1376): an action value is an action identifier, the whole value matching
 * `[A-Za-z0-9_.:-]+`, or an action family, an identifier followed by `.*`.
 * Anchored and without the `m` flag, so a character outside the grammar
 * anywhere in the value, a trailing newline included, fails it.
 */
export const ACTION_VALUE = /^[A-Za-z0-9_.:-]+(?:\.\*)?$/;

/**
 * @spec resource-access#entry-validation (#1376, #1625): the first value
 * `entry`'s `actions` carries outside {@link ACTION_VALUE}, or undefined. The
 * SINGLE declaration proposal intake, the configured-ceiling loaders, template
 * ceilings and {@link isAuthorityEntry} consult, so an entry no proposal could
 * carry is never admitted as configured or consented authority.
 */
export function actionOutsideGrammar(entry: unknown): string | undefined {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return undefined;
  const actions = (entry as { actions?: unknown }).actions;
  if (!Array.isArray(actions)) return undefined;
  return actions.find((a): a is string => typeof a === "string" && !ACTION_VALUE.test(a));
}

/** The `error_description` a protocol boundary answers for an action family. */
export function actionFamilyRefusal(family: string): string {
  return `${family} is an action family, which this authorization server does not support; refusing it as unsupported input`;
}

/**
 * @spec resource-access#resource-access-type (D634): the `delegation` members
 * this authorization server supports. Resource Access defines `max_depth` and
 * `allowed_delegates`; Child Delegation, which this implementation
 * implements, defines `children` (child-delegation#fanout). "The
 * authorization server MUST refuse an entry whose `delegation` carries a
 * member other than `max_depth` and `allowed_delegates` with the
 * `invalid_authorization_details` error code, unless a companion profile it
 * implements defines that member's processing." It cannot fulfill the
 * processing obligations of any other member, so an entry carrying one is
 * refused, never carried unchanged, rebuilt without it, or narrowed out. This
 * is the SINGLE declaration every boundary consults through
 * {@link unsupportedDelegationMember}: the proposal and requested-authority
 * intakes, template consent, the typed config loaders and the foreign-grant
 * validator ({@link isAuthorityEntry}), derivation, the subset rule
 * ({@link isSubsetEntry}) and projection.
 */
export const SUPPORTED_DELEGATION_MEMBERS: readonly string[] = Object.freeze([
  "max_depth",
  "allowed_delegates",
  "children",
]);

/**
 * @spec child-delegation#fanout (D634): the members of the `children` grant
 * Child Delegation defines. A member outside this set inside `children` is
 * equally one whose processing this implementation cannot fulfill, so the
 * same boundaries refuse it.
 */
export const SUPPORTED_CHILDREN_MEMBERS: readonly string[] = Object.freeze([
  "max_children",
  "max_child_depth",
  "allowed_child_actors",
  "child_creation_policy",
]);

/**
 * The path of the first unsupported member `entry`'s `delegation` carries
 * (`delegation.<member>`, or `delegation.children.<member>` inside the
 * `children` grant), or undefined. Decided by property presence, never by
 * value. Each object is read only where it is an object; its own shape is
 * left to the boundary's other checks. The caller maps a hit to its
 * boundary's own error (`invalid_authorization_details` on a protocol
 * surface, the loader's configuration error at load).
 */
export function unsupportedDelegationMember(entry: unknown): string | undefined {
  const delegation = asJsonObject(asJsonObject(entry as JsonValue)?.delegation);
  if (!delegation) return undefined;
  const member = Object.keys(delegation).find((m) => !SUPPORTED_DELEGATION_MEMBERS.includes(m));
  if (member !== undefined) return `delegation.${member}`;
  const children = asJsonObject(delegation.children);
  if (!children) return undefined;
  const child = Object.keys(children).find((m) => !SUPPORTED_CHILDREN_MEMBERS.includes(m));
  return child === undefined ? undefined : `delegation.children.${child}`;
}

/**
 * @spec resource-access#matching-allowed-delegates, child-delegation#fanout
 * (#1373): the members a delegate matcher carries, in
 * `delegation.allowed_delegates` and `delegation.children.allowed_child_actors`
 * alike. This is the SINGLE matcher rule every boundary that admits an entry
 * consults: the proposal intakes' schema check, the typed config loaders and
 * the foreign-grant validator (through {@link isAuthorityEntry}), derivation,
 * and the requested-authority exchanges and template consent (through
 * {@link entryDelegateMatcherViolation}). A member outside this set cannot be
 * interpreted, and a member-by-member rebuild would drop it and widen the
 * eligibility the entry commits, so it is refused rather than admitted.
 */
export const DELEGATE_MATCHER_MEMBERS: readonly string[] = Object.freeze(["sub", "sub_profile"]);

/**
 * The violation for the delegate-matcher list `value` at `path`, or
 * undefined. A matcher is refused when it is not an object, carries a member
 * outside {@link DELEGATE_MATCHER_MEMBERS}, carries neither member, or
 * carries one that is not a non-empty string. The caller maps a violation to
 * its boundary's own error.
 */
export function delegateMatcherListViolation(value: unknown, path: string): string | undefined {
  if (!Array.isArray(value)) return `${path} must be an array`;
  for (const m of value) {
    if (m === null || typeof m !== "object" || Array.isArray(m)) {
      return `${path} entries must be objects`;
    }
    const matcher = m as Record<string, unknown>;
    const unknown = Object.keys(matcher).find((k) => !DELEGATE_MATCHER_MEMBERS.includes(k));
    if (unknown !== undefined) return `${path} entries carry no member '${unknown}'`;
    if (matcher.sub === undefined && matcher.sub_profile === undefined) {
      return `${path} entries must carry sub or sub_profile`;
    }
    for (const member of DELEGATE_MATCHER_MEMBERS) {
      const v = matcher[member];
      if (v === undefined) continue;
      if (typeof v !== "string") return `${path}.${member} must be a string`;
      if (v.length === 0) return `${path}.${member} must not be empty`;
    }
  }
  return undefined;
}

/**
 * {@link delegateMatcherListViolation} over the two matcher lists `entry`
 * carries, `delegation.allowed_delegates` then
 * `delegation.children.allowed_child_actors`, or undefined. Each list is read
 * where its parent is an object; the parent's own shape is left to the
 * boundary's other checks. For a boundary that holds a whole entry, not a
 * list: the requested-authority exchanges and template consent.
 */
export function entryDelegateMatcherViolation(entry: unknown): string | undefined {
  const delegation = asJsonObject(asJsonObject(entry as JsonValue)?.delegation);
  if (!delegation) return undefined;
  const children = asJsonObject(delegation.children);
  return (
    (delegation.allowed_delegates !== undefined
      ? delegateMatcherListViolation(delegation.allowed_delegates, "delegation.allowed_delegates")
      : undefined) ??
    (children?.allowed_child_actors !== undefined
      ? delegateMatcherListViolation(
          children.allowed_child_actors,
          "delegation.children.allowed_child_actors",
        )
      : undefined)
  );
}

/**
 * Validate the subset engine's supported input before a foreign grant can use
 * it. An entry carrying a {@link REFUSED_ENTRY_MEMBERS} member, or any member
 * outside {@link SUPPORTED_ENTRY_MEMBERS}, is unsupported, decided by
 * presence: a destination redeeming a signed grant from a configurable
 * trusted issuer refuses it rather than minting it into a local token, so it
 * never reaches a resource (#1278, #1399).
 */
/**
 * @spec resource-access#initial-common-constraints, mission#max-amount: a
 * `max_amount` value is the amount object exactly, with the members `amount`, a
 * decimal string, and `currency`, a currency code (#1595, D727).
 */
function isAmountCap(value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const cap = value as Record<string, unknown>;
  return (
    Object.keys(cap).every((k) => k === "amount" || k === "currency") &&
    isCurrencyCode(cap.currency) &&
    typeof cap.amount === "string" &&
    isValidAmount(cap.amount)
  );
}

export function isAuthorityEntry(value: unknown): value is AuthorityEntry {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (refusedEntryMember(value) !== undefined) return false;
  if (unsupportedEntryMember(value) !== undefined) return false;
  // @spec resource-access#subset (#1377, D538): an action family is unsupported input.
  if (unsupportedActionFamily(value) !== undefined) return false;
  const e = value as Record<string, unknown>;
  const strings = (v: unknown): v is string[] =>
    Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === "string" && x.length > 0);
  if (
    e.type !== "mission_resource_access" ||
    typeof e.resource !== "string" ||
    !e.resource ||
    !strings(e.actions)
  )
    return false;
  // @spec resource-access#entry-validation (#1310, #1376, #1625): the per-entry
  // rules proposal intake applies, so this guard is never looser than intake: a
  // `resource` that is one RFC 3986 absolute URI, and every action value inside
  // the action grammar.
  if (
    !isAbsoluteUri(e.resource) ||
    carriesHttpUserinfo(e.resource) ||
    actionOutsideGrammar(e) !== undefined
  ) {
    return false;
  }
  // @spec resource-access#resource-access-type, resource-access#entry-validation
  // (#1276): `resource_match` is one of the two values Resource Access
  // defines, and a `prefix` entry's `resource` is a base the shared matcher
  // can enforce (no query, a `//` authority).
  if (
    e.resource_match !== undefined &&
    e.resource_match !== "exact" &&
    e.resource_match !== "prefix"
  )
    return false;
  if (e.resource_match === "prefix" && !isEnforceablePrefixBase(e.resource)) return false;
  // @spec resource-access#entry-validation (#249): "its `resource_contract`
  // is not an object with exactly the members `id`, `version`, and `digest`,
  // or one of them does not have the form {{resource-access-type}} gives it".
  if (
    e.resource_contract !== undefined &&
    resourceContractViolation(e.resource_contract) !== undefined
  ) {
    return false;
  }
  if (e.constraints !== undefined) {
    if (!e.constraints || typeof e.constraints !== "object" || Array.isArray(e.constraints))
      return false;
    const c = e.constraints as Record<string, unknown>;
    if (Object.keys(c).some((k) => !SUPPORTED_CONSTRAINT_KEYS.includes(k))) return false;
    // @spec resource-access#initial-common-constraints (#1266): each
    // implemented Common Constraint's value syntax, from the shared table.
    for (const key of Object.keys(c)) {
      if (isImplementedCommonConstraint(key) && !validCommonConstraint(key, c[key])) return false;
    }
    if (c.vendors !== undefined && !strings(c.vendors)) return false;
    if (c.requires_action_approval !== undefined && typeof c.requires_action_approval !== "boolean")
      return false;
    if (
      c.terminal_when !== undefined &&
      (!Array.isArray(c.terminal_when) ||
        !c.terminal_when.length ||
        !c.terminal_when.every((x) => conditionCanonicalBytes(x) !== undefined))
    )
      return false;
    if (c.max_amount !== undefined && !isAmountCap(c.max_amount)) return false;
  }
  // @spec resource-access#resource-access-type (D634): a `delegation` or
  // `children` member outside the supported sets is refused
  // ({@link unsupportedDelegationMember}); its processing cannot be fulfilled.
  if (e.delegation !== undefined) {
    const d = e.delegation as Record<string, unknown> | null;
    if (
      !d ||
      typeof d !== "object" ||
      Array.isArray(d) ||
      !Number.isInteger(d.max_depth) ||
      (d.max_depth as number) < 0
    )
      return false;
    if (unsupportedDelegationMember(e) !== undefined) return false;
    const matchers = (v: unknown) => delegateMatcherListViolation(v, "matchers") === undefined;
    if (d.allowed_delegates !== undefined && !matchers(d.allowed_delegates)) return false;
    if (d.children !== undefined) {
      const c = d.children as Record<string, unknown> | null;
      if (!c || typeof c !== "object" || Array.isArray(c)) return false;
      for (const k of ["max_children", "max_child_depth"])
        if (c[k] !== undefined && (!Number.isInteger(c[k]) || (c[k] as number) < 0)) return false;
      if (c.allowed_child_actors !== undefined && !matchers(c.allowed_child_actors)) return false;
      // @spec child-delegation#fanout, approval-governance#activation-policy-commitment — an
      // activation policy reference, compared for equal presence and identity
      // of `id`, `version`, and `digest` ({@link childrenNoBroader}), never
      // intersected, substituted, or dropped to manufacture a fit.
      if (c.child_creation_policy !== undefined && !isActivationPolicyRef(c.child_creation_policy))
        return false;
    }
  }
  if (
    e.capability_sources !== undefined &&
    (!Array.isArray(e.capability_sources) ||
      !e.capability_sources.every(
        (b) =>
          b &&
          typeof b === "object" &&
          ["action", "tool_id", "source_uri", "source_digest", "operation_ref"].every(
            (k) => typeof b[k] === "string" && b[k].length > 0,
          ),
      ))
  )
    return false;
  return true;
}

/**
 * Narrow per action, including a multi-action entry or a split ceiling. Other
 * dimensions remain byte-identical: an unsupported or too-broad restriction
 * is refused, never dropped or relaxed to manufacture an intersection. A
 * ceiling declaring a `child_creation_policy` binds it under the lineage rule,
 * so a candidate lacking or altering that reference is refused; a ceiling
 * declaring no `children` grant refuses the entry carrying one, exactly as an
 * introduced delegation is refused. A surviving entry keeps the reference and
 * its retained-action `capability_sources` verbatim. Both operands pass
 * {@link isAuthorityEntry} first, so a surviving entry never retains a
 * {@link REFUSED_ENTRY_MEMBERS} member.
 */
export function narrowToCeiling(
  entries: readonly AuthorityEntry[],
  ceiling: readonly AuthorityEntry[],
): AuthorityEntry[] {
  if (!entries.every(isAuthorityEntry) || !ceiling.every(isAuthorityEntry)) return [];
  const out: AuthorityEntry[] = [];
  for (const entry of entries) {
    const actions = entry.actions.filter((action) => {
      try {
        return entryWithinCeiling({ ...entry, actions: [action] }, ceiling);
      } catch {
        return false;
      }
    });
    if (!actions.length) continue;
    if (actions.length === entry.actions.length) {
      out.push(entry);
      continue;
    }
    const { capability_sources, ...rest } = entry;
    const bindings = capability_sources?.filter((b) => actions.includes(b.action));
    out.push({ ...rest, actions, ...(bindings?.length ? { capability_sources: bindings } : {}) });
  }
  return out;
}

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

export function conditionCanonicalBytes(condition: unknown): string | undefined {
  if (condition === null || typeof condition !== "object" || Array.isArray(condition))
    return undefined;
  const c = condition as Record<string, unknown>;
  if (typeof c.event_type !== "string") return undefined;
  if (c.discharge_authority !== undefined && typeof c.discharge_authority !== "string")
    return undefined;
  for (const k of Object.keys(c)) {
    if (k !== "event_type" && k !== "discharge_authority") return undefined;
  }
  return canonicalize(condition as JsonValue);
}

/**
 * @spec discharge#subset-extension — a candidate condition array is NO BROADER
 * than a reference array when it contains every reference condition, compared
 * structurally after canonicalization; it MAY add further conditions. Total and
 * non-throwing (a malformed condition on either side fails closed), so
 * `isSubsetEntry` stays a plain predicate.
 */
export function conditionsNoBroader(
  candidate: readonly TerminalWhenCondition[] | undefined,
  reference: readonly TerminalWhenCondition[] | undefined,
): boolean {
  if (!reference?.length) return true; // the reference constrains nothing
  if (!candidate?.length) return false; // dropping a parent condition WIDENS
  const held = new Set<string>();
  for (const c of candidate) {
    const bytes = conditionCanonicalBytes(c);
    if (bytes === undefined) return false;
    held.add(bytes);
  }
  return reference.every((r) => {
    const bytes = conditionCanonicalBytes(r);
    return bytes !== undefined && held.has(bytes);
  });
}

/**
 * @spec resource-access#subset step 1 (#1276): whether `candidate`'s resource
 * set is contained in `reference`'s, under the matcher of Resource Matching:
 *
 * - "an `exact` A under an `exact` B: A.`resource` equals B.`resource`
 *   literally";
 * - "an `exact` A under a `prefix` B: B's prefix matcher admits A.`resource`
 *   as a target";
 * - "a `prefix` A under a `prefix` B: B's prefix matcher admits A's
 *   normalized base"; and
 * - "a `prefix` A under an `exact` B: never contained".
 *
 * The prefix comparison is {@link prefixAdmits}, the resource servers' own
 * ("the same matcher, over the same URI forms"), so every target A admits is
 * also admitted by B. An absent `resource_match` is `exact`; any other value,
 * or a `prefix` base the matcher cannot enforce, on either side, is never
 * contained (conservative refusal). Resource containment alone never
 * establishes authority containment.
 */
export function resourceWithin(
  candidate: { readonly resource: unknown; readonly resource_match?: unknown },
  reference: { readonly resource: unknown; readonly resource_match?: unknown },
): boolean {
  const a = candidate.resource_match === undefined ? "exact" : candidate.resource_match;
  const b = reference.resource_match === undefined ? "exact" : reference.resource_match;
  if (typeof candidate.resource !== "string" || typeof reference.resource !== "string")
    return false;
  if (b === "exact") return a === "exact" && candidate.resource === reference.resource;
  if (b !== "prefix" || !isEnforceablePrefixBase(reference.resource)) return false;
  if (a === "exact") return prefixAdmits(reference.resource, candidate.resource);
  if (a !== "prefix" || !isEnforceablePrefixBase(candidate.resource)) return false;
  return prefixAdmits(reference.resource, candidate.resource);
}

/** Whether an entry names no action under the one rule ({@link namesActions}, D1497). */
function namesNoAction(entry: AuthorityEntry): boolean {
  return !namesActions(entry);
}

/**
 * @spec mission#subset: entry-wise subset test (resource under {@link resourceWithin}).
 *
 * @spec mission-base#subset (Stage 3 W1a, D1424): where `types` registers
 * either entry's type, {@link registeredSubset} alone decides: both entries
 * of that one type, each meeting its definition, and within under the
 * type's comparison. No built-in rule below reads such an entry.
 */
export function isSubsetEntry(
  candidate: AuthorityEntry,
  granted: AuthorityEntry,
  types?: RegisteredEntryTypes,
): boolean {
  const registered = registeredSubset(candidate, granted, types);
  if (registered !== undefined) return registered;
  // @spec resource-access#resource-access-type (D634): an entry whose
  // `delegation` carries an unsupported member is refused, on either side and
  // even byte-identical: unlike an unsupported top-level member below, the
  // authorization server cannot carry it unchanged.
  if (
    unsupportedDelegationMember(candidate) !== undefined ||
    unsupportedDelegationMember(granted) !== undefined
  ) {
    return false;
  }
  // @spec resource-access#subset (#1377, D538, D684): an action family is
  // refused on either side and even byte-identical, as an unsupported
  // `delegation` member is: this implementation implements none of the
  // family clauses, so it neither narrows nor carries one.
  if (
    unsupportedActionFamily(candidate) !== undefined ||
    unsupportedActionFamily(granted) !== undefined
  ) {
    return false;
  }
  // @spec mission#subset (#1399, D538): a top-level member outside the
  // supported set cannot be compared. An entry byte-identical to its
  // reference under the canonical form is a subset of it and carries the
  // member unchanged; any other comparison involving one is refused, so a
  // reference's restriction in such a member is never treated as absent by
  // an exchange that issues the candidate without projecting it.
  if (
    unsupportedEntryMember(candidate) !== undefined ||
    unsupportedEntryMember(granted) !== undefined
  ) {
    try {
      return (
        canonicalize(candidate as unknown as JsonValue) ===
        canonicalize(granted as unknown as JsonValue)
      );
    } catch {
      return false;
    }
  }
  if (candidate.type !== granted.type) return false;
  if (!resourceWithin(candidate, granted)) return false;
  // @spec resource-access#subset step 4 (#249, D553): "A carries
  // `resource_contract` exactly when B does, and then with `id`, `version`,
  // and `digest` each equal to B's. Removing, replacing, or adding a
  // reference is never narrowing." Exact equality, absent only against
  // absent; a malformed value on either side equals nothing.
  if (!sameResourceContract(candidate.resource_contract, granted.resource_contract)) return false;
  // An entry naming no action, its `actions` absent, empty or holding a
  // non-string element (another type's may omit them, RFC 9396 Section 2.2;
  // D1497), compared without its type's
  // registration, has no action to narrow: it is within only an entry
  // byte-identical to it under the canonical form, as an entry carrying an
  // unsupported member is above, so it is never within another entry because
  // it names nothing, and a set holding one stays a subset of itself. Never a
  // throw (D1494).
  if (namesNoAction(candidate) || namesNoAction(granted)) {
    try {
      return (
        canonicalize(candidate as unknown as JsonValue) ===
        canonicalize(granted as unknown as JsonValue)
      );
    } catch {
      return false;
    }
  }
  if (!candidate.actions.every((a) => granted.actions.includes(a))) return false;
  const gCap = granted.constraints?.max_amount;
  const cCap = candidate.constraints?.max_amount;
  // @spec resource-access#initial-common-constraints (#1595, D727),
  // mission#max-amount: every present cap is validated before any comparison,
  // whether or not the other side carries one, so a malformed currency or
  // amount fails closed (not a subset) on either side, never passing as a
  // candidate-only narrowing. isSubsetEntry stays a total, non-throwing
  // predicate so its callers (e.g. child-delegation's strict-subset gate) keep
  // treating it as a plain boolean.
  if ((cCap !== undefined && !isAmountCap(cCap)) || (gCap !== undefined && !isAmountCap(gCap)))
    return false;
  if (gCap) {
    if (!cCap) return false;
    // Currency codes compare exactly; amounts as exact decimal values, never
    // through IEEE-754 float coercion.
    if (cCap.currency !== gCap.currency) return false;
    if (compareAmounts(cCap.amount, gCap.amount) > 0) return false;
  }
  const gVendors = granted.constraints?.vendors;
  const cVendors = candidate.constraints?.vendors;
  if (gVendors) {
    if (!cVendors) return false;
    if (!cVendors.every((v) => gVendors.includes(v))) return false;
  }
  // @spec txn-authorization#applicability — a delegated child MUST preserve
  // `requires_action_approval: true`; dropping it (or restating it as `false`,
  // which is equivalent to omission) would WIDEN, so it is not a subset.
  if (
    granted.constraints?.requires_action_approval === true &&
    candidate.constraints?.requires_action_approval !== true
  ) {
    return false;
  }
  // @spec resource-access#subset step 3, resource-access#value-space-comparison
  // (#1266): every implemented Common Constraint the grantor carries, kept
  // and no broader in value space; a malformed value on either side fails.
  if (!commonConstraintsNoBroader(candidate.constraints, granted.constraints)) return false;
  // @spec discharge#subset-extension — a derived entry carries every parent
  // completion condition unchanged and MAY add more: dropping or altering one
  // WIDENS (a verifier cannot tell from opaque event types whether a changed
  // condition discharges earlier or later), so it is not a subset.
  if (
    !conditionsNoBroader(candidate.constraints?.terminal_when, granted.constraints?.terminal_when)
  ) {
    return false;
  }
  // @spec capability-binding#capability-source-binding — MONOTONIC derivation:
  // a candidate retaining a catalog-sourced action carries every binding the
  // grantor recorded for that action, byte-identical, and introduces none the
  // grantor lacks. Dropping the action entirely is narrower and already passes
  // through the actions-subset test above.
  if (!capabilitySourcesNoBroader(candidate, granted)) return false;
  // @spec attenuation#delegation, child-delegation#attenuation — delegation is a
  // GRANT and NARROWS: the direction is the OPPOSITE of the constraint rules
  // above. A candidate that OMITS delegation the grantor has is strictly
  // narrower (the child simply does not re-delegate) and PASSES; a candidate
  // that INTRODUCES delegation the grantor lacks FAILS.
  const gDel = granted.delegation;
  const cDel = candidate.delegation;
  if (cDel && !gDel) return false; // introduces delegation the grantor lacks
  if (gDel && cDel) {
    if (cDel.max_depth > gDel.max_depth) return false;
    // allowed_delegates is a RESTRICTION -> subset direction mirrors vendors.
    if (!matchersSubset(cDel.allowed_delegates, gDel.allowed_delegates)) return false;
    if (!childrenNoBroader(asJsonObject(cDel.children), asJsonObject(gDel.children))) return false;
  }
  // gDel present, cDel absent -> PASS: the child does not re-delegate.
  return true;
}

/**
 * @spec capability-binding#capability-source-binding — the capability clause of
 * the subset rule, in BOTH directions.
 *
 * A binding is a recorded FACT about a catalog-sourced action, not a
 * restriction, so neither the constraint direction nor the delegation
 * direction alone is right:
 *   - every binding the grantor recorded for an action the candidate RETAINS
 *     appears byte-identical in the candidate; retaining a catalog-sourced
 *     action with a dropped or altered binding widens (the candidate would be
 *     bound to a capability the grantor never recorded), so it fails;
 *   - every binding the candidate carries appears byte-identical among the
 *     grantor's; introducing one the grantor lacks is the GRANT direction and
 *     fails, exactly as introducing `delegation` does.
 *
 * Total and non-throwing, like the rest of {@link isSubsetEntry}: comparison
 * is over canonical bytes, with a value that cannot be canonicalized treated
 * as matching nothing (fail closed) rather than throwing.
 */
function capabilitySourcesNoBroader(candidate: AuthorityEntry, granted: AuthorityEntry): boolean {
  const cSources = candidate.capability_sources ?? [];
  const gSources = granted.capability_sources ?? [];
  if (cSources.length === 0 && gSources.length === 0) return true;
  const cKeys = cSources.map(bindingKey);
  const gKeys = gSources.map(bindingKey);
  if (cKeys.includes(null) || gKeys.includes(null)) return false;
  const gSet = new Set(gKeys);
  if (!cKeys.every((k) => gSet.has(k))) return false; // introduces an unrecorded binding
  const cSet = new Set(cKeys);
  return gSources.every(
    (g, i) => !candidate.actions.includes(g.action) || cSet.has(gKeys[i] as string),
  );
}

/** Canonical bytes of one binding, or null when it cannot be canonicalized. */
function bindingKey(binding: CapabilitySourceBinding): string | null {
  try {
    return capabilitySourceIdentity(binding);
  } catch {
    return null;
  }
}

/** A restriction-list subset test mirroring the vendors rule: grantor-absent is
 *  unconstrained (any candidate ⊆); grantor-present + candidate-absent is
 *  broader (fails); both present requires candidate ⊆ granted on identity.
 *
 *  @spec resource-access#subset, resource-access#delegate-eligibility (#1275):
 *  structural only. A grantor without a list defers eligibility to the
 *  authorization server's policy, and a candidate list only restricts that
 *  decision. A `true` here is never authorization to delegate: a caller that
 *  derives a candidate keeps the grantor's inherited origin, and the
 *  authorization server decides eligibility at each delegated issuance. */
function matchersSubset(
  candidate: DelegateMatcher[] | undefined,
  granted: DelegateMatcher[] | undefined,
): boolean {
  if (!granted) return true;
  if (!candidate) return false;
  const gKeys = new Set(granted.map(matcherKey));
  return candidate.every((m) => gKeys.has(matcherKey(m)));
}

/** A cap (max_children/max_child_depth) is no broader: grantor-unbounded admits
 *  any candidate; grantor-bounded + candidate-unbounded is broader (fails). */
function capNoBroader(candidate: number | undefined, granted: number | undefined): boolean {
  if (granted === undefined) return true;
  if (candidate === undefined) return false;
  return candidate <= granted;
}

/**
 * @spec child-delegation#fanout, child-delegation#child-creation — the
 * recorded drawdown policy reference. It is neither a cap nor a restriction
 * list: it becomes the child's approval-basis `root_commitment`, so a verifier
 * cannot rank two references, and a reference the grantor never recorded is
 * not narrower than one it did.
 * Where both sides retain the `children` grant, presence is EQUAL and a present
 * value is byte-identical: introducing it, altering it, or dropping the
 * reference while keeping the grant each fail. A non-string on either side
 * matches nothing (fail closed), keeping this predicate total.
 */
function childPolicyIdentical(
  candidate: JsonValue | undefined,
  granted: JsonValue | undefined,
): boolean {
  if (candidate === undefined && granted === undefined) return true;
  if (!isActivationPolicyRef(candidate) || !isActivationPolicyRef(granted)) return false;
  return (
    candidate.id === granted.id &&
    candidate.version === granted.version &&
    candidate.digest === granted.digest
  );
}

/** `children` is a GRANT: candidate introducing it where the grantor has none
 *  FAILS; candidate omitting the whole grant PASSES (strictly narrower, and the
 *  only narrowing form once a policy reference is retained); both present
 *  narrow member-wise, carrying the policy reference byte-identically. */
function childrenNoBroader(
  candidate: JsonObject | undefined,
  granted: JsonObject | undefined,
): boolean {
  if (candidate && !granted) return false; // introduces the child-creation on-switch
  if (!candidate) return true; // omits -> strictly narrower
  if (!capNoBroader(asNum(candidate.max_children), asNum(granted?.max_children))) return false;
  if (!capNoBroader(asNum(candidate.max_child_depth), asNum(granted?.max_child_depth)))
    return false;
  if (!childPolicyIdentical(candidate.child_creation_policy, granted?.child_creation_policy))
    return false;
  return matchersSubset(
    readMatchers(candidate.allowed_child_actors),
    readMatchers(granted?.allowed_child_actors),
  );
}

export function isSubsetSet(
  candidate: AuthorityEntry[],
  granted: AuthorityEntry[],
  types?: RegisteredEntryTypes,
): boolean {
  return candidate.every((c) => granted.some((g) => isSubsetEntry(c, g, types)));
}
