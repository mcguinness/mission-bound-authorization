/**
 * @spec mission#scope-projection — the scope-projection mapping and the
 * issuance-time projection an Authorization Server applies before emitting
 * `scope` on a Mission-bound token.
 *
 * The mapping is the trusted, versioned, per-audience statement of how a
 * target Resource Server enforces: `authorization_details` (the target
 * consumes the carried entries, so `scope` is omitted, step 4),
 * `scope_only` (the AS emits only `scope` values it proves safe, or refuses,
 * steps 3 and 5), or `mixed` (@spec mission#scope-projection-per-audience,
 * #2072: the target consumes the carried entries and also enforces some
 * authority through `scope`, so the AS emits the values it proves safe and
 * omits the rest). An audience the mapping does not name is unknown and fails
 * closed. Each `scope_only` value declares the effective rights the target
 * grants for it and the controls the target enforces independently on that
 * path.
 *
 * The subset condition as implemented is deliberately narrow: a `scope`
 * value is safe only when ONE applicable entry covers it (never a union of
 * entries), and every entry member the mapping cannot show the target
 * enforcing fails closed.
 */

import type { AuthorityEntry } from "./authority-entry.js";
import { resourceWithin } from "./authority-subset.js";
import { compareAmounts, isCurrencyCode, isValidAmount } from "./decimal-amount.js";
import { actionsOf } from "./entry-actions.js";
import { isEnforceablePrefixBase, prefixAdmits } from "./operation-target.js";
import {
  locationsInclude,
  type RegisteredEntryTypes,
  registeredTypeOf,
} from "./registered-entry-types.js";
import {
  type ResourceContractRef,
  resourceContractOf,
  resourceContractViolation,
  sameResourceContract,
} from "./resource-contract.js";

/**
 * @spec mission#scope-projection — the `scope` values with their own (OIDC)
 * semantics. They are unaffected by the projection and combine with
 * `authorization_details`; every other `scope` value is a resource value the
 * projection governs.
 */
export const OIDC_SCOPE_VALUES: ReadonlySet<string> = new Set([
  "openid",
  "offline_access",
  "profile",
  "email",
]);

/** Split a `scope` string into its OIDC values and its resource values. */
export function splitScope(value: unknown): { oidc: string[]; resource: string[] } {
  const values = typeof value === "string" ? [...new Set(value.split(" ").filter(Boolean))] : [];
  return {
    oidc: values.filter((v) => OIDC_SCOPE_VALUES.has(v)),
    resource: values.filter((v) => !OIDC_SCOPE_VALUES.has(v)),
  };
}

/** How the target's enforcement path consumes a Mission-bound token. */
export const SCOPE_PROJECTION_MODES = ["authorization_details", "scope_only", "mixed"] as const;
export type ScopeProjectionMode = (typeof SCOPE_PROJECTION_MODES)[number];

/** The `resource_match` forms `mission_resource_access` defines. */
export const SCOPE_RESOURCE_MATCHES = ["exact", "prefix"] as const;
export type ScopeResourceMatch = (typeof SCOPE_RESOURCE_MATCHES)[number];

/**
 * The constraint keys a mapping can declare as independently enforced, each
 * with a type-specific "at least as tight" comparison below. A key with no
 * comparison here cannot be declared, so a mapping never claims enforcement
 * this implementation cannot check.
 */
export const SCOPE_CONTROL_KEYS = ["max_amount", "vendors"] as const;

/** The effective rights the target grants for one `scope` value. */
export interface ScopeValueRights {
  type: "mission_resource_access";
  resource: string;
  match: ScopeResourceMatch;
  actions: string[];
}

/** Constraints the target enforces on the `scope` path, with the enforced value. */
export interface ScopeMandatoryControls {
  max_amount?: { amount: string; currency: string };
  vendors?: string[];
}

export interface ScopeValueMapping {
  rights: ScopeValueRights;
  mandatory_controls: ScopeMandatoryControls;
  /**
   * @spec resource-access#scope-projection (#249): "where an entry may carry
   * `resource_contract`, the contract under which the target performs the
   * operations each `scope` value permits". Absent, the mapping states no
   * contract, and no entry carrying one projects to this value.
   */
  resource_contract?: ResourceContractRef;
  /**
   * @spec resource-access#scope-projection condition 4 (#249): the target
   * requires a reference for the operations this value permits, so an entry
   * without one does not project to it. Absent is `false`.
   */
  requires_resource_contract?: boolean;
}

/**
 * `mission_aware` is the trusted classification the routing rule reads
 * (@spec mission#rs-enforcement): `true` only for a target that processes
 * the `act` chain and the `mission` claim; a delegated Mission-bound token is
 * never issued to any other.
 *
 * `mission_constraints_supported` (@spec resource-access#resource-access-type,
 * #1266) is, for an `authorization_details` target, the `constraints` keys
 * that target is known to understand and enforce, mirroring its protected
 * resource metadata member of the same name. Absent, it is known to enforce
 * none (see {@link unenforcedConstraintRefusal}).
 */
export type AudienceScopeMapping =
  | {
      version: string;
      mission_aware: boolean;
      mode: "authorization_details";
      mission_constraints_supported?: string[];
    }
  | {
      version: string;
      mission_aware: boolean;
      mode: "scope_only";
      scopes: Record<string, ScopeValueMapping>;
    }
  | {
      version: string;
      mission_aware: boolean;
      mode: "mixed";
      /** The values the target enforces through `scope`, each with its full rights. */
      scopes: Record<string, ScopeValueMapping>;
      mission_constraints_supported?: string[];
    };

export interface ScopeProjectionMapping {
  audiences: Record<string, AudienceScopeMapping>;
}

/** A mapping validation fault, naming the offending path. */
export class ScopeProjectionMappingError extends Error {
  constructor(
    readonly path: string,
    message: string,
  ) {
    super(`${path} ${message}`);
    this.name = "ScopeProjectionMappingError";
  }
}

/** RFC 6749 Section 3.3 scope-token: %x21 / %x23-5B / %x5D-7E, at least one. */
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

function obj(v: unknown, path: string): Record<string, unknown> {
  if (v === null || typeof v !== "object" || Array.isArray(v)) {
    throw new ScopeProjectionMappingError(path, "must be an object");
  }
  return v as Record<string, unknown>;
}

function onlyMembers(o: Record<string, unknown>, allowed: readonly string[], path: string): void {
  for (const k of Object.keys(o)) {
    if (!allowed.includes(k))
      throw new ScopeProjectionMappingError(`${path}.${k}`, "is not a known member");
  }
}

function nonEmptyString(v: unknown, path: string): string {
  if (typeof v !== "string" || v.length === 0) {
    throw new ScopeProjectionMappingError(path, "must be a non-empty string");
  }
  return v;
}

function nonEmptyStrings(v: unknown, path: string): string[] {
  if (
    !Array.isArray(v) ||
    v.length === 0 ||
    !v.every((x) => typeof x === "string" && x.length > 0)
  ) {
    throw new ScopeProjectionMappingError(path, "must be a non-empty array of non-empty strings");
  }
  if (new Set(v).size !== v.length)
    throw new ScopeProjectionMappingError(path, "must not repeat a value");
  return v as string[];
}

function parseControls(v: unknown, path: string): ScopeMandatoryControls {
  const o = obj(v, path);
  onlyMembers(o, SCOPE_CONTROL_KEYS, path);
  const out: ScopeMandatoryControls = {};
  if (o.max_amount !== undefined) {
    const cap = obj(o.max_amount, `${path}.max_amount`);
    onlyMembers(cap, ["amount", "currency"], `${path}.max_amount`);
    const amount = nonEmptyString(cap.amount, `${path}.max_amount.amount`);
    const currency = nonEmptyString(cap.currency, `${path}.max_amount.currency`);
    if (!isValidAmount(amount)) {
      throw new ScopeProjectionMappingError(
        `${path}.max_amount.amount`,
        "must be a decimal amount",
      );
    }
    if (!isCurrencyCode(currency)) {
      throw new ScopeProjectionMappingError(
        `${path}.max_amount.currency`,
        "must be exactly three upper-case ASCII letters",
      );
    }
    out.max_amount = { amount, currency };
  }
  if (o.vendors !== undefined) out.vendors = nonEmptyStrings(o.vendors, `${path}.vendors`);
  return out;
}

function parseScopeValue(v: unknown, path: string): ScopeValueMapping {
  const o = obj(v, path);
  onlyMembers(
    o,
    ["rights", "mandatory_controls", "resource_contract", "requires_resource_contract"],
    path,
  );
  if (o.resource_contract !== undefined) {
    const violation = resourceContractViolation(o.resource_contract);
    if (violation !== undefined) {
      throw new ScopeProjectionMappingError(
        `${path}.resource_contract`,
        `is malformed: ${violation}`,
      );
    }
  }
  if (
    o.requires_resource_contract !== undefined &&
    typeof o.requires_resource_contract !== "boolean"
  ) {
    throw new ScopeProjectionMappingError(
      `${path}.requires_resource_contract`,
      "must be a boolean",
    );
  }
  const resourceContract = resourceContractOf(o.resource_contract);
  const r = obj(o.rights, `${path}.rights`);
  onlyMembers(r, ["type", "resource", "match", "actions"], `${path}.rights`);
  if (r.type !== "mission_resource_access") {
    throw new ScopeProjectionMappingError(`${path}.rights.type`, "must be mission_resource_access");
  }
  const match = r.match;
  if (typeof match !== "string" || !(SCOPE_RESOURCE_MATCHES as readonly string[]).includes(match)) {
    throw new ScopeProjectionMappingError(`${path}.rights.match`, "must be exact or prefix");
  }
  return {
    rights: {
      type: "mission_resource_access",
      resource: nonEmptyString(r.resource, `${path}.rights.resource`),
      match: match as ScopeResourceMatch,
      actions: nonEmptyStrings(r.actions, `${path}.rights.actions`),
    },
    mandatory_controls:
      o.mandatory_controls === undefined
        ? {}
        : parseControls(o.mandatory_controls, `${path}.mandatory_controls`),
    ...(resourceContract !== undefined ? { resource_contract: resourceContract } : {}),
    ...(o.requires_resource_contract === true ? { requires_resource_contract: true } : {}),
  };
}

function parseAudience(v: unknown, path: string): AudienceScopeMapping {
  const o = obj(v, path);
  const version = nonEmptyString(o.version, `${path}.version`);
  if (typeof o.mission_aware !== "boolean") {
    throw new ScopeProjectionMappingError(`${path}.mission_aware`, "must be a boolean");
  }
  const missionAware = o.mission_aware;
  const mode = o.mode;
  if (mode === "authorization_details") {
    onlyMembers(o, ["version", "mission_aware", "mode", "mission_constraints_supported"], path);
    const supported = parseSupported(o.mission_constraints_supported, path);
    return {
      version,
      mission_aware: missionAware,
      mode,
      ...(supported ? { mission_constraints_supported: supported } : {}),
    };
  }
  if (mode === "mixed") {
    onlyMembers(
      o,
      ["version", "mission_aware", "mode", "scopes", "mission_constraints_supported"],
      path,
    );
    const supported = parseSupported(o.mission_constraints_supported, path);
    return {
      version,
      mission_aware: missionAware,
      mode,
      scopes: parseScopes(o.scopes, path),
      ...(supported ? { mission_constraints_supported: supported } : {}),
    };
  }
  if (mode !== "scope_only") {
    throw new ScopeProjectionMappingError(
      `${path}.mode`,
      `must be one of ${SCOPE_PROJECTION_MODES.join(", ")}`,
    );
  }
  onlyMembers(o, ["version", "mission_aware", "mode", "scopes"], path);
  return { version, mission_aware: missionAware, mode, scopes: parseScopes(o.scopes, path) };
}

function parseSupported(supported: unknown, path: string): string[] | undefined {
  if (supported === undefined) return undefined;
  const keysPath = `${path}.mission_constraints_supported`;
  if (!Array.isArray(supported) || !supported.every((k) => typeof k === "string" && k.length > 0)) {
    throw new ScopeProjectionMappingError(keysPath, "must be an array of non-empty strings");
  }
  if (new Set(supported).size !== supported.length) {
    throw new ScopeProjectionMappingError(keysPath, "must not repeat a value");
  }
  return [...supported];
}

function parseScopes(v: unknown, path: string): Record<string, ScopeValueMapping> {
  const scopes = obj(v, `${path}.scopes`);
  const names = Object.keys(scopes);
  if (names.length === 0)
    throw new ScopeProjectionMappingError(`${path}.scopes`, "must name at least one scope value");
  const out: Record<string, ScopeValueMapping> = {};
  for (const name of names) {
    if (!SCOPE_TOKEN.test(name)) {
      throw new ScopeProjectionMappingError(
        `${path}.scopes.${name}`,
        "is not an RFC 6749 scope-token",
      );
    }
    out[name] = parseScopeValue(scopes[name], `${path}.scopes.${name}`);
  }
  return out;
}

/**
 * Validate a parsed mapping document. Unknown members are rejected at every
 * level, so a member this implementation would silently ignore (a control it
 * has no comparison for, a misspelled mode) can never read as enforcement.
 * Duplicate member names are the caller's parse-time concern (a strict JSON
 * parse), since `JSON.parse` has already kept the last one.
 */
export function parseScopeProjectionMapping(raw: unknown): ScopeProjectionMapping {
  const root = obj(raw, "scope-projection");
  onlyMembers(root, ["audiences"], "scope-projection");
  const audiences = obj(root.audiences, "audiences");
  const out: Record<string, AudienceScopeMapping> = {};
  for (const [aud, value] of Object.entries(audiences)) {
    if (!URL.canParse(aud))
      throw new ScopeProjectionMappingError(`audiences.${aud}`, "must be an absolute URI");
    out[aud] = parseAudience(value, `audiences.${aud}`);
  }
  return { audiences: out };
}

/**
 * The entry members this projection understands; any other member fails
 * closed. `resource_contract` is understood only together with condition 4,
 * which evaluates it ({@link scopeValueSafeForEntry}, #249).
 */
const KNOWN_ENTRY_MEMBERS = new Set([
  "type",
  "resource",
  "resource_match",
  "actions",
  "constraints",
  "delegation",
  "capability_sources",
  "resource_contract",
]);

/**
 * @spec resource-access#scope-projection — is `value` a safe projection of
 * the single entry `entry`? All of:
 *
 * 1. Resource: the value's rights cover a resource set within the entry's,
 *    under the subset rule's resource step (`resourceWithin`, #1276): the
 *    same `exact` resource for an `exact` entry; for a `prefix` entry, "that
 *    same prefix, or ... a narrower resource within it". A `prefix` value is
 *    never safe for an `exact` entry, and a value over a broader ancestor is
 *    never safe for a narrower `prefix` entry. An unrecognized
 *    `resource_match` fails closed.
 * 2. Actions: every action the value grants is one the entry grants, by
 *    literal membership. A value that aggregates actions the entry does not
 *    carry fails, because the target grants every action the value names.
 * 3. Constraints: for EVERY key in the entry's `constraints`, the mapping
 *    declares a mandatory control the target enforces at least as tightly
 *    (`max_amount`: same currency, control amount <= entry amount;
 *    `vendors`: control set within the entry set). Any other key fails
 *    closed; `requires_action_approval: false` is the omitted value and
 *    constrains nothing.
 * 4. Contract (#249, D553): "For an entry carrying `resource_contract`, the
 *    mapping states that the target performs every operation the mapped
 *    `scope` value permits under exactly the referenced contract. A `scope`
 *    value conveys no contract reference of its own. An entry without the
 *    member satisfies this condition only where the target requires no
 *    reference for those operations." The value's `resource_contract` must
 *    equal the entry's member for member; an entry without one fails where
 *    the value's `requires_resource_contract` is set.
 *
 * An entry carrying `capability_sources` fails: a `scope` cannot carry the
 * per-action tool-source binding the entry records. `delegation` is policy,
 * not authority, and a `scope` confers none, so it is not compared.
 */
export function scopeValueSafeForEntry(value: ScopeValueMapping, entry: unknown): boolean {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return false;
  const e = entry as Record<string, unknown>;
  if (Object.keys(e).some((k) => !KNOWN_ENTRY_MEMBERS.has(k))) return false;
  if (e.type !== value.rights.type) return false;
  if (e.capability_sources !== undefined) return false;
  // 1. the value's resource set within the entry's.
  const rights = { resource: value.rights.resource, resource_match: value.rights.match };
  if (!resourceWithin(rights, { resource: e.resource, resource_match: e.resource_match }))
    return false;
  // 2. actions: no aggregation. An entry naming no action under the one
  // rule (D1497) projects nothing.
  const actions = actionsOf(e);
  if (actions === undefined) return false;
  if (!value.rights.actions.every((a) => actions.includes(a))) return false;
  // 4. the contract is preserved: never dropped by projecting to `scope`.
  if (e.resource_contract !== undefined) {
    if (!sameResourceContract(e.resource_contract, value.resource_contract)) return false;
  } else if (value.requires_resource_contract === true) {
    return false;
  }
  // 3. every carried constraint independently enforced at least as tightly.
  if (e.constraints === undefined) return true;
  if (e.constraints === null || typeof e.constraints !== "object" || Array.isArray(e.constraints))
    return false;
  const constraints = e.constraints as NonNullable<AuthorityEntry["constraints"]> &
    Record<string, unknown>;
  const controls = value.mandatory_controls;
  for (const key of Object.keys(constraints)) {
    if (key === "max_amount") {
      const cap = constraints.max_amount;
      const control = controls.max_amount;
      if (!cap || !control || control.currency !== cap.currency) return false;
      if (!isValidAmount(cap.amount) || !isValidAmount(control.amount)) return false;
      if (compareAmounts(control.amount, cap.amount) > 0) return false;
    } else if (key === "vendors") {
      const allowed = constraints.vendors;
      const control = controls.vendors;
      if (!Array.isArray(allowed) || !control) return false;
      if (!control.every((v) => allowed.includes(v))) return false;
    } else if (
      key === "requires_action_approval" &&
      constraints.requires_action_approval === false
    ) {
      // The omitted value: it constrains nothing.
    } else {
      return false;
    }
  }
  return true;
}

export type ScopeProjectionOutcome =
  /**
   * Step 4: every audience consumes `authorization_details`, or a `mixed`
   * audience has no value to project; emit no `scope`.
   */
  | { outcome: "omit" }
  /** Steps 1-3: `scope` is exactly these values, each proven safe at every audience. */
  | { outcome: "emit"; scope: string; values: string[] }
  /**
   * Refused. `invalid_target`: no trusted mapping for an audience, the
   * delegated-routing rule, a mixed-mode token, or no safe projection with no
   * `scope` requested. `invalid_scope`: under a trusted mapping, an explicitly
   * requested value the issuance cannot grant (@spec mission#error-mapping).
   */
  | { outcome: "refuse"; error: "invalid_target" | "invalid_scope"; reason: string };

/**
 * The resource `scope` values a request names, with OIDC and other
 * self-describing values already removed by the caller.
 */
export interface RequestedScope {
  values: readonly string[];
  /**
   * `true` when the request itself names the values (an authorization or
   * token request's `scope`, or an authorization code carrying what its
   * authorization request named): an ungrantable value refuses
   * `invalid_scope`, and so does an explicit request naming no resource value
   * at a `scope`-only target (a refresh whose `scope` is OIDC-only). `false` when the values are inherited (a refresh with
   * no `scope`, which RFC 6749 Section 6 treats as the originally granted
   * scope): the issuance narrows to what is still safe, and refuses
   * `invalid_scope` when none of it is.
   */
  explicit: boolean;
}

export interface ScopeProjectionInput {
  /** The trusted mapping, read at this issuance; absent means no audience is known. */
  mapping: ScopeProjectionMapping | undefined;
  /** The token's audience or audiences (step 1). */
  audiences: readonly string[];
  /** The token's carried `authorization_details`. */
  entries: readonly unknown[];
  /**
   * The requested resource `scope` values, if the request names or inherits
   * any. Absent: every safe value is emitted.
   */
  requested?: RequestedScope;
  /**
   * The token is delegated: it carries an `act` chain. Then every audience
   * must be Mission-aware.
   */
  delegated?: boolean;
  /**
   * @spec mission#transformation-capabilities, resource-access#transformation-capabilities
   * (#1377, D1037): whether this server declares `projection` for an entry's
   * type. An entry of a type without it supplies no safe projection, so it is
   * carried as approved where the target consumes `authorization_details`,
   * and a `scope`-only target is refused only when no other carried entry
   * supplies a safe projection.
   */
  projectionDeclared: (type: string) => boolean;
}

/**
 * @spec mission#rs-enforcement — the delegated-routing rule: a delegated
 * Mission-bound token (one carrying an `act` chain) is routed only to a
 * Resource Server the deployment knows to be Mission-aware, never to one
 * that authorizes or logs the caller on `client_id` without processing the
 * `act` chain. Returns the refusal reason, or undefined when every audience
 * is classified `mission_aware: true`. An audience the mapping does not name
 * is not known to be Mission-aware, so it fails closed.
 */
export function delegatedRoutingRefusal(
  mapping: ScopeProjectionMapping | undefined,
  audiences: readonly string[],
): string | undefined {
  if (audiences.length === 0) return "the token names no audience";
  for (const aud of audiences) {
    const m = mapping?.audiences[aud];
    if (!m) return `no scope-projection mapping for audience ${aud}`;
    if (m.mission_aware !== true) {
      return `a delegated Mission-bound token is routed only to a Mission-aware Resource Server; audience ${aud} is not classified mission_aware`;
    }
  }
  return undefined;
}

/**
 * @spec resource-access#resource-access-type, resource-access#resource-matching
 * (#1266, #1276): whether an entry applies to the resource server whose
 * resource is `served`, so that server can receive and enforce it. Their
 * resource trees overlap when the entry names `served` itself; when `served`
 * is a `//` base and the entry's resource is within it (an `exact` or
 * `prefix` entry for a finer resource that server serves); or when the entry
 * is `prefix` and `served` is within its base. Containment is the Resource
 * Access matcher's ({@link prefixAdmits}); a `served` value that is not a
 * `//` base overlaps only an entry naming it exactly.
 *
 * @spec mission-base#subset condition 3 (Stage 3 W1a RC1, D1424): an entry of
 * a type the caller registers (`registered`) that carries `locations` applies
 * to `served` only where its `locations` include it, compared as strings,
 * and, where it also carries a `resource`, where that overlaps too. One
 * without `locations` applies only where its type defines it so
 * (`resourceKeyed`), to the audience its `resource` names exactly, and
 * otherwise nowhere: the `resource_match` prefix and the `//`-base rule are
 * `mission_resource_access`'s (Stage 3 W1a review). Absent `registered`, as
 * every resource server's caller passes it, the entry is read by its
 * `resource` alone, as before.
 */
export function entryOverlapsResource(
  entry: { readonly resource?: unknown; readonly resource_match?: unknown },
  served: string,
  registered?: RegisteredEntryTypes,
): boolean {
  const resource = entry.resource;
  const type = registeredTypeOf(entry, registered);
  if (type !== undefined) {
    if (!Object.hasOwn(entry, "locations"))
      return type.resourceKeyed === true && resource === served;
    if (!locationsInclude(entry, served)) return false;
    if (resource === undefined) return true;
  }
  if (typeof resource !== "string") return false;
  if (resource === served) return true;
  if (isEnforceablePrefixBase(served) && prefixAdmits(served, resource)) return true;
  return entry.resource_match === "prefix" && prefixAdmits(resource, served);
}

/**
 * @spec resource-access#resource-access-type (#1266): "the authorization
 * server SHOULD emit for a given `resource` only `constraints` keys that the
 * resource server serving it is known to understand and enforce". A token
 * is emitted for its audiences, and a resource server receives an entry only
 * in a token issued for it, so an entry is checked against every token
 * audience whose resource tree overlaps it ({@link entryOverlapsResource}):
 * the audience it names, an audience that serves the finer resource it
 * names, and each audience within a `prefix` entry's base. The token reaches
 * every such audience, so each one's own list applies, not only the closest.
 * An entry overlapping no audience is not served by this token; it is
 * checked when a token is issued for its resource.
 *
 * This authorization server's knowledge is the trusted mapping: an entry may
 * carry only the keys each overlapping `authorization_details` audience's
 * `mission_constraints_supported` names, and an audience with no such list
 * is known to enforce none. A key it cannot vouch for refuses the issuance;
 * it is never dropped from the entry, which would widen it, and the entry is
 * never omitted to repair it. A `scope`-only audience is left to the
 * projection's condition 3 ({@link scopeValueSafeForEntry}): that target
 * reads `scope`, never the entry's `constraints`. A `mixed` audience consumes
 * the carried entries, so it is checked as an `authorization_details` one. Keyed on presence: an
 * entry with no `constraints` key needs no knowledge. An audience the
 * mapping does not name is refused before this check ({@link projectScope}).
 * Returns the refusal reason, or undefined.
 */
export function unenforcedConstraintRefusal(
  mapping: ScopeProjectionMapping | undefined,
  audiences: readonly string[],
  entries: readonly unknown[],
): string | undefined {
  for (const entry of entries) {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) continue;
    const e = entry as { resource?: unknown; resource_match?: unknown; constraints?: unknown };
    const applicable = audiences.filter((aud) => entryOverlapsResource(e, aud));
    if (applicable.length === 0) continue;
    const { resource, constraints } = e;
    if (constraints === undefined) continue;
    if (constraints === null || typeof constraints !== "object" || Array.isArray(constraints)) {
      return `an authorization_details entry for ${String(resource)} carries a constraints member that is not an object`;
    }
    const keys = Object.keys(constraints);
    if (keys.length === 0) continue;
    const known = mapping?.audiences;
    for (const aud of applicable) {
      const m = known && Object.hasOwn(known, aud) ? known[aud] : undefined;
      if (m?.mode === "scope_only") continue;
      const enforced = m?.mission_constraints_supported ?? [];
      const unenforced = keys.find((key) => !enforced.includes(key));
      if (unenforced !== undefined) {
        const carrier = resource === aud ? "" : ` carried by an entry for ${String(resource)}`;
        return `resource ${aud} is not known to enforce the constraints key ${unenforced}${carrier}`;
      }
    }
  }
  return undefined;
}

/**
 * @spec mission#scope-projection — the issuance algorithm, per audience
 * (step 6), evaluated at every issuance against the mapping current at that
 * issuance (a changed mapping is not by itself stale). Precedence: a missing
 * mapping for any audience and the delegated-routing rule
 * ({@link delegatedRoutingRefusal}) refuse `invalid_target` before any
 * requested value is judged, and so does a `constraints` key on an entry for
 * an audience that audience is not known to enforce
 * ({@link unenforcedConstraintRefusal});
 * then, under a trusted mapping, an explicitly
 * requested value the issuance cannot grant refuses `invalid_scope` (any
 * resource value for an `authorization_details` audience, or a value no
 * carried entry makes safe). An `authorization_details` audience omits
 * `scope`; a `scope`-only audience emits the safe values, narrowed to the
 * requested ones. One `scope` claim reaches every audience, so a value is
 * emitted only when it is safe at every audience and a token spanning both
 * modes is refused (an implementation restriction, not a protocol rule).
 */
/** Whether `entry`'s type is one this server declares `projection` for. */
function projectionDeclaredFor(input: ScopeProjectionInput, entry: unknown): boolean {
  const type =
    entry !== null && typeof entry === "object" ? (entry as { type?: unknown }).type : undefined;
  return typeof type === "string" && input.projectionDeclared(type);
}

export function projectScope(input: ScopeProjectionInput): ScopeProjectionOutcome {
  const target = (reason: string): ScopeProjectionOutcome => ({
    outcome: "refuse",
    error: "invalid_target",
    reason,
  });
  const ungrantable = (value: string, why: string): ScopeProjectionOutcome => ({
    outcome: "refuse",
    error: "invalid_scope",
    reason: `requested scope value ${value} cannot be granted: ${why}`,
  });
  const audiences = [...new Set(input.audiences)];
  if (audiences.length === 0) return target("the token names no audience");
  const mappings: AudienceScopeMapping[] = [];
  for (const aud of audiences) {
    const m = input.mapping?.audiences[aud];
    if (!m) return target(`no scope-projection mapping for audience ${aud}`);
    mappings.push(m);
  }
  if (input.delegated) {
    const reason = delegatedRoutingRefusal(input.mapping, audiences);
    if (reason) return target(reason);
  }
  // @spec resource-access#resource-access-type (#1266): every carried entry
  // for an audience carries only keys that audience is known to enforce, or
  // the issuance is refused.
  const unenforced = unenforcedConstraintRefusal(input.mapping, audiences, input.entries);
  if (unenforced) return target(unenforced);
  const requested = input.requested ? [...new Set(input.requested.values)] : undefined;
  const explicit = input.requested?.explicit === true;
  const modes = new Set<ScopeProjectionMode>();
  let safe: Set<string> | undefined;
  for (const [i, m] of mappings.entries()) {
    modes.add(m.mode);
    if (m.mode === "authorization_details") {
      // No entry is enforced through `scope` at this audience, so no
      // requested value can be safely projected.
      if (explicit && requested?.length) {
        return ungrantable(
          requested[0] as string,
          `audience ${audiences[i]} consumes authorization_details for every entry`,
        );
      }
      continue;
    }
    const here = new Set(
      Object.entries(m.scopes)
        .filter(([, value]) =>
          input.entries.some(
            (entry) => projectionDeclaredFor(input, entry) && scopeValueSafeForEntry(value, entry),
          ),
        )
        .map(([name]) => name),
    );
    safe = safe ? new Set([...safe].filter((s) => here.has(s))) : here;
  }
  if (modes.size === 1 && modes.has("authorization_details")) return { outcome: "omit" };
  if (modes.size > 1) {
    return target("a scope claim cannot be omitted for one audience and emitted for another");
  }
  const safeSet = safe ?? new Set<string>();
  // @spec mission#scope-projection-requested, #scope-projection-per-audience
  // (#2072): at a `mixed` audience a value is refused only when it cannot be
  // safely projected, never because the audience consumes other entries as
  // `authorization_details`, and a value with nothing to project is omitted:
  // the target still consumes the carried entries.
  if (modes.has("mixed")) {
    if (explicit && requested) {
      const unsafe = requested.find((v) => !safeSet.has(v));
      if (unsafe !== undefined) {
        return ungrantable(
          unsafe,
          "no carried entry the audience enforces through scope makes it safe",
        );
      }
    }
    const emitted = [...safeSet].filter((v) => !requested || requested.includes(v)).sort();
    return emitted.length
      ? { outcome: "emit", scope: emitted.join(" "), values: emitted }
      : { outcome: "omit" };
  }
  if (explicit && requested) {
    const unsafe = requested.find((v) => !safeSet.has(v));
    if (unsafe !== undefined) {
      return ungrantable(unsafe, "no applicable entry makes it a safe projection");
    }
    // An explicit request naming no resource value (a refresh asking for
    // only OIDC values) leaves a `scope`-only target nothing to grant: a
    // token with no `scope` there is not a usable credential.
    if (requested.length === 0) {
      return {
        outcome: "refuse",
        error: "invalid_scope",
        reason: "the requested scope names no value this scope-only target can grant",
      };
    }
  }
  if (safeSet.size === 0) {
    return target("no safe scope projection exists for the applicable entries");
  }
  const values = [...safeSet].filter((v) => !requested || requested.includes(v)).sort();
  if (values.length === 0) {
    // Inherited values (a refresh omitting `scope`) none of which is still
    // safe: the narrowed grant would carry no scope value, which the
    // response cannot report (RFC 6749 Section 3.3 has no empty scope).
    if (requested?.length) {
      return {
        outcome: "refuse",
        error: "invalid_scope",
        reason: `the inherited scope ${requested.join(" ")} can no longer be granted`,
      };
    }
    return target("no safe scope projection exists for the applicable entries");
  }
  return { outcome: "emit", scope: values.join(" "), values };
}

/**
 * @spec mission#scope-projection, mission#error-mapping — the part of the
 * requested-scope check an authorization request can run before any
 * Authority Set exists (at PAR): under a trusted mapping, a resource value
 * for an `authorization_details` audience, or a value a `scope`-only
 * audience's mapping does not name, can never be granted. Returns the
 * refusal reason, or undefined. An audience without a mapping is left to
 * the issuance, which refuses it `invalid_target` first.
 */
export function earlyScopeRefusal(
  mapping: ScopeProjectionMapping | undefined,
  audiences: readonly string[],
  requested: readonly string[],
): string | undefined {
  if (!requested.length) return undefined;
  for (const aud of audiences) {
    const m = mapping?.audiences[aud];
    if (!m) continue;
    if (m.mode === "authorization_details") {
      return `requested scope value ${requested[0]} cannot be granted: audience ${aud} consumes authorization_details for every entry`;
    }
    const unknown = requested.find((v) => !Object.hasOwn(m.scopes, v));
    if (unknown !== undefined) {
      return `requested scope value ${unknown} cannot be granted: the mapping for audience ${aud} does not name it`;
    }
  }
  return undefined;
}

/**
 * @spec mission#scope-projection, resource-access#scope-projection: the
 * entries requested `scope` values stand for, for configured-mapping
 * derivation keyed on them (@spec mission#derivation-modes). Each value a
 * `scope`-only audience's mapping names stands for one entry: that value's
 * `resource` and match, the `actions` it stands for, no `constraints`, and
 * the contract reference where the mapping names one. Such an entry projects
 * back to the same value, so one mapping serves both directions.
 *
 * Entries come in request order, one per value and audience naming it. A
 * value no `scope`-only audience names contributes none: the intake refuses
 * it ({@link earlyScopeRefusal}), and the issuance refuses it again where no
 * carried entry makes it safe.
 */
export function requestedScopeEntries(
  mapping: ScopeProjectionMapping | undefined,
  audiences: readonly string[],
  requested: readonly string[],
): AuthorityEntry[] {
  const entries: AuthorityEntry[] = [];
  for (const value of requested) {
    for (const aud of audiences) {
      const m = mapping?.audiences[aud];
      if (m?.mode !== "scope_only" || !Object.hasOwn(m.scopes, value)) continue;
      const { rights, resource_contract } = m.scopes[value] as ScopeValueMapping;
      entries.push({
        type: "mission_resource_access",
        resource: rights.resource,
        ...(rights.match === "prefix" ? { resource_match: "prefix" as const } : {}),
        actions: [...rights.actions],
        ...(resource_contract ? { resource_contract: { ...resource_contract } } : {}),
      });
    }
  }
  return entries;
}
