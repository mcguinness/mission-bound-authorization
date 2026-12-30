/**
 * @spec mission#authorization-derivation, mission#other-types
 * @spec I-D.draft-zehavi-oauth-rar-metadata (authorization_details_types_metadata_endpoint)
 *
 * The AS's single source of truth for which `authorization_details` types it
 * advertises/supports, each with its published JSON Schema. Both the AS
 * metadata endpoint (provider.ts) and the authority-proposal intake check
 * (intent.ts, @spec mission#authority-proposal) consult the SAME key set
 * exported here, so "an entry whose type is not an advertised type"
 * (@spec mission#other-types) cannot drift out of sync with what the metadata
 * endpoint actually publishes.
 */

import {
  actionFamilyRefusal,
  actionOutsideGrammar,
  carriesHttpUserinfo,
  delegateMatcherListViolation,
  entryDelegateMatcherViolation,
  isAbsoluteUri,
  isActivationPolicyRef,
  isCurrencyCode,
  isImplementedCommonConstraint,
  isValidAmount,
  refusedEntryMember,
  resourceContractViolation,
  resourceMatchViolation,
  SUPPORTED_CONSTRAINT_KEYS,
  type JsonValue,
  unsupportedActionFamily,
  unsupportedDelegationMember,
  unsupportedEntryMember,
  validCommonConstraint,
} from "@mission/core";

/** @spec mission#authorization-derivation — the sole type this AS derives. */
export const MISSION_RESOURCE_ACCESS_TYPE = "mission_resource_access" as const;

/**
 * @spec resource-access#resource-access-type, resource-access#entry-validation
 * (#1376): one `actions` value, matched as a whole. Declared in @mission/core
 * (#1625) beside {@link actionOutsideGrammar}, which every entry boundary
 * consults, and re-exported here for the published schema's readers.
 */
export { ACTION_VALUE } from "@mission/core";

/**
 * @spec resource-access#subset (#1377, D538, D684): the `actions` values this
 * authorization server supports: action identifiers only. An action family is
 * grammatical ({@link ACTION_VALUE}) but unsupported, refused as unsupported
 * input ({@link refusedMemberViolation}), so the published schema admits
 * identifiers alone rather than advertising what intake refuses.
 */
export const ACTION_IDENTIFIER = /^[A-Za-z0-9_.:-]+$/;

/**
 * @spec resource-access#matching-allowed-delegates, child-delegation#fanout
 * (#1373): one delegate matcher, the item of both `allowed_delegates` and
 * `allowed_child_actors`. Closed to `sub` and `sub_profile`, at least one
 * present, each a non-empty string: the published form of the shared rule
 * {@link validateMissionResourceAccessSchema} applies
 * (`delegateMatcherListViolation`).
 */
const DELEGATE_MATCHER_SCHEMA: Record<string, JsonValue> = {
  type: "object",
  properties: { sub: { type: "string", minLength: 1 }, sub_profile: { type: "string", minLength: 1 } },
  minProperties: 1,
  additionalProperties: false,
};

/** draft-zehavi-oauth-rar-metadata §5 — one type's published metadata entry. */
export interface AuthorizationDetailsTypeMetadata {
  version?: string;
  description?: string;
  documentation_uri?: string;
  /** Mutually exclusive with schema_uri (draft-zehavi §5); this AS always inlines `schema`. */
  schema: Record<string, JsonValue>;
  examples?: JsonValue[];
  /**
   * @spec mission#transformation-capabilities: the first carrier, the type's
   * declared `narrowing`, `delegation` and `projection` (#1377, D1025).
   */
  mission_transformation_capabilities?: Readonly<Record<string, JsonValue>>;
}

/**
 * @spec mission#authorization-derivation — the JSON Schema for one
 * `mission_resource_access` authorization_details object (the type's
 * normative definition remains {{type-registration}}; this is its
 * machine-readable form). `constraints` covers the Common Constraints
 * structure (@spec mission#common-constraints), its member set CLOSED
 * (`additionalProperties: false`) to exactly {@link SUPPORTED_CONSTRAINT_KEYS}
 * (issue #784): every initial Mission Resource Access Common Constraint
 * (`max_amount`, `requires_action_approval`, and the seven of #1266, whose
 * shared semantics are in `@mission/core`'s common-constraints.ts),
 * `terminal_when`, and `vendors`, a deployment-defined key this engine also
 * narrows though the common registry does not carry it. A `constraints`
 * member outside that set (a Common Constraint registered later, or any other
 * key) is refused here rather than admitted and then silently dropped by
 * derivation: this schema describes exactly what the engine supports.
 * draft-zehavi §5: the schema "MUST restrict the `type` attribute" — done via
 * `const` below.
 *
 * @spec resource-access#entry-validation (#1278, D457): `locations` is
 * prohibited by name (`"locations": false`). @spec mission#subset (#1399,
 * D538): the top level is CLOSED (`additionalProperties: false`) to
 * {@link SUPPORTED_ENTRY_MEMBERS}, the type's own members and
 * `capability_sources`, which Capability Binding defines for it. Any other
 * member is refused rather than admitted and then dropped by derivation's
 * member-by-member rebuild. @spec resource-access#resource-access-type
 * (D634): `delegation` and its `children` grant are CLOSED likewise, to the
 * members this authorization server implements.
 * {@link validateMissionResourceAccessSchema} enforces each prohibition.
 */
export const MISSION_RESOURCE_ACCESS_SCHEMA: Record<string, JsonValue> = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "urn:ietf:params:oauth:authorization-details-type:mission_resource_access",
  title: "Mission Resource Access",
  type: "object",
  properties: {
    type: { const: MISSION_RESOURCE_ACCESS_TYPE },
    resource: { type: "string", format: "uri" },
    // @spec resource-access#resource-access-type (#1276): the two values
    // Resource Access defines. A `prefix` entry's `resource` carries no
    // query and names a `//` authority, which
    // validateMissionResourceAccessSchema enforces.
    resource_match: { enum: ["exact", "prefix"] },
    // @spec resource-access#entry-validation (#1278): this type does not use
    // the RFC 9396 common `locations` field; its presence, whatever its value,
    // fails the schema.
    locations: false,
    // @spec resource-access#entry-validation (#1376), resource-access#subset
    // (#1377): non-empty, each value an action identifier
    // ({@link ACTION_IDENTIFIER}); the grammar's action family is refused as
    // unsupported input, so the schema does not admit it.
    actions: { type: "array", items: { type: "string", pattern: ACTION_IDENTIFIER.source }, minItems: 1 },
    constraints: {
      type: "object",
      description: "Common Constraints (@spec mission#common-constraints)",
      properties: {
        max_amount: {
          type: "object",
          // @spec resource-access#decimal-values: the decimal-string grammar.
          properties: {
            amount: { type: "string", pattern: "^[0-9]+(\\.[0-9]{1,18})?$" },
            // @spec resource-access#initial-common-constraints (#1595, D727):
            // exactly three upper-case ASCII letters; the lengths state the
            // count apart from the pattern's anchors.
            currency: { type: "string", minLength: 3, maxLength: 3, pattern: "^[A-Z]{3}$" },
          },
          required: ["amount", "currency"],
          additionalProperties: false,
        },
        vendors: { type: "array", items: { type: "string" } },
        // @spec txn-authorization#applicability — monotonic-OR gate; `false`
        // is equivalent to omission (derive.ts).
        requires_action_approval: { type: "boolean" },
        // @spec discharge#terminal-when — the completion-condition constraint. Its
        // member set is CLOSED (additionalProperties: false): condition identity
        // is byte equality of the canonical form, which `condition_digest`
        // digests, so an unrecognized member would silently change identity.
        terminal_when: {
          type: "array",
          minItems: 1,
          items: {
            type: "object",
            properties: { event_type: { type: "string" }, discharge_authority: { type: "string" } },
            required: ["event_type"],
            additionalProperties: false,
          },
        },
        // @spec resource-access#initial-common-constraints (#1266): RFC 3339
        // date-time values compared as UTC instants (common-constraints.ts).
        resource_issued_after: { type: "string", format: "date-time" },
        resource_issued_before: { type: "string", format: "date-time" },
        // Exact string comparison against the resource's own tenant record.
        tenant: { type: "string", minLength: 1 },
        // At least one bound; an absent bound is unbounded on its side.
        time_window: {
          type: "object",
          properties: {
            not_before: { type: "string", format: "date-time" },
            not_after: { type: "string", format: "date-time" },
          },
          minProperties: 1,
          additionalProperties: false,
        },
        // A DNS name; compared case-insensitively on whole labels.
        recipient_domain: { type: "string", format: "hostname" },
        // Exact-string labels; an empty list admits no data.
        data_classification: { type: "array", items: { type: "string", minLength: 1 } },
        // Exact-string tool identities; an empty list admits no tool.
        allowed_tools: { type: "array", items: { type: "string", minLength: 1 } },
      },
      // @spec mission#authority-proposal (issue #784) — CLOSED to
      // SUPPORTED_CONSTRAINT_KEYS: an unsupported key is refused at intake,
      // not admitted then dropped at derivation.
      additionalProperties: false,
    },
    // @spec resource-access#resource-access-type (D634): CLOSED to
    // SUPPORTED_DELEGATION_MEMBERS, and `children` to SUPPORTED_CHILDREN_MEMBERS:
    // a member this authorization server does not implement is refused, never
    // carried unchanged.
    delegation: {
      type: "object",
      description: "@spec attenuation#delegation, child-delegation#fanout",
      properties: {
        max_depth: { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
        allowed_delegates: { type: "array", items: DELEGATE_MATCHER_SCHEMA },
        // @spec child-delegation#fanout — the per-entry child-creation controls.
        // `allowed_child_actors` is the same matcher shape as `allowed_delegates`
        // (shared vocabulary); both are now schema-covered so neither rides on
        // additionalProperties.
        children: {
          type: "object",
          description: "@spec child-delegation#fanout — per-entry child-creation controls",
          properties: {
            max_children: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER },
            max_child_depth: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER },
            allowed_child_actors: { type: "array", items: DELEGATE_MATCHER_SCHEMA },
            child_creation_policy: {
              type: "object",
              properties: {
                id: { type: "string" },
                version: { type: "string" },
                digest: { type: "string", pattern: "^sha-256:[A-Za-z0-9_-]{43}$" },
              },
              required: ["id", "version", "digest"],
              additionalProperties: false,
            },
          },
          additionalProperties: false,
        },
      },
      required: ["max_depth"],
      additionalProperties: false,
    },
    // @spec capability-binding#capability-source-binding: recorded by the
    // authorization server at derivation; a proposal's value is never carried.
    capability_sources: { type: "array", items: { type: "object" } },
    // @spec resource-access#resource-access-type, resource-access#resource-contract
    // (#249): exactly `id` (an absolute URI), `version` (a non-empty string)
    // and `digest` (the integrity-anchor encoded form). A proposed value is a
    // proposal the authorization server validates against its trusted
    // configuration before approval, never an authoritative declaration.
    resource_contract: {
      type: "object",
      properties: {
        id: { type: "string", format: "uri" },
        version: { type: "string", minLength: 1 },
        digest: { type: "string", pattern: "^sha-256:[A-Za-z0-9_-]{43}$" },
      },
      required: ["id", "version", "digest"],
      additionalProperties: false,
    },
  },
  required: ["type", "resource", "actions"],
  // @spec mission#subset (#1399, D538): closed to SUPPORTED_ENTRY_MEMBERS.
  additionalProperties: false,
};

/**
 * draft-zehavi-oauth-rar-metadata §5 response body: a JSON object keyed by
 * authorization_details type identifier. The key set here IS
 * `authorization_details_types_supported` (@spec mission#other-types) — the
 * endpoint enriches that list with schemas, it does not add to it.
 */
export const AUTHORIZATION_DETAILS_TYPES_METADATA: Readonly<Record<string, AuthorizationDetailsTypeMetadata>> = {
  [MISSION_RESOURCE_ACCESS_TYPE]: {
    version: "1",
    description:
      "A Mission's Authority Set entry: one (resource, actions[]) grant plus its Common Constraints and delegation policy. A client MAY submit entries of this type on the standard authorization_details parameter alongside mission_intent, as a proposal subject to derivation (@spec mission#authority-proposal); granted entries on issued tokens are issuer-derived, never the submission carried through by right.",
    documentation_uri: "https://github.com/mcguinness/mission-bound-authorization",
    schema: MISSION_RESOURCE_ACCESS_SCHEMA,
    examples: [
      {
        type: MISSION_RESOURCE_ACCESS_TYPE,
        resource: "https://payments.example/mcp",
        actions: ["payments:invoice.read"],
      },
    ],
  },
};

/**
 * The advertised/supported authorization_details type identifiers — the SAME
 * set the metadata endpoint publishes and the authority-proposal intake check
 * (intent.ts) consults. Single source of truth (@spec mission#other-types):
 * an entry of a type not in this set is refused, never silently carried.
 */
export const SUPPORTED_AUTHORIZATION_DETAILS_TYPES: ReadonlySet<string> = new Set(
  Object.keys(AUTHORIZATION_DETAILS_TYPES_METADATA),
);

/**
 * @spec mission#other-types, mission#transformation-capabilities (#2019): a
 * deployment-defined `authorization_details` type this server supports beside
 * `mission_resource_access`. It is never delegated or projected to `scope`
 * (the kernel declares neither for another type), and the
 * transformation-capabilities configuration names only
 * `mission_resource_access`.
 *
 * @spec mission-base#subset, mission#transformation-capabilities (Stage 3 W1a
 * RC3, D1424): a type whose specification defines when one of its entries is
 * within another supplies that comparison as `subset`, and its metadata entry
 * then declares `narrowing`, and only `narrowing`, in
 * `mission_transformation_capabilities` ({@link deploymentTypesViolation}).
 * Its entries are then narrowed by that comparison alone, each against one
 * bound entry. A type without `subset` declares nothing: each of its entries
 * is carried as approved, and a subset is established only by equality.
 * Absent by default: the shipped server supports `mission_resource_access`
 * alone.
 */
export interface DeploymentDefinedType {
  /** The type's published metadata entry (draft-zehavi §5). */
  metadata: AuthorizationDetailsTypeMetadata;
  /**
   * The type's documented definition: why `entry` fails it, or undefined.
   * Applied at every intake of a proposed or requested entry of the type,
   * which refuses a failure `invalid_authorization_details`.
   *
   * @spec mission-base#subset (Stage 3 W1a RC3, D1424): an intake that still
   * holds the client's text passes `written`, so a definition can refuse a
   * number that binary64 read as an integer though the client did not write
   * one, instead of reading it as a value the client did not write.
   */
  validate(entry: Record<string, unknown>, written?: WrittenNumbers): string | undefined;
  /**
   * The type's own subset comparison: whether `candidate` is within
   * `reference`. Called only with two entries of this type that each meet
   * its definition; only `true` admits, and a throw refuses. It decides
   * nothing about the audience, which is checked apart: an entry applies to
   * an audience its `locations` name, or, without `locations`, as
   * `resourceKeyed` defines.
   */
  subset?(candidate: Record<string, unknown>, reference: Record<string, unknown>): boolean;
  /**
   * @spec mission-base#subset condition 3 (Stage 3 W1a review): `true` where
   * the type's specification defines that an entry carrying no `locations`
   * applies to the audience its `resource` names, compared as strings.
   * Otherwise such an entry applies nowhere.
   */
  resourceKeyed?: boolean;
}

/**
 * @spec mission-base#subset (Stage 3 W1a RC3, D1424): what an intake still
 * knows of how the client wrote an entry: the JSON Pointers, within the
 * entry, of each number binary64 read as an integer though its text is not
 * one (`RoundedInteger`).
 */
export interface WrittenNumbers {
  roundedIntegers: ReadonlySet<string>;
}

/** The deployment-defined types a server supports, keyed by type identifier. */
export type DeploymentDefinedTypes = Readonly<Record<string, DeploymentDefinedType>>;

/**
 * Why `types` cannot be configured, or undefined: a deployment-defined type
 * never redefines `mission_resource_access`.
 *
 * @spec mission#transformation-capabilities, mission-base#subset (Stage 3 W1a
 * RC3, D1424): "The AS MUST NOT narrow, delegate, or project to `scope` an
 * entry of a type for which it has not declared the corresponding
 * capability." A type that supplies a `subset` comparison declares
 * `narrowing`, exactly `{"narrowing": true}`; a type that declares it
 * supplies one; and no type declares `delegation` or `projection`, which
 * this server implements for `mission_resource_access` alone. A
 * `resourceKeyed` member, where present, is a boolean (Stage 3 W1a
 * closeout, D1435 call 4).
 */
export function deploymentTypesViolation(types: DeploymentDefinedTypes): string | undefined {
  for (const [type, definition] of Object.entries(types)) {
    if (type === MISSION_RESOURCE_ACCESS_TYPE || type.length === 0) {
      return `${JSON.stringify(type)} cannot be configured as a deployment-defined authorization_details type`;
    }
    if (definition.resourceKeyed !== undefined && typeof definition.resourceKeyed !== "boolean") {
      return `the deployment-defined type ${type} declares a resourceKeyed member that is not a boolean`;
    }
    const compares = definition.subset !== undefined;
    if (compares && typeof definition.subset !== "function") {
      return `the deployment-defined type ${type} supplies a subset comparison that is not a function`;
    }
    if (!Object.hasOwn(definition.metadata, "mission_transformation_capabilities")) {
      if (compares) {
        return `the deployment-defined type ${type} supplies a subset comparison but does not declare narrowing in its mission_transformation_capabilities`;
      }
      continue;
    }
    const declared = definition.metadata.mission_transformation_capabilities as unknown;
    const capabilities =
      declared !== null && typeof declared === "object" && !Array.isArray(declared)
        ? Object.keys(declared as Record<string, unknown>)
        : undefined;
    const other = capabilities?.find((c) => c !== "narrowing");
    if (capabilities === undefined || other !== undefined) {
      return `the deployment-defined type ${type} declares ${other === undefined ? "transformation capabilities that are not an object" : `the ${other} capability`}, which this server implements for ${MISSION_RESOURCE_ACCESS_TYPE} alone`;
    }
    if ((declared as Record<string, unknown>).narrowing !== true) {
      return `the deployment-defined type ${type} declares mission_transformation_capabilities other than {"narrowing": true}`;
    }
    if (!compares) {
      return `the deployment-defined type ${type} declares narrowing but supplies no subset comparison`;
    }
  }
  return undefined;
}

/**
 * The full endpoint response body (draft-zehavi §5), each type's entry
 * carrying the transformation capabilities `declared` names for it
 * (@spec mission#transformation-capabilities, the first carrier). A type
 * `declared` does not name carries no member, so each capability falls
 * through to the next carrier. `additional`, the deployment-defined types
 * (#2019), follow with their own metadata entries, as configured: each
 * declares `narrowing` exactly where it supplies a subset comparison, and
 * nothing else ({@link deploymentTypesViolation}, Stage 3 W1a RC3, D1424).
 */
export function authorizationDetailsTypesMetadata(
  declared?: Readonly<Record<string, Readonly<Record<string, JsonValue>>>>,
  additional?: DeploymentDefinedTypes,
): Record<string, AuthorizationDetailsTypeMetadata> {
  const own = declared
    ? Object.fromEntries(
        Object.entries(AUTHORIZATION_DETAILS_TYPES_METADATA).map(([type, entry]) => {
          const capabilities = declared[type];
          return [type, capabilities ? { ...entry, mission_transformation_capabilities: structuredClone(capabilities) } : entry];
        }),
      )
    : AUTHORIZATION_DETAILS_TYPES_METADATA;
  if (!additional) return own;
  return {
    ...own,
    ...Object.fromEntries(Object.entries(additional).map(([type, definition]) => [type, definition.metadata])),
  };
}

const NO_ROUNDED_INTEGERS: ReadonlySet<string> = new Set();

/**
 * @spec resource-access#entry-validation, child-delegation#fanout,
 * derivation-limits#requested-limit (#2096): whether `value`, the member at
 * `at`, is an exact authorization limit as written: a safe integer (RFC 7493
 * Section 2.2) whose text, where intake still holds it, is an integer too.
 * `roundedIntegers` holds the JSON Pointers of the numbers binary64 read as
 * integers though their text is not one (`RoundedInteger`). A larger
 * integer, or a fraction rounded to an integer, would be enforced as a limit
 * the client did not write: 9007199254740995 reads as 9007199254740996.
 */
export function isExactLimit(value: unknown, at: string, roundedIntegers: ReadonlySet<string>): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && !roundedIntegers.has(at);
}

/**
 * @spec resource-access#entry-validation, child-delegation#fanout (#2096):
 * the delegation limits an entry carries, each an exact limit at its floor.
 * One reader for every route that takes them from a client.
 */
const DELEGATION_LIMITS = {
  max_depth: { at: "/delegation/max_depth", floor: 0, refusal: "delegation.max_depth must be a non-negative integer" },
  max_children: {
    at: "/delegation/children/max_children",
    floor: 1,
    refusal: "delegation.children.max_children must be a positive integer",
  },
  max_child_depth: {
    at: "/delegation/children/max_child_depth",
    floor: 1,
    refusal: "delegation.children.max_child_depth must be a positive integer",
  },
} as const;

function limitRefusal(
  member: keyof typeof DELEGATION_LIMITS,
  value: unknown,
  roundedIntegers: ReadonlySet<string>,
): string | undefined {
  const limit = DELEGATION_LIMITS[member];
  return isExactLimit(value, limit.at, roundedIntegers) && value >= limit.floor ? undefined : limit.refusal;
}

const objectOrUndefined = (v: unknown): Record<string, unknown> | undefined =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;

/**
 * @spec resource-access#entry-validation, child-delegation#fanout (#2096,
 * D1404): the refusal of a requested entry's delegation limit, read as the
 * entry schema reads it, for a route that does not apply the whole schema
 * (Token Exchange narrowing). A member absent, or a `delegation` or
 * `children` that is not an object, is left to that route's own rules.
 * @spec mission#other-types (#2096, D1405): the limits are this type's, so an
 * entry of any other type, a deployment-defined one included, is left to its
 * own type's definition, as {@link refusedMemberInRequest} and
 * {@link malformedMatcherInRequest} leave it.
 */
export function delegationLimitViolation(
  entry: unknown,
  roundedIntegers: ReadonlySet<string> = NO_ROUNDED_INTEGERS,
): string | undefined {
  if (objectOrUndefined(entry)?.type !== MISSION_RESOURCE_ACCESS_TYPE) return undefined;
  const d = objectOrUndefined(objectOrUndefined(entry)?.delegation);
  if (d === undefined) return undefined;
  if (d.max_depth !== undefined) {
    const refused = limitRefusal("max_depth", d.max_depth, roundedIntegers);
    if (refused) return refused;
  }
  const ch = objectOrUndefined(d.children);
  if (ch === undefined) return undefined;
  for (const member of ["max_children", "max_child_depth"] as const) {
    if (ch[member] === undefined) continue;
    const refused = limitRefusal(member, ch[member], roundedIntegers);
    if (refused) return refused;
  }
  return undefined;
}

/**
 * @spec mission#other-types, mission#authority-proposal (D1494): an entry's
 * `type` is a non-empty string naming a type this server supports, the check
 * oidc-provider's checkRar applies to a proposal (lib/shared/check_rar.js
 * 9.10.0). One rule, read at a token request and a pushed submission
 * (checkRequestedRar) and by a template ceiling's checks, each with the types
 * it supports. Returns the violation, or undefined.
 */
export function entryTypeViolation(entry: object, supported: (type: string) => boolean): string | undefined {
  const type = (entry as { type?: unknown }).type;
  if (typeof type !== "string" || type.length === 0) {
    return "authorization_details parameter members' type attribute must be a non-empty string";
  }
  if (!supported(type)) return "unsupported authorization details type value";
  return undefined;
}

/**
 * @spec resource-access#entry-validation (#1376, D1494): the
 * `mission_resource_access` entry names the operations it grants in
 * `actions`, a non-empty array of strings; absent or empty, it names none.
 * One rule, read at proposal intake ({@link validateMissionResourceAccessSchema})
 * and by a template ceiling's checks. Returns the violation, or undefined.
 */
export function actionsViolation(entry: object): string | undefined {
  const actions = (entry as { actions?: unknown }).actions;
  if (!Array.isArray(actions) || actions.length === 0 || !actions.every((a) => typeof a === "string")) {
    return "actions must be a non-empty array of strings";
  }
  return undefined;
}

/**
 * Schema-conformance check for one `mission_resource_access` object
 * (draft-zehavi §5: the published schema "MUST validate exactly one
 * authorization details object"). Hand-rolled (no JSON Schema engine is a
 * dependency of this workspace) but mirrors MISSION_RESOURCE_ACCESS_SCHEMA
 * structurally member-for-member; returns a violation description on the
 * first mismatch, else undefined. Callers MUST check the type is advertised
 * (SUPPORTED_AUTHORIZATION_DETAILS_TYPES) before calling this — it assumes
 * `type` is already `mission_resource_access` and does not re-check it.
 */
export function validateMissionResourceAccessSchema(
  entry: unknown,
  roundedIntegers: ReadonlySet<string> = NO_ROUNDED_INTEGERS,
): string | undefined {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
    return "authorization_details entry must be an object";
  }
  // @spec resource-access#entry-validation (#1278, D457): the schema's
  // `"locations": false`, enforced by presence before any other member is
  // read, so `[]`, `null` or a malformed value is refused like a populated
  // array.
  const refused = refusedMemberViolation(entry);
  if (refused) return refused;
  const e = entry as Record<string, unknown>;
  if (typeof e.resource !== "string") return "resource must be a string";
  // @spec resource-access#entry-validation (#1310, D480): the schema's
  // `format: "uri"`, enforced with the shared RFC 3986 check; the value is
  // kept as submitted.
  if (!isAbsoluteUri(e.resource)) {
    return `resource ${JSON.stringify(e.resource)} is not an RFC 3986 absolute URI`;
  }
  // @spec resource-access#entry-validation (#1376): "its `resource` is an
  // `http` or `https` URI carrying a userinfo subcomponent".
  if (carriesHttpUserinfo(e.resource)) {
    return `resource ${JSON.stringify(e.resource)} carries a userinfo subcomponent, which an http or https resource never does`;
  }
  // @spec resource-access#resource-access-type, resource-access#entry-validation
  // (#1276): `exact` or `prefix`, and "A `resource` value under `prefix` MUST
  // NOT carry a query or fragment component; the authorization server MUST
  // refuse such an entry with the `invalid_authorization_details` error
  // code." The shared rule also refuses a `prefix` base with no `//`
  // authority, where the matcher draws no boundary. Refused at intake, never
  // admitted and then rebuilt as an exact entry.
  const matchViolation = resourceMatchViolation(e);
  if (matchViolation !== undefined) return matchViolation;
  const actionsRefusal = actionsViolation(e);
  if (actionsRefusal !== undefined) return actionsRefusal;
  if (
    e.capability_sources !== undefined &&
    (!Array.isArray(e.capability_sources) ||
      !e.capability_sources.every((b) => b !== null && typeof b === "object" && !Array.isArray(b)))
  ) {
    return "capability_sources must be an array of objects";
  }
  // @spec resource-access#entry-validation (#249): "its `resource_contract`
  // is not an object with exactly the members `id`, `version`, and `digest`,
  // or one of them does not have the form {{resource-access-type}} gives it".
  if (e.resource_contract !== undefined) {
    const violation = resourceContractViolation(e.resource_contract);
    if (violation !== undefined) return violation;
  }
  // @spec resource-access#entry-validation (#1376): each value matches the
  // action grammar as a whole, so an identifier the namespace cannot carry
  // is refused at intake rather than admitted and never matched.
  const malformedAction = actionOutsideGrammar(e);
  if (malformedAction !== undefined) {
    return `actions value ${JSON.stringify(malformedAction)} is neither an action identifier nor an action family`;
  }
  if (e.constraints !== undefined) {
    if (e.constraints === null || typeof e.constraints !== "object" || Array.isArray(e.constraints)) {
      return "constraints must be an object";
    }
    const c = e.constraints as Record<string, unknown>;
    // @spec mission#authority-proposal (issue #784) — the member set is CLOSED
    // to SUPPORTED_CONSTRAINT_KEYS (the SAME declaration {@link
    // isAuthorityEntry} enforces at the config-load boundary): an entry
    // carrying a constraint this engine cannot compare is refused here,
    // never admitted and then silently dropped by derivation's fixed
    // four-key rebuild.
    for (const key of Object.keys(c)) {
      if (!(SUPPORTED_CONSTRAINT_KEYS as readonly string[]).includes(key)) {
        return `constraints carries unsupported key '${key}'`;
      }
    }
    if (c.requires_action_approval !== undefined && typeof c.requires_action_approval !== "boolean") {
      return "constraints.requires_action_approval must be a boolean";
    }
    // @spec resource-access#initial-common-constraints (#1266): each
    // implemented Common Constraint's value syntax, from the shared table the
    // config loader, derivation and the resource server also read.
    for (const key of Object.keys(c)) {
      if (isImplementedCommonConstraint(key) && !validCommonConstraint(key, c[key])) {
        return `constraints.${key} is malformed`;
      }
    }
    if (c.max_amount !== undefined) {
      if (
        c.max_amount === null ||
        typeof c.max_amount !== "object" ||
        Array.isArray(c.max_amount) ||
        typeof (c.max_amount as Record<string, unknown>).amount !== "string" ||
        typeof (c.max_amount as Record<string, unknown>).currency !== "string"
      ) {
        return "constraints.max_amount must be an object with string amount and currency";
      }
      // @spec resource-access#initial-common-constraints, mission#submission-processing:
      // the schema's `additionalProperties: false` for the amount object, so a
      // member beside `amount` and `currency` is refused, never ignored.
      const extra = Object.keys(c.max_amount).find((k) => k !== "amount" && k !== "currency");
      if (extra !== undefined) {
        return `constraints.max_amount carries ${JSON.stringify(extra)}, which is not a member of the amount object`;
      }
      // @spec resource-access#decimal-values: "the authorization server MUST
      // refuse an authority proposal carrying one at submission", here rather
      // than at derivation, and whatever the ceiling carries.
      const amount = (c.max_amount as Record<string, unknown>).amount as string;
      if (!isValidAmount(amount)) {
        return `constraints.max_amount.amount ${JSON.stringify(amount)} is not a decimal string`;
      }
      // @spec resource-access#initial-common-constraints (#1595, D727): "the
      // authorization server MUST refuse an authority proposal carrying one".
      const currency = (c.max_amount as Record<string, unknown>).currency;
      if (!isCurrencyCode(currency)) {
        return `constraints.max_amount.currency ${JSON.stringify(currency)} is not three upper-case ASCII letters`;
      }
    }
    if (c.vendors !== undefined) {
      if (!Array.isArray(c.vendors) || !c.vendors.every((v) => typeof v === "string")) {
        return "constraints.vendors must be an array of strings";
      }
    }
    // @spec discharge#terminal-when — one or more completion conditions, each a
    // CLOSED { event_type, discharge_authority? } object (identity is the canonical
    // form of exactly these members). The `discharge_authority` charset and its
    // resolution against the issuer-held mapping are checked at derivation and
    // record creation (@spec discharge#discharge-authority), not here: this is the
    // wire-shape gate the published schema describes.
    if (c.terminal_when !== undefined) {
      if (!Array.isArray(c.terminal_when) || c.terminal_when.length === 0) {
        return "constraints.terminal_when must be a non-empty array of completion conditions";
      }
      for (const condition of c.terminal_when) {
        if (condition === null || typeof condition !== "object" || Array.isArray(condition)) {
          return "constraints.terminal_when entries must be objects";
        }
        const cc = condition as Record<string, unknown>;
        if (typeof cc.event_type !== "string") {
          return "constraints.terminal_when entries need a string event_type";
        }
        if (cc.discharge_authority !== undefined && typeof cc.discharge_authority !== "string") {
          return "constraints.terminal_when discharge_authority must be a string";
        }
        for (const k of Object.keys(cc)) {
          if (k !== "event_type" && k !== "discharge_authority") {
            return `constraints.terminal_when entries carry no member '${k}'`;
          }
        }
      }
    }
  }
  if (e.delegation !== undefined) {
    if (e.delegation === null || typeof e.delegation !== "object" || Array.isArray(e.delegation)) {
      return "delegation must be an object";
    }
    const d = e.delegation as Record<string, unknown>;
    const depthRefused = limitRefusal("max_depth", d.max_depth, roundedIntegers);
    if (depthRefused) return depthRefused;
    // @spec resource-access#matching-allowed-delegates (#1373): the shared
    // matcher rule, applied before derivation can rebuild a matcher without a
    // member it does not recognize.
    if (d.allowed_delegates !== undefined) {
      const err = delegateMatcherListViolation(d.allowed_delegates, "delegation.allowed_delegates");
      if (err) return err;
    }
    // @spec child-delegation#fanout — the per-entry `children` controls, including
    // the `allowed_child_actors` matcher list (same shape as allowed_delegates).
    if (d.children !== undefined) {
      if (d.children === null || typeof d.children !== "object" || Array.isArray(d.children)) {
        return "delegation.children must be an object";
      }
      const ch = d.children as Record<string, unknown>;
      // @spec child-delegation#fanout (#2096): each a positive integer. An
      // entry that permits no child carries no `children`. A Token Exchange
      // request is read by the same limits (delegationLimitViolation); the
      // fan-out checks still refuse every child under a zero an entry
      // carries.
      for (const member of ["max_children", "max_child_depth"] as const) {
        if (ch[member] === undefined) continue;
        const refused = limitRefusal(member, ch[member], roundedIntegers);
        if (refused) return refused;
      }
      if (ch.child_creation_policy !== undefined && !isActivationPolicyRef(ch.child_creation_policy)) {
        return "delegation.children.child_creation_policy must be an activation policy reference (id, version, digest)";
      }
      if (ch.allowed_child_actors !== undefined) {
        const err = delegateMatcherListViolation(
          ch.allowed_child_actors,
          "delegation.children.allowed_child_actors",
        );
        if (err) return err;
      }
    }
  }
  return undefined;
}

/**
 * @spec resource-access#entry-validation (#1278, D457), mission#subset
 * (#1399, D538): the violation for a `mission_resource_access` entry carrying
 * a member this type refuses by name ({@link refusedEntryMember}:
 * `locations`), or any other member outside the supported set
 * ({@link unsupportedEntryMember}), or, @spec
 * resource-access#resource-access-type (D634), a `delegation` member this
 * authorization server does not implement ({@link unsupportedDelegationMember}),
 * or, @spec resource-access#subset (#1377, D538), an action family
 * ({@link unsupportedActionFamily}), or undefined. Shared by the schema check above and by the token-exchange and
 * deferred intakes that read requested entries without it, each refusing
 * `invalid_authorization_details`.
 */
export function refusedMemberViolation(entry: unknown): string | undefined {
  const member = refusedEntryMember(entry);
  if (member !== undefined) {
    return `${member} must be absent: the ${MISSION_RESOURCE_ACCESS_TYPE} type does not use this RFC 9396 common field`;
  }
  const unsupported = unsupportedEntryMember(entry);
  if (unsupported !== undefined) {
    return `${unsupported} is not a supported member of the ${MISSION_RESOURCE_ACCESS_TYPE} type; refusing rather than dropping it`;
  }
  // @spec resource-access#resource-access-type (D634): "The authorization
  // server MUST refuse an entry whose `delegation` carries a member other than
  // `max_depth` and `allowed_delegates` with the `invalid_authorization_details`
  // error code, unless a companion profile it implements defines that member's
  // processing." Child Delegation's `children` is the one such member here.
  const delegationMember = unsupportedDelegationMember(entry);
  if (delegationMember !== undefined) {
    return `${delegationMember} is not a supported delegation member; refusing rather than carrying it unchanged`;
  }
  // @spec resource-access#subset (#1377, D538, D684): an action family is
  // unsupported input here, refused before approval or transformation.
  const family = unsupportedActionFamily(entry);
  return family === undefined ? undefined : actionFamilyRefusal(family);
}

/**
 * {@link refusedMemberViolation} over a requested `authorization_details`
 * array, for an intake that reads requested entries without the schema check:
 * the first `mission_resource_access` entry carrying a refused member yields
 * the violation. Entries of another type are left to the intake's own checks,
 * since the refusal applies only to this type.
 */
export function refusedMemberInRequest(entries: readonly unknown[]): string | undefined {
  for (const entry of entries) {
    if ((entry as { type?: unknown } | null)?.type !== MISSION_RESOURCE_ACCESS_TYPE) continue;
    const violation = refusedMemberViolation(entry);
    if (violation) return violation;
  }
  return undefined;
}

/**
 * @spec resource-access#matching-allowed-delegates, child-delegation#fanout
 * (#1373): the shared delegate-matcher rule over a requested
 * `authorization_details` array, for the same intakes as
 * {@link refusedMemberInRequest}: the first `mission_resource_access` entry
 * whose `allowed_delegates` or `allowed_child_actors` carries a malformed
 * matcher yields the violation (`entryDelegateMatcherViolation`, which applies
 * `delegateMatcherListViolation`). Each intake's subset check reads a matcher's
 * `sub` and `sub_profile` only, so a matcher carrying another member would be
 * admitted, then issued either rebuilt without the member (a projection) or
 * carrying a member no enforcement point reads (the deferred grant).
 */
export function malformedMatcherInRequest(entries: readonly unknown[]): string | undefined {
  for (const entry of entries) {
    if ((entry as { type?: unknown } | null)?.type !== MISSION_RESOURCE_ACCESS_TYPE) continue;
    const violation = entryDelegateMatcherViolation(entry);
    if (violation) return violation;
  }
  return undefined;
}
