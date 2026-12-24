/**
 * @spec mission-base#subset (Stage 3 W1a, D1424): the `authorization_details`
 * types a caller registers beside `mission_resource_access`, each defined by
 * another specification (an authorization server's deployment-defined
 * types).
 *
 * Every function here takes the registrations as an explicit argument, and
 * answers only for an entry of a type they name. Where the argument is
 * absent, or names no type of the entries at hand, the caller keeps its own
 * built-in behavior. No registration is global: a resource server's
 * enforcement point, which passes none, reads exactly what it read before.
 */

import { canonicalize, type JsonValue } from "./canonicalize.js";

/** One registered type: its definition and, where its specification defines one, its comparison. */
export interface RegisteredEntryType {
  /** Why `entry` fails the type's definition, or undefined. */
  validate(entry: Record<string, unknown>): string | undefined;
  /**
   * @spec mission-base#subset condition 1 (Stage 3 W1a RC3, D1424): whether
   * `candidate` is within `reference` under the type's own specification.
   * Called only with two entries of this type, each meeting its definition,
   * each a copy; only `true` admits. Where absent, a subset is established
   * only by equality.
   */
  subset?(candidate: Record<string, unknown>, reference: Record<string, unknown>): boolean;
  /**
   * @spec mission-base#subset condition 3 (Stage 3 W1a review): `true` where
   * the type's specification defines that an entry carrying no `locations`
   * applies to the audience its `resource` names, compared as strings.
   * Otherwise such an entry applies nowhere. Neither the `resource_match`
   * prefix nor the `//`-base rule of `mission_resource_access` applies.
   */
  resourceKeyed?: boolean;
}

/** The types a caller registers, keyed by type identifier. */
export type RegisteredEntryTypes = Readonly<Record<string, RegisteredEntryType>>;

/** The one built-in type, which no registration redefines. */
const MISSION_RESOURCE_ACCESS = "mission_resource_access";

/** The definition `types` registers for `entry`'s type, or undefined. */
export function registeredTypeOf(
  entry: unknown,
  types: RegisteredEntryTypes | undefined,
): RegisteredEntryType | undefined {
  if (types === undefined || entry === null || typeof entry !== "object" || Array.isArray(entry)) {
    return undefined;
  }
  const type = (entry as { type?: unknown }).type;
  if (typeof type !== "string" || type === MISSION_RESOURCE_ACCESS || !Object.hasOwn(types, type)) {
    return undefined;
  }
  return types[type];
}

/**
 * Why `entry` fails `definition`, or undefined. The definition reads a copy,
 * so it cannot change the entry; one that throws, or answers anything but a
 * string or undefined, is a failure.
 */
export function registeredDefinitionViolation(
  entry: unknown,
  definition: RegisteredEntryType,
): string | undefined {
  try {
    const violation = definition.validate(structuredClone(entry) as Record<string, unknown>);
    if (violation === undefined) return undefined;
    return typeof violation === "string" ? violation : "the type's definition gave no answer";
  } catch {
    return "the type's definition could not be applied";
  }
}

/**
 * @spec mission-base#subset condition 3: whether `entry`'s `locations`
 * (RFC 9396 Section 2.2) include `audience`, compared as strings. An entry
 * without a `locations` array names no audience this way.
 */
export function locationsInclude(entry: unknown, audience: string): boolean {
  const locations = (entry as { locations?: unknown } | null)?.locations;
  return Array.isArray(locations) && locations.some((location) => location === audience);
}

/** Whether two entries have byte-identical JCS serializations; one that has none equals nothing. */
function canonicallyEqual(a: unknown, b: unknown): boolean {
  try {
    return canonicalize(a as JsonValue) === canonicalize(b as JsonValue);
  } catch {
    return false;
  }
}

/**
 * @spec mission-base#subset condition 1: whether `candidate` is within
 * `reference` under the type `types` registers for them, or undefined where
 * `types` registers neither entry's type (the caller applies its own
 * relation then). It fails closed: entries of different types are never
 * compared, and both entries must meet their type's definition before any
 * comparison. An entry equal to the reference (byte-identical canonical
 * forms) is within it; any other pair is within only where the type's own
 * `subset` answers `true` for it ({@link registeredComparison}), and never
 * where the type has none. One reference entry bounds the candidate: no
 * relation here reads two reference entries together. It decides nothing
 * about the audience (condition 3), which callers check apart.
 */
export function registeredSubset(
  candidate: unknown,
  reference: unknown,
  types: RegisteredEntryTypes | undefined,
): boolean | undefined {
  const definition = registeredTypeOf(candidate, types);
  const referenceDefinition = registeredTypeOf(reference, types);
  if (definition === undefined && referenceDefinition === undefined) return undefined;
  if (definition === undefined || referenceDefinition === undefined) return false;
  if ((candidate as { type: string }).type !== (reference as { type: string }).type) return false;
  if (registeredDefinitionViolation(candidate, definition) !== undefined) return false;
  if (registeredDefinitionViolation(reference, definition) !== undefined) return false;
  if (canonicallyEqual(candidate, reference)) return true;
  return registeredComparison(candidate, reference, definition);
}

/**
 * The type's own comparison of two of its entries, each already meeting its
 * definition: `true` only where the type defines `subset` and it answers
 * exactly `true`. It reads copies, so it cannot change either entry; one
 * that throws, or answers anything else, refuses.
 */
function registeredComparison(
  candidate: unknown,
  reference: unknown,
  definition: RegisteredEntryType,
): boolean {
  if (typeof definition.subset !== "function") return false;
  try {
    return (
      definition.subset(
        structuredClone(candidate) as Record<string, unknown>,
        structuredClone(reference) as Record<string, unknown>,
      ) === true
    );
  } catch {
    return false;
  }
}
