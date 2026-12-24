/**
 * @spec mission-base#subset (W1a, D1424): a test-defined payment
 * `authorization_details` type, specified apart from this server, as the
 * bounded-work fixture's payment resource server defines it: closed to
 * `type`, `actions`, `currency`, `locations`, `max_minor` and `merchant`,
 * keyed by `locations` and carrying no `resource`. The reference registers it
 * as a deployment-defined type.
 */
import type { DeploymentDefinedType, WrittenNumbers } from "../src/kernel/authorization-details-metadata.js";

/** The type identifier. */
export const PAY = "https://pay.example/types/fixed";

/** The members the type defines, and no other. */
export const PAY_MEMBERS = ["type", "actions", "currency", "locations", "max_minor", "merchant"] as const;

/** One payment entry: `max_minor` minor units of `currency` to `merchant`, at `location`. */
export function payEntry(location: string, maxMinor: number, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { type: PAY, actions: ["pay"], currency: "USD", locations: [location], max_minor: maxMinor, merchant: "shop", ...extra };
}

/** The actions the type defines. */
export const PAY_ACTIONS = ["pay", "refund"] as const;

/**
 * The type's definition: every member present, no other member, `locations`
 * a non-empty array of strings, `actions` a non-empty array of the type's
 * actions, and `max_minor` a positive safe integer, written as one where the
 * intake still holds the client's text (`written`): a fraction binary64
 * reads as an integer is refused, never read as that integer.
 */
export function payValidate(entry: Record<string, unknown>, written?: WrittenNumbers): string | undefined {
  for (const member of Object.keys(entry)) {
    if (!(PAY_MEMBERS as readonly string[]).includes(member)) return `${member} is not a member of ${PAY}`;
  }
  for (const member of PAY_MEMBERS) if (!Object.hasOwn(entry, member)) return `${member} is required`;
  const { locations, actions, currency, merchant, max_minor } = entry;
  if (!Array.isArray(locations) || locations.length === 0 || !locations.every((l) => typeof l === "string" && l.length > 0)) {
    return "locations must be a non-empty array of strings";
  }
  if (!Array.isArray(actions) || actions.length === 0 || !actions.every((a) => (PAY_ACTIONS as readonly unknown[]).includes(a))) {
    return "actions must be a non-empty array of pay or refund";
  }
  if (typeof currency !== "string" || !/^[A-Z]{3}$/.test(currency)) return "currency must be three upper-case letters";
  if (typeof merchant !== "string" || merchant.length === 0) return "merchant must be a non-empty string";
  if (typeof max_minor !== "number" || !Number.isSafeInteger(max_minor) || max_minor <= 0) return "max_minor must be a positive safe integer";
  if (written?.roundedIntegers.size) return "max_minor must be written as an integer";
  return undefined;
}

/** The type's published schema (draft-zehavi-oauth-rar-metadata Section 5). */
export const PAY_SCHEMA = {
  type: "object",
  required: [...PAY_MEMBERS],
  additionalProperties: false,
  properties: {
    type: { const: PAY },
    actions: { type: "array", items: { enum: [...PAY_ACTIONS] }, minItems: 1 },
    currency: { type: "string", pattern: "^[A-Z]{3}$" },
    locations: { type: "array", items: { type: "string", minLength: 1 }, minItems: 1 },
    max_minor: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER },
    merchant: { type: "string", minLength: 1 },
  },
};

/** The type as a deployment registers it: its metadata and definition, and no comparison (equality). */
export function paymentType(): DeploymentDefinedType {
  return {
    metadata: { description: "A fixed-merchant payment ceiling (W1a test type)", schema: PAY_SCHEMA },
    validate: payValidate,
  };
}

/**
 * The type's own subset rule, as its specification would define it: the
 * same currency and merchant, no more than the reference's `max_minor`, and
 * only actions and locations the reference names. Each argument already
 * meets {@link payValidate}.
 */
export function paySubset(candidate: Record<string, unknown>, reference: Record<string, unknown>): boolean {
  const within = (a: unknown, b: unknown) => (a as unknown[]).every((x) => (b as unknown[]).includes(x));
  return (
    candidate.currency === reference.currency &&
    candidate.merchant === reference.merchant &&
    (candidate.max_minor as number) <= (reference.max_minor as number) &&
    within(candidate.actions, reference.actions) &&
    within(candidate.locations, reference.locations)
  );
}

/**
 * The type registered with `subset` as its comparison (default
 * {@link paySubset}), its metadata declaring `narrowing`, and only
 * `narrowing`, as a type that supplies one must.
 */
export function comparedPaymentType(
  subset: (candidate: Record<string, unknown>, reference: Record<string, unknown>) => boolean = paySubset,
): DeploymentDefinedType {
  return {
    metadata: { ...paymentType().metadata, mission_transformation_capabilities: { narrowing: true } },
    validate: payValidate,
    subset,
  };
}
