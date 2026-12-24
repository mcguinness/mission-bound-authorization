/**
 * @spec mission-base#subset, mission-base#token-request,
 * mission-base#refresh, mission-base#exchange,
 * mission#transformation-capabilities (W1a RC3, D1424): a deployment-defined
 * type narrows its entries by its own subset comparison, supplied with its
 * registration, at first issuance, at refresh and at the same-Mission
 * exchange.
 *
 * Invariants, each tested here: both entries meet their type's definition
 * before any comparison; only entries of the same type are compared; a type
 * with no comparison falls back to equality; a validation failure, a
 * comparison that throws and one that answers anything but `true` all
 * refuse; each issued entry is within one bound entry, never a combination;
 * and the comparison never decides the audience, which an entry's
 * `locations` alone name. A type supplies a comparison exactly where its
 * metadata declares `narrowing`, and declares nothing else.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import {
  isSubsetEntry,
  isSubsetEntryUnder,
  isSubsetSetUnder,
  NARROWING_IN_FULL,
  type NarrowingDeclaration,
  type RegisteredEntryTypes,
  registeredSubset,
} from "@mission/core";
import { decodeJwt } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { type DeploymentDefinedType, deploymentTypesViolation } from "../src/kernel/authorization-details-metadata.js";
import { within } from "../src/kernel/approved-audience.js";
import { issuedWhole, projectThroughEffective, projectThroughEffectiveUnder, projectThroughEffectiveWithOrigin } from "../src/kernel/derive.js";
import { PAY, PAY_SCHEMA, payEntry, payValidate, comparedPaymentType, paymentType } from "./payment-type.helper.js";
import {
  approvedMission,
  type DpopKeys,
  introspect,
  type Json,
  metadata,
  newKeys,
  type PayHarness,
  payAssembly,
  payServers,
  RS_A,
  RS_B,
  redeem,
  token,
} from "./registered-type-as.helper.js";

afterAll(async () => {
  for (const s of payServers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

const OTHER = "https://other.example/types/voucher";
const voucher = (extra: Json = {}) => ({ type: OTHER, locations: [RS_A], value: 1, ...extra });
const everything = () => true;
/** Two registered types whose comparisons admit any pair handed to them. */
const LAX: RegisteredEntryTypes = {
  [PAY]: { validate: payValidate, subset: everything },
  [OTHER]: { validate: (e) => (Object.keys(e).every((k) => ["type", "locations", "value"].includes(k)) ? undefined : "closed"), subset: everything },
};
const declared = (types: RegisteredEntryTypes): NarrowingDeclaration => ({ ...NARROWING_IN_FULL, types });
const READ = { type: "mission_resource_access", resource: RS_A, actions: ["read"] };

describe("the registered comparison applies only to two entries of one registered type, each meeting its definition (@spec mission-base#subset, D1424)", () => {
  it("validates both entries before any comparison: the comparison is never called with an entry that fails its definition, on either side", () => {
    const seen: unknown[][] = [];
    const types: RegisteredEntryTypes = { [PAY]: { validate: payValidate, subset: (c, r) => (seen.push([c, r]), true) } };
    const bound = payEntry(RS_A, 50000);
    for (const invalid of [payEntry(RS_A, 25000, { note: "x" }), payEntry(RS_A, 25000.5), payEntry(RS_A, 2 ** 53 + 2)]) {
      expect(registeredSubset(invalid, bound, types)).toBe(false);
      expect(registeredSubset(bound, invalid, types)).toBe(false);
      expect(isSubsetEntry(invalid as never, bound as never, types)).toBe(false);
      expect(isSubsetEntryUnder(declared(types), invalid as never, bound as never)).toBe(false);
    }
    expect(seen).toEqual([]);
    expect(registeredSubset(payEntry(RS_A, 25000), bound, types)).toBe(true);
    expect(seen).toEqual([[payEntry(RS_A, 25000), bound]]);
  });

  it("compares only entries of the same type: entries of two types whose comparisons admit every pair are never within each other, nor within a mission_resource_access entry", () => {
    expect(registeredSubset(voucher(), payEntry(RS_A, 50000), LAX)).toBe(false);
    expect(registeredSubset(payEntry(RS_A, 50000), voucher(), LAX)).toBe(false);
    expect(registeredSubset(payEntry(RS_A, 50000), READ, LAX)).toBe(false);
    expect(registeredSubset(READ, payEntry(RS_A, 50000), LAX)).toBe(false);
    expect(isSubsetEntryUnder(declared(LAX), voucher() as never, payEntry(RS_A, 50000) as never)).toBe(false);
    expect(isSubsetEntryUnder(declared(LAX), READ as never, payEntry(RS_A, 50000) as never)).toBe(false);
    expect(registeredSubset(payEntry(RS_A, 1), payEntry(RS_B, 9), LAX)).toBe(true);
    // Two types whose definitions admit every entry, the other type's included,
    // and whose comparisons admit every pair: still never within each other.
    const OPEN: RegisteredEntryTypes = { [PAY]: { validate: () => undefined, subset: everything }, [OTHER]: { validate: () => undefined, subset: everything } };
    expect(registeredSubset(voucher(), payEntry(RS_A, 50000), OPEN)).toBe(false);
    expect(registeredSubset(payEntry(RS_A, 50000), voucher(), OPEN)).toBe(false);
    expect(registeredSubset(voucher({ value: 2 }), voucher(), OPEN)).toBe(true);
    // Neither registered: the caller's own relation applies.
    expect(registeredSubset(READ, READ, LAX)).toBeUndefined();
  });

  it("falls back to equality for a type with no comparison: an equal entry is within, a narrower one is not", () => {
    const types: RegisteredEntryTypes = { [PAY]: paymentType() };
    expect(registeredSubset(payEntry(RS_A, 50000), payEntry(RS_A, 50000), types)).toBe(true);
    expect(registeredSubset(payEntry(RS_A, 25000), payEntry(RS_A, 50000), types)).toBe(false);
    expect(isSubsetEntryUnder(declared(types), payEntry(RS_A, 25000) as never, payEntry(RS_A, 50000) as never)).toBe(false);
  });

  it("fails closed: a comparison that throws, or answers anything but true, refuses; an equal entry is within without asking it", () => {
    const answers: unknown[] = [1, "true", {}, undefined, null, Promise.resolve(true)];
    for (const answer of answers) {
      const types: RegisteredEntryTypes = { [PAY]: { validate: payValidate, subset: () => answer as boolean } };
      expect(registeredSubset(payEntry(RS_A, 25000), payEntry(RS_A, 50000), types), String(answer)).toBe(false);
    }
    const thrower: RegisteredEntryTypes = {
      [PAY]: {
        validate: payValidate,
        subset: () => {
          throw new Error("comparison failed");
        },
      },
    };
    expect(registeredSubset(payEntry(RS_A, 25000), payEntry(RS_A, 50000), thrower)).toBe(false);
    expect(registeredSubset(payEntry(RS_A, 50000), payEntry(RS_A, 50000), thrower)).toBe(true);
  });

  it("bounds each entry by one reference entry, never two together", () => {
    const types: RegisteredEntryTypes = { [PAY]: comparedPaymentType() };
    const halves = [payEntry(RS_A, 25000), payEntry(RS_A, 25000)];
    expect(isSubsetSetUnder(declared(types), [payEntry(RS_A, 50000)] as never, halves as never)).toBe(false);
    expect(isSubsetSetUnder(declared(types), [payEntry(RS_A, 20000)] as never, halves as never)).toBe(true);
  });

  it("hands the comparison copies, so a comparison that changes its arguments changes neither entry", () => {
    const types: RegisteredEntryTypes = {
      [PAY]: {
        validate: payValidate,
        subset: (c, r) => {
          c.max_minor = 1;
          r.max_minor = 1e9;
          return true;
        },
      },
    };
    const candidate = payEntry(RS_A, 25000);
    const reference = payEntry(RS_A, 50000);
    expect(registeredSubset(candidate, reference, types)).toBe(true);
    expect(candidate.max_minor).toBe(25000);
    expect(reference.max_minor).toBe(50000);
  });

  it("issues a requested entry whole, and relates an entry to an approved entry's audiences, only where it is within that entry by its type's comparison", () => {
    const types: RegisteredEntryTypes = { [PAY]: comparedPaymentType() };
    const approved = payEntry(RS_A, 50000);
    expect(issuedWhole([payEntry(RS_A, 25000)], [approved], types)).toBe(true);
    expect(within(payEntry(RS_A, 25000), approved as never, types)).toBe(true);
    for (const beyond of [payEntry(RS_A, 60000), payEntry(RS_B, 25000), { ...payEntry(RS_A, 25000), max_minor: 0 }, voucher()]) {
      const label = JSON.stringify(beyond);
      expect(issuedWhole([beyond] as never, [approved], types), label).toBe(false);
      expect(issuedWhole([payEntry(RS_A, 25000), beyond] as never, [approved], types), label).toBe(false);
      expect(within(beyond as never, approved as never, types), label).toBe(false);
    }
  });

  it("carries an entry whole into each projection only where it is within an effective entry by its type's comparison, and drops it otherwise", () => {
    const types: RegisteredEntryTypes = { [PAY]: comparedPaymentType() };
    const effective = [payEntry(RS_A, 50000)];
    const withOrigin = (candidate: Json[]) =>
      projectThroughEffectiveWithOrigin(candidate as never, effective.map((entry, i) => ({ entry: entry as never, origin: i })), types).map((p) => p.entry);
    const under = (candidate: Json[]) => projectThroughEffectiveUnder(declared(types), candidate as never, effective as never);
    const projections: [string, (candidate: Json[]) => unknown[]][] = [
      ["projectThroughEffective", (candidate) => projectThroughEffective(candidate as never, effective as never, types)],
      ["projectThroughEffectiveWithOrigin", withOrigin],
      ["projectThroughEffectiveUnder", under],
    ];
    for (const [label, project] of projections) {
      expect(project([payEntry(RS_A, 25000)]), label).toEqual([payEntry(RS_A, 25000)]);
      expect(project([payEntry(RS_A, 50000)]), label).toEqual([payEntry(RS_A, 50000)]);
      for (const beyond of [payEntry(RS_A, 60000), payEntry(RS_B, 25000), { ...payEntry(RS_A, 25000), max_minor: 0 }, voucher()]) {
        expect(project([beyond]), `${label} ${JSON.stringify(beyond)}`).toEqual([]);
      }
    }
  });
});

describe("a deployment-defined type declares narrowing exactly where it supplies a subset comparison (@spec mission#transformation-capabilities, mission-base#subset, D1424)", () => {
  const withCaps = (caps: unknown, subset?: unknown): DeploymentDefinedType =>
    ({
      metadata: { schema: PAY_SCHEMA, ...(caps === undefined ? {} : { mission_transformation_capabilities: caps }) },
      validate: payValidate,
      ...(subset === undefined ? {} : { subset }),
    }) as DeploymentDefinedType;

  it("permits a type with a comparison that declares exactly narrowing, and a type with neither", () => {
    expect(deploymentTypesViolation({ [PAY]: comparedPaymentType() })).toBeUndefined();
    expect(deploymentTypesViolation({ [PAY]: paymentType() })).toBeUndefined();
  });

  it("refuses a comparison without the declaration, the declaration without a comparison, any other capability, and a comparison that is not a function", () => {
    expect(deploymentTypesViolation({ [PAY]: withCaps(undefined, everything) })).toBe(
      `the deployment-defined type ${PAY} supplies a subset comparison but does not declare narrowing in its mission_transformation_capabilities`,
    );
    expect(deploymentTypesViolation({ [PAY]: withCaps({ narrowing: true }) })).toBe(
      `the deployment-defined type ${PAY} declares narrowing but supplies no subset comparison`,
    );
    for (const other of ["delegation", "projection"]) {
      for (const caps of [{ [other]: true }, { narrowing: true, [other]: true }, { narrowing: true, [other]: false }]) {
        expect(deploymentTypesViolation({ [PAY]: withCaps(caps, everything) }), JSON.stringify(caps)).toBe(
          `the deployment-defined type ${PAY} declares the ${other} capability, which this server implements for mission_resource_access alone`,
        );
        expect(deploymentTypesViolation({ [PAY]: withCaps(caps) }), JSON.stringify(caps)).toBe(
          `the deployment-defined type ${PAY} declares the ${other} capability, which this server implements for mission_resource_access alone`,
        );
      }
    }
    for (const caps of [{ narrowing: false }, { narrowing: "true" }, {}]) {
      expect(deploymentTypesViolation({ [PAY]: withCaps(caps, everything) }), JSON.stringify(caps)).toBe(
        `the deployment-defined type ${PAY} declares mission_transformation_capabilities other than {"narrowing": true}`,
      );
    }
    expect(deploymentTypesViolation({ [PAY]: withCaps(true, everything) })).toBe(
      `the deployment-defined type ${PAY} declares transformation capabilities that are not an object, which this server implements for mission_resource_access alone`,
    );
    expect(deploymentTypesViolation({ [PAY]: withCaps({ narrowing: true }, "compare") })).toBe(
      `the deployment-defined type ${PAY} supplies a subset comparison that is not a function`,
    );
  });

  it("permits a resourceKeyed member that is a boolean, and refuses any other value (Stage 3 W1a closeout, D1435 call 4)", () => {
    for (const keyed of [true, false]) expect(deploymentTypesViolation({ [PAY]: { ...paymentType(), resourceKeyed: keyed } })).toBeUndefined();
    for (const keyed of ["true", 1, null, {}]) {
      expect(deploymentTypesViolation({ [PAY]: { ...paymentType(), resourceKeyed: keyed } as never }), JSON.stringify(keyed)).toBe(
        `the deployment-defined type ${PAY} declares a resourceKeyed member that is not a boolean`,
      );
    }
  });

  it("refuses to start with such a type, and publishes a compared type's narrowing declaration in its metadata entry", async () => {
    await expect(payAssembly({ types: { [PAY]: withCaps({ narrowing: true }) } })).rejects.toThrow(
      `the deployment-defined type ${PAY} declares narrowing but supplies no subset comparison`,
    );
    await expect(payAssembly({ types: { [PAY]: { ...paymentType(), resourceKeyed: "true" } as never } })).rejects.toThrow(
      `the deployment-defined type ${PAY} declares a resourceKeyed member that is not a boolean`,
    );
    const h = await payAssembly({ types: { [PAY]: comparedPaymentType() } });
    const meta = await metadata(h);
    expect(meta.authorization_details_types_supported).toContain(PAY);
    const res = await fetch(String(meta.authorization_details_types_metadata_endpoint));
    const types = (await res.json()) as Record<string, Json>;
    expect(types[PAY]?.mission_transformation_capabilities).toEqual({ narrowing: true });
    expect(types.mission_resource_access?.mission_transformation_capabilities).not.toEqual({ narrowing: true });
  });
});

/** Where a requested entry is compared: first issuance, refresh and the same-Mission exchange. */
type Stage = "code" | "refresh" | "exchange";
const STAGES: readonly Stage[] = ["code", "refresh", "exchange"];

/** The exact refusal each stage gives a requested entry outside the bound. */
const OUTSIDE: Record<Stage, string> = {
  code: "requested authorization_details are not within the authority of the grant",
  refresh: "requested authorization_details are not within the authority of the grant",
  exchange: "requested authorization_details exceed the presented token's authority",
};

const exchangeOf = (h: PayHarness, subject: string, k: DpopKeys, requestedText?: string, extra: Record<string, string> = {}) =>
  token(h, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subject,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    ...(requestedText === undefined ? {} : { authorization_details: requestedText }),
    ...extra,
  }, k);

/**
 * A Mission approved for `approved` at RS_A, then `requestedText` (the
 * `authorization_details` text, as written) requested at `stage`: the
 * response.
 */
async function attempt(h: PayHarness, stage: Stage, approved: readonly Json[], requestedText: string): Promise<{ status: number; body: Json }> {
  const { code } = await approvedMission(h, approved);
  const k = await newKeys();
  if (stage === "code") {
    return token(h, { grant_type: "authorization_code", code, redirect_uri: "http://localhost:9999/cb", code_verifier: "registered-type-verifier-0123456789-0123456789-0123456789", resource: RS_A, authorization_details: requestedText }, k);
  }
  const issued = await redeem(h, code, k);
  expect(issued.status, JSON.stringify(issued.body)).toBe(200);
  if (stage === "refresh") {
    return token(h, { grant_type: "refresh_token", refresh_token: String(issued.body.refresh_token), resource: RS_A, authorization_details: requestedText }, k);
  }
  return exchangeOf(h, String(issued.body.access_token), k, requestedText);
}

/** The response issued exactly `entries`, in its body and its access token. */
function expectIssued(res: { status: number; body: Json }, entries: readonly Json[], label: string): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(200);
  expect(res.body.authorization_details, label).toEqual(entries);
  expect(decodeJwt(String(res.body.access_token)).authorization_details, label).toEqual(entries);
  expect(res.body, label).not.toHaveProperty("scope");
}

/** The response refused `invalid_authorization_details` for `description`, and issued nothing. */
function expectRefused(res: { status: number; body: Json }, description: string, label: string, error = "invalid_authorization_details"): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(400);
  expect(res.body.error, label).toBe(error);
  expect(res.body.error_description, label).toBe(description);
  expect(res.body, label).not.toHaveProperty("access_token");
}

describe("the payment type's own comparison narrows its entries at first issuance, refresh and exchange (@spec mission-base#subset, mission-base#token-request, mission-base#refresh, mission-base#exchange, D1424)", () => {
  let h: PayHarness;
  beforeAll(async () => {
    h = await payAssembly({ types: { [PAY]: comparedPaymentType() } });
  });
  const approved = [payEntry(RS_A, 50000)];
  const text = (entries: readonly Json[]) => JSON.stringify(entries);

  it("issues 25000 of an approved 50000 at each stage, as requested", async () => {
    for (const stage of STAGES) expectIssued(await attempt(h, stage, approved, text([payEntry(RS_A, 25000)])), [payEntry(RS_A, 25000)], stage);
  });

  it("refuses 60000 of an approved 50000, the same amount at other locations, another action, another currency and another merchant, at each stage", async () => {
    const outside: [string, Json][] = [
      ["60000", payEntry(RS_A, 60000)],
      ["other locations", payEntry(RS_B, 50000)],
      ["added location", { ...payEntry(RS_A, 50000), locations: [RS_A, RS_B] }],
      ["other action", payEntry(RS_A, 25000, { actions: ["refund"] })],
      ["other currency", payEntry(RS_A, 25000, { currency: "EUR" })],
      ["other merchant", payEntry(RS_A, 25000, { merchant: "elsewhere" })],
    ];
    for (const stage of STAGES) {
      for (const [label, entry] of outside) expectRefused(await attempt(h, stage, approved, text([entry])), OUTSIDE[stage], `${stage}: ${label}`);
    }
  });

  it("refuses by the type's definition, never rounded, an unsafe integer, a fraction, a fraction binary64 reads as an integer, and an unknown member, before any comparison, at each stage", async () => {
    const entry25 = text([payEntry(RS_A, 25000)]);
    const cases: [string, string, string][] = [
      ["unsafe integer", entry25.replace("25000", "9007199254740993"), "max_minor must be a positive safe integer"],
      ["fraction", entry25.replace("25000", "25000.5"), "max_minor must be a positive safe integer"],
      ["fraction binary64 reads as an integer", entry25.replace("25000", "25000.0000000000001"), "max_minor must be written as an integer"],
      // Outside the bound too: the definition answers first.
      ["unknown member", text([payEntry(RS_A, 60000, { note: "x" })]), `note is not a member of ${PAY}`],
    ];
    for (const stage of STAGES) {
      for (const [label, requested, why] of cases) {
        const description = stage === "exchange" ? `authorization_details entry fails the definition of its type: ${why}` : why;
        expectRefused(await attempt(h, stage, approved, requested), description, `${stage}: ${label}`);
      }
    }
  });

  it("bounds an exchange by the presented token: a token narrowed to 25000 cannot be exchanged for 40000, which the approval admits", async () => {
    const { code } = await approvedMission(h, approved);
    const k = await newKeys();
    const issued = await redeem(h, code, k);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    const narrowed = await exchangeOf(h, String(issued.body.access_token), k, text([payEntry(RS_A, 25000)]));
    expectIssued(narrowed, [payEntry(RS_A, 25000)], "25000 of 50000");
    const t25 = String(narrowed.body.access_token);
    expectRefused(await exchangeOf(h, t25, k, text([payEntry(RS_A, 40000)])), OUTSIDE.exchange, "40000 of the 25000 token");
    expectIssued(await exchangeOf(h, t25, k, text([payEntry(RS_A, 20000)])), [payEntry(RS_A, 20000)], "20000 of the 25000 token");
    expectIssued(await exchangeOf(h, t25, k), [payEntry(RS_A, 25000)], "the 25000 token unnarrowed");
    expectIssued(await exchangeOf(h, String(issued.body.access_token), k, text([payEntry(RS_A, 40000)])), [payEntry(RS_A, 40000)], "40000 of the 50000 token");
    const intro = await introspect(h, t25);
    expect(intro.authorization_details).toEqual([payEntry(RS_A, 25000)]);
  });

  it("never combines entries: one 50000 entry is refused where two 25000 entries are approved, at each stage, and each 25000 is issued", async () => {
    const halves = [payEntry(RS_A, 25000), payEntry(RS_A, 25000)];
    for (const stage of STAGES) {
      expectRefused(await attempt(h, stage, halves, text([payEntry(RS_A, 50000)])), OUTSIDE[stage], `${stage}: 50000 of two 25000`);
      expectIssued(await attempt(h, stage, halves, text([payEntry(RS_A, 25000)])), [payEntry(RS_A, 25000)], `${stage}: 25000 of two 25000`);
    }
  });
});

describe("the comparison decides only whether one entry is within another: never the audience, and never by throwing or by any answer but true (@spec mission-base#subset, D1424)", () => {
  let lax: PayHarness;
  let thrower: PayHarness;
  let loose: PayHarness;
  beforeAll(async () => {
    lax = await payAssembly({ types: { [PAY]: comparedPaymentType(() => true) } });
    thrower = await payAssembly({
      types: {
        [PAY]: comparedPaymentType(() => {
          throw new Error("comparison failed");
        }),
      },
    });
    loose = await payAssembly({ types: { [PAY]: comparedPaymentType((() => 1) as never) } });
  });
  const approved = [payEntry(RS_A, 50000)];

  it("issues what a comparison admitting every pair admits, for the audience the approved entry's locations name", async () => {
    for (const stage of STAGES) {
      expectIssued(await attempt(lax, stage, approved, JSON.stringify([payEntry(RS_A, 60000)])), [payEntry(RS_A, 60000)], stage);
    }
  });

  it("refuses an entry for an audience its locations do not name invalid_target, though the comparison admits it within the approved entry", async () => {
    const elsewhere = payEntry(RS_B, 25000);
    for (const stage of STAGES) {
      expectRefused(
        await attempt(lax, stage, approved, JSON.stringify([elsewhere])),
        `audience ${RS_A} is not an original approved audience of the requested entry for locations ${JSON.stringify([RS_B])}`,
        stage,
        "invalid_target",
      );
    }
  });

  it("refuses a narrower entry where the type supplies no comparison, at each stage, and issues the equal entry", async () => {
    const equality = await payAssembly();
    for (const stage of STAGES) {
      expectRefused(await attempt(equality, stage, approved, JSON.stringify([payEntry(RS_A, 25000)])), OUTSIDE[stage], stage);
      expectIssued(await attempt(equality, stage, approved, JSON.stringify(approved)), approved, `${stage}: equal`);
    }
  });

  it("refuses a narrower entry where the comparison throws or answers other than true, at each stage, and issues the equal entry without asking it", async () => {
    for (const harness of [thrower, loose]) {
      for (const stage of STAGES) {
        expectRefused(await attempt(harness, stage, approved, JSON.stringify([payEntry(RS_A, 25000)])), OUTSIDE[stage], stage);
        expectIssued(await attempt(harness, stage, approved, JSON.stringify(approved)), approved, `${stage}: equal`);
      }
    }
  });
});
