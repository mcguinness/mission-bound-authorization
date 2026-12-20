/**
 * @spec mission-base#subset condition 3, mission#approval-authentication
 * (Stage 3 W1a review, D1424): an entry of a deployment-defined type applies
 * to an audience only where its `locations` name it, since a registration
 * defines no other applicability, so an entry of such a type that carries
 * no `locations` applies nowhere, whatever `resource` it carries. And the
 * approval floor classifies such an entry by its actions, so one naming no
 * action is unclassified and refused, as an unclassified location is.
 *
 * The type here admits any entry, as a deployment's definition may.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { decodeJwt } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { PAY, paymentType } from "./payment-type.helper.js";
import { decide, type Json, newKeys, type PayHarness, payAssembly, payServers, push, RS_A, RS_B, redeem } from "./registered-type-as.helper.js";

const VOUCHER = "https://x.example/types/voucher";
/** A deployment-defined type whose definition admits any entry: one with no `locations`, or with no action. */
const voucher = { metadata: { description: "A voucher (W1a review test type) whose definition admits any entry" }, validate: () => undefined };
/** The `//` base of RS_A, a distinct audience the entries below never name in `locations`. */
const BASE = "https://pay-a.example/";

const BY_RESOURCE: Json = { type: VOUCHER, resource: RS_A, actions: ["pay"] };
const BY_PREFIX: Json = { type: VOUCHER, resource: BASE, resource_match: "prefix", actions: ["pay"] };
const NO_ACTION: Json = { type: VOUCHER, locations: [RS_B], actions: [] };
const ABSENT_ACTIONS: Json = { type: VOUCHER, locations: [RS_B] };

let h: PayHarness;

beforeAll(async () => {
  h = await payAssembly({
    types: { [PAY]: paymentType(), [VOUCHER]: voucher } as never,
    ceiling: [BY_RESOURCE, BY_PREFIX, NO_ACTION, ABSENT_ACTIONS],
    classification: [
      { type: VOUCHER, resource: BASE, cross_domain: false, actions: { pay: "consequential_write" } },
      { type: VOUCHER, resource: RS_B, cross_domain: false, actions: { pay: "consequential_write" } },
    ],
  });
});

afterAll(async () => {
  for (const s of payServers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

describe("an entry of a deployment-defined type without locations applies nowhere, and one naming no action is unclassified (@spec mission-base#subset condition 3, mission#approval-authentication, Stage 3 W1a review, D1424)", () => {
  it("issues no token carrying an entry of the type that has no locations, for the resource it names or any audience under a prefix it names", async () => {
    for (const [label, entry] of [
      ["by resource", BY_RESOURCE],
      ["by prefix", BY_PREFIX],
    ] as const) {
      for (const audience of [RS_A, BASE]) {
        const where = `${label} at ${audience}`;
        const pushed = await push(h, [entry], audience);
        expect(pushed.body.error_description ?? "", where).not.toContain("is not allowed for this client");
        if (pushed.status !== 201) {
          expect(pushed.status, `${where}: ${JSON.stringify(pushed.body)}`).toBe(400);
          continue;
        }
        const decided = await decide(h, [entry], audience);
        if (decided.status === 303) {
          const code = new URL(decided.location).searchParams.get("code") as string;
          const issued = await redeem(h, code, await newKeys(), audience);
          expect(issued.status, `${where}: issued ${JSON.stringify(issued.body)}`).not.toBe(200);
          continue;
        }
        expect([decided.status, decided.created], `${where}: ${decided.body}`).toEqual([400, 0]);
      }
    }
  });

  it("refuses as unclassified, before any decision, an entry that names no action, with an empty or an absent actions member, and creates no Mission", async () => {
    for (const [label, entry] of [
      ["empty actions", NO_ACTION],
      ["absent actions", ABSENT_ACTIONS],
    ] as const) {
      const decided = await decide(h, [entry], RS_B);
      expect(decided.status, `${label}: ${decided.body}`).toBe(400);
      expect(JSON.parse(decided.body), label).toEqual({
        error: "access_denied",
        error_description: `the approval-authentication floor's classification names no action of the entry at locations ["${RS_B}"]; unclassified authority is refused`,
      });
      expect(decided.created, label).toBe(0);
    }
  });
});
