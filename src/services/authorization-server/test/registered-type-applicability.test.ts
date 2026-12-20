/**
 * @spec mission-base#subset condition 3, mission#approval-authentication
 * (Stage 3 W1a review, D1424): an entry of a deployment-defined type applies
 * to an audience its `locations` name, or, without `locations`, only to the
 * audience its `resource` names exactly: a registration defines neither the
 * `resource_match` prefix nor the `//`-base rule of `mission_resource_access`.
 * And the approval floor classifies such an entry by its actions, so one
 * naming no action is unclassified and refused, as an unclassified location
 * is.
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
import { approvedMission, decide, type Json, newKeys, type PayHarness, payAssembly, payServers, push, RS_A, RS_B, redeem } from "./registered-type-as.helper.js";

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

describe("an entry of a deployment-defined type without locations applies only where its resource names, and one naming no action is unclassified (@spec mission-base#subset condition 3, mission#approval-authentication, Stage 3 W1a review, D1424)", () => {
  it("issues an entry of the type that has no locations for the audience its resource names, and none for an audience under a prefix it names", async () => {
    // Its own resource: approved and issued as approved.
    const { code } = await approvedMission(h, [BY_RESOURCE], RS_A);
    const issued = await redeem(h, code, await newKeys(), RS_A);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    expect(decodeJwt(String(issued.body.access_token)).authorization_details).toEqual([BY_RESOURCE]);
    // An audience under the prefix the entry names: no token carries it.
    const pushed = await push(h, [BY_PREFIX], RS_A);
    expect(pushed.body.error_description ?? "").not.toContain("is not allowed for this client");
    if (pushed.status !== 201) {
      expect(pushed.status, JSON.stringify(pushed.body)).toBe(400);
      return;
    }
    const decided = await decide(h, [BY_PREFIX], RS_A);
    if (decided.status === 303) {
      const prefixed = await redeem(h, new URL(decided.location).searchParams.get("code") as string, await newKeys(), RS_A);
      expect(prefixed.status, `issued ${JSON.stringify(prefixed.body)}`).not.toBe(200);
      return;
    }
    expect([decided.status, decided.created], decided.body).toEqual([400, 0]);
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
      // The decision posted with no rendering is refused the same way, to the client's redirect.
      const unrendered = await decide(h, [entry], RS_B, undefined, { render: false });
      expect(unrendered.status, `${label}, unrendered: ${unrendered.body}`).toBe(303);
      const answer = new URL(unrendered.location).searchParams;
      expect([answer.get("error"), answer.get("error_description"), answer.get("code")], `${label}, unrendered`).toEqual([
        "access_denied",
        `the approval-authentication floor's classification names no action of the entry at locations ["${RS_B}"]; unclassified authority is refused`,
        null,
      ]);
      expect(unrendered.created, `${label}, unrendered`).toBe(0);
    }
  });
});
