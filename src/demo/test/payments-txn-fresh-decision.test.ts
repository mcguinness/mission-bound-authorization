/**
 * @spec txn-authorization#challenge-redemption (step 7), mission#other-types
 * (D1497 round 2, item 6; D1498 item 4): the payments deployment's fresh
 * decision at transaction completion finds the entry naming the gated action
 * at the resource, read through `actionsOf`. An entry naming no action, its
 * `actions` absent, not an array, or holding a non-string element, authorizes
 * no named action: the action is denied `out_of_authority`, never permitted on
 * the elements the entry happens to hold, and never a crash.
 *
 * A unit test over the configuration's own function; it reads no clock.
 */

import { CANONICAL_RESOURCE } from "@mission/mcp-payments";
import type { MissionView } from "@mission/pdp";
import { describe, expect, it } from "vitest";
import { paymentsTransactionAuthorization } from "../src/payments-txn-authorization.js";

const EXECUTE = "payments:payment.execute";
const at = (members: Record<string, unknown>) => ({ resource: CANONICAL_RESOURCE, constraints: { vendors: ["acme"] }, ...members });
const SETS: Record<string, unknown[]> = {
  "control: an entry naming the action": [at({ type: "mission_resource_access", actions: [EXECUTE] })],
  "another type's entry naming no action": [at({ type: "https://x.example/types/declared-voucher" })],
  "the recognized type with actions absent": [at({ type: "mission_resource_access" })],
  "actions a string spelling the action": [at({ type: "mission_resource_access", actions: EXECUTE })],
  "actions holding a non-string element beside the action": [at({ type: "mission_resource_access", actions: [42, EXECUTE] })],
};
const viewOf = (id: string): MissionView | undefined =>
  Object.hasOwn(SETS, id)
    ? ({ id, issuer: "https://as.test", state: "active", version: 1, authority_hash: `sha-256:${id}`, authority_set: SETS[id] } as unknown as MissionView)
    : undefined;

describe("the payments fresh decision at completion reads an entry naming no action fail closed (@spec txn-authorization#challenge-redemption, mission#other-types, D1498 item 4)", () => {
  it("permits the action only on an entry naming it, and denies out_of_authority on every entry naming no action, whatever its actions hold", async () => {
    const { freshDecision } = paymentsTransactionAuthorization({ challengeIssuers: [] as never, ars: {} as never, viewFor: viewOf });
    const decided: Record<string, unknown> = {};
    for (const missionId of Object.keys(SETS)) {
      try {
        decided[missionId] = await freshDecision({
          txn: "txn-1",
          missionId,
          resource: CANONICAL_RESOURCE,
          action: EXECUTE,
          operationType: "mission_resource_access",
          profileVersion: "1",
          clientId: "ap-agent",
          subject: "alice",
        } as never);
      } catch (e) {
        decided[missionId] = { threw: `${(e as Error).name}: ${(e as Error).message}` };
      }
    }
    const denied = { decision: "deny", reason: "out_of_authority" };
    expect(decided).toEqual({
      "control: an entry naming the action": { decision: "permit" },
      "another type's entry naming no action": denied,
      "the recognized type with actions absent": denied,
      "actions a string spelling the action": denied,
      "actions holding a non-string element beside the action": denied,
    });
  });
});
