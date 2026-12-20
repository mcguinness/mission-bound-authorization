/**
 * @spec mission-base#subset, mission#approval-authentication (W1a RC2,
 * D1424): the approval-authentication floor classifies an entry of a
 * deployment-defined type that names its audiences by `locations` and
 * carries no `resource`. Each location is classified on its own, every
 * location must be classified (an entry with any unclassified location is
 * refused, as unclassified authority always is), and the classes of all its
 * locations apply together, so the strictest floor any location invokes
 * binds the whole entry.
 *
 * Pure, in-memory; the file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { APPROVAL_FLOOR, type ApprovalFloorPolicy } from "@mission/demo-data";
import { afterAll, describe, expect, it, vi } from "vitest";
import { actionClassesAt, crossDomainAt, evaluateApprovalFloor } from "../src/kernel/approval-floor.js";
import type { AuthorityEntry } from "../src/kernel/types.js";
import { PAY, payEntry } from "./payment-type.helper.js";

afterAll(() => controlledClock.restore());

const LOW = "https://pay.example/low";
const HIGH = "https://pay.example/high";
const UNCLASSIFIED = "https://pay.example/elsewhere";

/** The shipped floors, with the payment type classified at two locations: a consequential write at one, an irreversible action at the other. */
const POLICY: ApprovalFloorPolicy = {
  ...APPROVAL_FLOOR,
  classification: [
    ...APPROVAL_FLOOR.classification,
    { type: PAY, resource: LOW, cross_domain: false, actions: { pay: "consequential_write" } },
    { type: PAY, resource: HIGH, cross_domain: true, actions: { pay: "irreversible_action" } },
  ],
};

const now = Math.floor(Date.now() / 1000);
const browser = { acr: "mfa", auth_time: now - 10 };
const at = (locations: string[]) => ({ ...payEntry(LOW, 100), locations }) as unknown as AuthorityEntry;

describe("the approval floor classifies a locations-keyed entry of a deployment-defined type (@spec mission-base#subset, mission#approval-authentication, #2095, D1424)", () => {
  it("classifies an entry by its one location: a consequential write there invokes no floor, and an irreversible action there invokes the high-risk floor, which a headless approval cannot satisfy", () => {
    expect(evaluateApprovalFloor(POLICY, [at([LOW])], {}, { interactive: false, nowSeconds: now })).toEqual({ outcome: "not_applicable" });
    expect(actionClassesAt(POLICY, at([LOW]), "pay")).toEqual(["consequential_write"]);
    const headless = evaluateApprovalFloor(POLICY, [at([HIGH])], {}, { interactive: false, nowSeconds: now });
    expect(headless.outcome).toBe("refused");
    expect(evaluateApprovalFloor(POLICY, [at([HIGH])], browser, { interactive: true, nowSeconds: now })).toEqual({
      outcome: "satisfied",
      floors: ["high-risk-authority"],
    });
  });

  it("applies the classes of every location of an entry together: an entry at both locations invokes the high-risk floor whichever location is listed first, and is cross-domain where either location is", () => {
    for (const locations of [
      [LOW, HIGH],
      [HIGH, LOW],
    ]) {
      const entry = at(locations);
      expect(actionClassesAt(POLICY, entry, "pay")?.sort()).toEqual(["consequential_write", "irreversible_action"]);
      expect(crossDomainAt(POLICY, entry)).toBe(true);
      const headless = evaluateApprovalFloor(POLICY, [entry], {}, { interactive: false, nowSeconds: now });
      expect(headless.outcome, JSON.stringify(locations)).toBe("refused");
      expect(evaluateApprovalFloor(POLICY, [entry], browser, { interactive: true, nowSeconds: now })).toEqual({
        outcome: "satisfied",
        floors: ["high-risk-authority"],
      });
    }
    expect(crossDomainAt(POLICY, at([LOW]))).toBe(false);
  });

  it("refuses an entry with any unclassified location as unclassified, naming its locations, whatever its other locations' classes; and an entry with no location or a malformed one", () => {
    for (const locations of [[UNCLASSIFIED], [LOW, UNCLASSIFIED], [UNCLASSIFIED, HIGH]]) {
      const outcome = evaluateApprovalFloor(POLICY, [at(locations)], browser, { interactive: true, nowSeconds: now });
      expect(outcome).toEqual({
        outcome: "refused",
        reason: `the approval-authentication floor's classification does not name pay at locations ${JSON.stringify(locations)}; unclassified authority is refused`,
        unclassified: true,
      });
    }
    for (const locations of [[], [""], [42]] as unknown as string[][]) {
      const outcome = evaluateApprovalFloor(POLICY, [at(locations)], browser, { interactive: true, nowSeconds: now });
      expect(outcome.outcome, JSON.stringify(locations)).toBe("refused");
      expect((outcome as { unclassified?: true }).unclassified).toBe(true);
    }
    const { locations: _none, ...bare } = at([LOW]) as unknown as Record<string, unknown>;
    expect(evaluateApprovalFloor(POLICY, [bare as unknown as AuthorityEntry], browser, { interactive: true, nowSeconds: now })).toMatchObject({
      outcome: "refused",
      unclassified: true,
    });
  });

  it("refuses as unclassified an entry naming no action, with an empty or an absent actions member, at a classified location or an unclassified one (Stage 3 W1a review)", () => {
    for (const location of [HIGH, LOW, UNCLASSIFIED]) {
      for (const entry of [{ ...at([location]), actions: [] }, (({ actions: _a, ...rest }) => rest)(at([location]) as never)]) {
        for (const [achieved, interactive] of [
          [{}, false],
          [browser, true],
        ] as const) {
          expect(evaluateApprovalFloor(POLICY, [entry as unknown as AuthorityEntry], achieved, { interactive, nowSeconds: now }), location).toEqual({
            outcome: "refused",
            reason: `the approval-authentication floor's classification names no action of the entry at locations ["${location}"]; unclassified authority is refused`,
            unclassified: true,
          });
        }
      }
    }
  });

  it("classifies a mission_resource_access entry by its resource as before, and an entry of another type only by its own type's classification", () => {
    const payments = APPROVAL_FLOOR.classification[0]?.resource as string;
    const read = { type: "mission_resource_access", resource: payments, actions: ["payments:invoice.read"] } as AuthorityEntry;
    expect(evaluateApprovalFloor(POLICY, [read], {}, { interactive: false, nowSeconds: now })).toEqual({ outcome: "not_applicable" });
    // The payment type is classified at LOW; a mission_resource_access classification at the same place does not classify it.
    const elsewhere: ApprovalFloorPolicy = { ...POLICY, classification: POLICY.classification.filter((c) => c.type !== PAY) };
    expect(evaluateApprovalFloor(elsewhere, [at([LOW])], browser, { interactive: true, nowSeconds: now })).toMatchObject({
      outcome: "refused",
      unclassified: true,
    });
  });
});
