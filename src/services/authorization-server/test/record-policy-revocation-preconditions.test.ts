/**
 * @spec deferred-approval#deferred-approval, expansion#completion-modes,
 * mission-base#lifecycle (D1458 item 4): the Mission Record policy serves
 * RFC 7009 revocation whether or not the `token-revocation` capability is on,
 * for the refresh-token revocation the base requires. Deferred Mission
 * Approval and Expansion's deferred completion still require the capability
 * itself: their cancellation is the deferred substrate's, and that the policy
 * serves the endpoint does not stand in for it until a review establishes
 * otherwise. Beside the policy, each refuses to assemble without
 * `token-revocation`, and assembles with it.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { randomUUID } from "node:crypto";
import { afterAll, describe, expect, it, vi } from "vitest";
import { ALL_PROVIDER_CAPABILITIES, buildAuthorizationServer, type ProviderCapability } from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

afterAll(() => controlledClock.restore());

const RECORDS = {
  clients: [{ id: "ap-agent", scopes: ["mission:read" as const] }],
  operators: [{ id: "record-operator", secret: randomUUID(), owners: ["ap-agent"] }],
};

/** Every default capability but `token-revocation` and `omit`, plus `extra`. */
const without = (omit: ProviderCapability[], ...extra: ProviderCapability[]) =>
  new Set<ProviderCapability>([...ALL_PROVIDER_CAPABILITIES.filter((c) => c !== "token-revocation" && !omit.includes(c)), ...extra]);

/** Every default capability, `token-revocation` among them, plus `extra`. */
const withRevocation = (...extra: ProviderCapability[]) => new Set<ProviderCapability>([...ALL_PROVIDER_CAPABILITIES, ...extra]);

const build = (capabilities: Set<ProviderCapability>) =>
  buildAuthorizationServer({
    issuer: "http://localhost:0",
    capabilities,
    missionRecords: RECORDS,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
  });

describe("beside the record policy, the deferred features still require token-revocation (D1458 item 4)", { timeout: 30_000 }, () => {
  it("Deferred Mission Approval refuses to assemble without token-revocation, though the policy serves RFC 7009, and assembles with it (Expansion off, so its own precondition does not decide)", async () => {
    await expect(build(without(["expansion"], "deferred-approval"))).rejects.toThrow(
      "the deferred-approval capability needs token-revocation (the deferred substrate's cancellation)",
    );
    const built = await build(withRevocation("deferred-approval"));
    expect(built.missionApprovalDeferrals).toBeDefined();
  });

  it("Expansion's deferred completion refuses to assemble without token-revocation, though the policy serves RFC 7009, and assembles with it", async () => {
    expect(ALL_PROVIDER_CAPABILITIES).toContain("expansion");
    await expect(build(without([]))).rejects.toThrow(
      "the expansion capability's deferred completion needs token-revocation (the deferred substrate's cancellation)",
    );
    await expect(build(withRevocation())).resolves.toBeDefined();
  });
});
