/**
 * @spec status#security-considerations ("Mission Status Denial of Service"),
 * status#mission-status-errors (#1686)
 *
 * The per-consumer window behind the Mission Status rate limit, and its
 * configuration. The limit on the signed Status read at the Mission Record
 * endpoint is `record-status-processing.test.ts`.
 */

import { describe, expect, it } from "vitest";
import { buildAuthorizationServer, MissionStatusRateLimiter } from "../src/index.js";

describe("the Mission Status rate limiter's window (#1686)", () => {
  it("admits a client up to its limit, refuses it until the window resets with the remaining whole seconds, then admits it again", () => {
    let now = 1_000_000;
    const limiter = new MissionStatusRateLimiter({ requests: 2, windowSeconds: 10 }, () => now);
    expect(limiter.admit("a")).toBeUndefined();
    expect(limiter.admit("a")).toBeUndefined();
    expect(limiter.admit("a")).toBe(10);
    now += 7_500;
    expect(limiter.admit("a")).toBe(3);
    expect(limiter.admit("b")).toBeUndefined();
    now += 2_500;
    expect(limiter.admit("a")).toBeUndefined();
  });

  it("refuses a limit that is not a positive integer, or that omits either member", () => {
    for (const limit of [
      { requests: 0, windowSeconds: 60 },
      { requests: 5, windowSeconds: 0.5 },
      { requests: 1 },
      { windowSeconds: 60 },
      {},
      null,
    ]) {
      expect(() => new MissionStatusRateLimiter(limit as never, () => 0), JSON.stringify(limit)).toThrow(/required and must be a positive integer/);
    }
  });

  it("refuses to build an AS whose configured limit, as read from JSON, omits a member", async () => {
    for (const json of ['{"requests":1}', '{"windowSeconds":60}', "{}"]) {
      await expect(
        buildAuthorizationServer({ issuer: "http://localhost:14996", missionStatusRateLimit: JSON.parse(json) }),
        json,
      ).rejects.toThrow(/missionStatusRateLimit\.(requests|windowSeconds) is required/);
    }
  });
});
