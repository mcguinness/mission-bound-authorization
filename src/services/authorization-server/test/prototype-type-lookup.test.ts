/**
 * @spec mission#other-types, mission#authority-proposal (D1497 fix round F6):
 * a type is supported where this server holds its own configuration for it.
 * A name the JavaScript object prototype carries (`constructor`, `__proto__`,
 * `toString`, `hasOwnProperty`) is no configured type, so a request naming
 * one is refused as an unsupported type value, before the client's own list
 * is read, in a pushed Mission submission (the proposal this server checks
 * itself, #1411) and at a refresh naming `authorization_details`.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { payEntry } from "./payment-type.helper.js";
import { approvedMission, clientAuth, newKeys, PAY_AGENT, type PayHarness, payAssembly, payServers, RS_A, redeem, token } from "./registered-type-as.helper.js";

const PROTOTYPE_NAMES = ["constructor", "__proto__", "toString", "hasOwnProperty"];
const UNSUPPORTED = "unsupported authorization details type value (authorization details index 0)";
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock

let h: PayHarness;
/** The same deployment reading the Intent layer, whose PAR intake lifts a Mission submission's proposal for this server's own checks. */
let withIntent: PayHarness;

beforeAll(async () => {
  h = await payAssembly();
  withIntent = await payAssembly({ layers: "intent-optional" });
});

afterAll(async () => {
  for (const s of payServers) await new Promise((resolve) => s.close(resolve));
  controlledClock.restore();
});

describe("a type name the JavaScript object prototype carries is an unsupported type value (@spec mission#other-types, mission#authority-proposal, D1497)", () => {
  it("a pushed Mission submission naming each is refused invalid_authorization_details as an unsupported type value, pushing nothing", async () => {
    // Pairs, not an object keyed by type: `__proto__` as a key would set the prototype.
    const outcomes: Array<[string, unknown]> = [];
    for (const type of PROTOTYPE_NAMES) {
      const auth = await clientAuth(withIntent, PAY_AGENT);
      const res = await fetch(`${withIntent.issuer}/request`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", ...auth.headers },
        body: new URLSearchParams({
          client_id: PAY_AGENT,
          response_type: "code",
          redirect_uri: "http://localhost:9999/cb",
          resource: RS_A,
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
          mission_expires_in: "3600",
          mission_intent: JSON.stringify({ intent: { goal: "Pay an Acme invoice", target_resources: [RS_A], expires_at: EXPIRES_AT } }),
          authorization_details: JSON.stringify([{ ...payEntry(RS_A, 100), type }]),
          ...auth.params,
        }).toString(),
      });
      const pushed = (await res.json()) as Record<string, unknown>;
      outcomes.push([type, [res.status, pushed.error, pushed.error_description, typeof pushed.request_uri]]);
    }
    expect(outcomes).toEqual(PROTOTYPE_NAMES.map((type) => [type, [400, "invalid_authorization_details", UNSUPPORTED, "undefined"]]));
  });

  it("a refresh naming each in authorization_details is refused invalid_authorization_details as an unsupported type value, issuing nothing, and the refresh token then still refreshes", async () => {
    const entry = payEntry(RS_A, 50000);
    const { code } = await approvedMission(h, [entry]);
    const k = await newKeys();
    const issued = await redeem(h, code, k);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    const refreshToken = String(issued.body.refresh_token);
    const outcomes: Array<[string, unknown]> = [];
    for (const type of PROTOTYPE_NAMES) {
      const refused = await token(
        h,
        { grant_type: "refresh_token", refresh_token: refreshToken, resource: RS_A, authorization_details: JSON.stringify([{ ...entry, type }]) },
        k,
      );
      outcomes.push([type, [refused.status, refused.body.error, refused.body.error_description, typeof refused.body.access_token]]);
    }
    expect(outcomes).toEqual(PROTOTYPE_NAMES.map((type) => [type, [400, "invalid_authorization_details", UNSUPPORTED, "undefined"]]));
    const refreshed = await token(h, { grant_type: "refresh_token", refresh_token: refreshToken, resource: RS_A }, k);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
  });
});
