/**
 * @spec draft-mcguinness-mission-authority-server (#join-disclosure)
 *
 * Join Disclosure enrollment (#818; #1591, D708): the AS's `joinEnrollment`
 * configuration gives each enrollee the PEP role, the PDP role, or both, and
 * refuses to build with any other. The disclosure itself, on the signed
 * Mission Status read at the Mission Record endpoint, is
 * `record-join-disclosure.test.ts`.
 */

import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { describe, expect, it } from "vitest";
import { buildAuthorizationServer } from "../src/index.js";

describe("Join Disclosure takes the PDP role (@spec authority-server#join-disclosure, #1591, D708)", () => {
  it("refuses to build with an enrollee holding no role, an unknown role, or one role twice", async () => {
    for (const roles of [[], ["admin"], ["pdp", "pdp"]]) {
      await expect(
        buildAuthorizationServer({
          issuer: "http://localhost:14897",
          joinEnrollment: { "svc:enrollee": { roles: roles as never, enforcementScopes: [CANONICAL_RESOURCE] } },
        }),
        JSON.stringify(roles),
      ).rejects.toThrow(/must hold the PEP role, the PDP role, or both/);
    }
  });
});
