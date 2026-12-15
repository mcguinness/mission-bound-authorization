/**
 * @spec intent#metadata, intent#other-paths, #2095: on the Mission Record
 * configuration the authorization server advertises `mission_intent_supported`
 * only where no other creation path accepts a Submission envelope directly.
 * Each capability that adds such a path withholds the member, since Mission
 * Intent's processing, ceiling, presentation, recording and confirmation
 * rules are not witnessed on it.
 */

import type { AddressInfo } from "node:net";
import { afterAll, describe, expect, it } from "vitest";
import { INTENT_DIRECT_SUBMISSION_CAPABILITIES, type ProviderCapability } from "../src/adapters/capabilities.js";
import { buildAuthorizationServer } from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

/** The issuance-only capability set (src/demo/src/issuance-only.ts). */
const ISSUANCE_ONLY: ProviderCapability[] = ["introspection", "revocation-propagation", "derivation-limits"];

/** What a capability needs beside it for the assembly to build; neither adds an Intent path. */
const NEEDS: Partial<Record<ProviderCapability, ProviderCapability[]>> = {
  expansion: ["token-revocation"],
  "deferred-approval": ["token-revocation"],
};
/**
 * Standing-payment dispatch is built only beside templates and a budget
 * exposure port; templates alone withholds the member, so it is checked by
 * the list below.
 */
const BUILT_ALONE = INTENT_DIRECT_SUBMISSION_CAPABILITIES.filter((c) => c !== "standing-payment-dispatch");

const servers: { close: () => void }[] = [];
afterAll(() => {
  for (const s of servers) s.close();
});

/** The discovery document of a Mission Record configuration with `capabilities`. */
async function metadata(capabilities: ProviderCapability[]): Promise<Record<string, unknown>> {
  const as = await buildAuthorizationServer({
    issuer: "http://localhost:0",
    capabilities: new Set(capabilities),
    missionRecords: {
      clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
    },
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
  });
  const server = as.provider.listen(0);
  servers.push(server);
  await new Promise<void>((resolve) => (server.listening ? resolve() : server.once("listening", () => resolve())));
  const { port } = server.address() as AddressInfo;
  const res = await fetch(`http://localhost:${port}/.well-known/oauth-authorization-server`);
  expect(res.status).toBe(200);
  return (await res.json()) as Record<string, unknown>;
}

describe("the Mission Intent member on the Mission Record configuration (@spec intent#metadata, intent#other-paths, #2095)", () => {
  it("is advertised where no capability adds another path that accepts a Submission envelope", async () => {
    expect((await metadata(ISSUANCE_ONLY)).mission_intent_supported).toBe(true);
  });

  it.each(BUILT_ALONE.map((c) => [c]))(
    "is withheld where %s adds a path that accepts a Submission envelope directly",
    async (capability) => {
      const meta = await metadata([...ISSUANCE_ONLY, capability, ...(NEEDS[capability] ?? [])]);
      expect(meta.mission_supported).toBe(true);
      expect(meta).not.toHaveProperty("mission_intent_supported");
    },
  );

  it("names template dispatch, standing-payment dispatch, child creation, Expansion, device authorization and Deferred Mission Approval", () => {
    expect([...INTENT_DIRECT_SUBMISSION_CAPABILITIES].sort()).toEqual(
      ["child-delegation", "deferred-approval", "device-authorization", "expansion", "standing-payment-dispatch", "templates"],
    );
  });
});
