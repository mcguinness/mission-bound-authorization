/**
 * @spec approval-ceremony#metadata, #2095: on the Mission Record
 * configuration the authorization server advertises
 * `mission_approval_ceremony_supported` only where it advertises the base:
 * every enabled capability is a verified one, so the authorization-code
 * approval is the only creation path, and the approval page offers no
 * Progressive ceiling. Each capability that adds another creation path
 * withholds the member, since the Approval Ceremony's recording,
 * presentation and approval-leg rules are not witnessed on it. A headless
 * approval service withholds it too: its acr and auth_time are its
 * registration's, not the Approver's achieved authentication.
 */

import { afterAll, describe, expect, it } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES,
  OPT_IN_PROVIDER_CAPABILITIES,
  type ProviderCapability,
} from "../src/adapters/capabilities.js";
import { buildAuthorizationServer } from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

/** The issuance-only capability set (src/demo/src/issuance-only.ts). */
const ISSUANCE_ONLY: ProviderCapability[] = ["introspection", "revocation-propagation", "derivation-limits"];

/** What a capability needs beside it for the assembly to build. */
const NEEDS: Partial<Record<ProviderCapability, ProviderCapability[]>> = {
  expansion: ["token-revocation"],
  "deferred-approval": ["token-revocation"],
};
/**
 * Standing-payment dispatch is built only beside templates and a budget
 * exposure port; templates alone withholds the member, so it is checked by
 * the list below.
 */
const BUILT_ALONE = APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES.filter((c) => c !== "standing-payment-dispatch");

/** Every capability outside the six: none adds a creation path. */
const OTHERS = [...ALL_PROVIDER_CAPABILITIES, ...OPT_IN_PROVIDER_CAPABILITIES].filter(
  (c) => !APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES.includes(c),
);

const servers: { close: () => void }[] = [];
afterAll(() => {
  for (const s of servers) s.close();
});

/**
 * The discovery document of a Mission Record configuration with
 * `capabilities` and these options. The approval service principal is
 * registered, and headless adjudication stays off unless `extra` turns it on.
 */
async function metadata(capabilities: ProviderCapability[], extra: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const as = await buildAuthorizationServer({
    issuer: "http://localhost:0",
    capabilities: new Set(capabilities),
    missionRecords: {
      clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
    },
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    ...extra,
  });
  const server = as.provider.listen(0);
  servers.push(server);
  await new Promise<void>((resolve) => (server.listening ? resolve() : server.once("listening", () => resolve())));
  const { port } = server.address() as { port: number };
  const res = await fetch(`http://localhost:${port}/.well-known/oauth-authorization-server`);
  expect(res.status).toBe(200);
  return (await res.json()) as Record<string, unknown>;
}

describe("the Approval Ceremony member on the Mission Record configuration (@spec approval-ceremony#metadata, #2095)", () => {
  it("is advertised where the authorization-code approval is the only creation path", async () => {
    expect((await metadata(ISSUANCE_ONLY)).mission_approval_ceremony_supported).toBe(true);
  });

  it.each(BUILT_ALONE.map((c) => [c]))("is withheld where %s adds another creation path", async (capability) => {
    const meta = await metadata([...ISSUANCE_ONLY, capability, ...(NEEDS[capability] ?? [])]);
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_approval_ceremony_supported");
  });

  it("is withheld where the approval page offers a Progressive ceiling", async () => {
    const meta = await metadata(ISSUANCE_ONLY, {
      progressive: {
        chainRateBound: { maxDrawdowns: 2, windowSeconds: 3600 },
        actionClasses: { "payments:invoice.read": "consequential_read" },
      },
    });
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_approval_ceremony_supported");
  });

  it("is withheld where a headless approval service decides, whose acr and auth_time are its registration's and not the Approver's achieved authentication", async () => {
    const meta = await metadata(ISSUANCE_ONLY, { allowHeadlessAdjudication: true });
    // @spec mission-base#metadata (#2095, D1415): Mission Intent stays
    // advertised; this configuration requires it, so it never advertises the base.
    expect(meta.mission_intent_supported).toBe(true);
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_approval_ceremony_supported");
  });

  it("is withheld, with the base, beside the capabilities that add no creation path but whose base rows this server does not verify", async () => {
    const meta = await metadata([...ISSUANCE_ONLY, ...OTHERS]);
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_approval_ceremony_supported");
  });

  it("names template dispatch, standing-payment dispatch, child creation, Expansion, device authorization and Deferred Mission Approval", () => {
    expect([...APPROVAL_CEREMONY_OTHER_PATH_CAPABILITIES].sort()).toEqual(
      ["child-delegation", "deferred-approval", "device-authorization", "expansion", "standing-payment-dispatch", "templates"],
    );
  });

  it("is never advertised outside the Mission Record configuration", async () => {
    const as = await buildAuthorizationServer({
      issuer: "http://localhost:0",
      capabilities: new Set(ISSUANCE_ONLY),
      serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    });
    const server = as.provider.listen(0);
    servers.push(server);
    await new Promise<void>((resolve) => (server.listening ? resolve() : server.once("listening", () => resolve())));
    const { port } = server.address() as { port: number };
    const meta = (await (await fetch(`http://localhost:${port}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_approval_ceremony_supported");
  });
});
