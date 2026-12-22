/**
 * @spec mission-base#lifecycle, status#as-metadata (W2, D1458 (4), D1460
 * T-F2): the assembly reports the capabilities whose surfaces it serves
 * beside the configured set, and the report agrees with what the provider
 * serves and advertises. The two differ in four places: RFC 7009 token
 * revocation is served wherever the Mission Record policy is; the signed
 * Mission Status read only beside it; the transaction authorization endpoint
 * and the dev ordinary-token route only where their configuration is
 * supplied. Everywhere else the served set is the configured set.
 */
import { afterAll, describe, expect, it } from "vitest";
import { ALL_PROVIDER_CAPABILITIES, buildAuthorizationServer, capabilityEnabled, type ProviderCapability } from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

/** The issuance-only capability set (src/demo/src/issuance-only.ts). */
const ISSUANCE_ONLY: ProviderCapability[] = ["introspection", "revocation-propagation", "derivation-limits"];
const DIVERGENT: ProviderCapability[] = ["token-revocation", "status", "transaction-authorization", "dev-token"];

const servers: { close: () => void }[] = [];
afterAll(() => {
  for (const s of servers) s.close();
});

/** An assembly's configured set, its served report and its discovery document. */
async function assembled(capabilities: ProviderCapability[], extra: Record<string, unknown> = {}, records = true) {
  const configured = new Set(capabilities);
  const as = await buildAuthorizationServer({
    issuer: "http://localhost:0",
    capabilities: configured,
    ...(records
      ? {
          missionRecords: {
            clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
            operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
          },
        }
      : {}),
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    ...extra,
  });
  const server = as.provider.listen(0);
  servers.push(server);
  await new Promise<void>((resolve) => (server.listening ? resolve() : server.once("listening", () => resolve())));
  const { port } = server.address() as { port: number };
  const res = await fetch(`http://localhost:${port}/.well-known/openid-configuration`);
  expect(res.status).toBe(200);
  const meta = (await res.json()) as Record<string, unknown>;
  // Outside the four divergences, the served set is the configured set.
  for (const capability of ALL_PROVIDER_CAPABILITIES.filter((c) => !DIVERGENT.includes(c))) {
    expect(as.servedCapabilities.has(capability), capability).toBe(capabilityEnabled({ capabilities: configured }, capability));
  }
  // Each divergent capability is reported served exactly where its surface is.
  expect(as.servedCapabilities.has("token-revocation")).toBe(typeof meta.revocation_endpoint === "string");
  expect(as.servedCapabilities.has("transaction-authorization")).toBe(typeof meta.transaction_authorization_endpoint === "string");
  // The dev ordinary-token route, called by an authenticated service: 501
  // temporarily_unavailable exactly where it is not served.
  const dev = await fetch(`http://localhost:${port}/dev/ordinary-token`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": Object.keys(TEST_APPROVAL_PRINCIPALS)[0] as string },
    body: JSON.stringify({ sub: "alice", client_id: "ap-agent", scope: "payments.read", jkt: "A".repeat(43) }),
  });
  expect(dev.status).not.toBe(401);
  expect(as.servedCapabilities.has("dev-token"), `dev route ${dev.status}`).toBe(dev.status !== 501);
  if (records) expect(as.servedCapabilities.has("status")).toBe(meta.mission_status_supported === true);
  return { as, meta };
}

describe("the served-capability report beside the configured set (@spec mission-base#lifecycle, status#as-metadata, D1458 (4), D1460 T-F2)", { timeout: 30_000 }, () => {
  it("reports RFC 7009 token revocation served under the record policy where the set leaves it off, and not served without the policy", async () => {
    const underPolicy = await assembled([...ISSUANCE_ONLY]);
    expect(underPolicy.as.capabilities?.has("token-revocation")).toBe(false);
    expect(underPolicy.as.servedCapabilities).toEqual(new Set([...ISSUANCE_ONLY, "token-revocation"]));
    expect(underPolicy.meta.revocation_endpoint).toMatch(/\/token\/revocation$/);

    const withoutPolicy = await assembled([...ISSUANCE_ONLY], {}, false);
    expect(withoutPolicy.as.servedCapabilities).toEqual(new Set(ISSUANCE_ONLY));
    expect(withoutPolicy.meta).not.toHaveProperty("revocation_endpoint");
  });

  it("reports the configured Status capability served only beside the record policy, and the transaction authorization endpoint and the dev ordinary-token route only where their configuration is supplied", async () => {
    // Expansion's deferred completion still needs token revocation configured.
    const all = ALL_PROVIDER_CAPABILITIES.filter((c) => c !== "token-revocation" && c !== "expansion");
    const withoutPolicy = await assembled(all, {}, false);
    for (const capability of ["status", "transaction-authorization", "dev-token", "token-revocation"] as const) {
      expect(withoutPolicy.as.servedCapabilities.has(capability), capability).toBe(false);
    }
    expect(withoutPolicy.as.capabilities?.has("status")).toBe(true);
    expect(withoutPolicy.meta).not.toHaveProperty("mission_status_supported");

    const underPolicy = await assembled(["status", "dev-token", ...ISSUANCE_ONLY], { devOrdinaryIssuance: true });
    expect(underPolicy.as.servedCapabilities).toEqual(new Set(["status", "dev-token", "token-revocation", ...ISSUANCE_ONLY]));
    expect(underPolicy.meta.mission_status_supported).toBe(true);
    expect(underPolicy.as.devOrdinaryIssuance).toBe(true);
  });
});
