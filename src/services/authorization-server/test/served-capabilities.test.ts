/**
 * @spec mission-base#lifecycle, status#as-metadata (W2, D1458 (4), D1460
 * T-F2): the assembly reports the capabilities whose surfaces it serves
 * beside the configured set, and the report agrees with what the provider
 * serves and advertises. The two differ in five places: RFC 7009 token
 * revocation is served wherever the Mission Record policy is; the signed
 * Mission Status read only beside it; the transaction authorization endpoint,
 * the dev ordinary-token route and the cross-organization chain exchange
 * only where their configuration is supplied. Everywhere else the served set
 * is the configured set.
 */
import { decodeJwt, importJWK, SignJWT } from "jose";
import { afterAll, describe, expect, it } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  buildAuthorizationServer,
  capabilityEnabled,
  MISSION_LIFECYCLE_SCOPE,
  MISSION_STATUS_SCOPE,
  type ProviderCapability,
} from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { AUDIENCE, startAs } from "./capability-switch.helper.js";
import { lifecycleAt, newLifecycleClient } from "./lifecycle-endpoint.helper.js";

/** The issuance-only capability set (src/demo/src/issuance-only.ts). */
const ISSUANCE_ONLY: ProviderCapability[] = ["introspection", "revocation-propagation", "derivation-limits"];
const DIVERGENT: ProviderCapability[] = ["token-revocation", "status", "transaction-authorization", "dev-token", "cross-org"];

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
  // Outside the five divergences, the served set is the configured set.
  for (const capability of ALL_PROVIDER_CAPABILITIES.filter((c) => !DIVERGENT.includes(c))) {
    expect(as.servedCapabilities.has(capability), capability).toBe(capabilityEnabled({ capabilities: configured }, capability));
  }
  // Each divergent capability is reported served exactly where its surface is.
  expect(as.servedCapabilities.has("token-revocation")).toBe(typeof meta.revocation_endpoint === "string");
  // DTR -00 Section 12.5 (D1478 K7): the revocation endpoint's token types are
  // listed exactly where it is served: the refresh-token type, and the
  // deferral code exactly where deferral is advertised; never an access-token type.
  if (typeof meta.revocation_endpoint === "string") {
    expect(meta.revocation_endpoint_token_type_values_supported).toEqual([
      "urn:ietf:params:oauth:token-type:refresh_token",
      ...(meta.deferred_token_response_supported === true ? ["urn:ietf:params:oauth:token-type:deferral-code"] : []),
    ]);
  } else {
    expect(meta).not.toHaveProperty("revocation_endpoint_token_type_values_supported");
  }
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
  // The cross-organization chain exchange, by its authenticated client:
  // refused as an unsupported subject token type exactly where it is not served.
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256" })
    .setIssuer("ap-agent")
    .setSubject("ap-agent")
    .setAudience("http://localhost:0")
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(await importJWK(as.agentClientJwk as never, "ES256"));
  const chain = await fetch(`http://localhost:${port}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: "not-a-chain",
      subject_token_type: "urn:ietf:params:oauth:token-type:mission-delegation-chain",
      audience: "https://api.example.com",
      client_assertion: assertion,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const chainBody = (await chain.json()) as { error?: string; error_description?: string };
  const unsupported = chainBody.error === "invalid_request" && chainBody.error_description === "unsupported subject_token_type";
  if (capabilityEnabled({ capabilities: configured }, "cross-org")) {
    expect(as.servedCapabilities.has("cross-org"), JSON.stringify(chainBody)).toBe(!unsupported);
  }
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
    for (const capability of ["status", "transaction-authorization", "dev-token", "token-revocation", "cross-org"] as const) {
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

describe("the Status read grant takes effect only where the signed read is served (@spec status#mission-status-authentication, status#mission-status-response, D1466 R5-R2)", { timeout: 30_000 }, () => {
  it("a Lifecycle confirmation to a holder of the Status read grant and the provenance privilege carries authority_hash under the record policy, and none where the configured status capability serves no signed read", async () => {
    const PRINCIPAL = "svc:served-reader";
    const reader = await newLifecycleClient(PRINCIPAL);
    for (const records of [true, false]) {
      const label = records ? "with the record policy" : "without the record policy";
      const h = await startAs(["lifecycle-extended", "status"], {
        ...(records
          ? {
              missionRecords: {
                clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
                operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
              },
            }
          : {}),
        // A registered Lifecycle client at the advertised endpoint, served by
        // both deployments.
        testClients: [reader.metadata],
        lifecycleClientGrants: {
          [PRINCIPAL]: { grants: [MISSION_LIFECYCLE_SCOPE, MISSION_STATUS_SCOPE], disclose: ["provenance"] },
        } as never,
      });
      try {
        expect(h.as.capabilities?.has("status"), label).toBe(true);
        expect(h.as.servedCapabilities.has("status"), label).toBe(records);
        const m = h.as.kernel.approve({
          intent: {
            goal: "Read the quarterly reports",
            target_resources: [AUDIENCE],
            expires_at: new Date(Date.now() + 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
          },
          subject: { iss: h.issuer, sub: "alice" },
          approver: { iss: h.issuer, sub: "bob" },
          clientId: "ap-agent",
          approvalEventId: `apev-served-${crypto.randomUUID()}`,
        });
        const res = await lifecycleAt(h.issuer, reader, m.id, { operation: "suspend", nonce: crypto.randomUUID() });
        const text = await res.text();
        expect(res.status, `${label}: ${text}`).toBe(200);
        const mission = decodeJwt(text).mission as Record<string, unknown>;
        expect(mission.state, label).toBe("suspended");
        expect(Object.hasOwn(mission, "authority_hash"), label).toBe(records);
      } finally {
        await h.close();
      }
    }
  });
});
