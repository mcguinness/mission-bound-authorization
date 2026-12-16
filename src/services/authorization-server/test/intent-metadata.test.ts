/**
 * @spec intent#metadata, intent#other-paths, #2095: on the Mission Record
 * configuration the authorization server advertises `mission_intent_supported`
 * only where no other creation path accepts a Submission envelope directly.
 * Each capability that adds such a path withholds the member, since Mission
 * Intent's processing, ceiling, presentation, recording and confirmation
 * rules are not witnessed on it.
 */

import type { AddressInfo } from "node:net";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, describe, expect, it } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  INTENT_DIRECT_SUBMISSION_CAPABILITIES,
  OPT_IN_PROVIDER_CAPABILITIES,
  type ProviderCapability,
} from "../src/adapters/capabilities.js";
import { ACCESS_TOKEN_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { buildAuthorizationServer, type BuiltAs } from "../src/index.js";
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

/** Every capability outside the six: none adds a path that accepts a Submission envelope directly. */
const OTHERS = [...ALL_PROVIDER_CAPABILITIES, ...OPT_IN_PROVIDER_CAPABILITIES].filter(
  (c) => !INTENT_DIRECT_SUBMISSION_CAPABILITIES.includes(c),
);

/** The discovery document of a Mission Record configuration with `capabilities`. */
async function metadata(capabilities: ProviderCapability[]): Promise<Record<string, unknown>> {
  return (await assembly(capabilities, 0)).meta;
}

/** A Mission Record configuration with `capabilities`, listening, and its discovery document. */
async function assembly(capabilities: ProviderCapability[], port: number): Promise<{ as: BuiltAs; base: string; meta: Record<string, unknown> }> {
  const as = await buildAuthorizationServer({
    issuer: port === 0 ? "http://localhost:0" : `http://localhost:${port}`,
    capabilities: new Set(capabilities),
    missionRecords: {
      clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
    },
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
  });
  const server = as.provider.listen(port);
  servers.push(server);
  await new Promise<void>((resolve) => (server.listening ? resolve() : server.once("listening", () => resolve())));
  const base = `http://localhost:${(server.address() as AddressInfo).port}`;
  const res = await fetch(`${base}/.well-known/oauth-authorization-server`);
  expect(res.status).toBe(200);
  return { as, base, meta: (await res.json()) as Record<string, unknown> };
}

describe("the Mission Intent member on the Mission Record configuration (@spec intent#metadata, intent#other-paths, #2095)", () => {
  it("is advertised where no capability adds another path that accepts a Submission envelope", async () => {
    expect((await metadata(ISSUANCE_ONLY)).mission_intent_supported).toBe(true);
  });

  it.each(BUILT_ALONE.map((c) => [c]))(
    "is withheld where %s adds a path that accepts a Submission envelope directly",
    async (capability) => {
      const meta = await metadata([...ISSUANCE_ONLY, capability, ...(NEEDS[capability] ?? [])]);
      expect(meta).not.toHaveProperty("mission_supported");
      expect(meta).not.toHaveProperty("mission_intent_supported");
    },
  );

  it("with every other capability enabled, the token and device authorization endpoints accept no Submission envelope and create no Mission, and the base and the Intent member are withheld, since this server does not verify the base rows those capabilities bring in", async () => {
    const PORT = 14986;
    const { as, base, meta } = await assembly([...ISSUANCE_ONLY, ...OTHERS], PORT);
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta).not.toHaveProperty("mission_intent_supported");
    expect(meta.grant_types_supported).toContain(TOKEN_EXCHANGE_GRANT_TYPE);
    const agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
    const dpopKeys = await generateKeyPair("ES256", { extractable: true });
    const missions = () => (as.kernel.db.prepare("SELECT COUNT(*) AS n FROM missions").get() as { n: number }).n;
    const envelope = JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: new Date(Date.now() + 3_600_000).toISOString() } });
    const post = async (path: string, params: Record<string, string>) => {
      const body = new URLSearchParams({
        client_id: "ap-agent",
        ...params,
        client_assertion: await new SignJWT({})
          .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
          .setIssuer("ap-agent")
          .setSubject("ap-agent")
          .setAudience(base)
          .setIssuedAt()
          .setExpirationTime("2m")
          .setJti(crypto.randomUUID())
          .sign(agentKey),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      });
      const res = await fetch(`${base}${path}`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          dpop: await new SignJWT({ htu: `${base}${path}`, htm: "POST" })
            .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpopKeys.publicKey) })
            .setIssuedAt()
            .setJti(crypto.randomUUID())
            .sign(dpopKeys.privateKey),
        },
        body: body.toString(),
      });
      return { status: res.status, body: (await res.json().catch(() => ({}))) as Record<string, unknown> };
    };
    const subject = { subject_token: "not-a-token", subject_token_type: ACCESS_TOKEN_TOKEN_TYPE };
    // Expansion, selected by mission_intent on an access-token exchange.
    const expansion = await post("/token", { grant_type: TOKEN_EXCHANGE_GRANT_TYPE, ...subject, requested_token_type: ACCESS_TOKEN_TOKEN_TYPE, mission_intent: envelope });
    expect(expansion.body, JSON.stringify(expansion.body)).toMatchObject({ error: "invalid_request", error_description: expect.stringContaining("(expansion) is not enabled") });
    // Child creation, selected by a JWT authorization grant.
    const child = await post("/token", { grant_type: TOKEN_EXCHANGE_GRANT_TYPE, ...subject, requested_token_type: JWT_TOKEN_TYPE, mission_intent: envelope });
    expect(child.body, JSON.stringify(child.body)).toMatchObject({ error: "invalid_request", error_description: expect.stringContaining("(child-delegation) is not enabled") });
    // Template dispatch: the grant is not registered.
    const dispatch = await post("/token", { grant_type: MISSION_DISPATCH_GRANT_TYPE, template_id: "t", mission_intent: envelope });
    expect(dispatch.body.error, JSON.stringify(dispatch.body)).toBe("unsupported_grant_type");
    // Device authorization: the endpoint is not served.
    const device = await post("/device/auth", { mission_intent: envelope, mission_expires_in: "600" });
    expect(device.status, JSON.stringify(device.body)).toBe(404);
    expect(missions()).toBe(0);
  });

  it("names template dispatch, standing-payment dispatch, child creation, Expansion, device authorization and Deferred Mission Approval", () => {
    expect([...INTENT_DIRECT_SUBMISSION_CAPABILITIES].sort()).toEqual(
      ["child-delegation", "deferred-approval", "device-authorization", "expansion", "standing-payment-dispatch", "templates"],
    );
  });
});
