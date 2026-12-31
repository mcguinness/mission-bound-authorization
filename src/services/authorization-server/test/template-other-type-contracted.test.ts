/**
 * @spec mission#other-types, resource-access#resource-contract,
 * capability-binding#conformance, mission-template#dispatch (D1341, D1342,
 * D1497 item 7; the limitation tracked from #2096, D1406): a template ceiling
 * entry of a deployment-defined type naming actions at the payments resource,
 * which a resource contract covers and whose actions a trusted catalog
 * sources. Its members are its own type's: template consent records no
 * resource contract in it, and a dispatch derives and carries it as the
 * ceiling holds it.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE, DERIVATION_POLICY, demoReconciliationTemplate, DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const CLIENT = "other-type-contracted-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
/** A deployment-defined type keyed by `resource`, whose definition admits any entry. */
const TYPE = "urn:example:limits:payments";
/** The type's entry at the payments resource, naming a catalog-sourced read. */
const ENTRY = { type: TYPE, resource: RESOURCE, actions: ["payments:invoice.read"] };

let server: Server;
let issuer: string;
let as: BuiltAs;
let clientKey: CryptoKey;
let dpop: CryptoKeyPair;
let seq = 0;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const keys = await generateKeyPair("ES256", { extractable: true });
  clientKey = keys.privateKey;
  dpop = await generateKeyPair("ES256", { extractable: true });
  const ceiling = [...DERIVATION_POLICY.ceiling, ENTRY];
  as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    additionalAuthorizationDetailsTypes: { [TYPE]: { metadata: { schema: { type: "object" } }, validate: () => undefined, resourceKeyed: true } },
    derivationPolicy: { ...DERIVATION_POLICY, ceiling },
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), CLIENT], ceiling } : e)),
    },
    testClients: [
      {
        client_id: CLIENT,
        grant_types: ["authorization_code", MISSION_DISPATCH_GRANT_TYPE],
        response_types: ["code"],
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [{ ...(await exportJWK(keys.publicKey)), kid: `${CLIENT}-auth`, alg: "ES256" }] },
        authorization_details_types: ["mission_resource_access", TYPE],
      },
    ],
  } as never);
  server.on("request", as.provider.callback());
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  controlledClock.restore();
});

const clientAssertion = () =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey);

async function token(params: Record<string, string>): Promise<{ status: number; body: Record<string, unknown> }> {
  const send = async (nonce?: string) =>
    fetch(`${issuer}/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htm: "POST", htu: `${issuer}/token`, ...(nonce ? { nonce } : {}) })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpop.publicKey) })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(dpop.privateKey),
      },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  const text = await res.text();
  try {
    return { status: res.status, body: JSON.parse(text) as Record<string, unknown> };
  } catch {
    return { status: res.status, body: { error: text.slice(0, 60) } };
  }
}

describe("a template ceiling entry of a deployment-defined type at a contracted, catalog-sourced resource (@spec mission#other-types, resource-access#resource-contract, D1497 item 7, #2096)", () => {
  it("is consented as proposed, with no resource contract recorded in it, and a dispatch carries it as the ceiling holds it", async () => {
    const res = await fetch(`${issuer}/templates`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
      // The floor classifies no action of the type, so the entry is
      // write-bearing: Bob, holding the approver role, consents for Alice
      // (D37, D1498).
      body: JSON.stringify({
        ...demoReconciliationTemplate(issuer),
        dispatchers: [CLIENT],
        recipients: { ...demoReconciliationTemplate(issuer).recipients, subjects: [{ iss: issuer, sub: "alice" }] },
        ceiling: [ENTRY],
        approval_event_id: `other-type-contracted-${seq++}`,
      }),
    });
    const created = (await res.json()) as { template_id?: string; error_description?: string };
    expect(res.status, JSON.stringify(created)).toBe(201);
    const stored = as.templateStore.get(created.template_id as string);
    const consented = stored?.ceiling.find((e) => (e as { type: string }).type === TYPE) as Record<string, unknown> | undefined;
    const d = await token({
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: created.template_id as string,
      mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: EXPIRES_AT } }),
      dispatch_event_id: `other-type-contracted-evt-${seq++}`,
    });
    const carried = d.status === 200 ? (decodeJwt(d.body.access_token as string).authorization_details as unknown[]) : d.body;
    expect({
      contract: consented?.resource_contract,
      binding: consented?.capability_sources,
      dispatched: d.status,
      carried,
    }).toEqual({ contract: undefined, binding: undefined, dispatched: 200, carried: [expect.objectContaining({ type: TYPE, resource: RESOURCE, actions: ["payments:invoice.read"] })] });
  });
});
