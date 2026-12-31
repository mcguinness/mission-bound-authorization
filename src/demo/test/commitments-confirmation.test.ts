/**
 * @spec commitments#confirming, commitments#metadata (#2095): a client
 * relies on Mission Commitments' facts for a Mission only where the metadata
 * it discovered declares the document (`mission_commitments_supported`) and
 * it read the Mission's `approval_event_id` from the Mission Record
 * endpoint's GET. A client that cannot read it does not rely on those facts
 * for that Mission.
 *
 * The reference Authorization Server on the Mission Record configuration
 * declares `mission_commitments_supported` (#2095), so the declaring
 * metadata is the discovered metadata, and the withholding metadata is the
 * discovered metadata without that member. The GET is the reference's own:
 * `ap-agent` is authorized for `approval_event_id`, this test's own second
 * client, which the shipped ledger source admits, is not.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { type AuthorityEntry, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "@mission/authorization-server";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { confirmCommitments, discoverMissionIssuer } from "../src/mission-confirmation.js";

const CLIENT = "ap-agent";
const OTHER = "commitments-confirmation-other";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const ISSUANCE_ONLY = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } }];

let as: BuiltAs;
let server: Server;
let issuer = "";
const keys = new Map<string, CryptoKey>();

/**
 * The second record client's registration: the policy needs the client
 * credentials grant in it, so it is this test's own client, which the shipped
 * service_owned ledger source also admits (D1411).
 */
async function otherRegistration(): Promise<Record<string, unknown>> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  keys.set(OTHER, pair.privateKey as CryptoKey);
  return {
    client_id: OTHER,
    grant_types: ["authorization_code", "refresh_token", "client_credentials"],
    response_types: ["code"],
    redirect_uris: ["http://localhost:9999/cb"],
    token_endpoint_auth_method: "private_key_jwt",
    token_endpoint_auth_signing_alg: "ES256",
    jwks: { keys: [{ ...(await exportJWK(pair.publicKey)), kid: `${OTHER}-auth`, alg: "ES256", use: "sig" }] },
  };
}

/** The shipped sources, the ledger source also admitting the second record client. */
const SOURCES = {
  ...AUTHORITY_SOURCES,
  entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "ledger-reconciler" ? { ...e, clients: [...(e.clients ?? []), OTHER] } : e)),
};

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  as = await buildAuthorizationServer({
    issuer,
    capabilities: ISSUANCE_ONLY,
    missionRecords: {
      clients: [
        { id: CLIENT, scopes: ["mission:read"], approvalEvent: true },
        { id: OTHER, scopes: ["mission:read"] },
      ],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT, OTHER] }],
    },
    testClients: [await otherRegistration()],
    authoritySources: SOURCES,
  });
  server.on("request", as.provider.callback());
  keys.set(CLIENT, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
});

afterAll(() => {
  server?.closeAllConnections();
  server?.close();
  controlledClock.restore();
});

/** The client's `mission:read` token for the Mission Record endpoint. */
async function recordToken(client: string): Promise<string> {
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client}-auth` })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(keys.get(client) as CryptoKey);
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: `${issuer}/missions`,
      scope: "mission:read",
      client_assertion: assertion,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return String(body.access_token);
}

/** A Mission of `client`, committed in the kernel store under the shipped authority source for it. */
function mission(client: string): { id: string; approval_event_id: string } {
  const own = client === CLIENT;
  const created = as.kernel.approve({
    intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP },
    subject: { iss: issuer, sub: own ? "alice" : "agt_ledger_reconciler" },
    approver: { iss: issuer, sub: own ? "bob" : "dana" },
    clientId: client,
    proposedAuthority: READ as AuthorityEntry[],
    approvalEventId: `apev_${crypto.randomUUID()}`,
  });
  return { id: created.id, approval_event_id: created.approval_event_id };
}

/** The Mission Record endpoint's JSON GET, read directly. */
async function recordView(id: string, token: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${issuer}/missions/${id}`, { headers: { authorization: `Bearer ${token}` } });
  expect(res.status).toBe(200);
  return (await res.json()) as Record<string, unknown>;
}

describe("the client relies on Commitments facts only where discovery declares the document and the Mission Record GET carries approval_event_id (@spec commitments#confirming, #2095)", () => {
  it("returns the Mission's approval_event_id where the discovered metadata declares mission_commitments_supported and the GET carries it (@spec commitments#confirming, #2095)", async () => {
    const declared = await discoverMissionIssuer(issuer);
    expect(declared.metadata.mission_commitments_supported).toBe(true);
    const m = mission(CLIENT);
    const confirmed = await confirmCommitments(declared, m.id, await recordToken(CLIENT));
    expect(confirmed).toStrictEqual({ relies: true, approvalEventId: as.kernel.get(m.id)?.approval_event_id });
    expect(confirmed).toStrictEqual({ relies: true, approvalEventId: m.approval_event_id });
  });

  it("does not rely on Commitments facts where the GET omits approval_event_id, though the metadata declares the document (@spec commitments#confirming, #2095)", async () => {
    const declared = await discoverMissionIssuer(issuer);
    expect(declared.metadata.mission_commitments_supported).toBe(true);
    const m = mission(OTHER);
    const token = await recordToken(OTHER);
    // The client reads its own Mission, and the GET carries no approval_event_id.
    const view = await recordView(m.id, token);
    expect(view).toMatchObject({ id: m.id, state: "active" });
    expect(view).not.toHaveProperty("approval_event_id");
    expect(await confirmCommitments(declared, m.id, token)).toStrictEqual({ relies: false });
  });

  it("does not rely on Commitments facts where the discovered metadata does not declare the document, though the GET carries approval_event_id (@spec commitments#metadata, #2095)", async () => {
    const discovered = await discoverMissionIssuer(issuer);
    const { mission_commitments_supported: _declared, ...undeclared } = discovered.metadata;
    const found = { ...discovered, metadata: undeclared };
    const m = mission(CLIENT);
    const token = await recordToken(CLIENT);
    expect(await recordView(m.id, token)).toMatchObject({ id: m.id, approval_event_id: m.approval_event_id });
    expect(await confirmCommitments(found, m.id, token)).toStrictEqual({ relies: false });
    const withheld = { ...found, metadata: { ...found.metadata, mission_commitments_supported: false } };
    expect(await confirmCommitments(withheld, m.id, token)).toStrictEqual({ relies: false });
  });

  it("does not rely on Commitments facts where the GET's approval_event_id is not a non-empty string, though the metadata declares the document (@spec commitments#confirming, #2095)", async () => {
    // The reference never serves such a value, so the GET is stubbed.
    const declared = await discoverMissionIssuer(issuer);
    expect(declared.metadata.mission_commitments_supported).toBe(true);
    for (const value of ["", 42, null, { id: "apev_x" }]) {
      const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
        Response.json({ id: "msn_stub", issuer, state: "active", expires_at: FAR_EXP, approval_event_id: value }),
      );
      try {
        expect(await confirmCommitments(declared, "msn_stub", "stub-token"), JSON.stringify(value)).toStrictEqual({ relies: false });
        expect(spy.mock.calls.map(([url]) => url)).toEqual([`${issuer}/missions/msn_stub`]);
      } finally {
        spy.mockRestore();
      }
    }
  });
});
