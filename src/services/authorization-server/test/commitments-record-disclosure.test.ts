/**
 * @spec commitments#disclosure, mission-base#disclosure (#2095): the Mission
 * Record endpoint's GET carries a Mission's `approval_event_id` only to the
 * Mission's own client, and only where the deployment authorizes that client
 * for the fact (`approvalEvent`). The value is the approval event the
 * Mission recorded, which the approval reserved before the Mission existed.
 * A client the deployment does not authorize for the fact reads its own
 * Mission without it; a client reading a Mission it does not own gets
 * `not_found`, whatever fact it is authorized for. The signed Mission Status
 * Response carries no `approval_event_id`, and the operator's Basic
 * credentials read nothing at the GET. No access token carries it, from the
 * code or from refresh.
 *
 * The Mission Record configuration with the default capability set, so the
 * signed Status is served. The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE } from "@mission/demo-data";
import { createLocalJWKSet, decodeJwt, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, type AuthorityEntry, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const CLIENT = "ap-agent";
/** A second record client, which the deployment does not authorize for `approval_event_id`. */
const OTHER = "commitments-disclosure-other";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const SESSIONS = new ApprovalSessionStore();
const VERIFIER = "commitments-record-disclosure-verifier-0123456789-0123456789";
const OPERATOR = { id: "stop", secret: crypto.randomUUID() };
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const SIGNED = "application/mission-status-response+jwt";
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } }];

type Json = Record<string, unknown>;

let as: BuiltAs;
let server: Server;
let issuer = "";
let records = "";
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
  records = `${issuer}/missions`;
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [
        // The Mission's own client, authorized for approval_event_id.
        { id: CLIENT, scopes: ["mission:read", "mission:end"], approvalEvent: true, audiences: [RESOURCE] },
        { id: OTHER, scopes: ["mission:read"] },
      ],
      operators: [{ ...OPERATOR, owners: [CLIENT, OTHER] }],
    },
    testClients: [await otherRegistration()],
    authoritySources: SOURCES,
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
  });
  server.on("request", as.provider.callback());
  keys.set(CLIENT, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
});

afterAll(() => {
  server?.closeAllConnections();
  server?.close();
  controlledClock.restore();
});

const assertion = (client: string = CLIENT) =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client}-auth` })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(keys.get(client) as CryptoKey);

/** The client's `mission:read` token for the Mission Record endpoint. */
async function recordToken(client: string): Promise<string> {
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: records,
      scope: "mission:read",
      client_assertion: await assertion(client),
      client_assertion_type: JWT_BEARER,
    }),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return `Bearer ${String(body.access_token)}`;
}

/** The Mission Record endpoint's GET for one Mission, as JSON or as the signed Status. */
async function read(authorization: string, id: string, headers: Record<string, string> = {}) {
  const res = await fetch(`${records}/${encodeURIComponent(id)}`, { headers: { authorization, ...headers } });
  const text = await res.text();
  return { status: res.status, text };
}

/** The approval events the server has reserved, read from its store. */
const reservedEvents = (): Set<string> =>
  new Set(
    (as.kernel.db.prepare("SELECT approval_event_id FROM approval_reservations").all() as Array<{ approval_event_id: string }>).map(
      (r) => r.approval_event_id,
    ),
  );

/** PAR, then Bob's approval for Alice: the Mission, its code and the approval event the decision reserved. */
async function approvedMission(): Promise<{ missionId: string; code: string; reserved: string[] }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const par = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_expires_in: "3600",
      mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
      authorization_details: JSON.stringify(READ),
      client_assertion: await assertion(),
      client_assertion_type: JWT_BEARER,
    }).toString(),
  });
  const pushed = (await par.json()) as Json;
  expect(par.status, JSON.stringify(pushed)).toBe(201);
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: pushed.request_uri as string })}`, { redirect: "manual" });
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(SESSIONS, uid, cookie()), "content-type": "application/json" };
  const render_revision = await renderedRevision(issuer, uid, headers);
  const before = reservedEvents();
  res = await fetch(`${issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  const reserved = [...reservedEvents()].filter((e) => !before.has(e));
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const committed = as.kernel.allMissions().filter((m) => m.approval_event_id === reserved[0]);
  expect(committed).toHaveLength(1);
  return { missionId: committed[0]?.id as string, code: new URL(location).searchParams.get("code") as string, reserved };
}

/** A token endpoint request as the client, under one DPoP key, retried once with a nonce. */
async function token(dpop: { privateKey: CryptoKey; publicKey: CryptoKey }, params: Record<string, string>): Promise<{ status: number; body: Json }> {
  const jwk = await exportJWK(dpop.publicKey);
  const htu = `${issuer}/token`;
  const send = async (extra: Json = {}) =>
    fetch(htu, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu, htm: "POST", ...extra })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(dpop.privateKey),
      },
      body: new URLSearchParams({ ...params, client_assertion: await assertion(), client_assertion_type: JWT_BEARER }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Json };
}

/**
 * A Mission of the other client, created directly in the kernel store under
 * the shipped `service_owned` ledger source: its workload principal, activated by Dana.
 */
function otherMission(): { id: string; approval_event_id: string } {
  const created = as.kernel.approve({
    intent: { goal: "Reconcile the ledger", target_resources: [RESOURCE], expires_at: FAR_EXP },
    subject: { iss: issuer, sub: "agt_ledger_reconciler" },
    approver: { iss: issuer, sub: "dana" },
    clientId: OTHER,
    proposedAuthority: READ as AuthorityEntry[],
    approvalEventId: `apev_${crypto.randomUUID()}`,
  });
  return { id: created.id, approval_event_id: created.approval_event_id };
}

describe("the Mission Record endpoint's GET discloses approval_event_id only to the Mission's own client the deployment authorizes for it (@spec commitments#disclosure, #2095)", () => {
  it("carries to the authorized own client each Mission's recorded approval_event_id, the approval event its approval reserved, and never another Mission's (@spec commitments#disclosure, #2095)", async () => {
    const first = await approvedMission();
    const second = await approvedMission();
    expect(first.reserved).toHaveLength(1);
    expect(second.reserved).toHaveLength(1);
    expect(first.reserved[0]).not.toBe(second.reserved[0]);
    const authorization = await recordToken(CLIENT);
    // The first Mission is read after the second exists.
    for (const mission of [first, second]) {
      const recorded = as.kernel.get(mission.missionId)?.approval_event_id;
      expect(recorded).toBe(mission.reserved[0]);
      const res = await read(authorization, mission.missionId);
      expect(res.status, res.text).toBe(200);
      const view = JSON.parse(res.text) as Json;
      expect(view).toMatchObject({ id: mission.missionId, issuer, state: "active" });
      expect(view.approval_event_id, "the GET carried another approval event than the Mission's").toBe(recorded);
    }
  });

  it("omits approval_event_id for a client the deployment does not authorize for it, reading its own Mission (@spec commitments#disclosure, #2095)", async () => {
    const own = otherMission();
    const res = await read(await recordToken(OTHER), own.id);
    expect(res.status, res.text).toBe(200);
    const record = as.kernel.get(own.id);
    expect(JSON.parse(res.text)).toStrictEqual({ id: own.id, issuer, state: "active", expires_at: record?.expires_at });
    expect(res.text).not.toContain(own.approval_event_id);
  });

  it("answers not_found, with no approval_event_id, to a client reading a Mission it does not own, whatever fact the deployment authorizes it for (@spec commitments#disclosure, #2095)", async () => {
    const theirs = otherMission();
    const mine = await approvedMission();
    // The client authorized for approval_event_id reads the other client's Mission.
    const authorized = await read(await recordToken(CLIENT), theirs.id);
    expect(authorized.status, authorized.text).toBe(404);
    expect(JSON.parse(authorized.text)).toStrictEqual({ error: "not_found" });
    expect(authorized.text).not.toContain(theirs.approval_event_id);
    // The other client reads the authorized client's Mission.
    const other = await read(await recordToken(OTHER), mine.missionId);
    expect(other.status, other.text).toBe(404);
    expect(JSON.parse(other.text)).toStrictEqual({ error: "not_found" });
    expect(other.text).not.toContain(mine.reserved[0] as string);
  });
});

describe("the signed Mission Status Response and the operator carry no approval_event_id (@spec commitments#disclosure, #2095)", () => {
  it("the signed Mission Status Response to the client authorized for approval_event_id carries none (@spec commitments#disclosure, #2095)", async () => {
    const mission = await approvedMission();
    const event = as.kernel.get(mission.missionId)?.approval_event_id as string;
    expect(event).toBe(mission.reserved[0]);
    const authorization = await recordToken(CLIENT);
    // The JSON read carries it to this client.
    expect(JSON.parse((await read(authorization, mission.missionId)).text)).toMatchObject({ approval_event_id: event });
    const nonce = crypto.randomUUID();
    const signed = await read(authorization, mission.missionId, { accept: SIGNED, "mission-nonce": nonce });
    expect(signed.status, signed.text).toBe(200);
    const meta = (await (await fetch(`${issuer}/.well-known/oauth-authorization-server`)).json()) as Json;
    const jwks = createLocalJWKSet(await (await fetch(String(meta.jwks_uri))).json());
    const { payload } = await jwtVerify(signed.text, jwks, { issuer, audience: CLIENT, typ: "mission-status-response+jwt" });
    expect(payload).toMatchObject({ sub: CLIENT, nonce, mission: { id: mission.missionId, state: "active" } });
    expect(payload.mission).not.toHaveProperty("approval_event_id");
    expect(payload).not.toHaveProperty("approval_event_id");
    expect(JSON.stringify(payload)).not.toContain(event);
  });

  it("the operator's Basic credentials read nothing at the GET, and the operator's DELETE ends the Mission with an empty 204 (@spec commitments#disclosure, #2095)", async () => {
    const mission = await approvedMission();
    const event = mission.reserved[0] as string;
    const basic = `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}`;
    const refused = await read(basic, mission.missionId);
    expect(refused.status, refused.text).toBe(401);
    expect(refused.text).not.toContain(event);
    expect(refused.text).not.toContain("approval_event_id");
    const ended = await fetch(`${records}/${mission.missionId}`, { method: "DELETE", headers: { authorization: basic } });
    expect(ended.status).toBe(204);
    expect(await ended.text()).toBe("");
    expect(as.kernel.get(mission.missionId)?.termination?.reason).toBe("revoked");
  });
});

describe("no access token carries approval_event_id (@spec commitments#disclosure, #2095)", () => {
  it("neither the access token from the code nor the access token from refresh carries approval_event_id, nor does either token response, while the Mission Record GET does (@spec commitments#disclosure, #2095)", async () => {
    const mission = await approvedMission();
    const event = as.kernel.get(mission.missionId)?.approval_event_id as string;
    expect(event).toBe(mission.reserved[0]);
    expect(JSON.parse((await read(await recordToken(CLIENT), mission.missionId)).text)).toMatchObject({ approval_event_id: event });
    const dpop = await generateKeyPair("ES256", { extractable: true });
    const first = await token(dpop, { grant_type: "authorization_code", code: mission.code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE });
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const refreshed = await token(dpop, { grant_type: "refresh_token", refresh_token: String(first.body.refresh_token), resource: RESOURCE });
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    for (const response of [first.body, refreshed.body]) {
      const claims = decodeJwt(String(response.access_token));
      expect((claims.mission as Json).id).toBe(mission.missionId);
      expect(claims.mission).not.toHaveProperty("approval_event_id");
      expect(claims).not.toHaveProperty("approval_event_id");
      expect(JSON.stringify(claims)).not.toContain(event);
      expect(response).not.toHaveProperty("approval_event_id");
      expect(JSON.stringify(response)).not.toContain(event);
    }
  });
});
