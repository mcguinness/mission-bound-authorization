/**
 * @spec mission-base#lineage, mission-base#lifecycle, mission-base#management
 * (#2095, D1409, D1411): a Mission's renewal form is fixed when it is
 * created, and a later change of the client's registration or of the Mission
 * Record policy restores nothing.
 *
 * The authorization server is rebuilt on the same file-backed kernel and the
 * same provider memory, with four clients changed between the two boots:
 *
 * - X, issued no refresh tokens and named by the policy with `mission:end`,
 *   is issued refresh tokens after. Its Mission approved before redeems after
 *   with no refresh token, renews by none, and X still ends it under the
 *   policy. Its Mission approved after is `refresh`.
 * - R, issued refresh tokens and not named, is issued none after. Its
 *   Mission approved before redeems after with a refresh token, which ends it
 *   by revocation, and R gets no new Mission.
 * - W, issued no refresh tokens and named, is no longer named after: the
 *   policy is withdrawn. Nothing is restored: an endpoint token W obtained
 *   before ends nothing, W obtains no new one, still receives no refresh
 *   token and gets no new Mission. An operator still ends W's Mission.
 * - E, issued no refresh tokens and named with exclusive control, keeps
 *   `mission:end` and the client credentials grant after, but its entry no
 *   longer states exclusive control. The withdrawal is respected: a
 *   client-wide DELETE needs that policy at the request, so E ends nothing,
 *   though its Mission keeps the form and the ending authorization recorded
 *   at creation. An operator still ends it, and E gets no new Mission.
 * - G, issued no refresh tokens and named, withdraws the client credentials
 *   grant from its registration, so the policy no longer names it either.
 *   Nothing re-adds the grant: G's endpoint token from before ends nothing
 *   and its token request is refused as a grant type its registration does
 *   not permit. A policy that still named G would refuse the build.
 * - K, issued no refresh tokens and named, rotates its key. K authenticates
 *   with the new key only and still ends its `none` Mission.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE } from "@mission/demo-data";
import { type CryptoKey, exportJWK, generateKeyPair, SignJWT } from "jose";
import { setStorage } from "oidc-provider/lib/adapters/memory_adapter.js";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const REDIRECT_URI = "http://localhost:9999/cb";
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const VERIFIER = "renewal-form-fixed-verifier-0123456789-0123456789-0123456";
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } }];
const SESSIONS = new ApprovalSessionStore();
/** No sweep runs on its own here. */
const NO_SWEEP = { every: () => ({}), clear: () => {} };
const X = "renewal-fixed-x";
const R = "renewal-fixed-r";
const W = "renewal-fixed-w";
const K = "renewal-fixed-k";
const G = "renewal-fixed-g";
const E = "renewal-fixed-e";
const WITH_REFRESH = ["authorization_code", "refresh_token"];
const WITHOUT_REFRESH = ["authorization_code"];
/** The grant that obtains an endpoint token: a client the policy names lists it itself. */
const CC = "client_credentials";
const OPERATOR = { id: "renewal-fixed-stop", secret: crypto.randomUUID() };

type Json = Record<string, unknown>;
/** One client as a boot registers it: its grant types, its signing key's id, and whether the policy names it with mission:end. */
/**
 * One client as a boot registers it: its grant types, its signing key's id,
 * whether the policy names it with mission:end, and whether that entry states
 * its exclusive control (by default wherever it is named).
 */
type Setup = { grantTypes: string[]; kid: string; ends: boolean; exclusive?: boolean };

const root = mkdtempSync(join(tmpdir(), "renewal-form-fixed-"));
const file = join(root, "kernel.db");
const memory = new Map<string, unknown>();
/** Signing keys by kid, each kid `${clientId}-${n}`. */
const keys = new Map<string, CryptoKey>();
const publicJwks = new Map<string, Json>();
/** The kid each client signs its assertions with now. */
const signing = new Map<string, string>();
let server: Server;
let issuer = "";
let as: BuiltAs | undefined;
let handler: ((req: IncomingMessage, res: ServerResponse) => void) | undefined;

async function newKey(kid: string): Promise<void> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  keys.set(kid, pair.privateKey as CryptoKey);
  publicJwks.set(kid, { ...(await exportJWK(pair.publicKey)), kid, alg: "ES256", use: "sig" });
}

/** Start the AS on the kernel file with these clients. */
async function boot(setups: Record<string, Setup>): Promise<BuiltAs> {
  const registration = (clientId: string, setup: Setup) => ({
    client_id: clientId,
    client_name: clientId,
    grant_types: setup.grantTypes,
    response_types: ["code"],
    redirect_uris: [REDIRECT_URI],
    token_endpoint_auth_method: "private_key_jwt",
    token_endpoint_auth_signing_alg: "ES256",
    authorization_details_types: ["mission_resource_access"],
    jwks: { keys: [publicJwks.get(setup.kid)] },
  });
  for (const [clientId, setup] of Object.entries(setups)) signing.set(clientId, setup.kid);
  const built = await buildAuthorizationServer({
    issuer,
    capabilities: new Set(),
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    missionRecords: {
      clients: Object.entries(setups)
        .filter(([, setup]) => setup.ends)
        .map(([id, setup]) => ({ id, scopes: ["mission:end" as const], exclusiveControl: setup.exclusive ?? true })),
      operators: [{ ...OPERATOR, owners: Object.keys(setups) }],
    },
    kernelStore: { file },
    expirySweep: { timers: NO_SWEEP },
    testClients: Object.entries(setups).map(([clientId, setup]) => registration(clientId, setup)),
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), ...Object.keys(setups)] } : e,
      ),
    },
  } as never);
  handler = built.provider.callback();
  as = built;
  return built;
}

/** Close the AS and its kernel; the provider memory and the kernel file stay. */
function shutdown(): void {
  if (!as) return;
  server.closeAllConnections();
  as.suspensionScheduler?.stop();
  as.kernel.close();
  as = undefined;
  handler = undefined;
}

/** A client assertion as `clientId`, signed with the key `kid`, by default the one it signs with now. */
const assertion = (clientId: string, kid = signing.get(clientId) as string) =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(keys.get(kid) as CryptoKey);

async function token(clientId: string, params: Record<string, string>, kid?: string): Promise<{ status: number; body: Json }> {
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ ...params, client_assertion: await assertion(clientId, kid), client_assertion_type: JWT_BEARER }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

/** A pushed authorization request for a Mission as `clientId`. */
async function push(clientId: string): Promise<{ status: number; body: Json }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const par = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_expires_in: "3600",
      mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
      authorization_details: JSON.stringify(READ),
      client_assertion: await assertion(clientId),
      client_assertion_type: JWT_BEARER,
    }).toString(),
  });
  return { status: par.status, body: (await par.json()) as Json };
}

/** PAR, Bob approving for Alice, and the code, not redeemed. */
async function approved(clientId: string): Promise<{ missionId: string; code: string }> {
  const { status, body: pushed } = await push(clientId);
  expect(status, JSON.stringify(pushed)).toBe(201);
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: clientId, request_uri: pushed.request_uri as string })}`, {
    redirect: "manual",
  });
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(SESSIONS, uid, cookie()), "content-type": "application/json" };
  const render_revision = await renderedRevision(issuer, uid, headers);
  res = await fetch(`${issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  const committed = (as as BuiltAs).kernel.allMissions().filter((m) => m.client_id === clientId && m.approval_event_id === `apev_${uid}`);
  expect(committed).toHaveLength(1);
  return { missionId: committed[0]?.id as string, code };
}

const redeem = (clientId: string, code: string) =>
  token(clientId, { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE });

/** An endpoint token for ending Missions, by the client credentials grant, as `clientId`. */
async function endingToken(clientId: string, kid?: string): Promise<string> {
  const res = await token(clientId, { grant_type: "client_credentials", resource: `${issuer}/missions`, scope: "mission:end" }, kid);
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  expect(res.body.scope).toBe("mission:end");
  return `Bearer ${String(res.body.access_token)}`;
}

const end = (id: string, authorization: string) =>
  fetch(`${issuer}/missions/${encodeURIComponent(id)}`, { method: "DELETE", headers: { authorization } });

const GRANT_TYPE_NOT_ALLOWED = { error: "invalid_request", error_description: "requested grant type is not allowed for this client" };

/** Missions approved before the change, and after it. */
let x1: { missionId: string; code: string };
let r1: { missionId: string; code: string };
let w1: { missionId: string; code: string };
let k1: { missionId: string; code: string };
let g1: { missionId: string; code: string };
let e1: { missionId: string; code: string };
let x2: { missionId: string; code: string };
/** First token responses: X's and R's redeemed after the change, W's and K's before it. */
let x1First: { status: number; body: Json };
let r1First: { status: number; body: Json };
let w1First: { status: number; body: Json };
let k1First: { status: number; body: Json };
/** The endpoint tokens W and G obtained while the policy named them. */
let wEnds: string;
let gEnds: string;

beforeAll(async () => {
  for (const kid of [`${X}-1`, `${R}-1`, `${W}-1`, `${K}-1`, `${K}-2`, `${G}-1`, `${E}-1`]) await newKey(kid);
  setStorage(memory);
  server = createServer((req, res) => {
    if (handler) handler(req, res);
    else {
      res.statusCode = 503;
      res.end();
    }
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  // Before the change.
  await boot({
    [X]: { grantTypes: [...WITHOUT_REFRESH, CC], kid: `${X}-1`, ends: true },
    [R]: { grantTypes: WITH_REFRESH, kid: `${R}-1`, ends: false },
    [W]: { grantTypes: [...WITHOUT_REFRESH, CC], kid: `${W}-1`, ends: true },
    [K]: { grantTypes: [...WITHOUT_REFRESH, CC], kid: `${K}-1`, ends: true },
    [G]: { grantTypes: [...WITHOUT_REFRESH, CC], kid: `${G}-1`, ends: true },
    [E]: { grantTypes: [...WITHOUT_REFRESH, CC], kid: `${E}-1`, ends: true },
  });
  x1 = await approved(X);
  r1 = await approved(R);
  w1 = await approved(W);
  w1First = await redeem(W, w1.code);
  wEnds = await endingToken(W);
  k1 = await approved(K);
  k1First = await redeem(K, k1.code);
  g1 = await approved(G);
  gEnds = await endingToken(G);
  e1 = await approved(E);
  shutdown();
  // After it, on the same kernel and provider memory.
  await boot({
    [X]: { grantTypes: [...WITH_REFRESH, CC], kid: `${X}-1`, ends: true },
    [R]: { grantTypes: WITHOUT_REFRESH, kid: `${R}-1`, ends: false },
    [W]: { grantTypes: [...WITHOUT_REFRESH, CC], kid: `${W}-1`, ends: false },
    [K]: { grantTypes: [...WITHOUT_REFRESH, CC], kid: `${K}-2`, ends: true },
    [G]: { grantTypes: WITHOUT_REFRESH, kid: `${G}-1`, ends: false },
    [E]: { grantTypes: [...WITHOUT_REFRESH, CC], kid: `${E}-1`, ends: true, exclusive: false },
  });
  x1First = await redeem(X, x1.code);
  r1First = await redeem(R, r1.code);
  x2 = await approved(X);
});

afterAll(() => {
  shutdown();
  server?.close();
  rmSync(root, { recursive: true, force: true });
  controlledClock.restore();
});

describe("a renewal form fixed at creation, across a later registration change (@spec mission-base#lineage, mission-base#lifecycle, #2095, D1409, D1411)", () => {
  it("adding refresh_token to the registration keeps a none Mission none: its first token response after the change carries no refresh token, a refresh issues nothing, and the client still ends it under the policy, while a Mission created after the change is refresh (@spec mission-base#lineage, #2095, D1411)", async () => {
    const kernel = (as as BuiltAs).kernel;
    expect(x1First.status, JSON.stringify(x1First.body)).toBe(200);
    expect(x1First.body.mission_id).toBe(x1.missionId);
    expect(x1First.body).not.toHaveProperty("refresh_token");
    expect(kernel.renewalOf(x1.missionId)).toEqual({ form: "none", ending: { client_id: X, breadth: "client-wide" } });
    // No refresh token of its own: a refresh naming its access token issues nothing.
    const renewal = await token(X, { grant_type: "refresh_token", refresh_token: String(x1First.body.access_token) });
    expect(renewal.status, JSON.stringify(renewal.body)).toBe(400);
    expect(renewal.body.error).toBe("invalid_grant");
    expect(renewal.body).not.toHaveProperty("access_token");
    // A Mission created after the change takes the new registration.
    const x2First = await redeem(X, x2.code);
    expect(x2First.status, JSON.stringify(x2First.body)).toBe(200);
    expect(typeof x2First.body.refresh_token).toBe("string");
    expect(kernel.renewalOf(x2.missionId)).toEqual({ form: "refresh" });
    // X still ends its none Mission under the policy.
    const ended = await end(x1.missionId, await endingToken(X));
    expect(ended.status, await ended.clone().text()).toBe(204);
    expect(kernel.get(x1.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });

  it("removing refresh_token from the registration leaves a refresh Mission its refresh token, which ends it by revocation, and the client, now issued none and not named by the policy, gets no new Mission (@spec mission-base#lineage, #2095, D1411)", async () => {
    const kernel = (as as BuiltAs).kernel;
    expect(r1First.status, JSON.stringify(r1First.body)).toBe(200);
    expect(r1First.body.mission_id).toBe(r1.missionId);
    expect(typeof r1First.body.refresh_token).toBe("string");
    expect(kernel.renewalOf(r1.missionId)).toEqual({ form: "refresh" });
    const before = kernel.allMissions().length;
    const pushed = await push(R);
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(400);
    expect(pushed.body.error).toBe("unauthorized_client");
    expect(kernel.allMissions()).toHaveLength(before);
    // The registration no longer admits the refresh grant, so the token
    // endpoint refuses a refresh; the refresh token still ends the Mission by
    // RFC 7009 revocation.
    const refresh = await token(R, { grant_type: "refresh_token", refresh_token: String(r1First.body.refresh_token) });
    expect(refresh.status, JSON.stringify(refresh.body)).toBe(400);
    expect(refresh.body).toEqual(GRANT_TYPE_NOT_ALLOWED);
    const metadata = (await (await fetch(`${issuer}/.well-known/oauth-authorization-server`)).json()) as Json;
    const revocation = await fetch(String(metadata.revocation_endpoint), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: String(r1First.body.refresh_token),
        token_type_hint: "refresh_token",
        client_assertion: await assertion(R),
        client_assertion_type: JWT_BEARER,
      }).toString(),
    });
    expect(revocation.status, await revocation.clone().text()).toBe(200);
    expect(kernel.get(r1.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });

  it("withdrawing the policy restores nothing: an endpoint token issued before the withdrawal ends nothing, the client obtains no new endpoint token, still receives no refresh token and gets no new Mission, and an operator still ends the Mission (@spec mission-base#lifecycle, mission-base#management, #2095, D1411)", async () => {
    const kernel = (as as BuiltAs).kernel;
    expect(w1First.status, JSON.stringify(w1First.body)).toBe(200);
    expect(w1First.body).not.toHaveProperty("refresh_token");
    // The endpoint token from before the withdrawal: the uniform 404, as for an unknown Mission.
    const refused = await end(w1.missionId, wEnds);
    const unknown = await end("mission-that-does-not-exist", wEnds);
    expect(refused.status, await refused.clone().text()).toBe(404);
    expect(await refused.text()).toBe(await unknown.text());
    expect(kernel.get(w1.missionId)?.state).toBe("active");
    // No new endpoint token: its registration still permits the client
    // credentials grant, but only the policy gives the endpoint's scope values.
    const again = await token(W, { grant_type: "client_credentials", resource: `${issuer}/missions`, scope: "mission:end" });
    expect(again.status, JSON.stringify(again.body)).toBe(400);
    expect(again.body.error).toBe("invalid_target");
    expect(again.body).not.toHaveProperty("access_token");
    // Still no refresh token, and the form recorded at creation.
    const renewal = await token(W, { grant_type: "refresh_token", refresh_token: String(w1First.body.access_token) });
    expect(renewal.status, JSON.stringify(renewal.body)).toBe(400);
    expect(renewal.body).toEqual(GRANT_TYPE_NOT_ALLOWED);
    expect(kernel.renewalOf(w1.missionId)).toEqual({ form: "none", ending: { client_id: W, breadth: "client-wide" } });
    // No new Mission.
    const pushed = await push(W);
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(400);
    expect(pushed.body.error).toBe("unauthorized_client");
    expect(kernel.get(w1.missionId)?.state).toBe("active");
    // An operator the deployment authorizes still ends it.
    const basic = `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}`;
    const stopped = await end(w1.missionId, basic);
    expect(stopped.status, await stopped.clone().text()).toBe(204);
    expect(kernel.get(w1.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });

  it("credential rotation: after the client's registration replaces its key, the old key no longer authenticates and the client, with its new key, still ends its none Mission (@spec mission-base#lifecycle, #2095, D1411)", async () => {
    const kernel = (as as BuiltAs).kernel;
    expect(k1First.status, JSON.stringify(k1First.body)).toBe(200);
    expect(k1First.body).not.toHaveProperty("refresh_token");
    const old = await token(K, { grant_type: "client_credentials", resource: `${issuer}/missions`, scope: "mission:end" }, `${K}-1`);
    expect(old.status, JSON.stringify(old.body)).toBe(401);
    expect(old.body.error).toBe("invalid_client");
    const ended = await end(k1.missionId, await endingToken(K));
    expect(ended.status, await ended.clone().text()).toBe(204);
    expect(kernel.get(k1.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });

  it("withdrawing the client credentials grant from a registration is not undone: the endpoint token from before ends nothing, the token request is refused as a grant type the registration does not permit, and a policy that still named the client refuses the build (@spec mission-base#lifecycle, mission-base#management, #2095, D1411)", async () => {
    const kernel = (as as BuiltAs).kernel;
    expect(kernel.renewalOf(g1.missionId)).toEqual({ form: "none", ending: { client_id: G, breadth: "client-wide" } });
    const refused = await end(g1.missionId, gEnds);
    expect(refused.status, await refused.clone().text()).toBe(404);
    expect(kernel.get(g1.missionId)?.state).toBe("active");
    const again = await token(G, { grant_type: "client_credentials", resource: `${issuer}/missions`, scope: "mission:end" });
    expect(again.status, JSON.stringify(again.body)).toBe(400);
    expect(again.body).toEqual(GRANT_TYPE_NOT_ALLOWED);
    // The server adds no grant type to a registration: a policy naming a
    // client whose registration lacks the grant is refused at build.
    await expect(
      buildAuthorizationServer({
        issuer: "http://127.0.0.1:1",
        capabilities: new Set(),
        serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
        missionRecords: { clients: [{ id: G, scopes: ["mission:end"], exclusiveControl: true }], operators: [{ ...OPERATOR, owners: [G] }] },
        testClients: [
          {
            client_id: G,
            grant_types: WITHOUT_REFRESH,
            response_types: ["code"],
            redirect_uris: [REDIRECT_URI],
            token_endpoint_auth_method: "private_key_jwt",
            token_endpoint_auth_signing_alg: "ES256",
            jwks: { keys: [publicJwks.get(`${G}-1`)] },
          },
        ],
      } as never),
    ).rejects.toThrow(`record access for client ${G} requires its registration to list the client_credentials grant type`);
  });

  it("withdrawing exclusive control is respected: the client, keeping mission:end and the client credentials grant, ends nothing, the uniform 404, its none Mission keeps the form and ending authorization recorded at creation, an operator still ends it, and the client gets no new none Mission (@spec mission-base#lifecycle, mission-base#management, #2095, D1411, D1413)", async () => {
    const kernel = (as as BuiltAs).kernel;
    expect(kernel.renewalOf(e1.missionId)).toEqual({ form: "none", ending: { client_id: E, breadth: "client-wide" } });
    const before = kernel.allMissions().length;
    const pushed = await push(E);
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(400);
    expect(pushed.body.error).toBe("unauthorized_client");
    expect(kernel.allMissions()).toHaveLength(before);
    // The mechanism stays: the policy still gives E an endpoint token with mission:end.
    const ending = await endingToken(E);
    const refused = await end(e1.missionId, ending);
    const unknown = await end("mission-that-does-not-exist", ending);
    expect(refused.status, await refused.clone().text()).toBe(404);
    expect(await refused.text()).toBe(await unknown.text());
    expect(kernel.get(e1.missionId)?.state).toBe("active");
    expect(kernel.renewalOf(e1.missionId)).toEqual({ form: "none", ending: { client_id: E, breadth: "client-wide" } });
    // An operator the deployment authorizes still ends it.
    const basic = `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}`;
    const stopped = await end(e1.missionId, basic);
    expect(stopped.status, await stopped.clone().text()).toBe(204);
    expect(kernel.get(e1.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });
});
