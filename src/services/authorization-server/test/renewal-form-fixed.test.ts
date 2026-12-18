/**
 * @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409): a
 * Mission's renewal form is fixed when it is created and never changes, and
 * the ending authorization recorded for its client belongs to that Mission only.
 *
 * The authorization server is rebuilt on the same file-backed kernel and the
 * same provider memory, with two client registrations changed: X, issued no
 * refresh tokens before, is issued them after; Y the reverse. Each client's
 * Mission approved before the change redeems its code after it:
 *
 * - X's Mission was created `none`: its first token response carries no
 *   refresh token, and X still ends it with its recorded ending authorization.
 * - Y's Mission was created `refresh`: its first token response carries a
 *   refresh token, which ends it by revocation, and it holds no ending authorization.
 *   Y's registration no longer admits the refresh grant, so the token
 *   endpoint refuses a refresh with it.
 *
 * Missions created after the change take the new registrations, so each
 * client then holds Missions of both forms, and its ending authorization ends only
 * the Mission it was recorded for.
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
const Y = "renewal-fixed-y";
const WITH_REFRESH = ["authorization_code", "refresh_token"];
const WITHOUT_REFRESH = ["authorization_code"];

type Json = Record<string, unknown>;

const root = mkdtempSync(join(tmpdir(), "renewal-form-fixed-"));
const file = join(root, "kernel.db");
const memory = new Map<string, unknown>();
const keys = new Map<string, CryptoKey>();
const publicJwks = new Map<string, Json>();
let server: Server;
let issuer = "";
let as: BuiltAs | undefined;
let handler: ((req: IncomingMessage, res: ServerResponse) => void) | undefined;

/** Start the AS on the kernel file with these registrations for X and Y. */
async function boot(x: string[], y: string[]): Promise<BuiltAs> {
  const registration = (clientId: string, grantTypes: string[]) => ({
    client_id: clientId,
    client_name: clientId,
    grant_types: grantTypes,
    response_types: ["code"],
    redirect_uris: [REDIRECT_URI],
    token_endpoint_auth_method: "private_key_jwt",
    token_endpoint_auth_signing_alg: "ES256",
    authorization_details_types: ["mission_resource_access"],
    jwks: { keys: [publicJwks.get(clientId)] },
  });
  const built = await buildAuthorizationServer({
    issuer,
    capabilities: new Set(),
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    missionRecords: { clients: [], operators: [{ id: "renewal-fixed-stop", secret: crypto.randomUUID(), owners: [X, Y] }] },
    kernelStore: { file },
    expirySweep: { timers: NO_SWEEP },
    testClients: [registration(X, x), registration(Y, y)],
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), X, Y] } : e)),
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

const assertion = (clientId: string) =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${clientId}-auth` })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(keys.get(clientId) as CryptoKey);

async function token(clientId: string, params: Record<string, string>): Promise<{ status: number; body: Json }> {
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ ...params, client_assertion: await assertion(clientId), client_assertion_type: JWT_BEARER }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

/** PAR, Bob approving for Alice, and the code, not redeemed. */
async function approved(clientId: string): Promise<{ missionId: string; code: string }> {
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

async function endingToken(clientId: string): Promise<string> {
  const res = await token(clientId, { grant_type: "client_credentials", resource: `${issuer}/missions`, scope: "mission:end" });
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  expect(res.body.scope).toBe("mission:end");
  return `Bearer ${String(res.body.access_token)}`;
}

const end = (id: string, authorization: string) =>
  fetch(`${issuer}/missions/${encodeURIComponent(id)}`, { method: "DELETE", headers: { authorization } });

/** Missions approved before the change, and after it. */
let x1: { missionId: string; code: string };
let y1: { missionId: string; code: string };
let x2: { missionId: string; code: string };
let y2: { missionId: string; code: string };
/** The first token responses of X's and Y's Missions approved before the change, redeemed after it. */
let x1First: { status: number; body: Json };
let y1First: { status: number; body: Json };

beforeAll(async () => {
  for (const clientId of [X, Y]) {
    const pair = await generateKeyPair("ES256", { extractable: true });
    keys.set(clientId, pair.privateKey as CryptoKey);
    publicJwks.set(clientId, { ...(await exportJWK(pair.publicKey)), kid: `${clientId}-auth`, alg: "ES256", use: "sig" });
  }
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

  // Before: X is issued no refresh tokens, Y is.
  await boot(WITHOUT_REFRESH, WITH_REFRESH);
  x1 = await approved(X);
  y1 = await approved(Y);
  shutdown();
  // After: the reverse, on the same kernel and provider memory.
  await boot(WITH_REFRESH, WITHOUT_REFRESH);
  x1First = await redeem(X, x1.code);
  y1First = await redeem(Y, y1.code);
  x2 = await approved(X);
  y2 = await approved(Y);
});

afterAll(() => {
  shutdown();
  server?.close();
  rmSync(root, { recursive: true, force: true });
  controlledClock.restore();
});

describe("a renewal form fixed at creation, across a change of the client's registration (@spec mission-base#lineage, mission-base#lifecycle, #2095, D1409)", () => {
  it("a client's ending authorization ends only the Mission it was recorded for: the same client's Mission with none recorded gets the uniform 404 and stays active (@spec mission-base#lifecycle, #2095, D1409)", async () => {
    const kernel = (as as BuiltAs).kernel;
    // Y holds an ending authorization for y2, none for y1; X holds one for x1, none for x2.
    for (const [clientId, other, own] of [
      [Y, y1.missionId, y2.missionId],
      [X, x2.missionId, x1.missionId],
    ] as const) {
      const authorization = await endingToken(clientId);
      const refused = await end(other, authorization);
      const unknown = await end("mission-that-does-not-exist", authorization);
      expect(refused.status, clientId).toBe(404);
      expect(await refused.text(), clientId).toBe(await unknown.text());
      expect(kernel.get(other)?.state, clientId).toBe("active");
      const ended = await end(own, authorization);
      expect(ended.status, clientId).toBe(204);
      expect(kernel.get(own)?.state, clientId).toBe("terminated");
    }
  });

  it("a later registration change gives a none Mission no refresh token and leaves its ending authorization, and leaves a refresh Mission its refresh token and no ending authorization (@spec mission-base#lineage, #2095, D1409)", async () => {
    const kernel = (as as BuiltAs).kernel;
    // X's Mission, created `none`, now under a registration issued refresh tokens.
    expect(x1First.status, JSON.stringify(x1First.body)).toBe(200);
    expect(x1First.body.mission_id).toBe(x1.missionId);
    expect(x1First.body).not.toHaveProperty("refresh_token");
    expect(kernel.renewalOf(x1.missionId)).toEqual({ form: "none", ending: { client_id: X } });
    // No refresh token of its own: a refresh naming its access token issues nothing.
    const renewal = await token(X, { grant_type: "refresh_token", refresh_token: String(x1First.body.access_token) });
    expect(renewal.status, JSON.stringify(renewal.body)).toBe(400);
    expect(renewal.body.error).toBe("invalid_grant");
    expect(renewal.body).not.toHaveProperty("access_token");
    // Y's Mission, created `refresh`, now under a registration issued none.
    expect(y1First.status, JSON.stringify(y1First.body)).toBe(200);
    expect(y1First.body.mission_id).toBe(y1.missionId);
    expect(typeof y1First.body.refresh_token).toBe("string");
    expect(kernel.renewalOf(y1.missionId)).toEqual({ form: "refresh" });
    // Missions created after the change take the new registrations.
    expect(kernel.renewalOf(x2.missionId)).toEqual({ form: "refresh" });
    expect(kernel.renewalOf(y2.missionId)).toEqual({ form: "none", ending: { client_id: Y } });
    // X still ends its `none` Mission with the grant recorded at its creation.
    const xEnds = await endingToken(X);
    const ended = await end(x1.missionId, xEnds);
    expect(ended.status, await ended.clone().text()).toBe(204);
    expect(kernel.get(x1.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    // Y's `refresh` Mission gained no ending authorization: Y's token for its later Mission does not end it.
    const yEnds = await endingToken(Y);
    const refused = await end(y1.missionId, yEnds);
    expect(refused.status).toBe(404);
    expect(kernel.get(y1.missionId)?.state).toBe("active");
    // Y's registration no longer admits the refresh grant, so the token
    // endpoint refuses a refresh; the refresh token still ends the Mission by
    // RFC 7009 revocation.
    const refresh = await token(Y, { grant_type: "refresh_token", refresh_token: String(y1First.body.refresh_token) });
    expect(refresh.status, JSON.stringify(refresh.body)).toBe(400);
    expect(refresh.body).toEqual({ error: "invalid_request", error_description: "requested grant type is not allowed for this client" });
    const metadata = (await (await fetch(`${issuer}/.well-known/oauth-authorization-server`)).json()) as Json;
    const revocation = await fetch(String(metadata.revocation_endpoint), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: String(y1First.body.refresh_token),
        token_type_hint: "refresh_token",
        client_assertion: await assertion(Y),
        client_assertion_type: JWT_BEARER,
      }).toString(),
    });
    expect(revocation.status, await revocation.clone().text()).toBe(200);
    expect(kernel.get(y1.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });
});
