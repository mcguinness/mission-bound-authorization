/**
 * @spec mission-base#mission-claim, mission-base#lineage, mission-base#record,
 * mission-base#approval (#2095): base witnesses on the minimal Mission Record
 * configuration, where the authorization-code approval is the only creation
 * path (no capability, no headless adjudication):
 *
 * - the access token from the code and from refresh each carry the `mission`
 *   claim with the Mission's `id` and `issuer`, and exactly the recorded
 *   Approved Authority as `authorization_details`;
 * - with two active Missions for one client, each refresh token refreshes
 *   only under the Mission that issued it, also after rotation;
 * - a terminated Mission's `termination` never changes: a DELETE's
 *   `revoked` survives the expiry clock, and an `expired` survives a DELETE
 *   and an RFC 7009 revocation;
 * - a repeated approval after the approval interaction's lifetime creates no
 *   second Mission and yields no grant.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { decodeJwt, importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const LIFETIME_S = 3600;
const SESSIONS = new ApprovalSessionStore();
const VERIFIER = "base-record-lineage-verifier-0123456789-0123456789-0123456789";
const OPERATOR = { id: "stop", secret: crypto.randomUUID() };
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } }];

type Json = Record<string, unknown>;

let as: BuiltAs;
let server: Server;
let issuer = "";
let records = "";
let clientKey: CryptoKey;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  records = `${issuer}/missions`;
  as = await buildAuthorizationServer({
    capabilities: new Set(),
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ ...OPERATOR, owners: [CLIENT] }],
    },
    issuer,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
  });
  server.on("request", as.provider.callback());
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server?.closeAllConnections();
  server?.close();
  controlledClock.restore();
});

const assertion = () =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey);

const basic = `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}`;

/** One approval: the Mission, its code, and a repeat of the same decision with the same session and cookies. */
async function approvedMission(): Promise<{ missionId: string; code: string; approvalEventId: string; repeat: () => Promise<Response> }> {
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
      mission_expires_in: String(LIFETIME_S),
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
  const decide = () =>
    fetch(`${issuer}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify({ decision: "approve", render_revision }),
    });
  res = await decide();
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code).toBeTruthy();
  const committed = as.kernel.allMissions().filter((m) => m.client_id === CLIENT && m.approval_event_id === `apev_${uid}`);
  expect(committed).toHaveLength(1);
  return { missionId: committed[0]?.id as string, code, approvalEventId: `apev_${uid}`, repeat: decide };
}

/** A token endpoint request as the client. */
async function token(params: Record<string, string>): Promise<{ status: number; body: Json }> {
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ ...params, client_assertion: await assertion(), client_assertion_type: JWT_BEARER }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

const redeem = (code: string) =>
  token({ grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE });
const refresh = (refreshToken: string) => token({ grant_type: "refresh_token", refresh_token: refreshToken, resource: RESOURCE });

/** The Mission Record as the endpoint serves it to the operator's DELETE and to the client's GET. */
async function recordToken(): Promise<string> {
  const res = await token({ grant_type: "client_credentials", resource: records, scope: "mission:read" });
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  return `Bearer ${String(res.body.access_token)}`;
}
async function served(id: string): Promise<Json> {
  const res = await fetch(`${records}/${encodeURIComponent(id)}`, { headers: { authorization: await recordToken() } });
  expect(res.status).toBe(200);
  return (await res.json()) as Json;
}
const end = (id: string) => fetch(`${records}/${encodeURIComponent(id)}`, { method: "DELETE", headers: { authorization: basic } });

describe("Mission-bound JWT access tokens and the grant lineage on the minimal Mission Record configuration (@spec mission-base#mission-claim, mission-base#lineage, #2095)", () => {
  it("the access token from the code and the access token from refresh each carry the mission claim with the Mission's id and issuer, and exactly the recorded Approved Authority as authorization_details (@spec mission-base#mission-claim, #2095)", async () => {
    const mission = await approvedMission();
    const first = await redeem(mission.code);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const refreshed = await refresh(String(first.body.refresh_token));
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    for (const response of [first.body, refreshed.body]) {
      const claims = decodeJwt(String(response.access_token));
      expect(claims.mission).toMatchObject({ id: mission.missionId, issuer });
      expect(claims.authorization_details).toEqual(as.kernel.get(mission.missionId)?.authority_set);
    }
  });

  it("with two active Missions for one client, each refresh token refreshes only under the Mission that issued it, and a rotated refresh token stays in its Mission's lineage (@spec mission-base#lineage, #2095)", async () => {
    const older = await approvedMission();
    const newer = await approvedMission();
    expect(older.missionId).not.toBe(newer.missionId);
    const olderTokens = await redeem(older.code);
    const newerTokens = await redeem(newer.code);
    expect(olderTokens.status).toBe(200);
    expect(newerTokens.status).toBe(200);
    const missionOf = (body: Json) => (decodeJwt(String(body.access_token)).mission as Json).id;
    const olderRt = String(olderTokens.body.refresh_token);
    const fromOlder = await refresh(olderRt);
    expect(fromOlder.status, JSON.stringify(fromOlder.body)).toBe(200);
    expect(missionOf(fromOlder.body)).toBe(older.missionId);
    const fromNewer = await refresh(String(newerTokens.body.refresh_token));
    expect(fromNewer.status, JSON.stringify(fromNewer.body)).toBe(200);
    expect(missionOf(fromNewer.body)).toBe(newer.missionId);
    // Past 70% of its lifetime a refresh token rotates.
    controlledClock.advance(Math.ceil(LIFETIME_S * 0.75) * 1000);
    const rotated = await refresh(olderRt);
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
    expect(typeof rotated.body.refresh_token).toBe("string");
    expect(rotated.body.refresh_token).not.toBe(olderRt);
    expect(missionOf(rotated.body)).toBe(older.missionId);
    const again = await refresh(String(rotated.body.refresh_token));
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    expect(missionOf(again.body)).toBe(older.missionId);
  });
});

describe("a terminated Mission's termination never changes on the minimal Mission Record configuration (@spec mission-base#record, #2095)", () => {
  it("a Mission ended by the record DELETE keeps its revoked termination after its expires_at passes and the expiry clock runs, and after a second DELETE (@spec mission-base#record, #2095)", async () => {
    const mission = await approvedMission();
    const tokens = await redeem(mission.code);
    expect(tokens.status).toBe(200);
    expect((await end(mission.missionId)).status).toBe(204);
    const ended = await served(mission.missionId);
    expect(ended).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    const stored = as.kernel.get(mission.missionId);
    controlledClock.advance((LIFETIME_S + 60) * 1000);
    as.kernel.applyExpiry(as.kernel.get(mission.missionId) as never);
    const refused = await refresh(String(tokens.body.refresh_token));
    expect(refused.status).toBe(400);
    expect(refused.body).not.toHaveProperty("access_token");
    expect((await end(mission.missionId)).status).toBe(204);
    expect(await served(mission.missionId)).toEqual(ended);
    expect(as.kernel.get(mission.missionId)).toEqual(stored);
  });

  it("a Mission ended by expiry keeps its expired termination after the record DELETE and an RFC 7009 revocation of its refresh token (@spec mission-base#record, #2095)", async () => {
    const mission = await approvedMission();
    const tokens = await redeem(mission.code);
    expect(tokens.status).toBe(200);
    controlledClock.advance((LIFETIME_S + 60) * 1000);
    as.kernel.applyExpiry(as.kernel.get(mission.missionId) as never);
    const ended = await served(mission.missionId);
    expect(ended).toMatchObject({ state: "terminated", termination: { reason: "expired" } });
    const stored = as.kernel.get(mission.missionId);
    expect(stored?.state).toBe("terminated");
    expect((await end(mission.missionId)).status).toBe(204);
    const revoked = await fetch(`${issuer}/token/revocation`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: String(tokens.body.refresh_token),
        token_type_hint: "refresh_token",
        client_assertion: await assertion(),
        client_assertion_type: JWT_BEARER,
      }).toString(),
    });
    expect(revoked.status).toBe(200);
    expect(await served(mission.missionId)).toEqual(ended);
    expect(as.kernel.get(mission.missionId)).toEqual(stored);
  });
});

describe("a repeated approval after the approval interaction's lifetime on the minimal Mission Record configuration (@spec mission-base#approval, #2095)", () => {
  it("a repeat of a completed approval after the interaction's lifetime is refused with no Location, creates no second Mission and yields no grant (@spec mission-base#approval, #2095)", async () => {
    const mission = await approvedMission();
    const before = as.kernel.allMissions().length;
    const saves = vi.spyOn(as.provider.Grant.prototype, "save");
    try {
      controlledClock.advance((LIFETIME_S + 120) * 1000);
      const res = await mission.repeat();
      // Refused: the interaction, and with it the approval session, has lapsed.
      expect([400, 401], await res.clone().text()).toContain(res.status);
      expect(res.headers.get("location")).toBeNull();
      expect(saves).not.toHaveBeenCalled();
    } finally {
      saves.mockRestore();
    }
    expect(as.kernel.allMissions().length).toBe(before);
    expect(as.kernel.allMissions().filter((m) => m.approval_event_id === mission.approvalEventId)).toHaveLength(1);
    // The first code stays the only one, and it is no longer redeemable past the Mission's expiry.
    const late = await redeem(mission.code);
    expect(late.body).not.toHaveProperty("access_token");
  });
});
