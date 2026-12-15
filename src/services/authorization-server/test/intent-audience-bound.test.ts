/**
 * @spec intent#ceiling (Audiences), #2095: the Mission Intent's audience
 * bound on the Mission Record configuration. No resource token for an
 * Intent-bound Mission is issued, at code redemption, refresh or the base's
 * Token Exchange, unless each audience is among the recorded
 * `target_resources`; this server's entry type defines no recipient member.
 *
 * The mapping here adds the service root above the payments resource as an
 * audience, so the mapping approves it for the payments entry while the
 * Intent names only the payments resource: without the bound, a token for the
 * service root is issued. The bound
 * is checked with the base's audience checks at code redemption, after
 * issuance gating at refresh, and at the opening of the exchange's subset
 * step; a request outside both the bound and the subset rule is refused
 * invalid_target.
 */

import type { Server } from "node:http";
import { CANONICAL_RESOURCE, SCOPE_PROJECTION } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 14965;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
/** The service root above the payments resource: an audience the Intent does not name. */
const ROOT = `${new URL(RESOURCE).origin}/`;
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const SESSIONS = new ApprovalSessionStore();
const VERIFIER = "intent-audience-bound-verifier-0123456789-0123456789";

const MAPPING = structuredClone(SCOPE_PROJECTION) as { audiences: Record<string, unknown> };
MAPPING.audiences[ROOT] = structuredClone(MAPPING.audiences[RESOURCE]);

/** The approved entry, and a requested one outside it (an action the Mission was not approved for). */
const READ = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] };
const BEYOND = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:remittance.send"] }];

type Reply = { status: number; body: Record<string, unknown> };

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
let dpopKeys: { privateKey: CryptoKey; publicKey: CryptoKey };

beforeAll(async () => {
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    issuer: ISSUER,
    scopeProjection: MAPPING as never,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  dpopKeys = await generateKeyPair("ES256", { extractable: true });
});

afterAll(() => {
  server?.close();
  controlledClock.restore();
});

const assertion = () =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);

/** A token endpoint request as the client, under its DPoP key, retried once with a nonce. */
async function token(params: Record<string, string> | URLSearchParams): Promise<Reply> {
  const body = new URLSearchParams(params);
  body.set("client_assertion", await assertion());
  body.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  const send = async (extra: Record<string, unknown> = {}) =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", ...extra })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpopKeys.publicKey) })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(dpopKeys.privateKey),
      },
      body: body.toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** PAR for both resources with an Intent naming only the payments resource, then approval: the Mission and its code. */
async function approvedCode(): Promise<{ missionId: string; code: string }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const form = new URLSearchParams({
    client_id: CLIENT,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: "S256",
    login_hint: "alice",
    mission_expires_in: "3600",
    mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    authorization_details: JSON.stringify([READ]),
    client_assertion: await assertion(),
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  });
  form.append("resource", RESOURCE);
  form.append("resource", ROOT);
  const par = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  const pushed = (await par.json()) as Record<string, unknown>;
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
  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: pushed.request_uri as string })}`, { redirect: "manual" });
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(SESSIONS, uid, cookie()), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const record = as.kernel.findByApprovalEvent(`apev_${uid}`);
  expect(record?.intent.target_resources).toEqual([RESOURCE]);
  // The mapping approves the service root for the payments entry: only the
  // Intent's bound keeps a token for it from being issued.
  expect(record?.approved_audiences).toEqual([[RESOURCE, ROOT]]);
  return { missionId: record?.id as string, code: new URL(location).searchParams.get("code") as string };
}

const redeem = (code: string, resource: string, details?: unknown[]) =>
  token({
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: VERIFIER,
    resource,
    ...(details ? { authorization_details: JSON.stringify(details) } : {}),
  });

const refresh = (refreshToken: string, resource: string, details?: unknown[]) =>
  token({
    grant_type: "refresh_token",
    refresh_token: refreshToken,
    resource,
    ...(details ? { authorization_details: JSON.stringify(details) } : {}),
  });

const exchange = (subjectToken: string, resource: string, details?: unknown[]) =>
  token({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    resource,
    ...(details ? { authorization_details: JSON.stringify(details) } : {}),
  });

/** An active Mission's first tokens, for the payments resource. */
async function issued(): Promise<{ missionId: string; accessToken: string; refreshToken: string }> {
  const { missionId, code } = await approvedCode();
  const first = await redeem(code, RESOURCE);
  expect(first.status, JSON.stringify(first.body)).toBe(200);
  return { missionId, accessToken: first.body.access_token as string, refreshToken: first.body.refresh_token as string };
}

/** The Mission's lifecycle facts a refusal must leave unchanged. */
const lifecycle = (missionId: string) => {
  const record = as.kernel.get(missionId) as { state: string; derivation_count?: number };
  return { state: record.state, derivation_count: record.derivation_count ?? 0 };
};


const refusedOutsideIntent = (reply: Reply) => {
  expect(reply.status, JSON.stringify(reply.body)).toBe(400);
  expect(reply.body.error, JSON.stringify(reply.body)).toBe("invalid_target");
  expect(reply.body).not.toHaveProperty("mission_error");
  expect(reply.body).not.toHaveProperty("mission_refusal");
  expect(String(reply.body.error_description)).toContain("target_resources");
};

describe("the Mission Intent's audience bound on the Mission Record configuration (@spec intent#ceiling, #2095)", () => {
  it("refuses invalid_target, at code redemption, a token for an audience the mapping approves but target_resources does not list, leaving the code usable and the Mission unchanged", async () => {
    const { missionId, code } = await approvedCode();
    const before = lifecycle(missionId);
    refusedOutsideIntent(await redeem(code, ROOT));
    expect(lifecycle(missionId)).toEqual(before);
    const retried = await redeem(code, RESOURCE);
    expect(retried.status, JSON.stringify(retried.body)).toBe(200);
    expect(decodeJwt(retried.body.access_token as string).aud).toBe(RESOURCE);
  });

  it("refuses invalid_target, at refresh under an active Mission, a token for an audience outside target_resources, leaving the refresh token usable and the Mission unchanged", async () => {
    const { missionId, refreshToken } = await issued();
    const before = lifecycle(missionId);
    refusedOutsideIntent(await refresh(refreshToken, ROOT));
    expect(lifecycle(missionId)).toEqual(before);
    const retried = await refresh(refreshToken, RESOURCE);
    expect(retried.status, JSON.stringify(retried.body)).toBe(200);
    expect(decodeJwt(retried.body.access_token as string).aud).toBe(RESOURCE);
  });

  it("refuses invalid_target, at the base's Token Exchange under an active Mission, a token for an audience outside target_resources", async () => {
    const { missionId, accessToken } = await issued();
    const before = lifecycle(missionId);
    refusedOutsideIntent(await exchange(accessToken, ROOT));
    expect(lifecycle(missionId)).toEqual(before);
    const within = await exchange(accessToken, RESOURCE);
    expect(within.status, JSON.stringify(within.body)).toBe(200);
    expect(decodeJwt(within.body.access_token as string).aud).toBe(RESOURCE);
  });

  it("refuses with invalid_target, not invalid_authorization_details, a request outside both the audience bound and the subset rule, at code redemption, refresh and Token Exchange", async () => {
    const { code } = await approvedCode();
    // The requested entry fails the subset rule on its own.
    const subsetOnly = await redeem(code, RESOURCE, BEYOND);
    expect(subsetOnly.body.error, JSON.stringify(subsetOnly.body)).toBe("invalid_authorization_details");
    refusedOutsideIntent(await redeem(code, ROOT, BEYOND));

    const { accessToken, refreshToken } = await issued();
    expect((await refresh(refreshToken, RESOURCE, BEYOND)).body.error).toBe("invalid_authorization_details");
    refusedOutsideIntent(await refresh(refreshToken, ROOT, BEYOND));
    expect((await exchange(accessToken, RESOURCE, BEYOND)).body.error).toBe("invalid_authorization_details");
    refusedOutsideIntent(await exchange(accessToken, ROOT, BEYOND));
  });

  it("refuses a refresh or a Token Exchange under an ended Mission by issuance gating first, with mission_error, when it also names an audience outside target_resources", async () => {
    const { missionId, accessToken, refreshToken } = await issued();
    // The Mission ends while its refresh token and access token stay unexpired and unrevoked.
    as.kernel.transition(missionId, "revoke");
    const refreshed = await refresh(refreshToken, ROOT);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(400);
    expect(refreshed.body).toMatchObject({ error: "invalid_grant", mission_error: "revoked" });
    const exchanged = await exchange(accessToken, ROOT);
    expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(400);
    expect(exchanged.body).toMatchObject({ error: "invalid_request", mission_error: "revoked" });
  });
});
