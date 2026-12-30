/**
 * @spec mission-base#gating, mission-base#lifecycle (#2095, owner ruling
 * D1379 (4)): a Mission is an approval independent of the browser session,
 * so an OIDC logout revokes no Mission lineage. oidc-provider ties a grant to
 * the End-User session two ways: a session-bound code makes its tokens expire
 * with the session (`expiresWithSession`), and RP-initiated logout revokes
 * the session's grants that do not persist logout (`persistsLogout`, set only
 * where the code is not session-bound). A Mission-bound code is not
 * session-bound, so after logout the Mission's refresh token still refreshes,
 * the Mission stays active with its recorded state, and the client still ends
 * the Mission by revoking its refresh token (RFC 7009). A grant with no
 * Mission keeps oidc-provider's behavior: logout revokes it.
 *
 * The file runs on a controlled clock (D1091).
 */
import type { Server } from "node:http";
import { TOPOLOGY } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  type ProviderCapability,
} from "../src/index.js";
import { browserApprovalHeaders, renderedRevision, REPORTS_READ_ONLY_POLICY, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15541;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "logout-mission-continues-verifier-0123456789-0123456789";
const PLAIN = TOPOLOGY.resources.plainRs;
const SESSIONS = new ApprovalSessionStore();
const FORM = { "content-type": "application/x-www-form-urlencoded" };
const ALICE = { sub: "alice", acr: "mfa" };
/** The Mission's client. */
const AGENT = "ap-agent";
/** A second registered client, whose session slot never holds a Mission grant here. */
const ORDINARY = "ledger-reconciler";

let as: BuiltAs;
let server: Server;
const clientKeys = new Map<string, CryptoKey>();

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    // Alice approves her own reports Mission with `openid`, so the reports
    // ceiling holds the read alone (D37, D1498; REPORTS_READ_ONLY_POLICY).
    derivationPolicy: REPORTS_READ_ONLY_POLICY,
    capabilities: new Set<ProviderCapability>(ALL_PROVIDER_CAPABILITIES),
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  clientKeys.set(AGENT, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
  clientKeys.set(ORDINARY, (await importJWK(as.ledgerReconcilerClientJwk as never, "ES256")) as CryptoKey);
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  controlledClock.restore();
});

type Keys = { privateKey: CryptoKey; jwk: JWK };
const newKeys = async (): Promise<Keys> => {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
};

const clientAuth = async (clientId: string): Promise<Record<string, string>> => ({
  client_assertion: await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${clientId}-auth` })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKeys.get(clientId) as CryptoKey),
  client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
});

type TokenResponse = { status: number; body: Record<string, unknown> };

/** A DPoP-bound token request as `clientId` (one nonce retry). */
async function tokenRequest(clientId: string, params: Record<string, string>, keys: Keys): Promise<TokenResponse> {
  const htu = `${ISSUER}/token`;
  const proof = (nonce?: string) =>
    new SignJWT({ htu, htm: "POST", ...(nonce ? { nonce } : {}) })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: keys.jwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(keys.privateKey);
  const send = async (nonce?: string) =>
    fetch(htu, {
      method: "POST",
      headers: { ...FORM, dpop: await proof(nonce) },
      body: new URLSearchParams({ ...params, ...(await clientAuth(clientId)) }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** RFC 7009 revocation of `refreshToken` by `clientId`. */
async function revoke(clientId: string, refreshToken: string): Promise<number> {
  const res = await fetch(`${ISSUER}/token/revocation`, {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({ token: refreshToken, token_type_hint: "refresh_token", ...(await clientAuth(clientId)) }).toString(),
  });
  return res.status;
}

type Jar = Map<string, string>;
const cookieOf = (jar: Jar) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
const keep = (jar: Jar, res: Response) => {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
};
const hidden = (html: string, name: string): string => {
  const m = new RegExp(`name="${name}" value="([^"]*)"`).exec(html);
  if (!m) throw new Error(`no ${name} input in ${html.slice(0, 400)}`);
  return m[1] as string;
};

const CHALLENGE = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");

/** A pushed authorization request as `clientId`: a Mission submission when `goal` is given, an ordinary request otherwise. */
async function push(clientId: string, goal?: string): Promise<string> {
  const pushed = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: PLAIN,
      scope: "openid",
      code_challenge: CHALLENGE,
      code_challenge_method: "S256",
      ...(goal !== undefined
        ? { mission_intent: JSON.stringify({ intent: { goal, target_resources: [PLAIN], expires_at: FIXTURE_EXPIRES_AT } }) }
        : {}),
      ...(await clientAuth(clientId)),
    }).toString(),
  });
  expect(pushed.status).toBe(201);
  return ((await pushed.json()) as { request_uri: string }).request_uri;
}

/** Follow the AS's redirects in `jar` to the client's redirect, and return its code. */
async function codeAt(res: Response, jar: Jar): Promise<string> {
  keep(jar, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    const next = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, next);
    location = next.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  return code;
}

const redeem = (clientId: string, code: string, keys: Keys) =>
  tokenRequest(clientId, { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: PLAIN }, keys);

const refresh = (clientId: string, refreshToken: string, keys: Keys) =>
  tokenRequest(clientId, { grant_type: "refresh_token", refresh_token: refreshToken, resource: PLAIN }, keys);

interface Lineage {
  missionId: string;
  grantId: string;
  refreshToken: string;
  keys: Keys;
  jar: Jar;
}

/**
 * A Mission Alice approved in her own browser session, without
 * `offline_access`, its code redeemed: neither the code nor the refresh
 * token is session-bound.
 */
async function missionInSession(goal: string): Promise<Lineage> {
  const requestUri = await push(AGENT, goal);
  const jar: Jar = new Map();
  const opened = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: AGENT, request_uri: requestUri })}`, { redirect: "manual" });
  keep(jar, opened);
  const uid = (opened.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = { ...browserApprovalHeaders(SESSIONS, uid, ALICE, cookieOf(jar)), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  const decided = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(decided.status, await decided.clone().text()).toBeLessThan(400);
  const code = await codeAt(decided, jar);
  const stored = (await as.provider.AuthorizationCode.find(code)) as { grantId?: string; expiresWithSession?: boolean } | undefined;
  const grantId = stored?.grantId as string;
  expect(stored?.expiresWithSession, "the Mission's code is not session-bound").toBeUndefined();
  const keys = await newKeys();
  const redeemed = await redeem(AGENT, code, keys);
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  const refreshToken = redeemed.body.refresh_token as string;
  const rt = (await as.provider.RefreshToken.find(refreshToken)) as { expiresWithSession?: boolean } | undefined;
  expect(rt, "the Mission's refresh token").toBeTruthy();
  expect(rt?.expiresWithSession, "the Mission's refresh token is not session-bound").toBeUndefined();
  const missionId = as.kernel.findByGrant(grantId)?.id as string;
  expect(as.kernel.get(missionId)?.state).toBe("active");
  return { missionId, grantId, refreshToken, keys, jar };
}

/**
 * An ordinary grant (no Mission) for Alice and the second client, held in the
 * session `jar` carries, answering an ordinary request with a code that
 * redeems: the code is session-bound.
 */
async function ordinaryInSession(jar: Jar): Promise<{ grantId: string; refreshToken: string; keys: Keys }> {
  const grant = new as.provider.Grant({ accountId: "alice", clientId: ORDINARY });
  grant.addOIDCScope("openid");
  const grantId = await grant.save();
  const session = await as.provider.Session.find(jar.get("_session") as string);
  if (!session) throw new Error("no provider session in this user agent");
  session.grantIdFor(ORDINARY, grantId);
  await session.persist();
  const requestUri = await push(ORDINARY);
  const answered = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: ORDINARY, request_uri: requestUri })}`, {
    redirect: "manual",
    headers: { cookie: cookieOf(jar) },
  });
  const code = await codeAt(answered, jar);
  const stored = (await as.provider.AuthorizationCode.find(code)) as { grantId?: string; expiresWithSession?: boolean } | undefined;
  expect(stored?.grantId).toBe(grantId);
  expect(stored?.expiresWithSession, "the ordinary code is session-bound").toBe(true);
  expect(as.kernel.findByGrant(grantId)).toBeUndefined();
  const keys = await newKeys();
  const redeemed = await redeem(ORDINARY, code, keys);
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  expect(redeemed.body).not.toHaveProperty("mission_id");
  const refreshToken = redeemed.body.refresh_token as string;
  expect(refreshToken, "the ordinary refresh token").toBeTruthy();
  return { grantId, refreshToken, keys };
}

/** RP-initiated logout in the session's browser: the end_session page, then its confirmation with `extra`. */
async function logout(jar: Jar, query: Record<string, string>, extra: Record<string, string>): Promise<void> {
  const page = await fetch(`${ISSUER}/session/end?${new URLSearchParams(query)}`, { headers: { cookie: cookieOf(jar) } });
  const html = await page.text();
  expect(page.status, html.slice(0, 400)).toBe(200);
  keep(jar, page);
  const confirmed = await fetch(`${ISSUER}/session/end/confirm`, {
    method: "POST",
    redirect: "manual",
    headers: { ...FORM, cookie: cookieOf(jar) },
    body: new URLSearchParams({ xsrf: hidden(html, "xsrf"), ...extra }).toString(),
  });
  expect(confirmed.status, await confirmed.clone().text()).toBe(303);
}

const recorded = (missionId: string) => {
  const r = as.kernel.get(missionId);
  return { state: r?.state, version: r?.version, derivation_count: r?.derivation_count, termination: r?.termination ?? null };
};

/** After logout: the Mission's grant stands, its refresh token refreshes, and RFC 7009 on it still ends the Mission `revoked`. */
async function expectLineageSurvives(m: Lineage, before: ReturnType<typeof recorded>): Promise<void> {
  expect(recorded(m.missionId), "the Mission's recorded state").toEqual(before);
  expect(await as.provider.Grant.find(m.grantId), "the Mission's grant").toBeTruthy();
  const refreshed = await refresh(AGENT, m.refreshToken, m.keys);
  expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
  expect((decodeJwt(refreshed.body.access_token as string).mission as { id?: string }).id).toBe(m.missionId);
  expect(as.kernel.get(m.missionId)?.state).toBe("active");
  const current = (refreshed.body.refresh_token as string | undefined) ?? m.refreshToken;
  expect(await revoke(AGENT, current)).toBe(200);
  const ended = as.kernel.observedRecord(m.missionId);
  expect([ended?.state, ended?.termination?.reason]).toEqual(["terminated", "revoked"]);
}

describe("Mission grants survive an OIDC logout: logout revokes no Mission lineage (@spec mission-base#gating, mission-base#lifecycle, #2095, D1379)", () => {
  it("after logout from every client, the Mission's refresh token still refreshes and the Mission stays active with its recorded state; the client's RFC 7009 revocation of that refresh token still ends the Mission revoked", async () => {
    const m = await missionInSession("Read the quarterly reports (logged out everywhere)");
    const before = recorded(m.missionId);
    await logout(m.jar, {}, { logout: "yes" });
    expect(await as.provider.Session.find(m.jar.get("_session") as string), "the session ended").toBeUndefined();
    await expectLineageSurvives(m, before);
  });

  it("after logout from the Mission's client alone, the Mission's refresh token still refreshes and the Mission stays active with its recorded state; the client's RFC 7009 revocation of that refresh token still ends the Mission revoked", async () => {
    const m = await missionInSession("Read the quarterly reports (logged out of one client)");
    const before = recorded(m.missionId);
    await logout(m.jar, { client_id: AGENT }, {});
    await expectLineageSurvives(m, before);
  });
});

describe("a grant with no Mission is still revoked by logout (@spec mission-base#lifecycle, #2095, D1379)", () => {
  it("logout from every client revokes an ordinary session-bound grant: the grant is gone and its refresh token is refused", async () => {
    const m = await missionInSession("Read the quarterly reports (beside an ordinary grant, logged out everywhere)");
    const o = await ordinaryInSession(m.jar);
    await logout(m.jar, {}, { logout: "yes" });
    expect(await as.provider.Grant.find(o.grantId), "the ordinary grant").toBeUndefined();
    const refused = await refresh(ORDINARY, o.refreshToken, o.keys);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expect(refused.body).not.toHaveProperty("access_token");
  });

  it("logout from the ordinary grant's client revokes that grant: the grant is gone and its refresh token is refused, while the Mission's lineage in the same session stands", async () => {
    const m = await missionInSession("Read the quarterly reports (beside an ordinary grant, logged out of that client)");
    const o = await ordinaryInSession(m.jar);
    await logout(m.jar, { client_id: ORDINARY }, {});
    expect(await as.provider.Grant.find(o.grantId), "the ordinary grant").toBeUndefined();
    const refused = await refresh(ORDINARY, o.refreshToken, o.keys);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expect(await as.provider.Grant.find(m.grantId), "the Mission's grant").toBeTruthy();
    expect(as.kernel.get(m.missionId)?.state).toBe("active");
  });
});
