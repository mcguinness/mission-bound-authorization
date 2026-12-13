/**
 * @spec mission-base#gating, mission-base#lifecycle (#2095): logout is not a
 * lineage revocation. A browser approval without `offline_access` binds the
 * Mission's provider grant to the approver's session, so RP-initiated logout
 * (oidc-provider's end_session) destroys that grant and emits
 * `grant.revoked`, as a replayed code or a client's refresh-token revocation
 * does. Only the token and revocation routes end the Mission; after logout the
 * Mission stays active with its recorded state.
 *
 * The file runs on a controlled clock (D1091).
 */
import type { Server } from "node:http";
import { TOPOLOGY } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  type ProviderCapability,
} from "../src/index.js";
import { browserApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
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

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    capabilities: new Set<ProviderCapability>(ALL_PROVIDER_CAPABILITIES),
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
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

const clientAuth = async (): Promise<Record<string, string>> => ({
  client_assertion: await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer("ap-agent")
    .setSubject("ap-agent")
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey),
  client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
});

/** A DPoP-bound token request as `ap-agent` (one nonce retry). */
async function tokenRequest(params: Record<string, string>, keys: Keys): Promise<{ status: number; body: Record<string, unknown> }> {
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
      body: new URLSearchParams({ ...params, ...(await clientAuth()) }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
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

/**
 * A Mission Alice approved in her own browser session, without
 * `offline_access`, and its code redeemed: the Mission, its provider grant,
 * and the session's cookie jar.
 */
async function redeemedInSession(goal: string): Promise<{ missionId: string; grantId: string; jar: Jar }> {
  const pushed = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({
      client_id: "ap-agent",
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: PLAIN,
      scope: "openid",
      code_challenge: CHALLENGE,
      code_challenge_method: "S256",
      mission_intent: JSON.stringify({ intent: { goal, target_resources: [PLAIN], expires_at: FIXTURE_EXPIRES_AT } }),
      ...(await clientAuth()),
    }).toString(),
  });
  expect(pushed.status).toBe(201);
  const requestUri = ((await pushed.json()) as { request_uri: string }).request_uri;
  const jar: Jar = new Map();
  const opened = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: requestUri })}`, { redirect: "manual" });
  keep(jar, opened);
  const uid = (opened.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = { ...browserApprovalHeaders(SESSIONS, uid, ALICE, cookieOf(jar)), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  let res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBeLessThan(400);
  keep(jar, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  const stored = (await as.provider.AuthorizationCode.find(code)) as { grantId?: string; expiresWithSession?: boolean } | undefined;
  const grantId = stored?.grantId as string;
  // The approval is session-bound: logout reaches its grant.
  expect(stored?.expiresWithSession).toBe(true);
  const redeemed = await tokenRequest(
    { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: PLAIN },
    await newKeys(),
  );
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  const missionId = as.kernel.findByGrant(grantId)?.id as string;
  expect(as.kernel.get(missionId)?.state).toBe("active");
  return { missionId, grantId, jar };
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

describe("logout is not a lineage revocation: a session-bound Mission grant revoked by logout leaves the Mission active (@spec mission-base#gating, mission-base#lifecycle, #2095)", () => {
  it("logout from every client destroys the session-bound grant and leaves the Mission active with its recorded state", async () => {
    const { missionId, grantId, jar } = await redeemedInSession("Read the quarterly reports (logged out everywhere)");
    const before = as.kernel.get(missionId);
    await logout(jar, {}, { logout: "yes" });
    expect(await as.provider.Grant.find(grantId), "logout revoked the Mission's grant").toBeUndefined();
    const after = as.kernel.get(missionId);
    expect(after?.state).toBe("active");
    expect(after?.termination ?? null).toEqual(before?.termination ?? null);
    expect(as.kernel.observedRecord(missionId)?.state).toBe("active");
  });

  it("logout from the one client destroys that client's session-bound grant and leaves the Mission active with its recorded state", async () => {
    const { missionId, grantId, jar } = await redeemedInSession("Read the quarterly reports (logged out of one client)");
    const before = as.kernel.get(missionId);
    await logout(jar, { client_id: "ap-agent" }, {});
    expect(await as.provider.Grant.find(grantId), "logout revoked the Mission's grant").toBeUndefined();
    const after = as.kernel.get(missionId);
    expect(after?.state).toBe("active");
    expect(after?.termination ?? null).toEqual(before?.termination ?? null);
    expect(as.kernel.observedRecord(missionId)?.state).toBe("active");
  });
});
