/**
 * @spec mission#mission-bound-tokens, mission-base#token-response (#2095,
 * the principle of owner ruling D1379 (4)): a Mission's provider grant
 * lives as long as the Mission. oidc-provider's Grant and session lifetimes
 * default to 14 days; a Mission outlasting them keeps a lineage its client
 * can refresh and end, while each refresh token keeps its own 14-day
 * lifetime, renewed by rotation and clamped to the Mission's `expires_at`.
 *
 * The file runs on a controlled clock (D1091). Each test makes its fixtures
 * first, with expiries relative to that clock, and then moves it forward.
 */
import type { Server } from "node:http";
import { CANONICAL_RESOURCE, DERIVATION_POLICY } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { INTERACTION_TTL_S } from "../src/kernel/interaction-lifetime.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { browserApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15547;
const ISSUER = `http://localhost:${PORT}`;
const TOKEN_ENDPOINT = `${ISSUER}/token`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const VERIFIER = "mission-grant-lifetime-verifier-0123456789-0123456789";
const SESSIONS = new ApprovalSessionStore();
const FORM = { "content-type": "application/x-www-form-urlencoded" };
const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const AGENT = "ap-agent";
const CHILD = "subagent-invoice-extractor";
const DAY_MS = 24 * 60 * 60 * 1000;
/** This deployment's Mission lifetime cap: 40 days. */
const MAX_LIFETIME_S = 40 * 24 * 60 * 60;

type DpopKeys = { privateKey: CryptoKey; jwk: JWK };
type Reply = { status: number; body: Record<string, unknown> };
type Stored = { iat: number; exp: number; grantId?: string; expiresWithSession?: boolean; sessionUid?: string };

let as: BuiltAs;
let server: Server;
const clientKeys = new Map<string, CryptoKey>();

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    actorProfiles: aiAgents("subagent-other"),
    derivationPolicy: { ...DERIVATION_POLICY, max_mission_lifetime_s: MAX_LIFETIME_S },
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  clientKeys.set(AGENT, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
  clientKeys.set(CHILD, (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey);
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  controlledClock.restore();
});

async function newKeys(): Promise<DpopKeys> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
}

const nowS = (): number => Math.floor(Date.now() / 1000);

/** An expiry `seconds` from the controlled now, at a half second (the clamp then ends at its floor). */
const halfSecondExpiry = (seconds: number): string => new Date((nowS() + seconds) * 1000 + 500).toISOString();

/**
 * Runs `fn` with `Date` frozen at the next whole second of the controlled
 * clock, then moves the controlled clock to at least that instant. A refresh
 * made inside it is clamped to the whole second of a half-second
 * `expires_at` however long it takes and whatever the real clock's phase.
 */
async function frozenOnWholeSecond<T>(fn: () => Promise<T>): Promise<T> {
  const Controlled = globalThis.Date;
  const at = Math.ceil(Controlled.now() / 1000) * 1000;
  class FrozenDate extends Controlled {
    constructor(...args: unknown[]) {
      if (args.length === 0) super(at);
      else super(...(args as [number]));
    }
    static override now(): number {
      return at;
    }
  }
  globalThis.Date = FrozenDate as DateConstructor;
  try {
    return await fn();
  } finally {
    globalThis.Date = Controlled;
    controlledClock.advance(Math.max(0, at - Date.now()));
  }
}

/** The Mission's `expires_at`, in whole seconds (floor). */
const expiresAtSeconds = (missionId: string): number => Math.floor(Date.parse(as.kernel.get(missionId)?.expires_at as string) / 1000);

/** The first whole second at or after the Mission's `expires_at`: its grant's `exp`. */
const grantEndFor = (missionId: string): number => Math.ceil(Date.parse(as.kernel.get(missionId)?.expires_at as string) / 1000);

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

/** A token request as `clientId`, DPoP-bound under `keys` (one nonce retry). */
async function tokenAs(clientId: string, keys: DpopKeys, params: Record<string, string>): Promise<Reply> {
  const proof = (nonce?: string) =>
    new SignJWT({ htu: TOKEN_ENDPOINT, htm: "POST", ...(nonce ? { nonce } : {}) })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: keys.jwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(keys.privateKey);
  const send = async (nonce?: string) =>
    fetch(TOKEN_ENDPOINT, {
      method: "POST",
      headers: { ...FORM, dpop: await proof(nonce) },
      body: new URLSearchParams({ ...params, ...(await clientAuth(clientId)) }).toString(),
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

const CHALLENGE = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");

const authority = (actions: string[]) => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions,
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

interface Issued {
  missionId: string;
  accessToken: string;
  refreshToken: string;
  keys: DpopKeys;
}

/**
 * A Mission approved for Alice over the browser, expiring at `expiresAt`, its
 * code redeemed by `ap-agent`. `betweenDecisionAndCommit` runs after the
 * decision and before the authorization code's save, which commits it.
 */
async function issueMission(goal: string, expiresAt: string, betweenDecisionAndCommit?: () => void): Promise<Issued> {
  const keys = await newKeys();
  const pushed = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({
      client_id: AGENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: CHALLENGE,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: JSON.stringify({ intent: { goal, target_resources: [RESOURCE], expires_at: expiresAt } }),
      authorization_details: JSON.stringify(authority(["payments:invoice.read", "payments:remittance.send"])),
      ...(await clientAuth(AGENT)),
    }).toString(),
  });
  expect(pushed.status).toBe(201);
  const { request_uri } = (await pushed.json()) as { request_uri: string };
  const jar: Jar = new Map();
  const opened = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: AGENT, request_uri })}`, { redirect: "manual" });
  keep(jar, opened);
  const uid = (opened.headers.get("location") ?? "").split("/interaction/")[1] as string;
  // Bob logged in with mfa just now, approving for Alice.
  const headers = {
    ...browserApprovalHeaders(SESSIONS, uid, { sub: "bob", acr: "mfa", auth_time: nowS(), subject: "alice" }, cookieOf(jar)),
    "content-type": "application/json",
  };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  let res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(jar, res);
  betweenDecisionAndCommit?.();
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  const redeemed = await tokenAs(AGENT, keys, {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: VERIFIER,
    resource: RESOURCE,
  });
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  return {
    missionId: redeemed.body.mission_id as string,
    accessToken: redeemed.body.access_token as string,
    refreshToken: redeemed.body.refresh_token as string,
    keys,
  };
}

/** The refresh tokens the provider saves while `fn` runs. */
async function refreshTokensSaved<T>(fn: () => Promise<T>): Promise<{ result: T; saved: number }> {
  let saved = 0;
  const listener = (): void => {
    saved++;
  };
  as.provider.on("refresh_token.saved", listener);
  try {
    return { result: await fn(), saved };
  } finally {
    as.provider.removeListener("refresh_token.saved", listener);
  }
}

/** The stored provider Grant a Mission is bound to, read whatever its expiry. */
async function grantOf(missionId: string): Promise<Stored | undefined> {
  return (await as.provider.Grant.find(as.kernel.get(missionId)?.grant_id as string, { ignoreExpiration: true } as never)) as unknown as
    | Stored
    | undefined;
}

describe("a Mission's provider grant lives as long as the Mission (@spec mission#mission-bound-tokens, mission-base#token-response, #2095, D1379)", () => {
  it("under the deployment's lifetime cap, with the decision committed four minutes after it is made, an approval's grant ends no earlier than the Mission's expires_at and no later than the approval interaction's lifetime after it", async () => {
    const requested = halfSecondExpiry(50 * 24 * 60 * 60);
    const issued = await issueMission("Pay Acme invoices (capped lifetime)", requested, () => controlledClock.advance(4 * 60 * 1000));
    const record = as.kernel.get(issued.missionId);
    // The cap binds: the Mission ends 40 days after its approval at most,
    // well before the 50 days requested.
    const expiresAt = Date.parse(record?.expires_at as string) / 1000;
    expect(expiresAt).toBeLessThanOrEqual(Date.parse(record?.created_at as string) / 1000 + MAX_LIFETIME_S);
    expect(expiresAt).toBeLessThan(Date.parse(requested) / 1000 - 9 * 24 * 60 * 60);
    const grant = (await grantOf(issued.missionId)) as Stored;
    expect(grant.exp).toBeGreaterThanOrEqual(Math.ceil(expiresAt));
    expect(grant.exp).toBeLessThanOrEqual(Math.ceil(expiresAt) + INTERACTION_TTL_S);
  });

  it("lineage refresh lifetime: on a Mission that outlasts a refresh token's lifetime, a rotation renews that lifetime, and a rotation near expires_at gives a token that lives exactly until expires_at; the Mission's grant and its refresh tokens outlive the 14-day Grant and session defaults (#48 re-home)", async () => {
    const { missionId, refreshToken, keys } = await issueMission("Pay Acme invoices (a 30-day lineage)", halfSecondExpiry(30 * 24 * 60 * 60));
    const missionExp = expiresAtSeconds(missionId);
    const original = (await as.provider.RefreshToken.find(refreshToken)) as unknown as Stored;
    const lifetime = original.exp - original.iat;
    expect(original.exp).toBeLessThan(missionExp);
    // Neither the grant nor its refresh token is bound to the browser session.
    expect(original.expiresWithSession).toBeUndefined();
    expect((await grantOf(missionId))?.exp).toBe(grantEndFor(missionId));

    // Eleven days on, past 70% of its lifetime, a refresh rotates: the rotated
    // token takes the full lifetime again, still inside the Mission.
    controlledClock.advance(11 * DAY_MS);
    const renewed = await refreshTokensSaved(() => tokenAs(AGENT, keys, { grant_type: "refresh_token", refresh_token: refreshToken }));
    expect(renewed.result.status, JSON.stringify(renewed.result.body)).toBe(200);
    expect(renewed.saved).toBe(1);
    const renewedToken = renewed.result.body.refresh_token as string;
    expect(renewedToken).not.toBe(refreshToken);
    const rotated = (await as.provider.RefreshToken.find(renewedToken)) as unknown as Stored;
    expect(rotated.exp - rotated.iat).toBe(lifetime);
    expect(rotated.exp).toBeGreaterThan(original.exp);
    expect(rotated.exp).toBeLessThan(missionExp);

    // Twenty-two days on, past 70% of the rotated token's lifetime and past
    // the 14-day defaults, a refresh rotates again: a full lifetime would
    // outlive the Mission, so the token lives exactly until expires_at.
    controlledClock.advance(11 * DAY_MS);
    const clamped = await frozenOnWholeSecond(() =>
      refreshTokensSaved(() => tokenAs(AGENT, keys, { grant_type: "refresh_token", refresh_token: renewedToken })),
    );
    expect(clamped.result.status, JSON.stringify(clamped.result.body)).toBe(200);
    expect(clamped.saved).toBe(1);
    const clampedToken = clamped.result.body.refresh_token as string;
    expect(clampedToken).not.toBe(renewedToken);
    const last = (await as.provider.RefreshToken.find(clampedToken)) as unknown as Stored;
    expect(last.exp).toBe(missionExp);
    expect((decodeJwt(clamped.result.body.access_token as string).mission as { id?: string }).id).toBe(missionId);
  });

  it("a Child Mission's lineage, bound at its redemption, refreshes past 14 days: its grant ends no earlier than the Child Mission's expires_at, and a rotation near it gives a refresh token that lives exactly until then", async () => {
    const parent = await issueMission("Pay Acme invoices (a 30-day parent)", halfSecondExpiry(30 * 24 * 60 * 60));
    const intent = { goal: "Extract Acme invoices (a 30-day child)", target_resources: [RESOURCE], expires_at: as.kernel.get(parent.missionId)?.expires_at };
    const created = await tokenAs(AGENT, parent.keys, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: parent.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      creation_request_id: crypto.randomUUID(),
      login_hint: "alice",
      mission_intent: JSON.stringify({ intent }),
      authorization_details: JSON.stringify(authority(["payments:invoice.read"])),
      child_actor: JSON.stringify({ sub: CHILD, sub_profile: "ai_agent" }),
      parent: parent.missionId,
    });
    expect(created.status, JSON.stringify(created.body)).toBe(200);
    const childId = created.body.mission_id as string;
    const childKeys = await newKeys();
    const redeemed = await tokenAs(CHILD, childKeys, { grant_type: JWT_BEARER, assertion: created.body.access_token as string });
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const childExp = expiresAtSeconds(childId);
    expect((await grantOf(childId))?.exp).toBe(grantEndFor(childId));

    controlledClock.advance(11 * DAY_MS);
    const renewed = await tokenAs(CHILD, childKeys, { grant_type: "refresh_token", refresh_token: redeemed.body.refresh_token as string });
    expect(renewed.status, JSON.stringify(renewed.body)).toBe(200);
    const renewedToken = renewed.body.refresh_token as string;
    expect(renewedToken).not.toBe(redeemed.body.refresh_token);

    controlledClock.advance(11 * DAY_MS);
    const clamped = await frozenOnWholeSecond(() => tokenAs(CHILD, childKeys, { grant_type: "refresh_token", refresh_token: renewedToken }));
    expect(clamped.status, JSON.stringify(clamped.body)).toBe(200);
    expect((decodeJwt(clamped.body.access_token as string).mission as { id?: string }).id).toBe(childId);
    const last = (await as.provider.RefreshToken.find(clamped.body.refresh_token as string)) as unknown as Stored;
    expect(last.exp).toBe(childExp);
  });
});
