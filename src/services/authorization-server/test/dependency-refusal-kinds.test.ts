/**
 * @spec runtime#input-authority-dependency, mission-base#gating (#2095, D1378
 * ruling 5): the token endpoint answers a declared authority dependency's
 * refusal by its kind, through the real issuance gate. Known state (a
 * withdrawn delegation, a disabled Subject) is refused `invalid_grant`, or
 * `invalid_request` at a Token Exchange; state
 * the gate cannot establish (a stale observation, an unavailable source) is
 * refused 503 `temporarily_unavailable`. Neither carries a Mission member,
 * neither changes the Mission, and each keeps the presented grant: an
 * authorization code or a device code stays unconsumed with its original
 * expiry, and a refresh token is not spent.
 *
 * The authorization server is assembled with the deployment's declaration
 * (config/authority-dependencies.json) over a controlled identity source.
 * The file runs on a controlled clock (D1091); the dependency's own clock
 * runs ahead of it by `skewMs`, which only grows, so an observation ages
 * past its 300 s bound without moving the authorization server's clock.
 */
import type { Server } from "node:http";
import {
  type AuthorityDependencyDeclaration,
  AuthorityDependencyEvidence,
  AuthorityDependencyResolver,
} from "@mission/core";
import { AUTHORITY_DEPENDENCIES, DERIVATION_POLICY, parseIdentityState, TOPOLOGY } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  type ProviderCapability,
} from "../src/index.js";
import { browserApprovalHeaders, renderedRevision, REPORTS_READ_ONLY_POLICY, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { CONTROLLED_CLOCK_MS } from "./controlled-clock.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15535;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "dependency-refusal-kinds-verifier-0123456789-0123456789";
const PLAIN = TOPOLOGY.resources.plainRs;
const DEVICE_RESOURCE = DERIVATION_POLICY.ceiling[0].resource as string;
const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const DEVICE_CLIENT = "agent-A1";
const SESSIONS = new ApprovalSessionStore();
const FORM = { "content-type": "application/x-www-form-urlencoded" };
const ALICE = { sub: "alice", acr: "mfa" };
const ALICE_BY_BOB = { sub: "bob", subject: "alice" };
const SHIPPED: readonly { sub: string; status?: string; withdrawn_delegations?: string[] }[] = [
  { sub: "alice" },
  { sub: "bob" },
  { sub: "dana" },
];
/** Past the declaration's 300 s maximum staleness. */
const PAST_STALENESS_MS = 301_000;

let source: unknown = SHIPPED;
/** How far the dependency's clock runs ahead of the controlled clock; it only grows. */
let skewMs = 0;
const dependencyNow = () => Date.now() + skewMs;
const evidence = new AuthorityDependencyEvidence();
const resolver = new AuthorityDependencyResolver({
  issuer: ISSUER,
  read: async () => {
    if (source instanceof Error) throw source;
    return source;
  },
  parse: (raw) => parseIdentityState(raw),
  now: dependencyNow,
});

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    // Alice approves her own reports Mission with `openid`, so the reports
    // ceiling holds the read alone (D37, D1498; REPORTS_READ_ONLY_POLICY).
    derivationPolicy: REPORTS_READ_ONLY_POLICY,
    capabilities: new Set<ProviderCapability>([...ALL_PROVIDER_CAPABILITIES, "device-authorization"]),
    testClients: [
      {
        client_id: DEVICE_CLIENT,
        token_endpoint_auth_method: "none",
        grant_types: [DEVICE_GRANT, "refresh_token"],
        response_types: [],
        redirect_uris: [],
        authorization_details_types: ["mission_resource_access"],
      },
    ],
    authorityDependency: {
      declaration: AUTHORITY_DEPENDENCIES[0] as AuthorityDependencyDeclaration,
      resolver,
      evidence,
      now: dependencyNow,
    },
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  await observe(SHIPPED);
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  controlledClock.restore();
});

/** Point the identity source at `records` (an Error for an outage) and read it. */
async function observe(records: unknown): Promise<boolean> {
  source = records;
  return resolver.refresh();
}

/** Age the last observation past its validity: the dependency's clock moves on, the authorization server's does not. */
function ageObservation(): void {
  skewMs += PAST_STALENESS_MS;
}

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

interface TokenResponse {
  status: number;
  retryAfter: string | null;
  body: Record<string, unknown>;
}

/** A token request, DPoP-bound under `keys` (one nonce retry): as `ap-agent`, or as the public device client. */
async function tokenRequest(params: Record<string, string>, keys: Keys, client: "ap-agent" | "device" = "ap-agent"): Promise<TokenResponse> {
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
      body: new URLSearchParams({
        ...params,
        ...(client === "device" ? { client_id: DEVICE_CLIENT } : await clientAuth()),
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, retryAfter: res.headers.get("retry-after"), body: (await res.json()) as Record<string, unknown> };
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

/** A user-delegated Mission on the reports resource for Alice, approved by her: its id and the code the approval returned. */
async function approvedCode(goal: string): Promise<{ missionId: string; code: string }> {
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
  const stored = (await as.provider.AuthorizationCode.find(code)) as { grantId?: string } | undefined;
  return { missionId: as.kernel.findByGrant(stored?.grantId as string)?.id as string, code };
}

const redeem = (code: string, keys: Keys) =>
  tokenRequest({ grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: PLAIN }, keys);

/** The stored authorization code: whether it is consumed, and its expiry. */
async function storedCode(code: string): Promise<{ consumed: unknown; exp: unknown }> {
  const found = (await as.provider.AuthorizationCode.find(code)) as { consumed?: unknown; exp?: unknown } | undefined;
  if (!found) throw new Error("no authorization code");
  return { consumed: found.consumed, exp: found.exp };
}

/** A device session Bob approved for Alice: its `device_code` and the Mission the approval created. */
async function approvedDeviceSession(): Promise<{ deviceCode: string; missionId: string }> {
  const da = await fetch(`${ISSUER}/device/auth`, {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({
      client_id: DEVICE_CLIENT,
      resource: DEVICE_RESOURCE,
      mission_intent: JSON.stringify({
        intent: { goal: "Reconcile Q3 invoices.", target_resources: [DEVICE_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
      }),
      authorization_details: JSON.stringify([
        { type: "mission_resource_access", resource: DEVICE_RESOURCE, actions: ["payments:invoice.read"] },
      ]),
    }).toString(),
  });
  const authorized = (await da.json()) as Record<string, string>;
  expect(da.status, JSON.stringify(authorized)).toBe(200);
  const userCode = authorized.user_code as string;
  const jar: Jar = new Map();
  let res = await fetch(`${ISSUER}/device`, { redirect: "manual" });
  keep(jar, res);
  let html = await res.text();
  const form = (xsrf: string, more: Record<string, string> = {}) => new URLSearchParams({ xsrf, user_code: userCode, ...more }).toString();
  res = await fetch(`${ISSUER}/device`, { method: "POST", redirect: "manual", headers: { ...FORM, cookie: cookieOf(jar) }, body: form(hidden(html, "xsrf")) });
  keep(jar, res);
  html = await res.text();
  res = await fetch(`${ISSUER}/device`, {
    method: "POST",
    redirect: "manual",
    headers: { ...FORM, cookie: cookieOf(jar) },
    body: form(hidden(html, "xsrf"), { confirm: "yes" }),
  });
  keep(jar, res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = browserApprovalHeaders(SESSIONS, uid, ALICE_BY_BOB, cookieOf(jar));
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  const decided = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve", confirm_user_code: true, confirm_started: true, render_revision }),
  });
  expect(decided.status, await decided.text()).toBe(200);
  const missionId = as.kernel.findByApprovalEvent(`apev_${uid}`)?.id;
  if (!missionId) throw new Error("the device approval created no Mission");
  return { deviceCode: authorized.device_code as string, missionId };
}

const poll = (deviceCode: string, keys: Keys) => tokenRequest({ grant_type: DEVICE_GRANT, device_code: deviceCode }, keys, "device");

/** The stored device code: whether it is consumed, and its expiry. */
async function storedDeviceCode(deviceCode: string): Promise<{ consumed: unknown; exp: unknown }> {
  const found = await as.provider.DeviceCode.find(deviceCode, { ignoreExpiration: true });
  if (!found) throw new Error("no device code");
  return { consumed: found.consumed, exp: found.exp };
}

/** The Mission's lifecycle and count, which no dependency refusal changes. */
const lifecycleOf = (missionId: string) => {
  const r = as.kernel.get(missionId);
  return { state: r?.state, version: r?.version, count: r?.derivation_count };
};

/** A refusal carrying neither Mission member and no token. */
function expectBare(res: TokenResponse, status: number, error: string, label: string): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(status);
  expect(res.body.error, label).toBe(error);
  expect(res.body, label).not.toHaveProperty("mission_error");
  expect(res.body, label).not.toHaveProperty("mission_refusal");
  expect(res.body, label).not.toHaveProperty("access_token");
}

describe("a dependency refusal at the token endpoint is answered by its kind, keeping the grant and the Mission (@spec runtime#input-authority-dependency, mission-base#gating, #2095, D1378)", () => {
  it("a code redemption for a disabled Subject is refused invalid_grant with neither Mission member; the code stays unconsumed with its original expiry and the Mission unchanged, and once the Subject is enabled the same code redeems", async () => {
    await observe(SHIPPED);
    const { missionId, code } = await approvedCode("Read the reports (Subject disabled before redemption)");
    const before = await storedCode(code);
    const lifecycle = lifecycleOf(missionId);
    await observe([{ sub: "alice", status: "disabled" }, { sub: "bob" }, { sub: "dana" }]);
    const refused = await redeem(code, await newKeys());
    expectBare(refused, 400, "invalid_grant", "disabled");
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "invalidated", mission: { id: missionId }, action: "derivation" });
    expect(await storedCode(code)).toEqual({ consumed: undefined, exp: before.exp });
    expect(lifecycleOf(missionId)).toEqual(lifecycle);
    await observe(SHIPPED);
    const redeemed = await redeem(code, await newKeys());
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(as.kernel.get(missionId)?.state).toBe("active");
  });

  it("a code redemption whose observation is stale, or whose source is unavailable past the observation's validity, is refused 503 temporarily_unavailable with Retry-After and neither Mission member; the code stays unconsumed and the Mission unchanged, and a fresh observation redeems it", async () => {
    await observe(SHIPPED);
    const { missionId, code } = await approvedCode("Read the reports (observation aged before redemption)");
    const before = await storedCode(code);
    const lifecycle = lifecycleOf(missionId);
    ageObservation();
    const stale = await redeem(code, await newKeys());
    expectBare(stale, 503, "temporarily_unavailable", "stale");
    expect(stale.retryAfter).toMatch(/^[1-9][0-9]*$/);
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "stale", mission: { id: missionId } });
    expect(await storedCode(code)).toEqual({ consumed: undefined, exp: before.exp });

    expect(await observe(new Error("identity source unreachable"))).toBe(false);
    ageObservation();
    const unavailable = await redeem(code, await newKeys());
    expectBare(unavailable, 503, "temporarily_unavailable", "unavailable");
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "unavailable", mission: { id: missionId } });
    expect(await storedCode(code)).toEqual({ consumed: undefined, exp: before.exp });
    expect(lifecycleOf(missionId)).toEqual(lifecycle);

    await observe(SHIPPED);
    const redeemed = await redeem(code, await newKeys());
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  });

  it("a device code under a withdrawn delegation is refused invalid_grant with neither Mission member; the device code stays unconsumed with its original expiry and the Mission unchanged, and once the delegation is restored the next poll redeems it", async () => {
    await observe(SHIPPED);
    const s = await approvedDeviceSession();
    const before = await storedDeviceCode(s.deviceCode);
    const lifecycle = lifecycleOf(s.missionId);
    await observe([{ sub: "alice", withdrawn_delegations: [DEVICE_CLIENT] }, { sub: "bob" }, { sub: "dana" }]);
    const keys = await newKeys();
    const refused = await poll(s.deviceCode, keys);
    expectBare(refused, 400, "invalid_grant", "withdrawn");
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "withdrawn", mission: { id: s.missionId } });
    expect(await storedDeviceCode(s.deviceCode)).toEqual({ consumed: undefined, exp: before.exp });
    expect(lifecycleOf(s.missionId)).toEqual(lifecycle);
    await observe(SHIPPED);
    const redeemed = await poll(s.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body.mission_id).toBe(s.missionId);
    expect(as.kernel.get(s.missionId)?.state).toBe("active");
  });

  it("a device code whose source is unavailable past the observation's validity is refused 503 temporarily_unavailable with neither Mission member; the device code stays unconsumed, and a fresh observation redeems it", async () => {
    await observe(SHIPPED);
    const s = await approvedDeviceSession();
    const before = await storedDeviceCode(s.deviceCode);
    const lifecycle = lifecycleOf(s.missionId);
    expect(await observe(new Error("identity source unreachable"))).toBe(false);
    ageObservation();
    const keys = await newKeys();
    const unavailable = await poll(s.deviceCode, keys);
    expectBare(unavailable, 503, "temporarily_unavailable", "unavailable");
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "unavailable", mission: { id: s.missionId } });
    expect(await storedDeviceCode(s.deviceCode)).toEqual({ consumed: undefined, exp: before.exp });
    expect(lifecycleOf(s.missionId)).toEqual(lifecycle);
    await observe(SHIPPED);
    const redeemed = await poll(s.deviceCode, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  });

  it("a refresh whose observation is stale, or whose source is unavailable past the observation's validity, is refused 503 temporarily_unavailable with neither Mission member before the refresh token is spent; a fresh observation refreshes the same token", async () => {
    await observe(SHIPPED);
    const { missionId, code } = await approvedCode("Read the reports (observation aged before refresh)");
    const keys = await newKeys();
    const redeemed = await redeem(code, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const refreshToken = redeemed.body.refresh_token as string;
    const lifecycle = lifecycleOf(missionId);
    const refresh = () => tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken, resource: PLAIN }, keys);

    ageObservation();
    const stale = await refresh();
    expectBare(stale, 503, "temporarily_unavailable", "stale");
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "stale", mission: { id: missionId } });

    expect(await observe(new Error("identity source unreachable"))).toBe(false);
    ageObservation();
    const unavailable = await refresh();
    expectBare(unavailable, 503, "temporarily_unavailable", "unavailable");
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "unavailable", mission: { id: missionId } });
    expect(lifecycleOf(missionId)).toEqual(lifecycle);

    await observe(SHIPPED);
    const again = await refresh();
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    expect(as.kernel.get(missionId)?.state).toBe("active");
  });

  it("keeps the code only for the dependency refusal: a device code refused invalid_grant with neither Mission member for another cause, its provider grant gone, is spent", async () => {
    await observe(SHIPPED);
    const s = await approvedDeviceSession();
    const grantId = as.kernel.get(s.missionId)?.grant_id as string;
    await as.provider.Grant.adapter.destroy(grantId);
    const refused = await poll(s.deviceCode, await newKeys());
    expectBare(refused, 400, "invalid_grant", "grant gone");
    expect((await storedDeviceCode(s.deviceCode)).consumed).toEqual(expect.any(Number));
  });
});

describe("a dependency that fails at a Token Exchange's save-time gate, after the exchange's own, is answered by its kind (@spec runtime#input-authority-dependency, mission-base#gating, #2095, D1378)", () => {
  /** The narrowing exchange of a Mission access token: no `audience`, no `authorization_details`. */
  const narrow = (subjectToken: string, keys: Keys) =>
    tokenRequest(
      {
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: subjectToken,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
      },
      keys,
    );

  // The exchange's own counted gate and the save-time gate run in one turn,
  // with nothing awaited between them, so no source read lands there and a
  // known withdrawal cannot arise in that window. The window that remains is
  // time: here the dependency's clock passes the observation's validity just
  // after the exchange's own gate admits it.
  it("a narrowing exchange whose observation goes stale between its own gate and the save-time gate is refused 503 temporarily_unavailable with Retry-After and neither Mission member; the counted derivation is returned, the Mission is unchanged, and a fresh observation narrows the same token", async () => {
    await observe(SHIPPED);
    const { missionId, code } = await approvedCode("Read the reports (narrowed as the observation ages)");
    const keys = await newKeys();
    const redeemed = await redeem(code, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const accessToken = redeemed.body.access_token as string;
    const lifecycle = lifecycleOf(missionId);

    const gateDerivation = as.kernel.gateDerivation.bind(as.kernel);
    const exchangeGate = vi.spyOn(as.kernel, "gateDerivation").mockImplementationOnce((id: string) => {
      const admitted = gateDerivation(id);
      ageObservation();
      return admitted;
    });
    let stale: TokenResponse;
    let exchangeGateCalls: number;
    try {
      stale = await narrow(accessToken, keys);
    } finally {
      exchangeGateCalls = exchangeGate.mock.calls.length;
      exchangeGate.mockRestore();
    }
    // The exchange's own gate admitted the request once; the refusal is the save-time gate's.
    expect(exchangeGateCalls).toBe(1);
    expectBare(stale, 503, "temporarily_unavailable", "stale at save");
    expect(stale.retryAfter).toMatch(/^[1-9][0-9]*$/);
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "stale", mission: { id: missionId } });
    expect(lifecycleOf(missionId)).toEqual(lifecycle);

    await observe(SHIPPED);
    const narrowed = await narrow(accessToken, keys);
    expect(narrowed.status, JSON.stringify(narrowed.body)).toBe(200);
    expect(narrowed.body.mission_id).toBe(missionId);
  });

  // Known state reaches a Token Exchange's save-time gate when a source read
  // completes after the exchange's own gate: on the exchanges that await work
  // between the two (a drawdown, a deferred poll). The narrowing exchange
  // awaits nothing there, so the test places the read: it is real, on its
  // own resolver, and the AS's resolver answers with it from the moment the
  // exchange's own gate has admitted the request.
  it("a narrowing exchange whose delegation is observed withdrawn between its own gate and the save-time gate is refused invalid_request with neither Mission member, as the Token Exchange refuses known state; the counted derivation is returned, the Mission is unchanged, and once the delegation is held again the same token narrows", async () => {
    await observe(SHIPPED);
    const withdrawn = new AuthorityDependencyResolver({
      issuer: ISSUER,
      read: async () => [{ sub: "alice", withdrawn_delegations: ["ap-agent"] }, { sub: "bob" }, { sub: "dana" }],
      parse: (raw) => parseIdentityState(raw),
      now: dependencyNow,
    });
    expect(await withdrawn.refresh()).toBe(true);
    const { missionId, code } = await approvedCode("Read the reports (delegation withdrawn as the exchange saves)");
    const keys = await newKeys();
    const redeemed = await redeem(code, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const accessToken = redeemed.body.access_token as string;
    const lifecycle = lifecycleOf(missionId);

    const gateDerivation = as.kernel.gateDerivation.bind(as.kernel);
    const view = vi.spyOn(resolver, "view");
    const exchangeGate = vi.spyOn(as.kernel, "gateDerivation").mockImplementationOnce((id: string) => {
      const admitted = gateDerivation(id);
      view.mockImplementation((principal) => withdrawn.view(principal));
      return admitted;
    });
    let refused: TokenResponse;
    let exchangeGateCalls: number;
    try {
      refused = await narrow(accessToken, keys);
    } finally {
      exchangeGateCalls = exchangeGate.mock.calls.length;
      exchangeGate.mockRestore();
      view.mockRestore();
    }
    // The exchange's own gate admitted the request once; the refusal is the save-time gate's.
    expect(exchangeGateCalls).toBe(1);
    expectBare(refused, 400, "invalid_request", "withdrawn at save");
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "withdrawn", mission: { id: missionId } });
    expect(lifecycleOf(missionId)).toEqual(lifecycle);

    const narrowed = await narrow(accessToken, keys);
    expect(narrowed.status, JSON.stringify(narrowed.body)).toBe(200);
    expect(narrowed.body.mission_id).toBe(missionId);
  });
});

describe("the deferred grant answers a dependency refusal at its resolving poll by its kind, keeping the deferral (@spec runtime#input-authority-dependency, mission-base#gating, #2095, D1378)", () => {
  const DEFERRED = "urn:ietf:params:oauth:grant-type:deferred";

  /** An approved AROP deferral on the Mission's own authority, opened by its client under `keys`. */
  async function approvedDeferral(missionId: string, keys: Keys): Promise<string> {
    const requested = as.kernel.get(missionId)?.authority_set ?? [];
    const opened = await tokenRequest(
      { grant_type: DEFERRED, deferred_authorization: JSON.stringify({ mission_id: missionId, requested }) },
      keys,
    );
    expect(opened.status, JSON.stringify(opened.body)).toBe(400);
    expect(opened.body.error).toBe("authorization_pending");
    const code = opened.body.deferral_code as string;
    as.deferrals.approve(code, new Date(CONTROLLED_CLOCK_MS + 3_600_000).toISOString());
    return code;
  }
  const resolvePoll = (code: string, keys: Keys) => tokenRequest({ grant_type: DEFERRED, deferral_code: code }, keys);

  it("an approved deferral whose observation is stale at its resolving poll is refused 503 temporarily_unavailable with Retry-After and neither Mission member; the deferral stays redeemable and the Mission unchanged, and once the observation is fresh the same deferral_code delivers", async () => {
    await observe(SHIPPED);
    const { missionId, code } = await approvedCode("Read the reports (deferred poll, observation aged)");
    const keys = await newKeys();
    expect((await redeem(code, keys)).status).toBe(200);
    const deferral = await approvedDeferral(missionId, keys);
    const lifecycle = lifecycleOf(missionId);

    ageObservation();
    const stale = await resolvePoll(deferral, keys);
    expectBare(stale, 503, "temporarily_unavailable", "stale at the poll");
    expect(stale.retryAfter).toMatch(/^[1-9][0-9]*$/);
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "stale", mission: { id: missionId } });
    expect(lifecycleOf(missionId)).toEqual(lifecycle);

    await observe(SHIPPED);
    const delivered = await resolvePoll(deferral, keys);
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    expect(delivered.body.access_token).toEqual(expect.any(String));
  });

  it("an approved deferral whose delegation is withdrawn at its resolving poll is refused invalid_grant with neither Mission member; the deferral stays redeemable and the Mission unchanged, and once the delegation is held again the same deferral_code delivers", async () => {
    await observe(SHIPPED);
    const { missionId, code } = await approvedCode("Read the reports (deferred poll, delegation withdrawn)");
    const keys = await newKeys();
    expect((await redeem(code, keys)).status).toBe(200);
    const deferral = await approvedDeferral(missionId, keys);
    const lifecycle = lifecycleOf(missionId);

    await observe([{ sub: "alice", withdrawn_delegations: ["ap-agent"] }, { sub: "bob" }, { sub: "dana" }]);
    const withdrawn = await resolvePoll(deferral, keys);
    expectBare(withdrawn, 400, "invalid_grant", "withdrawn at the poll");
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "withdrawn", mission: { id: missionId } });
    expect(lifecycleOf(missionId)).toEqual(lifecycle);

    await observe(SHIPPED);
    const delivered = await resolvePoll(deferral, keys);
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    expect(delivered.body.access_token).toEqual(expect.any(String));
  });

  it("a deferral that does not resolve keeps its own answer under a withdrawn delegation: pending is authorization_pending and denied is access_denied, with neither Mission member, and the Mission unchanged", async () => {
    await observe(SHIPPED);
    const { missionId, code } = await approvedCode("Read the reports (deferral pending, delegation withdrawn)");
    const keys = await newKeys();
    expect((await redeem(code, keys)).status).toBe(200);
    const requested = as.kernel.get(missionId)?.authority_set ?? [];
    const opened = await tokenRequest(
      { grant_type: DEFERRED, deferred_authorization: JSON.stringify({ mission_id: missionId, requested }) },
      keys,
    );
    expect(opened.body.error).toBe("authorization_pending");
    const deferral = opened.body.deferral_code as string;
    const lifecycle = lifecycleOf(missionId);

    await observe([{ sub: "alice", withdrawn_delegations: ["ap-agent"] }, { sub: "bob" }, { sub: "dana" }]);
    const pending = await resolvePoll(deferral, keys);
    expectBare(pending, 400, "authorization_pending", "pending, withdrawn");
    as.deferrals.deny(deferral);
    const denied = await resolvePoll(deferral, keys);
    expectBare(denied, 400, "access_denied", "denied, withdrawn");
    expect(lifecycleOf(missionId)).toEqual(lifecycle);
  });
});
