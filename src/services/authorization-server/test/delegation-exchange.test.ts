/**
 * @spec mission#delegation, mission#designation, mission#delegation-constraints
 * (#869, #1268, D449): same-Mission delegation by designation, at the token
 * endpoint. The approved agent (ap-agent) designates a sub-agent
 * (subagent-invoice-extractor) by Token Exchange, proving its own token's key;
 * the sub-agent redeems the designation as its own client, proving its own key.
 */
import { FIXTURE_BROWSER_LOGIN, floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { ApprovalSessionStore } from "../src/index.js";

import { type Server } from "node:http";
import { NARROWING_UNDECLARED } from "@mission/core";
import {
  AUTHORITY_SOURCES,
  CANONICAL_RESOURCE,
  contractsRequiring,
  currentContractRef,
  DERIVATION_POLICY,
  SCOPE_PROJECTION,
  TOPOLOGY,
} from "@mission/demo-data";
import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeJwt,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { audienceCollision, resourceAudiences } from "../src/adapters/audience-separation.js";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DESIGNATION_TOKEN_TYPE } from "../src/adapters/delegation-exchange.js";
import {
  ALL_PROVIDER_CAPABILITIES,
  buildAuthorizationServer,
  type BuiltAs,
  DEFERRED_GRANT_TYPE,
  type DelegationPolicyRequest,
  validateMissionIntent,
} from "../src/index.js";
import { TokenIssuanceStore } from "../src/kernel/token-issuance-store.js";
import { commitAtNextIssue, expectFenceRefusal } from "./release-fence.helper.js";
import { liveCapabilities, UNDECLARED_VARIANTS, withCapability } from "./transformation-capabilities.helper.js";

/**
 * The controlled clock every component here reads, installed before any
 * import runs, so module-level timestamps (the approval fixture's login) are
 * taken on it too (#249, D1091; review of #1959). A test that installs fake
 * timers and restores real ones returns to this clock, the Date it replaced.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const SUBAGENT = "subagent-invoice-extractor";
const SECOND = "test-second-delegate";
/** An audience the AS issues (a topology resource) that no registered resource server lists. */
const ISSUED_AUDIENCE = TOPOLOGY.resources.hrFiles;
const ALIAS_CLIENT = "test-alias-client";
const UNDECLARED = "test-undeclared-delegate";
const INELIGIBLE = "test-ineligible-delegate";
/** A public client (`token_endpoint_auth_method` `none`), designable and eligible, so only its missing client authentication refuses its redemption (#1718). */
const PUBLIC = "test-public-delegate";
const RS_PAYMENTS = ["rs-payments", "dev-introspection-rs-payments"] as const;
const RS_ALIAS = ["rs-alias", "dev-introspection-rs-alias"] as const;
const RS_LATE = ["rs-late", "dev-introspection-rs-late"] as const;
/** A resource server accepting an alias the AS never issues as an audience. */
const rsAlias = { principal_id: RS_ALIAS[0], secret: RS_ALIAS[1], audiences: [RESOURCE, ALIAS_CLIENT], disclose: [] as string[] };
/** A resource server that starts accepting a designated client's identifier only after the designation is issued. */
const rsLate = { principal_id: RS_LATE[0], secret: RS_LATE[1], audiences: [RESOURCE], disclose: [] as string[] };
const delegable = (maxDepth = 2) => ({
  type: "mission_resource_access",
  resource: RESOURCE,
  actions: ["payments:invoice.read"],
  constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  delegation: { max_depth: maxDepth, allowed_delegates: [{ sub_profile: "ai_agent" }] },
});

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Body = Record<string, unknown>;
type Client = "ap-agent" | typeof SUBAGENT | typeof SECOND | typeof UNDECLARED | "ledger-reconciler";

const sessions = new ApprovalSessionStore();
let secondKeys: Keys;
const dpop = new Map<Client, Keys>();

/** One authorization server under test, with its client keys and request helpers. */
interface Harness {
  as: BuiltAs;
  server: Server;
  issuer: string;
  keys: Map<Client, CryptoKey>;
}

async function harness(port: number, options: Record<string, unknown>): Promise<Harness> {
  const issuer = `http://localhost:${port}`;
  const testClient = async (clientId: string) => ({
    client_id: clientId,
    grant_types: [TOKEN_EXCHANGE_GRANT_TYPE],
    response_types: [],
    redirect_uris: [],
    token_endpoint_auth_method: "private_key_jwt",
    token_endpoint_auth_signing_alg: "ES256",
    jwks: { keys: [{ ...(await exportJWK(secondKeys.publicKey)), kid: `${clientId}-auth`, alg: "ES256" }] },
    authorization_details_types: ["mission_resource_access"],
  });
  const publicClient = {
    client_id: PUBLIC,
    grant_types: [TOKEN_EXCHANGE_GRANT_TYPE],
    response_types: [],
    redirect_uris: [],
    token_endpoint_auth_method: "none",
    authorization_details_types: ["mission_resource_access"],
  };
  const as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: sessions,
    // A second ai_agent delegate; a client whose identifier is an audience
    // the AS issues; one a registered resource server accepts as an alias;
    // an eligible client the deployment does not list as designable; and a
    // designable, eligible public client.
    testClients: [...(await Promise.all([SECOND, ISSUED_AUDIENCE, ALIAS_CLIENT, UNDECLARED, INELIGIBLE].map(testClient))), publicClient],
    actorProfiles: { [SECOND]: "ai_agent", [ISSUED_AUDIENCE]: "ai_agent", [ALIAS_CLIENT]: "ai_agent", [UNDECLARED]: "ai_agent", [PUBLIC]: "ai_agent" },
    designableClients: [SUBAGENT, SECOND, ISSUED_AUDIENCE, ALIAS_CLIENT, INELIGIBLE, PUBLIC],
    ...options,
  } as never);
  const server = as.provider.listen(port);
  const keys = new Map<Client, CryptoKey>([
    ["ap-agent", (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey],
    [SUBAGENT, (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey],
    ["ledger-reconciler", (await importJWK(as.ledgerReconcilerClientJwk as never, "ES256")) as CryptoKey],
    [SECOND, secondKeys.privateKey],
    [UNDECLARED, secondKeys.privateKey],
  ]);
  return { as, server, issuer, keys };
}

const assertion = (h: Harness, client: Client) =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client}-auth` })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(h.issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(h.keys.get(client) as CryptoKey);

async function proof(h: Harness, keys: Keys, extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htu: `${h.issuer}/token`, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

async function token(h: Harness, client: Client, keys: Keys, params: Record<string, string>): Promise<{ status: number; body: Body }> {
  const send = async (extra: Record<string, unknown> = {}) =>
    fetch(`${h.issuer}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(h, keys, extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await assertion(h, client),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Body };
}

/**
 * A token request that names `clientId` by the `client_id` parameter alone,
 * with no client authentication, proving `keys` by DPoP: what a public client
 * sends, and what a party holding only another client's identifier can send.
 */
async function unauthenticatedToken(h: Harness, clientId: string, keys: Keys, params: Record<string, string>): Promise<{ status: number; body: Body }> {
  const send = async (extra: Record<string, unknown> = {}) =>
    fetch(`${h.issuer}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(h, keys, extra) },
      body: new URLSearchParams({ ...params, client_id: clientId }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Body };
}

function storeCookies(res: Response, jar: Map<string, string>): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}
const cookieHeader = (jar: Map<string, string>) => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");

/** PAR, approval and code exchange as ap-agent: an active Mission and its access token. */
/** The PKCE verifier of every approval here. */
const CODE_VERIFIER = "delegation-exchange-verifier-0123456789-0123456789-01";

/** An approved Mission's authorization code for ap-agent, not yet redeemed. */
async function approvedCode(
  h: Harness,
  authority: unknown[] = [delegable()],
  targets: string[] = [RESOURCE],
  expiresAt = "2027-01-01T00:00:00Z", // date-literal: controlled-clock
): Promise<string> {
  const jar = new Map<string, string>();
  const verifier = CODE_VERIFIER;
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
  const par = await fetch(`${h.issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: "ap-agent",
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: targets, expires_at: expiresAt } }),
      authorization_details: JSON.stringify(authority),
      client_assertion: await assertion(h, "ap-agent"),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const pushed = (await par.json()) as { request_uri?: string };
  expect(par.status, JSON.stringify(pushed)).toBe(201);
  let res = await fetch(`${h.issuer}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: pushed.request_uri as string })}`, { redirect: "manual" });
  storeCookies(res, jar);
  let location = res.headers.get("location") as string;
  const uid = location.split("/interaction/")[1] as string;
  const decideHeaders = { ...floorApprovalHeaders(sessions, uid, cookieHeader(jar)), "content-type": "application/json" };
  const render_revision = await renderedRevision(h.issuer, uid, decideHeaders);
  res = await fetch(`${h.issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  storeCookies(res, jar);
  location = res.headers.get("location") as string;
  while (location?.startsWith(h.issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader(jar) } });
    storeCookies(res, jar);
    location = res.headers.get("location") as string;
  }
  return new URL(location).searchParams.get("code") as string;
}

/** ap-agent redeems an authorization code under its own DPoP key. */
const redeemCode = (h: Harness, code: string) =>
  token(h, "ap-agent", dpop.get("ap-agent") as Keys, {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: CODE_VERIFIER,
    resource: RESOURCE,
  });

async function baseMission(
  h: Harness,
  authority: unknown[] = [delegable()],
  targets: string[] = [RESOURCE],
  expiresAt = "2027-01-01T00:00:00Z", // date-literal: controlled-clock
): Promise<{ missionId: string; accessToken: string; refreshToken: string }> {
  const tok = await redeemCode(h, await approvedCode(h, authority, targets, expiresAt));
  expect(tok.status, JSON.stringify(tok.body)).toBe(200);
  const accessToken = tok.body.access_token as string;
  return {
    missionId: (decodeJwt(accessToken) as { mission: { id: string } }).mission.id,
    accessToken,
    refreshToken: tok.body.refresh_token as string,
  };
}

/** A designation: `client`, proving `keys`, names `designee` for the presented token. */
const designate = (h: Harness, subjectToken: string, designee: string, client: Client = "ap-agent", keys?: Keys, extra: Record<string, string> = {}) =>
  token(h, client, keys ?? (dpop.get(client) as Keys), {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: DESIGNATION_TOKEN_TYPE,
    audience: designee,
    ...extra,
  });

/** A delegated exchange: `client`, proving `keys`, redeems the designation for `resource`. */
const redeem = (h: Harness, designation: string, client: Client = SUBAGENT, keys?: Keys, extra: Record<string, string> = {}, omit: string[] = []) => {
  const params: Record<string, string> = {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: designation,
    subject_token_type: DESIGNATION_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    resource: RESOURCE,
    ...extra,
  };
  for (const p of omit) delete params[p];
  return token(h, client, keys ?? (dpop.get(client) as Keys), params);
};

/** A narrowing exchange (@spec mission-base#exchange, #2095): ap-agent narrows `subjectToken` for RESOURCE. */
const narrowing = (h: Harness, subjectToken: string) =>
  redeem(h, subjectToken, "ap-agent", undefined, { subject_token_type: ACCESS_TOKEN_TOKEN_TYPE });

async function introspect(h: Harness, tokenValue: string, principal: readonly [string, string] = RS_PAYMENTS): Promise<Body> {
  const res = await fetch(`${h.issuer}/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from(`${principal[0]}:${principal[1]}`).toString("base64")}`,
    },
    body: new URLSearchParams({ token: tokenValue }).toString(),
  });
  expect(res.status).toBe(200);
  return (await res.json()) as Body;
}

const derivations = (h: Harness, missionId: string) => (h.as.kernel.get(missionId) as { derivation_count?: number }).derivation_count ?? 0;
const jktOf = async (keys: Keys) => calculateJwkThumbprint(await exportJWK(keys.publicKey));
const jtiOf = (jwt: string) => (decodeJwt(jwt) as { jti: string }).jti;

/** The agent's base token, designated to the sub-agent and redeemed: the depth-1 delegated token. */
async function delegatedToSubagent(h: Harness, authority?: unknown[]) {
  const base = await baseMission(h, authority);
  const designation = await designate(h, base.accessToken, SUBAGENT);
  expect(designation.status, JSON.stringify(designation.body)).toBe(200);
  const delegated = await redeem(h, designation.body.access_token as string);
  expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
  return { ...base, designation: designation.body.access_token as string, delegated: delegated.body.access_token as string };
}

/**
 * Run `request` with the clock `startMs` from now, jumping it to `afterMs`
 * during the request's first grant lookup: an expiry boundary crossed while
 * the exchange awaits its checks (#1279 review).
 */
async function acrossTheBoundary<T>(h: Harness, startMs: number, afterMs: number, request: () => Promise<T>): Promise<T> {
  const find = h.as.provider.Grant.find.bind(h.as.provider.Grant);
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(startMs);
  const spy = vi.spyOn(h.as.provider.Grant, "find").mockImplementationOnce(async (...args: Parameters<typeof find>) => {
    const grant = await find(...args);
    vi.setSystemTime(afterMs);
    return grant;
  });
  try {
    return await request();
  } finally {
    spy.mockRestore();
    vi.useRealTimers();
  }
}

/** The main harness's own scope-projection mapping (a deep copy of the shipped one). */
const onMapping = structuredClone(SCOPE_PROJECTION) as typeof SCOPE_PROJECTION;
/** The live transformation capabilities `on` reads at every delegation (#1377, D1037). */
const onCapabilities = liveCapabilities();

let on: Harness;
let off: Harness;
let only: Harness;
/** A deployment whose payments ceiling defers delegate eligibility to policy (#1275). */
let deferring: Harness;
/** A deployment whose Effective Authority Set comes from an injected source, which carries no approved-entry origin (#1275). */
let injected: Harness;

/**
 * @spec resource-access#delegate-eligibility (#1275): the shipped ceiling with
 * the payments entries' `allowed_delegates` removed, so their delegate
 * eligibility defers to the delegation-authorization policy.
 */
const DEFERRING_CEILING = DERIVATION_POLICY.ceiling.map((e) => {
  if (e.resource !== RESOURCE || !e.delegation) return e;
  const { allowed_delegates: _list, ...delegation } = e.delegation;
  return { ...e, delegation };
});
/** The clients the deferring deployment's policy permits, set per test. */
const policyPermits = new Set<string>();
/** Actions whose entries the deferring deployment's policy denies to every delegate, set per test. */
const policyDeniedActions = new Set<string>();
/** Every question the deferring deployment's policy is asked, in order. */
const policyAsked: DelegationPolicyRequest[] = [];

beforeAll(async () => {
  secondKeys = await generateKeyPair("ES256", { extractable: true });
  for (const c of ["ap-agent", SUBAGENT, SECOND, "ledger-reconciler"] as Client[]) {
    dpop.set(c, await generateKeyPair("ES256", { extractable: true }));
  }
  on = await harness(14870, {
    capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
    testIntrospectionPrincipals: [rsAlias, rsLate],
    // Its own copy of the mapping, so a test can reclassify a target mid-issuance.
    scopeProjection: onMapping,
    transformationCapabilities: onCapabilities,
  });
  // The default deployment: no capability set, so the opt-in delegation is off.
  off = await harness(14871, {});
  // Delegation alone, with the payments target not classified Mission-aware.
  only = await harness(14872, {
    capabilities: new Set(["delegation"]),
    scopeProjection: {
      ...SCOPE_PROJECTION,
      audiences: { ...SCOPE_PROJECTION.audiences, [RESOURCE]: { ...(SCOPE_PROJECTION.audiences[RESOURCE] as object), mission_aware: false } },
    },
  });
  // Delegation on, under a ceiling deferring payments eligibility to a policy
  // this test installs and controls.
  deferring = await harness(14873, {
    capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
    derivationPolicy: { ...DERIVATION_POLICY, ceiling: DEFERRING_CEILING },
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, ceiling: DEFERRING_CEILING } : e)),
    },
    delegationPolicy: (request: DelegationPolicyRequest) => {
      policyAsked.push(request);
      return policyPermits.has(request.delegate.sub) && !request.entry.actions.some((a) => policyDeniedActions.has(a));
    },
  });
  // Delegation on, the shipped ceiling, and the Effective Authority Set read
  // through an injected source: equal entries, but not the Mission Record's own.
  injected = await harness(14874, {
    capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
    authoritySource: {
      effectiveAuthoritySet: (record: Parameters<BuiltAs["kernel"]["effectiveAuthoritySet"]>[0]) =>
        structuredClone(injected.as.kernel.effectiveAuthoritySet(record)),
    },
  });
});
afterAll(() => {
  for (const h of [on, off, only, deferring, injected]) h?.server.close();
  controlledClock.restore();
});

describe("delegation by designation: the agent designates, the sub-agent redeems (@spec mission#delegation, mission#designation)", () => {
  it("issues a designation naming the sub-agent, then a delegated token bound to the sub-agent's own key, counting one derivation each", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const before = derivations(on, missionId);

    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect(designation.body.token_type).toBe("N_A");
    expect(derivations(on, missionId)).toBe(before + 1);
    const d = decodeJwt(designation.body.access_token as string) as Body;
    expect(d.aud).toBe(SUBAGENT);
    expect(d.may_act).toEqual({ sub: SUBAGENT, iss: on.issuer });
    expect(d.cnf).toBeUndefined();
    expect(d.act).toBeUndefined();
    expect(d.client_id).toBe("ap-agent");
    expect((d.mission as { id: string }).id).toBe(missionId);

    const delegated = await redeem(on, designation.body.access_token as string);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(derivations(on, missionId)).toBe(before + 2);
    const t = decodeJwt(delegated.body.access_token as string) as Body;
    expect(t.client_id).toBe(SUBAGENT);
    expect((t.cnf as { jkt: string }).jkt).toBe(await jktOf(dpop.get(SUBAGENT) as Keys));
    expect(t.sub).toBe("alice");
    expect(t.mission).toEqual(d.mission);
    expect(t.aud).toBe(RESOURCE);
    expect(t.act).toEqual({ iss: on.issuer, sub: SUBAGENT, sub_profile: "ai_agent client_instance" });
    // Each surviving entry carries its `delegation` member intact, as the Mission recorded it.
    const recorded = (on.as.kernel.get(missionId)?.authority_set as Body[])[0]?.delegation;
    expect(recorded).toMatchObject(delegable().delegation);
    expect((t.authorization_details as Body[])[0]?.delegation).toEqual(recorded);

    expect((await introspect(on, delegated.body.access_token as string)).active).toBe(true);
  });

  it("a designation's subset authority, Mission claim and life: within 300 s, the presented token and the Mission", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status).toBe(200);
    const d = decodeJwt(designation.body.access_token as string) as { exp: number; iat: number; mission: unknown; authorization_details: Body[] };
    const presented = decodeJwt(accessToken) as { exp: number; mission: unknown };
    expect(d.mission).toEqual(presented.mission);
    expect(d.exp - d.iat).toBeLessThanOrEqual(300);
    expect(d.exp).toBeLessThanOrEqual(presented.exp);
    expect(d.exp).toBeLessThanOrEqual(Date.parse(on.as.kernel.get(missionId)?.expires_at as string) / 1000);
    expect(d.authorization_details.map((e) => e.resource)).toEqual([RESOURCE]);
  });

  it("a retried redemption is a new counted derivation, not an idempotent replay", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    const first = await redeem(on, designation);
    const second = await redeem(on, designation);
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    expect(jtiOf(second.body.access_token as string)).not.toBe(jtiOf(first.body.access_token as string));
    expect(derivations(on, missionId)).toBe(before + 2);
  });

  it("revoking the approval grant while the Mission stays active refuses both exchanges and inactivates the delegated token", async () => {
    const { missionId, designation, delegated, accessToken } = await delegatedToSubagent(on);
    const grantId = on.as.kernel.get(missionId)?.grant_id as string;
    await (await on.as.provider.Grant.find(grantId))?.destroy();
    expect(on.as.kernel.get(missionId)?.state).toBe("active");
    const before = derivations(on, missionId);
    expect(await introspect(on, delegated)).toEqual({ active: false });
    const redeemed = await redeem(on, designation);
    expect(redeemed.status).toBe(400);
    expect(redeemed.body.error).toBe("invalid_request");
    const designated = await designate(on, accessToken, SUBAGENT);
    expect(designated.status).toBe(400);
    expect(designated.body.error).toBe("invalid_request");
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a Mission that is not active refuses designation and redemption invalid_request, counting nothing (D369)", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    on.as.kernel.transition(missionId, "revoke");
    const before = derivations(on, missionId);
    const redeemed = await redeem(on, designation);
    expect(redeemed.status).toBe(400);
    expect(redeemed.body.error).toBe("invalid_request");
    const designated = await designate(on, accessToken, SUBAGENT);
    expect(designated.status).toBe(400);
    expect(designated.body.error).toBe("invalid_request");
    expect(derivations(on, missionId)).toBe(before);
  });
});

describe("both exchange responses carry the Mission's identifier and expiry (@spec mission#mission-response-parameters, #1719, D845)", () => {
  it("the delegated exchange response carries mission_id and mission_expires_at, each the committed record value: the delegate never received the creating response", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const expiresAt = on.as.kernel.get(missionId)?.expires_at;
    expect(typeof expiresAt).toBe("string");
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const delegated = await redeem(on, designation.body.access_token as string);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(delegated.body.mission_id).toBe(missionId);
    expect(delegated.body.mission_expires_at).toBe(expiresAt);
  });

  it("the designation response carries mission_id and mission_expires_at, each the committed record value (the SHOULD taken up)", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const expiresAt = on.as.kernel.get(missionId)?.expires_at;
    expect(typeof expiresAt).toBe("string");
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect(designation.body.mission_id).toBe(missionId);
    expect(designation.body.mission_expires_at).toBe(expiresAt);
  });
});

describe("who presents which proof (@spec mission#designation, mission#delegation)", () => {
  it("a designation proven under a key other than the presented token's is refused", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const before = derivations(on, missionId);
    const res = await designate(on, accessToken, SUBAGENT, "ap-agent", dpop.get(SUBAGENT));
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a client designating a token issued to another client is refused", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const before = derivations(on, missionId);
    // The sub-agent authenticates as itself but presents the agent's token, proven with the agent's key.
    const res = await designate(on, accessToken, SECOND, SUBAGENT, dpop.get("ap-agent"));
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(/not issued to the requesting client/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a designation cannot itself be designated: under its own type it is refused before anything is read, and presented as an access token it carries no key its holder could prove", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    // @spec mission-base#exchange-types, mission#designation (#2095, D1386).
    const ownType = await designate(on, designation, SECOND, SUBAGENT, undefined, { subject_token_type: DESIGNATION_TOKEN_TYPE });
    expect(ownType.status).toBe(400);
    expect(ownType.body.error).toBe("invalid_request");
    expect(ownType.body.error_description).toBe("a designation is requested with an access token as subject_token");
    const res = await designate(on, designation, SECOND, SUBAGENT);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(/not sender-constrained/);
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a designation carries only entries the named client may be delegated: a client no entry admits is refused invalid_target", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const presented = (decodeJwt(accessToken) as { authorization_details: Body[] }).authorization_details;
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const carried = (decodeJwt(designation.body.access_token as string) as { authorization_details: Body[] }).authorization_details;
    for (const entry of carried) expect(presented).toContainEqual(entry);
    // A designable client with no AS-asserted actor profile: no `ai_agent` matcher admits it.
    const before = derivations(on, missionId);
    const refused = await designate(on, accessToken, INELIGIBLE);
    expect(refused.status).toBe(400);
    expect(refused.body.error).toBe("invalid_target");
    expect(refused.body.error_description).toMatch(/no entry the designated client may be delegated/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a designation naming no registered client is refused invalid_target", async () => {
    const { accessToken } = await baseMission(on);
    const res = await designate(on, accessToken, "no-such-client");
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_target");
  });

  it("a redemption proven under the designator's key is refused: the delegate's key must be its own", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    const res = await redeem(on, designation, SUBAGENT, dpop.get("ap-agent"));
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(/delegate's own key/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a redemption whose DPoP proof presents the delegate's key but is signed by another key is refused invalid_dpop_proof, issuing nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    // The proof's header carries the delegate's public key; the signature is another key's.
    const stranger = await generateKeyPair("ES256", { extractable: true });
    const forged: Keys = { publicKey: (dpop.get(SUBAGENT) as Keys).publicKey, privateKey: stranger.privateKey };
    const res = await redeem(on, designation, SUBAGENT, forged);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_dpop_proof");
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a client the designation does not name cannot redeem it", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    const res = await redeem(on, designation, "ledger-reconciler");
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(/not a designation naming the requesting client/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("an access token issued for resource access is not a designation: presented under the designation token type by an eligible delegate, it is refused invalid_request", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const before = derivations(on, missionId);
    // @spec mission#delegated-exchange, mission-base#exchange step 1 (#2095,
    // D1386): the credential is not of the type its subject_token_type names.
    const res = await redeem(on, accessToken);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toBe("subject_token is not a designation naming the requesting client");
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
  });

  it("the delegated exchange identifies the delegate by its client authentication: an actor_token is refused invalid_request", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    const res = await redeem(on, designation, SUBAGENT, undefined, {
      actor_token: designation,
      actor_token_type: "urn:ietf:params:oauth:token-type:jwt",
    });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(/actor_token is not supported/);
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a redemption names its target: without a resource it is refused invalid_request", async () => {
    const { accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const res = await redeem(on, designation, SUBAGENT, undefined, {}, ["resource"]);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(/resource/);
  });

  it("a designation request naming its holder's own client is refused invalid_target, and a designation presented with request_refresh_token is refused invalid_request", async () => {
    const { accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    // @spec mission#designation (#2095, D1386): a designation names another client.
    const handle = await designate(on, designation, SUBAGENT, SUBAGENT);
    expect(handle.status).toBe(400);
    expect(handle.body.error).toBe("invalid_target");
    expect(handle.body.error_description).toBe("a designation names a client other than the requesting client");
    // The same refusal for the requester's own valid access token: the
    // audience is checked with the request's parameters, before the subject
    // token is verified, as the other audience refusals are.
    const own = await designate(on, accessToken, "ap-agent");
    expect(own.status).toBe(400);
    expect(own.body.error).toBe("invalid_target");
    expect(own.body.error_description).toBe("a designation names a client other than the requesting client");
    expect(own.body.access_token).toBeUndefined();
    const family = await token(on, SUBAGENT, dpop.get(SUBAGENT) as Keys, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      request_refresh_token: "true",
      subject_token: designation,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
      creation_request_id: crypto.randomUUID(),
    });
    expect(family.status).toBe(400);
    expect(family.body.error).toBe("invalid_request");
  });
});

const actionsOf = (jwt: string): string[] =>
  ((decodeJwt(jwt) as { authorization_details: Body[] }).authorization_details.flatMap((e) => e.actions as string[])).sort();

/** A Mission whose single delegable entry grants two read actions. */
const broadReads = () => ({
  ...delegable(),
  actions: ["payments:invoice.list", "payments:invoice.read"],
  constraints: { vendors: ["acme"] },
});

/** Narrow the Mission's containment by removing `actions` on the payments resource (an authoritative narrowing). */
function contain(h: Harness, missionId: string, actions: string[]): void {
  h.as.kernel.contain(missionId, {
    event: { type: "test.narrowing", source: "delegation-exchange.test", observed_at: new Date().toISOString(), event_id: crypto.randomUUID() },
    remove: [{ resource: RESOURCE, actions }],
  });
}

describe("authority bounds every exchange from the credential and the Mission as they stand (@spec mission#designation, mission#delegation, #869 acceptance)", () => {
  it("a credential narrower than its Mission: neither the designation nor the delegated token regains the omitted action", async () => {
    const { missionId, accessToken } = await baseMission(on, [broadReads()]);
    const recorded = (on.as.kernel.get(missionId)?.authority_set as Body[])[0] as Body;
    expect((recorded.actions as string[]).sort()).toEqual(["payments:invoice.list", "payments:invoice.read"]);
    // The issuer narrows the credential at the narrowing exchange
    // (@spec mission-base#exchange, #2095): a token carrying one of the
    // Mission's two actions.
    const agent = dpop.get("ap-agent") as Keys;
    const narrow = await token(on, "ap-agent", agent, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
      authorization_details: JSON.stringify([{ ...recorded, actions: ["payments:invoice.read"] }]),
    });
    expect(narrow.status, JSON.stringify(narrow.body)).toBe(200);
    const credential = narrow.body.access_token as string;
    expect(actionsOf(credential)).toEqual(["payments:invoice.read"]);

    const designation = await designate(on, credential, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect(actionsOf(designation.body.access_token as string)).toEqual(["payments:invoice.read"]);
    const delegated = await redeem(on, designation.body.access_token as string);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(actionsOf(delegated.body.access_token as string)).toEqual(["payments:invoice.read"]);
  });

  it("a designation narrower than its credential: an entry ineligible at designation stays out of the delegated token though eligible at redemption", async () => {
    // The deferring deployment's policy decides per entry: the sub-agent is
    // eligible for the invoice read now, and for the vendor read only later.
    policyPermits.clear();
    policyPermits.add(SUBAGENT);
    policyDeniedActions.add("payments:vendor.read");
    try {
      const listed = { max_depth: 2, allowed_delegates: [{ sub: SUBAGENT }] };
      const { accessToken } = await baseMission(deferring, [
        { ...delegable(), delegation: listed },
        { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:vendor.read"], constraints: { vendors: ["acme"] }, delegation: listed },
      ]);
      expect(actionsOf(accessToken)).toEqual(["payments:invoice.read", "payments:vendor.read"]);
      const designation = await designate(deferring, accessToken, SUBAGENT);
      expect(designation.status, JSON.stringify(designation.body)).toBe(200);
      expect(actionsOf(designation.body.access_token as string)).toEqual(["payments:invoice.read"]);

      // The vendor read becomes eligible; the earlier designation still bounds its redemption.
      policyDeniedActions.clear();
      const delegated = await redeem(deferring, designation.body.access_token as string);
      expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
      expect(actionsOf(delegated.body.access_token as string)).toEqual(["payments:invoice.read"]);

      // Control: a designation issued now carries the vendor read, and its redemption delivers it.
      const later = await designate(deferring, accessToken, SUBAGENT);
      expect(later.status, JSON.stringify(later.body)).toBe(200);
      const full = await redeem(deferring, later.body.access_token as string);
      expect(full.status, JSON.stringify(full.body)).toBe(200);
      expect(actionsOf(full.body.access_token as string)).toEqual(["payments:invoice.read", "payments:vendor.read"]);
    } finally {
      policyPermits.clear();
      policyDeniedActions.clear();
    }
  });

  it("redemption re-reads the Mission's current authority: a containment after the designation narrows the delegated token, and one leaving nothing refuses invalid_target, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on, [broadReads()]);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    expect(actionsOf(designation)).toEqual(["payments:invoice.list", "payments:invoice.read"]);
    // Control: unchanged, the redemption carries both.
    const control = await redeem(on, designation);
    expect(control.status, JSON.stringify(control.body)).toBe(200);
    expect(actionsOf(control.body.access_token as string)).toEqual(["payments:invoice.list", "payments:invoice.read"]);

    contain(on, missionId, ["payments:invoice.list"]);
    const narrowed = await redeem(on, designation);
    expect(narrowed.status, JSON.stringify(narrowed.body)).toBe(200);
    expect(actionsOf(narrowed.body.access_token as string)).toEqual(["payments:invoice.read"]);

    contain(on, missionId, ["payments:invoice.read"]);
    const before = derivations(on, missionId);
    const refused = await redeem(on, designation);
    expect(refused.status).toBe(400);
    expect(refused.body.error).toBe("invalid_target");
    expect(derivations(on, missionId)).toBe(before);
  });

  it("redemption re-evaluates eligibility: a delegate whose AS-asserted profile is withdrawn after the designation is refused invalid_target, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    // Control: while eligible, the redemption succeeds.
    expect((await redeem(on, designation)).status).toBe(200);

    // The AS's actor-profile registry no longer asserts `ai_agent` for the sub-agent.
    const profile = on.as.kernel.actorProfile.bind(on.as.kernel);
    const spy = vi.spyOn(on.as.kernel, "actorProfile").mockImplementation((sub: string) => (sub === SUBAGENT ? undefined : profile(sub)));
    try {
      const before = derivations(on, missionId);
      const refused = await redeem(on, designation);
      expect(refused.status).toBe(400);
      expect(refused.body.error).toBe("invalid_target");
      expect(derivations(on, missionId)).toBe(before);
    } finally {
      spy.mockRestore();
    }
  });
});

describe("delegation depth from the AS's accounting (@spec mission#delegation-constraints)", () => {
  it("a current delegate designates the next: depth 2 is served within max_depth 2, act naming both delegates, newest outermost", async () => {
    const { missionId, delegated } = await delegatedToSubagent(on);
    const before = derivations(on, missionId);
    const designation = await designate(on, delegated, SECOND, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect((decodeJwt(designation.body.access_token as string) as Body).act).toBeUndefined();
    const second = await redeem(on, designation.body.access_token as string, SECOND);
    expect(second.status, JSON.stringify(second.body)).toBe(200);
    expect(derivations(on, missionId)).toBe(before + 2);
    const t = decodeJwt(second.body.access_token as string) as Body;
    expect(t.client_id).toBe(SECOND);
    expect((t.cnf as { jkt: string }).jkt).toBe(await jktOf(dpop.get(SECOND) as Keys));
    expect(t.act).toEqual({
      iss: on.issuer,
      sub: SECOND,
      sub_profile: "ai_agent",
      act: { iss: on.issuer, sub: SUBAGENT, sub_profile: "ai_agent client_instance" },
    });
    expect(on.as.tokenIssuanceStore.resolve(on.issuer, jtiOf(second.body.access_token as string))?.depth).toBe(2);
  });

  it("past max_depth the entry narrows out: designating a depth-2 delegate under max_depth 1 is refused invalid_target, counting nothing", async () => {
    const { missionId, delegated } = await delegatedToSubagent(on, [delegable(1)]);
    const before = derivations(on, missionId);
    const res = await designate(on, delegated, SECOND, SUBAGENT);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a token whose accounting record is lost, as after a restart, is refused invalid_target though it carries no act", async () => {
    const { missionId, accessToken } = await baseMission(on);
    expect((decodeJwt(accessToken) as Body).act).toBeUndefined();
    on.as.tokenIssuanceStore.remove(on.issuer, jtiOf(accessToken));
    const before = derivations(on, missionId);
    const res = await designate(on, accessToken, SUBAGENT);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(res.body.error_description).toMatch(/cannot be established/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a record whose chain does not match the token's act is refused invalid_target", async () => {
    const { missionId, delegated } = await delegatedToSubagent(on);
    on.as.tokenIssuanceStore.db
      .prepare("UPDATE token_issuance SET chain = '[]' WHERE iss = ? AND jti = ?")
      .run(on.issuer, jtiOf(delegated));
    const before = derivations(on, missionId);
    const res = await designate(on, delegated, SECOND, SUBAGENT);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(derivations(on, missionId)).toBe(before);
  });
});

describe("each redemption validates the grant state backing the designated credential (@spec mission#delegated-exchange, mission#grant-binding-related, #1503 finding 11)", () => {

  it("a narrowed token keeps the grant it was derived under: revoking the approval grant refuses a pending redemption and a new designation, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    // The narrowing exchange returns only an access token, so it establishes
    // no new grant lineage: the token rides the grant the presented one did.
    const narrowedRes = await narrowing(on, accessToken);
    expect(narrowedRes.status, JSON.stringify(narrowedRes.body)).toBe(200);
    const narrowed = narrowedRes.body.access_token as string;
    const pending = (await designate(on, narrowed, SUBAGENT)).body.access_token as string;
    const delegated = await redeem(on, pending);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);

    const approvalGrant = on.as.kernel.get(missionId)?.grant_id as string;
    expect(on.as.tokenIssuanceStore.resolve(on.issuer, jtiOf(narrowed))?.grantId).toBe(approvalGrant);
    await (await on.as.provider.Grant.find(approvalGrant))?.destroy();
    expect(on.as.kernel.get(missionId)?.state).toBe("active");
    const before = derivations(on, missionId);

    const redeemed = await redeem(on, pending);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(400);
    expect(redeemed.body.error).toBe("invalid_request");
    expect(redeemed.body.error_description).toMatch(/source grant is no longer valid/);
    const designated = await designate(on, narrowed, SUBAGENT);
    expect(designated.status, JSON.stringify(designated.body)).toBe(400);
    expect(designated.body.error).toBe("invalid_request");
    expect(derivations(on, missionId)).toBe(before);
    expect(await introspect(on, delegated.body.access_token as string)).toEqual({ active: false });
  });

  it("a delegated token keeps the grant its designation was derived under: revoking the approval grant refuses a pending depth-2 redemption, counting nothing", async () => {
    const { missionId, delegated } = await delegatedToSubagent(on);
    const pending = await designate(on, delegated, SECOND, SUBAGENT);
    expect(pending.status, JSON.stringify(pending.body)).toBe(200);

    await (await on.as.provider.Grant.find(on.as.kernel.get(missionId)?.grant_id as string))?.destroy();
    expect(on.as.kernel.get(missionId)?.state).toBe("active");
    const before = derivations(on, missionId);

    const redeemed = await redeem(on, pending.body.access_token as string, SECOND);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(400);
    expect(redeemed.body.error).toBe("invalid_request");
    expect(redeemed.body.error_description).toMatch(/source grant is no longer valid/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a token narrowed nine times stays designatable, and still falls with the approval grant (#1601 review)", async () => {
    const { missionId, accessToken } = await baseMission(on);
    let narrowed = accessToken;
    for (let depth = 1; depth <= 9; depth++) {
      const next = await narrowing(on, narrowed);
      expect(next.status, `narrowing ${depth}: ${JSON.stringify(next.body)}`).toBe(200);
      narrowed = next.body.access_token as string;
    }
    const designated = await designate(on, narrowed, SUBAGENT);
    expect(designated.status, JSON.stringify(designated.body)).toBe(200);

    await (await on.as.provider.Grant.find(on.as.kernel.get(missionId)?.grant_id as string))?.destroy();
    const before = derivations(on, missionId);
    const refused = await designate(on, narrowed, SUBAGENT);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_request");
    expect(derivations(on, missionId)).toBe(before);
  });
});

describe("a delegated token expires no later than its designation (@spec mission#designation, mission-base#exchange, #1503 finding 11, #2095, D1386)", () => {
  it("a designation pinned to its presented token's expiry is redeemed for a delegated token that ends with it, never later than the designation or the presented token (owner review P0, #2095, D1386)", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const presentedExp = decodeJwt(accessToken).exp as number;
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime((presentedExp - 20) * 1000);
      const designation = await designate(on, accessToken, SUBAGENT);
      expect(designation.status, JSON.stringify(designation.body)).toBe(200);
      const designationExp = decodeJwt(designation.body.access_token as string).exp as number;
      expect(designationExp).toBe(presentedExp);

      const delegated = await redeem(on, designation.body.access_token as string);
      expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
      const exp = decodeJwt(delegated.body.access_token as string).exp as number;
      // 20 seconds remain, well within the access-token lifetime, so only the
      // designation's own expiry bounds the delegated token.
      expect(exp).toBe(designationExp);
      expect(exp).toBeLessThanOrEqual(presentedExp);
      expect(delegated.body.expires_in).toBe(20);
      expect(exp).toBeLessThanOrEqual(Date.parse(on.as.kernel.get(missionId)?.expires_at as string) / 1000);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("lifetimes are absolute across the request (@spec mission#designation, #1279 review)", () => {
  it("a designation whose source expires while the exchange awaits its checks is refused invalid_request, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const exp = decodeJwt(accessToken).exp as number;
    const before = derivations(on, missionId);
    const res = await acrossTheBoundary(on, exp * 1000 - 100, exp * 1000 + 10, () => designate(on, accessToken, SUBAGENT));
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(/no lifetime left/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a redemption whose designation expires while the exchange awaits its checks is refused invalid_request, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const exp = decodeJwt(designation).exp as number;
    const before = derivations(on, missionId);
    const res = await acrossTheBoundary(on, exp * 1000 - 100, exp * 1000 + 10, () => redeem(on, designation));
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(/designation has expired/);
    expect(derivations(on, missionId)).toBe(before);
  });
});

/** Run `request` with the whole clock (`Date.now()` and `new Date()`) stopped at `ms`. */
async function stoppedAt<T>(ms: number, request: () => Promise<T>): Promise<T> {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(ms);
  try {
    return await request();
  } finally {
    vi.useRealTimers();
  }
}

describe("an ended Mission takes precedence over the subject token's own expiry or revocation (@spec mission-base#exchange steps 4 and 5, #2095)", () => {
  /** Expect a refusal with neither Mission member and `description`. */
  const ownValidity = (res: { status: number; body: Body }, description: string | RegExp) => {
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(description);
    expect(res.body.mission_error).toBeUndefined();
    expect(res.body.mission_refusal).toBeUndefined();
  };
  /** Expect the revoked Mission's refusal. */
  const revoked = (res: { status: number; body: Body }) => {
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.mission_error).toBe("revoked");
    expect(res.body.mission_refusal).toBeUndefined();
  };

  it("designation: an expired presented token is refused for its expiry under an active Mission, and with mission_error revoked under a revoked one, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const after = ((decodeJwt(accessToken).exp as number) + 5) * 1000;
    const before = derivations(on, missionId);
    ownValidity(await stoppedAt(after, () => designate(on, accessToken, SUBAGENT)), "subject_token has expired");
    on.as.kernel.transition(missionId, "revoke");
    revoked(await stoppedAt(after, () => designate(on, accessToken, SUBAGENT)));
    expect(derivations(on, missionId)).toBe(before);
  });

  it("designation: a presented token whose grant no longer exists is refused for it under an active Mission, and with mission_error revoked under a revoked one, counting nothing", async () => {
    const active = await baseMission(on);
    await (await on.as.provider.Grant.find(on.as.kernel.get(active.missionId)?.grant_id as string))?.destroy();
    ownValidity(await designate(on, active.accessToken, SUBAGENT), "the presented token's grant is no longer valid");
    const ended = await baseMission(on);
    await (await on.as.provider.Grant.find(on.as.kernel.get(ended.missionId)?.grant_id as string))?.destroy();
    on.as.kernel.transition(ended.missionId, "revoke");
    const before = derivations(on, ended.missionId);
    revoked(await designate(on, ended.accessToken, SUBAGENT));
    expect(derivations(on, ended.missionId)).toBe(before);
  });

  it("the token's own expiry precedes the subset rule (steps 5 and 6): with the Mission's authority contained to nothing, an expired presented token or designation is refused for its expiry, never invalid_target", async () => {
    const { missionId, accessToken } = await baseMission(on, [broadReads()]);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    contain(on, missionId, ["payments:invoice.list", "payments:invoice.read"]);
    expect(on.as.kernel.get(missionId)?.state).toBe("active");
    // Control: unexpired, each is refused by the subset rule.
    expect((await designate(on, accessToken, SUBAGENT)).body.error).toBe("invalid_target");
    expect((await redeem(on, designation)).body.error).toBe("invalid_target");
    const presentedAfter = ((decodeJwt(accessToken).exp as number) + 5) * 1000;
    ownValidity(await stoppedAt(presentedAfter, () => designate(on, accessToken, SUBAGENT)), "subject_token has expired");
    const designationAfter = ((decodeJwt(designation).exp as number) + 5) * 1000;
    ownValidity(await stoppedAt(designationAfter, () => redeem(on, designation)), "the designation has expired");
  });

  it("delegated exchange: an expired designation is refused for its expiry under an active Mission, and with mission_error revoked under a revoked one, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const after = ((decodeJwt(designation).exp as number) + 5) * 1000;
    const before = derivations(on, missionId);
    ownValidity(await stoppedAt(after, () => redeem(on, designation)), "the designation has expired");
    on.as.kernel.transition(missionId, "revoke");
    revoked(await stoppedAt(after, () => redeem(on, designation)));
    expect(derivations(on, missionId)).toBe(before);
  });

  it("delegated exchange: a designation whose source grant no longer exists is refused for it under an active Mission, and with mission_error revoked under a revoked one, counting nothing", async () => {
    const active = await baseMission(on);
    const activeDesignation = (await designate(on, active.accessToken, SUBAGENT)).body.access_token as string;
    await (await on.as.provider.Grant.find(on.as.kernel.get(active.missionId)?.grant_id as string))?.destroy();
    ownValidity(await redeem(on, activeDesignation), "the designation's source grant is no longer valid");
    const ended = await baseMission(on);
    const endedDesignation = (await designate(on, ended.accessToken, SUBAGENT)).body.access_token as string;
    await (await on.as.provider.Grant.find(on.as.kernel.get(ended.missionId)?.grant_id as string))?.destroy();
    on.as.kernel.transition(ended.missionId, "revoke");
    const before = derivations(on, ended.missionId);
    revoked(await redeem(on, endedDesignation));
    expect(derivations(on, ended.missionId)).toBe(before);
  });
});

describe("under one second of lifetime left, the designation and the delegated exchange issue nothing (@spec mission#mission-bound-tokens, mission#issuance-gating, #2095)", () => {
  /**
   * A Mission ending 30.95 s after a whole second S, issued at S + 0.1 s: its
   * access token is clamped to expire at S + 30, so 20 ms before then the
   * token is still unexpired while the Mission has 0.97 s left.
   */
  async function shortMission() {
    const s = Math.floor(Date.now() / 1000);
    const expiryMs = (s + 30) * 1000 + 950;
    const base = await stoppedAt(s * 1000 + 100, () => baseMission(on, [delegable()], [RESOURCE], new Date(expiryMs).toISOString()));
    expect(decodeJwt(base.accessToken).exp).toBe(s + 30);
    return { ...base, lastSecond: expiryMs - 970 };
  }

  it("a designation under a Mission still active with under one second left is refused invalid_request with neither Mission member, a token-lifetime condition (D1384 G), counting nothing; the Mission stays active", async () => {
    const { missionId, accessToken, lastSecond } = await shortMission();
    const before = derivations(on, missionId);
    const res = await stoppedAt(lastSecond, () => designate(on, accessToken, SUBAGENT));
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body).not.toHaveProperty("mission_error");
    expect(res.body).not.toHaveProperty("mission_refusal");
    expect(res.body).not.toHaveProperty("access_token");
    expect(on.as.kernel.get(missionId)?.state).toBe("active");
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a delegated exchange under a Mission still active with under one second left is refused invalid_request with neither Mission member, a token-lifetime condition (D1384 G), counting nothing", async () => {
    const { missionId, accessToken, lastSecond } = await shortMission();
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const before = derivations(on, missionId);
    const res = await stoppedAt(lastSecond, () => redeem(on, designation.body.access_token as string));
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body).not.toHaveProperty("mission_error");
    expect(res.body).not.toHaveProperty("mission_refusal");
    expect(res.body).not.toHaveProperty("access_token");
    expect(on.as.kernel.get(missionId)?.state).toBe("active");
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a designation of a presented token with under one second left, under a live Mission, is refused invalid_request with no Mission member, counting nothing; with a second and a half left it designates until that token's expiry", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const exp = decodeJwt(accessToken).exp as number;
    const before = derivations(on, missionId);
    const late = await stoppedAt(exp * 1000 - 500, () => designate(on, accessToken, SUBAGENT));
    expect(late.status, JSON.stringify(late.body)).toBe(400);
    expect(late.body.error).toBe("invalid_request");
    expect(late.body.error_description).toMatch(/no lifetime left/);
    expect(Object.keys(late.body).sort()).toEqual(["error", "error_description"]);
    expect(derivations(on, missionId)).toBe(before);

    const inTime = await stoppedAt(exp * 1000 - 1_500, () => designate(on, accessToken, SUBAGENT));
    expect(inTime.status, JSON.stringify(inTime.body)).toBe(200);
    expect(decodeJwt(inTime.body.access_token as string).exp).toBe(exp);
  });
});

describe("the last second of a Mission (@spec mission#mission-bound-tokens, mission-base#gating, #2095, D1384 G)", () => {
  /** The whole second E 30 s from now, and the instant a Mission ending at E is approved. */
  const wholeSecondEnd = (): { endMs: number; approvedAt: number } => {
    const end = (Math.floor(Date.now() / 1000) + 30) * 1000;
    return { endMs: end, approvedAt: end - 30_000 };
  };

  /** A Mission ending at the whole second E, approved and redeemed at E - 30 s: its tokens expire at E. */
  async function wholeSecondMission() {
    const { endMs, approvedAt } = wholeSecondEnd();
    const base = await stoppedAt(approvedAt, () => baseMission(on, [delegable()], [RESOURCE], new Date(endMs).toISOString()));
    expect(decodeJwt(base.accessToken).exp).toBe(endMs / 1000);
    return { ...base, endMs };
  }

  const refreshAs = (refreshToken: string) =>
    token(on, "ap-agent", dpop.get("ap-agent") as Keys, { grant_type: "refresh_token", refresh_token: refreshToken });

  /**
   * A token-lifetime refusal: the request's condition, with neither Mission
   * member and no token. oidc-provider describes every `invalid_grant` alike,
   * so only an `invalid_request` names the condition.
   */
  const expectLifetimeRefusal = (res: { status: number; body: Body }, error: string) => {
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe(error);
    if (error === "invalid_request") expect(res.body.error_description).toContain("no token lifetime fits");
    expect(res.body).not.toHaveProperty("mission_error");
    expect(res.body).not.toHaveProperty("mission_refusal");
    expect(res.body).not.toHaveProperty("access_token");
  };

  it("Token Exchange: 999 ms before expires_at no lifetime fits, refused invalid_request with neither Mission member and nothing counted; 1,000 ms before, the same token narrows to a token expiring at expires_at; at expires_at, and from the first instant after it, the Mission's expiry refuses with mission_error expired", async () => {
    const { missionId, accessToken, endMs } = await wholeSecondMission();
    const before = derivations(on, missionId);
    expectLifetimeRefusal(await stoppedAt(endMs - 999, () => narrowing(on, accessToken)), "invalid_request");
    expect(derivations(on, missionId)).toBe(before);
    expect(on.as.kernel.get(missionId)?.state).toBe("active");

    const inTime = await stoppedAt(endMs - 1000, () => narrowing(on, accessToken));
    expect(inTime.status, JSON.stringify(inTime.body)).toBe(200);
    expect(decodeJwt(inTime.body.access_token as string).exp).toBe(endMs / 1000);

    const atDeadline = await stoppedAt(endMs, () => narrowing(on, accessToken));
    expect(atDeadline.status, JSON.stringify(atDeadline.body)).toBe(400);
    expect(atDeadline.body.error).toBe("invalid_request");
    expect(atDeadline.body.mission_error).toBe("expired");

    const other = await wholeSecondMission();
    const after = await stoppedAt(other.endMs + 1, () => narrowing(on, other.accessToken));
    expect(after.status, JSON.stringify(after.body)).toBe(400);
    expect(after.body.error).toBe("invalid_request");
    expect(after.body.mission_error).toBe("expired");
  });

  it("refresh: 999 ms before expires_at the refresh is refused invalid_grant with neither Mission member, consuming nothing and counting nothing; 1,000 ms before, the same refresh token refreshes, its access and rotated refresh tokens expiring at expires_at; at expires_at that refresh token has expired with its Mission", async () => {
    const { missionId, refreshToken, endMs } = await wholeSecondMission();
    const before = derivations(on, missionId);
    expectLifetimeRefusal(await stoppedAt(endMs - 999, () => refreshAs(refreshToken)), "invalid_grant");
    expect(derivations(on, missionId)).toBe(before);
    const kept = (await on.as.provider.RefreshToken.find(refreshToken, { ignoreExpiration: true } as never)) as unknown as { consumed?: unknown };
    expect(kept.consumed).toBeUndefined();

    const inTime = await stoppedAt(endMs - 1000, () => refreshAs(refreshToken));
    expect(inTime.status, JSON.stringify(inTime.body)).toBe(200);
    expect(decodeJwt(inTime.body.access_token as string).exp).toBe(endMs / 1000);
    const rotated = inTime.body.refresh_token as string;
    const stored = (await on.as.provider.RefreshToken.find(rotated, { ignoreExpiration: true } as never)) as unknown as { exp: number };
    expect(stored.exp).toBe(endMs / 1000);

    const atDeadline = await stoppedAt(endMs, () => refreshAs(rotated));
    expect(atDeadline.status, JSON.stringify(atDeadline.body)).toBe(400);
    expect(atDeadline.body.error).toBe("invalid_grant");
  });

  it("the code redemption: 999 ms before expires_at it is refused invalid_grant with neither Mission member, twice, the code unspent; 1,000 ms before, the same code redeems for an access token expiring at expires_at", async () => {
    const { endMs, approvedAt } = wholeSecondEnd();
    const code = await stoppedAt(approvedAt, () => approvedCode(on, [delegable()], [RESOURCE], new Date(endMs).toISOString()));
    expectLifetimeRefusal(await stoppedAt(endMs - 999, () => redeemCode(on, code)), "invalid_grant");
    expectLifetimeRefusal(await stoppedAt(endMs - 999, () => redeemCode(on, code)), "invalid_grant");
    const inTime = await stoppedAt(endMs - 1000, () => redeemCode(on, code));
    expect(inTime.status, JSON.stringify(inTime.body)).toBe(200);
    expect(decodeJwt(inTime.body.access_token as string).exp).toBe(endMs / 1000);
  });
});

describe("one counting and settlement path (@spec mission#delegation, derivation-limits#counted-operations)", () => {
  it("an accounting record that cannot be written refuses, with nothing counted and no token", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const before = derivations(on, missionId);
    const spy = vi.spyOn(TokenIssuanceStore.prototype, "recordDelegation").mockImplementation(() => {
      throw new Error("injected accounting failure");
    });
    try {
      const res = await designate(on, accessToken, SUBAGENT);
      expect(res.status).toBe(500);
      expect(res.body.access_token).toBeUndefined();
    } finally {
      spy.mockRestore();
    }
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a save refused after the count fails the request, which returns the count, with no token and no record (#935, D772)", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    const recorded = vi.spyOn(TokenIssuanceStore.prototype, "recordDelegation");
    const save = vi.spyOn(on.as.provider.AccessToken.prototype, "save").mockRejectedValueOnce(new Error("injected save failure"));
    try {
      const res = await redeem(on, designation);
      expect(res.status).toBe(500);
      expect(res.body.access_token).toBeUndefined();
    } finally {
      save.mockRestore();
    }
    const jti = (recorded.mock.calls[0]?.[0] as { jti: string }).jti;
    recorded.mockRestore();
    expect(on.as.tokenIssuanceStore.resolve(on.issuer, jti)).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
  });
});

describe("a designation authorizes no resource access (@spec mission#designation, mission#composite-active)", () => {
  it("a designation naming a client whose identifier is an audience the AS issues is refused invalid_target, issuing nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const before = derivations(on, missionId);
    const res = await designate(on, accessToken, ISSUED_AUDIENCE);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(res.body.error_description).toMatch(/audience a resource server accepts/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a designation naming a client a resource server accepts as an alias the AS never issues is refused invalid_target, issuing nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    expect(resourceAudiences({ issuer: on.issuer, scopeProjection: SCOPE_PROJECTION }).has(ALIAS_CLIENT)).toBe(false);
    const before = derivations(on, missionId);
    const res = await designate(on, accessToken, ALIAS_CLIENT);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(res.body.error_description).toMatch(/audience a resource server accepts/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("a designation naming an eligible client for which separation is not established is refused invalid_target, issuing nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const before = derivations(on, missionId);
    const res = await designate(on, accessToken, UNDECLARED);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(res.body.error_description).toMatch(/separation is not established/);
    expect(derivations(on, missionId)).toBe(before);
  });

  it("the accepted audiences span the issuer, the configured resources and every registered resource server's audiences and aliases, and the Mission's own resources", () => {
    const audiences = resourceAudiences({
      issuer: on.issuer,
      scopeProjection: SCOPE_PROJECTION,
      introspectionPrincipals: [{ ...rsAlias, audience_resources: { "urn:example:alias": ["urn:example:target"] } }],
    });
    expect(audienceCollision(SUBAGENT, audiences)).toBe(false);
    for (const id of [on.issuer, RESOURCE, ALIAS_CLIENT, "urn:example:alias", "urn:example:target"]) {
      expect(audienceCollision(id, audiences), id).toBe(true);
    }
    expect(audienceCollision("urn:example:resource", audiences, ["urn:example:resource"])).toBe(true);
  });

  it("a resource server validating a JWT access token's audience rejects a designation (RFC 9068 Section 4)", async () => {
    const { accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const jwks = (await (await fetch(`${on.issuer}/jwks`)).json()) as { keys: never[] };
    await expect(
      jwtVerify(designation, createLocalJWKSet(jwks as never), { issuer: on.issuer, audience: RESOURCE }),
    ).rejects.toThrow(/aud/);
  });

  it("introspection reports a designation inactive with no Mission data, even to a resource server that starts accepting the designated client's identifier during its life", async () => {
    const { accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    rsLate.audiences.push(SUBAGENT);
    try {
      expect(await introspect(on, designation, RS_LATE)).toEqual({ active: false });
    } finally {
      rsLate.audiences.pop();
    }
    expect(await introspect(on, designation)).toEqual({ active: false });
  });
});

describe("the exchange selector (@spec mission#delegation)", () => {
  it("with delegation on, an audience naming the requester itself selects no delegation: the narrowing exchange refuses a client audience invalid_target, issuing and counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const before = derivations(on, missionId);
    const res = await designate(on, accessToken, "ap-agent");
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
  });

  it("with delegation on, a designation presented with an Expansion parameter is refused before either exchange runs", async () => {
    const { accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    for (const [param, value] of [
      ["mission_intent", JSON.stringify({ intent: { goal: "More", target_resources: [RESOURCE] } })],
      ["creation_request_id", crypto.randomUUID()],
      ["predecessor", "msn_x"],
      ["deferral_code", "dc_unknown"],
    ] as const) {
      const res = await redeem(on, designation, SUBAGENT, undefined, { [param]: value });
      expect(res.status, param).toBeGreaterThanOrEqual(400);
      expect(String(res.body.error_description), param).not.toMatch(/designation/);
    }
  });

  it("with delegation on, the conflicting parameters are refused before routing", async () => {
    const { accessToken } = await baseMission(on);
    const res = await designate(on, accessToken, SUBAGENT, "ap-agent", undefined, { resource: RESOURCE });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.error_description).toMatch(/cannot be combined with resource/);
  });

  it("a delegated token reaches only a Mission-aware target: otherwise invalid_target, counting nothing (D166)", async () => {
    // @spec mission#rs-mission-unaware (#1503 finding 8): the target enforces
    // the Mission's authority (an authorization_details audience with its
    // constraints keys), but the AS has not established that it processes the
    // act chain, so the issuance gate refuses before the derivation is counted.
    const { missionId, accessToken } = await baseMission(only);
    const designation = await designate(only, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const before = derivations(only, missionId);
    const res = await redeem(only, designation.body.access_token as string);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(res.body.error_description).toMatch(/routed only to a Mission-aware Resource Server/);
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(only, missionId)).toBe(before);
  });
});

describe("the JWT customizer backstop on a real delegated mint (@spec mission#rs-enforcement, mission#scope-projection, #870)", () => {
  it("refuses invalid_target, issuing no token and keeping no accounting record, when the target stops being classified Mission-aware after the exchange's own routing check", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const target = onMapping.audiences[RESOURCE] as { mission_aware: boolean };
    // Reclassify the target between the exchange's routing check and the save:
    // only the customizer's `act` branch stands between it and an act-bearing token.
    const gate = on.as.kernel.gateDerivation.bind(on.as.kernel);
    const spy = vi.spyOn(on.as.kernel, "gateDerivation").mockImplementationOnce((id: string) => {
      const record = gate(id);
      target.mission_aware = false;
      return record;
    });
    const recorded = vi.spyOn(TokenIssuanceStore.prototype, "recordDelegation");
    try {
      const res = await redeem(on, designation);
      expect(res.status, JSON.stringify(res.body)).toBe(400);
      expect(res.body.error).toBe("invalid_target");
      expect(res.body.access_token).toBeUndefined();
      const jti = (recorded.mock.calls[0]?.[0] as { jti: string }).jti;
      expect(on.as.tokenIssuanceStore.resolve(on.issuer, jti)).toBeUndefined();
    } finally {
      spy.mockRestore();
      recorded.mockRestore();
      target.mission_aware = true;
    }
    // Reclassified back, the same designation redeems: the refusal was the classification's.
    expect((await redeem(on, designation)).status).toBe(200);
    expect(on.as.kernel.get(missionId)?.state).toBe("active");
  });
});

describe("runtime enablement is opt-in (@spec mission#conformance, D449)", () => {
  it("with no capability set, delegation is off: a designation request is refused before any token is read, and an audience naming another client is only a narrowing target", async () => {
    const { missionId, accessToken } = await baseMission(off);
    const before = derivations(off, missionId);
    const designation = await designate(off, accessToken, SUBAGENT);
    expect(designation.status).toBe(400);
    expect(designation.body.error).toBe("invalid_request");
    expect(designation.body.error_description).toMatch(/\(delegation\) is not enabled/);
    const target = await designate(off, accessToken, SUBAGENT, undefined, undefined, { requested_token_type: ACCESS_TOKEN_TOKEN_TYPE });
    expect(target.status).toBe(400);
    expect(target.body.error).toBe("invalid_target");
    // @spec intent#ceiling: as a narrowing target, the client identifier is
    // refused by the Intent's audience bound, which opens the subset step.
    expect(target.body.error_description).toMatch(/is not among the Mission Intent's target_resources/);
    expect(derivations(off, missionId)).toBe(before);
  });

  it("with no capability set, delegation is off: a redemption under the designation token type is refused before any token is read", async () => {
    const { missionId, accessToken } = await baseMission(off);
    const before = derivations(off, missionId);
    const redemption = await redeem(off, accessToken);
    expect(redemption.status).toBe(400);
    expect(redemption.body.error).toBe("invalid_request");
    expect(redemption.body.error_description).toMatch(/\(delegation\) is not enabled/);
    expect(redemption.body.access_token).toBeUndefined();
    expect(derivations(off, missionId)).toBe(before);
  });

  it("a set naming only delegation registers Token Exchange and serves the designation", async () => {
    const { accessToken } = await baseMission(only);
    const designation = await designate(only, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect(designation.body.token_type).toBe("N_A");
  });
});

/**
 * @spec resource-access#delegate-eligibility, resource-access#subset (#1275,
 * D457): the payments ceiling entry carries `delegation` without
 * `allowed_delegates`, so an approved entry derived from it inherits the
 * authorization server's policy decision, and the list the agent's proposal
 * adds (naming the sub-agent) only restricts it. The sub-agent and the second
 * delegate are independently controlled clients; the policy is the test's,
 * permitting exactly `policyPermits`.
 */
describe("delegate eligibility with retained provenance at designation and redemption (@spec resource-access#delegate-eligibility, #1275)", () => {
  /** The agent's proposal: the read entry with a list naming only the sub-agent. */
  const listedForSubagent = () => [
    { ...delegable(), delegation: { max_depth: 2, allowed_delegates: [{ sub: SUBAGENT }] } },
  ];
  const reset = () => {
    policyPermits.clear();
    policyDeniedActions.clear();
    policyAsked.length = 0;
  };

  it("the approved entry keeps the proposal's list and retains its policy origin with the Mission", async () => {
    reset();
    const { missionId } = await baseMission(deferring, listedForSubagent());
    const record = deferring.as.kernel.get(missionId);
    expect(record?.authority_set[0]?.delegation?.allowed_delegates).toEqual([{ sub: SUBAGENT }]);
    expect(record?.eligibility_provenance).toEqual(["policy"]);
  });

  it("policy denies, list permits: designating the client the list names is refused invalid_target, counting nothing", async () => {
    reset();
    const { missionId, accessToken } = await baseMission(deferring, listedForSubagent());
    policyPermits.add(SECOND);
    const before = derivations(deferring, missionId);
    const res = await designate(deferring, accessToken, SUBAGENT);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(derivations(deferring, missionId)).toBe(before);
    expect(policyAsked.at(-1)).toMatchObject({ delegate: { sub: SUBAGENT }, depth: 1, mission: { id: missionId } });
  });

  it("policy permits, list omits: designating a client the policy permits but the list omits is refused invalid_target", async () => {
    reset();
    const { missionId, accessToken } = await baseMission(deferring, listedForSubagent());
    policyPermits.add(SECOND);
    const before = derivations(deferring, missionId);
    const res = await designate(deferring, accessToken, SECOND);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(derivations(deferring, missionId)).toBe(before);
  });

  it("policy and list both permit: the designation and the delegated token are issued, the approved list intact, the policy asked at each step", async () => {
    reset();
    const { accessToken } = await baseMission(deferring, listedForSubagent());
    policyPermits.add(SUBAGENT);
    const designation = await designate(deferring, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const delegated = await redeem(deferring, designation.body.access_token as string);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    const t = decodeJwt(delegated.body.access_token as string) as { authorization_details: Body[] };
    expect(t.authorization_details[0]?.delegation).toMatchObject({ allowed_delegates: [{ sub: SUBAGENT }] });
    // Asked at the designation and again at the redemption, for the sub-agent at depth 1.
    expect(policyAsked.map((r) => [r.delegate.sub, r.depth])).toEqual([
      [SUBAGENT, 1],
      [SUBAGENT, 1],
    ]);
  });

  it("a policy change between designation and redemption is enforced at redemption: refused invalid_target, counting nothing", async () => {
    reset();
    const { missionId, accessToken } = await baseMission(deferring, listedForSubagent());
    policyPermits.add(SUBAGENT);
    const designation = await designate(deferring, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    // The policy now denies the sub-agent: the designation's earlier permit is not reused.
    policyPermits.delete(SUBAGENT);
    const before = derivations(deferring, missionId);
    const refused = await redeem(deferring, designation.body.access_token as string);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_target");
    expect(derivations(deferring, missionId)).toBe(before);
    // Permitted again, the same designation redeems.
    policyPermits.add(SUBAGENT);
    const redeemed = await redeem(deferring, designation.body.access_token as string);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  });

  it("an entry the AS cannot resolve to an approved Mission Record entry narrows out: under an injected source carrying no origin, a designation its list permits is refused invalid_target", async () => {
    const { missionId, accessToken } = await baseMission(injected);
    const before = derivations(injected, missionId);
    // The shipped list admits the sub-agent; only the unresolvable origin refuses.
    const res = await designate(injected, accessToken, SUBAGENT);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_target");
    expect(derivations(injected, missionId)).toBe(before);
    // The same designation on the local kernel's own set is issued.
    const local = await designate(on, (await baseMission(on)).accessToken, SUBAGENT);
    expect(local.status, JSON.stringify(local.body)).toBe(200);
  });

  it("an entry whose retained provenance is gone narrows out at redemption although its list and the policy permit", async () => {
    reset();
    const { missionId, accessToken } = await baseMission(deferring, listedForSubagent());
    policyPermits.add(SUBAGENT);
    const designation = await designate(deferring, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    deferring.as.kernel.db.prepare("UPDATE missions SET eligibility_provenance_json = NULL WHERE id = ?").run(missionId);
    const res = await redeem(deferring, designation.body.access_token as string);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_target");
  });
});

/**
 * @spec resource-access#resource-matching (#1440): the delegated exchange
 * carries each designated entry whose resource tree overlaps the redemption's
 * `resource`, through the shared matcher. The deployment's payments read
 * ceiling entry is `prefix`, so a Mission can hold an entry finer than the
 * payments resource.
 */
describe("the delegated exchange pairs entries with the requested resource through the shared matcher (@spec mission#delegation, resource-access#resource-matching, #1440)", () => {
  const INV1 = `${RESOURCE}/invoices/inv-1`;
  const PREFIX_CEILING = DERIVATION_POLICY.ceiling.map((e, i) => (i === 0 ? { ...e, resource_match: "prefix" as const } : e));
  let prefixed: Harness;
  beforeAll(async () => {
    prefixed = await harness(14875, {
      capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
      derivationPolicy: { ...DERIVATION_POLICY, ceiling: PREFIX_CEILING },
      authoritySources: {
        ...AUTHORITY_SOURCES,
        entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, ceiling: PREFIX_CEILING } : e)),
      },
    });
  });
  afterAll(() => {
    prefixed?.server.close();
  });

  it("a finer entry beneath the redemption's resource is delegated, and a sibling resource outside its tree is refused invalid_target", async () => {
    const { missionId, accessToken } = await baseMission(prefixed, [{ ...delegable(), resource: INV1 }], [RESOURCE, INV1]);
    expect(prefixed.as.kernel.get(missionId)?.authority_set.map((e) => e.resource)).toEqual([INV1]);
    const designation = await designate(prefixed, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const delegated = await redeem(prefixed, designation.body.access_token as string);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    const t = decodeJwt(delegated.body.access_token as string) as Body;
    expect(t.aud).toBe(RESOURCE);
    expect((t.authorization_details as Body[]).map((e) => e.resource)).toEqual([INV1]);
    // A resource the entry's tree does not overlap carries nothing.
    const sibling = await redeem(prefixed, designation.body.access_token as string, SUBAGENT, undefined, { resource: `${RESOURCE}-archive` });
    expect(sibling.status, JSON.stringify(sibling.body)).toBe(400);
    expect(sibling.body.error).toBe("invalid_target");
    expect(sibling.body.error_description).toMatch(/no entry of the designation permits/);
  });
});

/**
 * @spec mission#issuance-gating (#250): each revocation commits inside the
 * issuing request, from the AccessToken save `settle()` makes after counting
 * the derivation, and the release fence refuses the response. The fence
 * leaves the counted derivation spent (#935).
 */
describe("the release fence on the designation exchange (@spec mission#issuance-gating, #250)", () => {
  it("designation: a Mission revoked after the save-time gate and the signature is refused invalid_request with mission_error revoked and no token member, its counted derivation left spent", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const before = derivations(on, missionId);
    const injected = commitAtNextIssue(on.as, "revoke");
    let res: Awaited<ReturnType<typeof designate>>;
    try {
      res = await designate(on, accessToken, SUBAGENT);
    } finally {
      injected.disarm();
    }
    expect(injected.missionId()).toBe(missionId);
    expect(on.as.kernel.get(missionId)?.termination?.reason).toBe("revoked");
    expectFenceRefusal(res, "invalid_request");
    expect(res.body.error_description).toContain("before its token was released");
    // Counted before the save; the refusal does not return it.
    expect(derivations(on, missionId)).toBe(before + 1);
  });
});

describe("the release fence on the delegated redemption (@spec mission#issuance-gating, #250)", () => {
  it("delegated redemption: a Mission revoked after the save-time gate and the signature is refused invalid_request with mission_error revoked and no token member, its counted derivation left spent", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const before = derivations(on, missionId);
    const injected = commitAtNextIssue(on.as, "revoke");
    let res: Awaited<ReturnType<typeof redeem>>;
    try {
      res = await redeem(on, designation.body.access_token as string);
    } finally {
      injected.disarm();
    }
    expect(injected.missionId()).toBe(missionId);
    expect(on.as.kernel.get(missionId)?.termination?.reason).toBe("revoked");
    expectFenceRefusal(res, "invalid_request");
    expect(res.body.error_description).toContain("before its token was released");
    // Counted before the save; the refusal does not return it.
    expect(derivations(on, missionId)).toBe(before + 1);
  });
});

describe("the delegated exchange carries only the entries approved for the requested audience (@spec mission#token-response, #1503 finding 7, D733)", () => {
  /** An audience the mapping names only after the Mission's approval: the whole payments origin. */
  const ORIGIN_AUDIENCE = "http://localhost:4403/";
  const mapping = structuredClone(SCOPE_PROJECTION) as typeof SCOPE_PROJECTION;
  let mapped: Harness;
  beforeAll(async () => {
    mapped = await harness(14876, {
      capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
      scopeProjection: mapping,
    });
  });
  afterAll(() => {
    mapped?.server.close();
  });

  it("a delegated exchange whose overlapping entries include one not approved for the requested audience is issued without that entry, never refused for it", async () => {
    // The Mission approves the invoice read while the mapping names only the payments audience.
    const base = await baseMission(mapped);
    const payments = mapping.audiences[RESOURCE] as Record<string, unknown>;
    // The mapping then names the payments origin as an audience: the read overlaps it but was not approved for it.
    (mapping.audiences as Record<string, unknown>)[ORIGIN_AUDIENCE] = { ...payments, version: "d733-origin-1", mission_aware: true };
    try {
      // An Expansion approved now adds a scheduling entry, whose association the mapping assigns at this decision.
      const schedule = {
        type: "mission_resource_access",
        resource: RESOURCE,
        actions: ["payments:payment.schedule"],
        constraints: { max_amount: { amount: "100.00", currency: "USD" }, vendors: ["acme"] },
        delegation: { max_depth: 2, allowed_delegates: [{ sub_profile: "ai_agent" }] },
      };
      const agent = dpop.get("ap-agent") as Keys;
      const pending = mapped.as.expansionDeferrals.open({
        predecessorId: base.missionId,
        // @spec intent#ceiling: the origin audience the delegated token is for is among the targets.
        intent: validateMissionIntent(JSON.stringify({ goal: "Read and schedule Acme invoices", target_resources: [RESOURCE, ORIGIN_AUDIENCE], expires_at: "2027-01-01T00:00:00Z" })), // date-literal: controlled-clock
        proposedAuthority: [delegable(), schedule] as never,
        clientId: "ap-agent",
        jkt: await jktOf(agent),
        creationRequestId: crypto.randomUUID(),
      });
      mapped.as.expansionDeferrals.approve(pending.deferral_code, {
        approver: { iss: mapped.issuer, sub: "bob" },
        authentication: FIXTURE_BROWSER_LOGIN,
        approvalEventId: `apev-d733-${crypto.randomUUID()}`,
        approvedUntil: "2027-01-01T00:00:00Z",
      });
      const completed = await token(mapped, "ap-agent", agent, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: pending.deferral_code });
      expect(completed.status, JSON.stringify(completed.body)).toBe(200);
      const successor = mapped.as.kernel.get(completed.body.mission_id as string);
      const audiencesOf = (action: string) =>
        successor?.approved_audiences?.[successor.authority_set.findIndex((e) => e.actions.includes(action))];
      expect(audiencesOf("payments:invoice.read")).toEqual([RESOURCE]);
      expect(audiencesOf("payments:payment.schedule")).toEqual(expect.arrayContaining([RESOURCE, ORIGIN_AUDIENCE]));

      const designation = await designate(mapped, completed.body.access_token as string, SUBAGENT);
      expect(designation.status, JSON.stringify(designation.body)).toBe(200);
      const delegated = await redeem(mapped, designation.body.access_token as string, SUBAGENT, undefined, { resource: ORIGIN_AUDIENCE });
      expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
      const t = decodeJwt(delegated.body.access_token as string) as Body;
      expect(t.aud).toBe(ORIGIN_AUDIENCE);
      const actions = (t.authorization_details as Array<{ actions: string[] }>).flatMap((e) => e.actions);
      expect(actions).toEqual(["payments:payment.schedule"]);
      expect((delegated.body.authorization_details as Array<{ actions: string[] }>).flatMap((e) => e.actions)).toEqual(actions);
    } finally {
      delete (mapping.audiences as Record<string, unknown>)[ORIGIN_AUDIENCE];
    }
  });
});

/**
 * @spec mission#token-response, mission#transformation-capabilities (#1717,
 * D845): a designation's `aud` names its redeemer and reassigns no entry's
 * original approved audience. The audience rules test the resource audiences
 * associated with the entries it carries, never the designated client; the
 * delegated token issued at its redemption is subject to every audience rule.
 */
describe("a designation keeps its entries' resource-audience associations, and its redemption applies the audience rules (@spec mission#token-response, mission#transformation-capabilities, #1717, D845)", () => {
  /** An audience the mapping names only after the Mission's approval: the whole payments origin. */
  const ORIGIN_AUDIENCE = "http://localhost:4403/";
  const mapping = structuredClone(SCOPE_PROJECTION) as typeof SCOPE_PROJECTION;
  let h: Harness;
  beforeAll(async () => {
    h = await harness(14877, {
      capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
      scopeProjection: mapping,
    });
  });
  afterAll(() => {
    h?.server.close();
  });

  /** A payments entry whose delegation policy admits no delegate (max_depth 0), so it narrows out of every designation. */
  const vendorRead = () => ({
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:vendor.read"],
    constraints: { vendors: ["acme"] },
    delegation: { max_depth: 0, allowed_delegates: [{ sub_profile: "ai_agent" }] },
  });
  /** The original approved audience the Mission retains for the entry granting `action`. */
  const approvedAudiencesOf = (missionId: string, action: string) => {
    const record = h.as.kernel.get(missionId);
    return record?.approved_audiences?.[record.authority_set.findIndex((e) => e.actions.includes(action))];
  };
  const entriesOf = (jwt: string) => (decodeJwt(jwt) as { authorization_details: Body[] }).authorization_details;

  it("a designation carrying a permitted subset of the presented token's entries is issued to the designated client, each entry unchanged with its approved audience kept, and its redemption for that audience is issued", async () => {
    const { missionId, accessToken } = await baseMission(h, [delegable(), vendorRead()]);
    expect(actionsOf(accessToken)).toEqual(["payments:invoice.read", "payments:vendor.read"]);
    expect(approvedAudiencesOf(missionId, "payments:invoice.read")).toEqual([RESOURCE]);
    const presentedRead = entriesOf(accessToken).find((e) => (e.actions as string[]).includes("payments:invoice.read"));
    expect(presentedRead).toBeDefined();

    // The designation is issued although its aud, the designated client, is
    // approved for no entry: the audience rules test its entries' associations.
    const designation = await designate(h, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect((decodeJwt(designation.body.access_token as string) as Body).aud).toBe(SUBAGENT);
    // The permitted subset: the delegable entry, equal to the presented token's;
    // the entry no delegate may receive at depth 1 narrows out.
    expect(entriesOf(designation.body.access_token as string)).toEqual([presentedRead]);
    expect(designation.body.authorization_details).toEqual([presentedRead]);
    // The entry keeps the association the Mission retained for it.
    expect(approvedAudiencesOf(missionId, "payments:invoice.read")).toEqual([RESOURCE]);

    const delegated = await redeem(h, designation.body.access_token as string, SUBAGENT, undefined, { resource: RESOURCE });
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect((decodeJwt(delegated.body.access_token as string) as Body).aud).toBe(RESOURCE);
    expect(entriesOf(delegated.body.access_token as string)).toEqual([presentedRead]);
    expect(delegated.body.authorization_details).toEqual([presentedRead]);
  });

  it("a redemption for a resource audience the carried entry is not approved for is refused invalid_target, issuing nothing and counting nothing, while the same designation redeems for its approved audience", async () => {
    // @spec intent#ceiling: the origin audience is among the Intent's targets,
    // so the refusal below is the approved-audience rule's.
    const { missionId, accessToken } = await baseMission(h, undefined, [RESOURCE, ORIGIN_AUDIENCE]);
    expect(approvedAudiencesOf(missionId, "payments:invoice.read")).toEqual([RESOURCE]);
    const payments = mapping.audiences[RESOURCE] as Record<string, unknown>;
    // The mapping then names the payments origin, Mission-aware: the read
    // overlaps it but was not approved for it.
    (mapping.audiences as Record<string, unknown>)[ORIGIN_AUDIENCE] = { ...payments, version: "1717-origin-1", mission_aware: true };
    try {
      const designation = await designate(h, accessToken, SUBAGENT);
      expect(designation.status, JSON.stringify(designation.body)).toBe(200);
      const before = derivations(h, missionId);

      const refused = await redeem(h, designation.body.access_token as string, SUBAGENT, undefined, { resource: ORIGIN_AUDIENCE });
      expect(refused.status).toBe(400);
      expect(refused.body.error).toBe("invalid_target");
      // The exchange's own audience rule refuses it, before any count, not
      // the save-time backstop.
      expect(refused.body.error_description).toMatch(/is not an original approved audience of any entry the token would carry/);
      expect(refused.body.access_token).toBeUndefined();
      expect(derivations(h, missionId)).toBe(before);

      // Control: the same designation redeems for the audience its entry is approved for.
      const control = await redeem(h, designation.body.access_token as string, SUBAGENT, undefined, { resource: RESOURCE });
      expect(control.status, JSON.stringify(control.body)).toBe(200);
      expect((decodeJwt(control.body.access_token as string) as Body).aud).toBe(RESOURCE);
      expect(actionsOf(control.body.access_token as string)).toEqual(["payments:invoice.read"]);
    } finally {
      delete (mapping.audiences as Record<string, unknown>)[ORIGIN_AUDIENCE];
    }
  });

  /** A second delegable payments entry, approved for the same audience as the invoice read. */
  const delegableVendorRead = () => ({ ...vendorRead(), delegation: { max_depth: 2, allowed_delegates: [{ sub_profile: "ai_agent" }] } });
  /** Replace the Mission's stored original approved audiences (null: the record retains none). */
  const storeAudiences = (missionId: string, retained: string[][] | null) =>
    h.as.kernel.db
      .prepare("UPDATE missions SET approved_audiences_json = ? WHERE id = ?")
      .run(retained === null ? null : JSON.stringify(retained), missionId);

  it("a designation whose presented token carries one entry with an original approved audience and one without carries only the first, in the designation, its response and its accounting (#1717, D859)", async () => {
    const { missionId, accessToken } = await baseMission(h, [delegable(), delegableVendorRead()]);
    expect(actionsOf(accessToken)).toEqual(["payments:invoice.read", "payments:vendor.read"]);
    const presentedRead = entriesOf(accessToken).find((e) => (e.actions as string[]).includes("payments:invoice.read"));
    expect(presentedRead).toBeDefined();
    // After the token is issued, the vendor read loses its recorded
    // association: the Mission retains no audience for it.
    const record = h.as.kernel.get(missionId);
    expect(record?.authority_set).toHaveLength(2);
    storeAudiences(
      missionId,
      (record?.authority_set ?? []).map((e) => (e.actions.includes("payments:vendor.read") ? [] : [RESOURCE])),
    );
    expect(approvedAudiencesOf(missionId, "payments:invoice.read")).toEqual([RESOURCE]);
    expect(approvedAudiencesOf(missionId, "payments:vendor.read")).toEqual([]);
    const before = derivations(h, missionId);

    const designation = await designate(h, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const jwt = designation.body.access_token as string;
    expect(entriesOf(jwt)).toEqual([presentedRead]);
    expect(designation.body.authorization_details).toEqual([presentedRead]);
    expect(h.as.tokenIssuanceStore.resolve(h.issuer, jtiOf(jwt))?.authorizationDetails).toEqual([presentedRead]);
    expect(derivations(h, missionId)).toBe(before + 1);

    // Its redemption for the read's approved audience carries the read alone.
    const delegated = await redeem(h, jwt, SUBAGENT, undefined, { resource: RESOURCE });
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(entriesOf(delegated.body.access_token as string)).toEqual([presentedRead]);
  });

  it("a designation whose every carried entry lacks an original approved audience is refused invalid_target, issuing nothing and counting no derivation (#1717, D859)", async () => {
    const { missionId, accessToken } = await baseMission(h);
    // The owner's probe: the Mission's recorded association is removed, so
    // no entry's original approved audience can be established.
    storeAudiences(missionId, null);
    expect(h.as.kernel.get(missionId)?.approved_audiences).toBeUndefined();
    const before = derivations(h, missionId);
    const recorded = vi.spyOn(h.as.tokenIssuanceStore, "recordDelegation");
    try {
      const refused = await designate(h, accessToken, SUBAGENT);
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.error).toBe("invalid_target");
      expect(refused.body.error_description).toBe("no entry the designation would carry has an original approved audience");
      expect(refused.body.access_token).toBeUndefined();
      expect(recorded).not.toHaveBeenCalled();
      expect(derivations(h, missionId)).toBe(before);
    } finally {
      recorded.mockRestore();
    }
  });
});

/**
 * @spec mission#delegated-exchange (#1718, D845): the AS authenticates the
 * requesting client at a delegated exchange, by a method it relies on to
 * identify the client, and refuses any other with `invalid_client`, issuing
 * no token. A claimed `client_id`, the designation, and an independently
 * chosen DPoP key do not authenticate a client, and a public client is not a
 * delegate.
 */
describe("the delegated exchange authenticates the designated client (@spec mission#delegated-exchange, #1718, D845)", () => {
  const redemption = (designation: string): Record<string, string> => ({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: designation,
    subject_token_type: DESIGNATION_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    resource: RESOURCE,
  });

  it("a designation for the sub-agent, presented with its client_id but without its client authentication and with a fresh DPoP key, is refused invalid_client, issuing nothing and counting nothing; the sub-agent authenticating redeems it", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const before = derivations(on, missionId);

    // The presenter holds the designation and the sub-agent's client_id, and
    // proves a key of its own choosing.
    const fresh = await generateKeyPair("ES256", { extractable: true });
    const refused = await unauthenticatedToken(on, SUBAGENT, fresh, redemption(designation.body.access_token as string));
    expect(refused.body.error, JSON.stringify(refused.body)).toBe("invalid_client");
    expect(refused.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);

    // Control: the same designation, redeemed by the sub-agent authenticating
    // and proving its own key, is issued.
    const control = await redeem(on, designation.body.access_token as string);
    expect(control.status, JSON.stringify(control.body)).toBe(200);
    expect((decodeJwt(control.body.access_token as string) as Body).act).toMatchObject({ sub: SUBAGENT });
    expect(derivations(on, missionId)).toBe(before + 1);
  });

  it("a public client registered for no client authentication, redeeming a designation naming itself with its own DPoP key, is refused invalid_client, issuing nothing and counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    // The designation is issued: the public client is registered, designable
    // and eligible.
    const designation = await designate(on, accessToken, PUBLIC);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect((decodeJwt(designation.body.access_token as string) as Body).aud).toBe(PUBLIC);
    const before = derivations(on, missionId);

    const own = await generateKeyPair("ES256", { extractable: true });
    const refused = await unauthenticatedToken(on, PUBLIC, own, redemption(designation.body.access_token as string));
    expect(refused.body.error, JSON.stringify(refused.body)).toBe("invalid_client");
    expect(refused.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
  });

  it("an actor_token does not take the place of client authentication: a public client presenting one beside its client_id is refused invalid_client, issuing nothing and counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = await designate(on, accessToken, PUBLIC);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const before = derivations(on, missionId);

    const own = await generateKeyPair("ES256", { extractable: true });
    const refused = await unauthenticatedToken(on, PUBLIC, own, {
      ...redemption(designation.body.access_token as string),
      actor_token: designation.body.access_token as string,
      actor_token_type: "urn:ietf:params:oauth:token-type:jwt",
    });
    expect(refused.body.error, JSON.stringify(refused.body)).toBe("invalid_client");
    expect(refused.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
  });

  it("an actor_token is refused after client authentication: the sub-agent's client_id with an actor_token and no client authentication is refused invalid_client, and the sub-agent authenticating with the same actor_token is refused invalid_request, neither issuing nor counting anything", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const subject = designation.body.access_token as string;
    const withActor = { ...redemption(subject), actor_token: subject, actor_token_type: "urn:ietf:params:oauth:token-type:jwt" };
    const before = derivations(on, missionId);

    // Not authenticated: the client authentication refusal comes first.
    const fresh = await generateKeyPair("ES256", { extractable: true });
    const unauthenticated = await unauthenticatedToken(on, SUBAGENT, fresh, withActor);
    expect(unauthenticated.body.error, JSON.stringify(unauthenticated.body)).toBe("invalid_client");
    expect(unauthenticated.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);

    // Authenticated: the actor_token is refused.
    const authenticated = await token(on, SUBAGENT, dpop.get(SUBAGENT) as Keys, withActor);
    expect(authenticated.status, JSON.stringify(authenticated.body)).toBe(400);
    expect(authenticated.body.error).toBe("invalid_request");
    expect(authenticated.body.error_description).toMatch(/actor_token is not supported/);
    expect(authenticated.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
  });
});

describe("delegation declared without narrowing: a delegated token carries an entry only when it equals the presented token's (@spec mission#transformation-capabilities, resource-access#qualified-narrowing, #1717, #1377, D1025)", () => {
  // The configuration meets the rows' precondition: `delegation` declared and
  // `narrowing` not. The declared `delegation` keeps the entries delegable
  // (#1377, D1037); the equal-only carriage comes from the undeclared
  // `narrowing`. The ceiling is the Mission's own entry, so the proposal equals
  // it and derives unchanged.
  /** A second delegable entry, so a credential can carry one of the Mission's entries unchanged. */
  const vendorReads = () => ({
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:vendor.read"],
    constraints: { vendors: ["acme"] },
    delegation: { max_depth: 2, allowed_delegates: [{ sub_profile: "ai_agent" }] },
  });
  let h: Harness;
  beforeAll(async () => {
    h = await harness(14954, {
      capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
      derivationPolicy: { policy_version: "delegation-without-narrowing", ceiling: [broadReads(), vendorReads()] },
      transformationCapabilities: {
        declared: { mission_resource_access: { delegation: true, projection: true } },
        narrowing: NARROWING_UNDECLARED,
        delegation: true,
        projection: true,
      },
    });
  });
  afterAll(() => {
    h?.server.close();
  });
  const entriesOf = (jwt: string) => (decodeJwt(jwt) as { authorization_details: Body[] }).authorization_details;

  it("a designation carrying an entry equal to the presented token's is issued with its approved audience kept, and its redemption carries the entry unchanged", async () => {
    const { missionId, accessToken } = await baseMission(h, [broadReads()]);
    const [presented] = entriesOf(accessToken);
    expect(presented?.actions).toEqual(["payments:invoice.list", "payments:invoice.read"]);
    const designation = await designate(h, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect(entriesOf(designation.body.access_token as string)).toEqual([presented]);
    const record = h.as.kernel.get(missionId);
    expect(record?.approved_audiences?.[0]).toEqual([RESOURCE]);
    const delegated = await redeem(h, designation.body.access_token as string, SUBAGENT, undefined, { resource: RESOURCE });
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(entriesOf(delegated.body.access_token as string)).toEqual([presented]);
  });

  it("once the Mission narrows the entry, a redemption and a new designation are refused invalid_target, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(h, [broadReads()]);
    const designation = (await designate(h, accessToken, SUBAGENT)).body.access_token as string;
    contain(h, missionId, ["payments:invoice.list"]);
    const before = derivations(h, missionId);
    const redeemed = await redeem(h, designation, SUBAGENT, undefined, { resource: RESOURCE });
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(400);
    expect(redeemed.body.error).toBe("invalid_target");
    const designated = await designate(h, accessToken, SUBAGENT);
    expect(designated.status, JSON.stringify(designated.body)).toBe(400);
    expect(designated.body.error).toBe("invalid_target");
    expect(derivations(h, missionId)).toBe(before);
  });

  it("a credential carrying one of the Mission's entries unchanged: the designation and its redemption never restore the entry it omits", async () => {
    const { accessToken } = await baseMission(h, [broadReads(), vendorReads()]);
    const entries = entriesOf(accessToken);
    expect(entries).toHaveLength(2);
    const reads = entries.find((e) => (e.actions as string[]).includes("payments:invoice.read")) as Body;
    // Narrowed at the narrowing exchange (@spec mission-base#exchange, #2095).
    const credential = await token(h, "ap-agent", dpop.get("ap-agent") as Keys, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
      authorization_details: JSON.stringify([reads]),
    });
    expect(credential.status, JSON.stringify(credential.body)).toBe(200);
    expect(entriesOf(credential.body.access_token as string)).toEqual([reads]);
    const designation = await designate(h, credential.body.access_token as string, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect(entriesOf(designation.body.access_token as string)).toEqual([reads]);
    const delegated = await redeem(h, designation.body.access_token as string, SUBAGENT, undefined, { resource: RESOURCE });
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(entriesOf(delegated.body.access_token as string)).toEqual([reads]);
  });

  it("a refresh after partial containment of one of two entries carries the other unchanged and omits the contained one whole (@spec resource-access#qualified-narrowing, D1025)", async () => {
    const { missionId, accessToken, refreshToken } = await baseMission(h, [broadReads(), vendorReads()]);
    const vendor = entriesOf(accessToken).find((e) => (e.actions as string[]).includes("payments:vendor.read")) as Body;
    contain(h, missionId, ["payments:invoice.list"]);
    const refreshed = await token(h, "ap-agent", dpop.get("ap-agent") as Keys, {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      resource: RESOURCE,
    });
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect(entriesOf(refreshed.body.access_token as string)).toEqual([vendor]);
  });
});

/**
 * @spec mission#transformation-capabilities (#1377, D1037): "The AS MUST NOT
 * ... delegate ... an entry of a type for which it has not declared the
 * corresponding capability." With `delegation` omitted or declared `false`,
 * no `mission_resource_access` entry is delegable, so a designation and a
 * pending designation's redemption each find nothing to carry and are
 * refused, counting nothing; declared, the same requests are issued.
 */
describe("the delegation capability gates designation and redemption (@spec mission#transformation-capabilities)", () => {
  it("with delegation omitted or false, a designation and a pending redemption are refused invalid_target, counting nothing; declared, both are issued", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const pending = await designate(on, accessToken, SUBAGENT);
    expect(pending.status, JSON.stringify(pending.body)).toBe(200);
    for (const variant of UNDECLARED_VARIANTS) {
      await withCapability(onCapabilities, "delegation", variant, async () => {
        const before = derivations(on, missionId);
        const designation = await designate(on, accessToken, SUBAGENT);
        expect(designation.status, `${variant}: ${JSON.stringify(designation.body)}`).toBe(400);
        expect(designation.body.error).toBe("invalid_target");
        expect(designation.body.error_description).toMatch(/no entry the designated client may be delegated/);
        expect(designation.body.access_token).toBeUndefined();
        const redemption = await redeem(on, pending.body.access_token as string);
        expect(redemption.status, `${variant}: ${JSON.stringify(redemption.body)}`).toBe(400);
        expect(redemption.body.error).toBe("invalid_target");
        expect(redemption.body.access_token).toBeUndefined();
        expect(derivations(on, missionId)).toBe(before);
      });
    }
    const redeemed = await redeem(on, pending.body.access_token as string);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const designated = await designate(on, accessToken, SUBAGENT);
    expect(designated.status, JSON.stringify(designated.body)).toBe(200);
  });
});

/**
 * @spec resource-access#matching-allowed-delegates (#1377, D1037): "A
 * delegate matcher that carries both `sub` and `sub_profile` is satisfied only
 * when the delegate satisfies both. A delegate is permitted if it satisfies
 * any of the entry's delegate matchers." The payments ceiling here lists two
 * such matchers, each naming a delegate's `sub` and the `ai_agent` profile,
 * and the approved entry carries them unchanged.
 */
describe("a delegate matcher naming both members needs both, at the designation exchange (@spec resource-access#matching-allowed-delegates)", () => {
  const BOTH_MEMBERS = [
    { sub: SUBAGENT, sub_profile: "ai_agent" },
    { sub: INELIGIBLE, sub_profile: "ai_agent" },
  ];
  const CEILING = DERIVATION_POLICY.ceiling.map((e) =>
    e.resource !== RESOURCE || !e.delegation ? e : { ...e, delegation: { ...e.delegation, allowed_delegates: BOTH_MEMBERS } },
  );
  let h: Harness;
  beforeAll(async () => {
    h = await harness(14958, {
      capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
      derivationPolicy: { ...DERIVATION_POLICY, ceiling: CEILING },
      authoritySources: {
        ...AUTHORITY_SOURCES,
        entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, ceiling: CEILING } : e)),
      },
    });
  });
  afterAll(() => {
    h?.server.close();
  });

  it("issues to the delegate meeting both members of a matcher, and refuses invalid_target one meeting only the profile or only the sub, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(h, [
      { ...delegable(), delegation: { max_depth: 2, allowed_delegates: BOTH_MEMBERS } },
    ]);
    const recorded = (h.as.kernel.get(missionId)?.authority_set as Body[])[0]?.delegation;
    expect(recorded).toMatchObject({ allowed_delegates: BOTH_MEMBERS });
    const before = derivations(h, missionId);
    // SECOND carries the ai_agent profile but neither matcher's sub.
    const profileOnly = await designate(h, accessToken, SECOND);
    expect(profileOnly.status, JSON.stringify(profileOnly.body)).toBe(400);
    expect(profileOnly.body.error).toBe("invalid_target");
    // INELIGIBLE is the second matcher's sub but carries no AS-asserted profile.
    const subOnly = await designate(h, accessToken, INELIGIBLE);
    expect(subOnly.status, JSON.stringify(subOnly.body)).toBe(400);
    expect(subOnly.body.error).toBe("invalid_target");
    expect(derivations(h, missionId)).toBe(before);
    const both = await designate(h, accessToken, SUBAGENT);
    expect(both.status, JSON.stringify(both.body)).toBe(200);
    expect((decodeJwt(both.body.access_token as string) as Body).aud).toBe(SUBAGENT);
  });
});

/**
 * @spec resource-access#resource-contract, mission#designation (#249, D1104):
 * a designation and its redemption take the presented token's entries as the
 * Mission record carries them. They carry an entry's reference exactly, and an
 * entry approved before the payments resource required one gains none, though
 * the configuration now requires it.
 */
describe("a designation and its redemption carry the entry's resource contract reference exactly, and an entry approved without one gains none (@spec resource-access#resource-contract, mission#designation, #249, D1104)", () => {
  const SHIPPED = currentContractRef({ resource: RESOURCE, actions: ["payments:invoice.read"] });
  type Entries = { authorization_details?: Array<{ resource_contract?: unknown }> };
  const referencesOf = (jwt: string) => ((decodeJwt(jwt) as Entries).authorization_details ?? []).map((e) => e.resource_contract);
  const approvedReferences = (missionId: string) =>
    (on.as.kernel.get(missionId) as { authority_set: Array<{ resource_contract?: unknown }> }).authority_set.map((e) => e.resource_contract);

  it("a Mission approved against the contract: the designation and the delegated token carry its reference unchanged", async () => {
    const { missionId, accessToken } = await baseMission(on);
    expect(SHIPPED).toBeDefined();
    expect(approvedReferences(missionId)).toEqual([SHIPPED]);
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect(referencesOf(designation.body.access_token as string)).toEqual([SHIPPED]);
    const delegated = await redeem(on, designation.body.access_token as string);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(referencesOf(delegated.body.access_token as string)).toEqual([SHIPPED]);
  });

  it("a Mission approved before the cutover, with no reference: the designation and the delegated token carry none, the configuration now requiring one", async () => {
    // Approved under the configuration before the cutover, which required no reference.
    const before = vi.spyOn(on.as.kernel, "resourceContracts").mockReturnValue(contractsRequiring([]));
    let base: Awaited<ReturnType<typeof baseMission>>;
    try {
      base = await baseMission(on);
    } finally {
      before.mockRestore();
    }
    expect(approvedReferences(base.missionId)).toEqual([undefined]);
    const designation = await designate(on, base.accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect(referencesOf(designation.body.access_token as string)).toEqual([undefined]);
    const delegated = await redeem(on, designation.body.access_token as string);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(referencesOf(delegated.body.access_token as string)).toEqual([undefined]);
    expect(approvedReferences(base.missionId)).toEqual([undefined]);
  });
});

/**
 * @spec mission#designation, mission#delegated-exchange,
 * mission-base#exchange-types, mission-base#another-client (#2095, D1386): the
 * designation is its own token type. It selects designation as
 * `requested_token_type` and the delegated exchange as `subject_token_type`;
 * an `audience` never selects either.
 */
describe("the designation token type selects designation and its redemption (@spec mission#designation, mission-base#exchange-types, #2095, D1386)", () => {
  it("the designation response names its own type: issued_token_type mission-designation, token_type N_A", async () => {
    const { accessToken } = await baseMission(on);
    const res = await designate(on, accessToken, SUBAGENT);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body.issued_token_type).toBe(DESIGNATION_TOKEN_TYPE);
    expect(res.body.token_type).toBe("N_A");
  });

  it("a designation presented as an access token is refused invalid_request, issuing and counting nothing; under its own type the same designation redeems", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    const mistyped = await redeem(on, designation, SUBAGENT, undefined, { subject_token_type: ACCESS_TOKEN_TOKEN_TYPE });
    expect(mistyped.status).toBe(400);
    expect(mistyped.body.error).toBe("invalid_request");
    expect(mistyped.body.error_description).toBe(
      "a designation is presented with subject_token_type mission-designation, not as an access token",
    );
    expect(mistyped.body.access_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
    const control = await redeem(on, designation);
    expect(control.status, JSON.stringify(control.body)).toBe(200);
    expect(control.body.issued_token_type).toBe(ACCESS_TOKEN_TOKEN_TYPE);
  });

  it("a delegated exchange issues only an access token: a designation subject requesting a designation or a JWT is refused invalid_request, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    const again = await redeem(on, designation, SUBAGENT, undefined, { requested_token_type: DESIGNATION_TOKEN_TYPE });
    expect(again.status).toBe(400);
    expect(again.body.error).toBe("invalid_request");
    expect(again.body.error_description).toBe("a designation is requested with an access token as subject_token");
    const jwt = await redeem(on, designation, SUBAGENT, undefined, { requested_token_type: "urn:ietf:params:oauth:token-type:jwt" });
    expect(jwt.status).toBe(400);
    expect(jwt.body.error).toBe("invalid_request");
    expect(jwt.body.error_description).toBe("a delegated exchange issues an access token");
    expect(derivations(on, missionId)).toBe(before);
    expect((await redeem(on, designation)).status).toBe(200);
  });

  it("unsupported combinations are refused invalid_request before anything is read or counted: a designation request or a redemption carrying another exchange's selector, or request_refresh_token", async () => {
    const { missionId, accessToken } = await baseMission(on);
    const designation = (await designate(on, accessToken, SUBAGENT)).body.access_token as string;
    const before = derivations(on, missionId);
    const intent = JSON.stringify({ intent: { goal: "expand", target_resources: [RESOURCE], expires_at: new Date(Date.now() + 3_600_000).toISOString() } });
    const designating = await designate(on, accessToken, SECOND, undefined, undefined, { mission_intent: intent });
    expect(designating.status).toBe(400);
    expect(designating.body.error).toBe("invalid_request");
    expect(designating.body.error_description).toBe("a designation request cannot be combined with mission_intent");
    const redeeming = await redeem(on, designation, SUBAGENT, undefined, { mission_intent: intent });
    expect(redeeming.status).toBe(400);
    expect(redeeming.body.error).toBe("invalid_request");
    expect(redeeming.body.error_description).toBe("a delegated exchange cannot be combined with mission_intent");
    const refreshing = await redeem(on, designation, SUBAGENT, undefined, { request_refresh_token: "true" });
    expect(refreshing.status).toBe(400);
    expect(refreshing.body.error).toBe("invalid_request");
    expect(refreshing.body.refresh_token).toBeUndefined();
    expect(derivations(on, missionId)).toBe(before);
    expect((await redeem(on, designation)).status).toBe(200);
  });

  it("an access-token exchange whose audience names a client identifier is the same narrowing refusal, invalid_target, before and after that client is registered", async () => {
    // The same deployment with no test client registered: SECOND names no client.
    const unregistered = await harness(14889, { capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]), testClients: [] });
    try {
      const ask = async (h: Harness) => {
        const { missionId, accessToken } = await baseMission(h);
        const counted = derivations(h, missionId);
        const res = await designate(h, accessToken, SECOND, undefined, undefined, { requested_token_type: ACCESS_TOKEN_TOKEN_TYPE });
        expect(derivations(h, missionId)).toBe(counted);
        return { status: res.status, error: res.body.error, error_description: res.body.error_description, access_token: res.body.access_token };
      };
      expect(await unregistered.as.provider.Client.find(SECOND)).toBeUndefined();
      expect(await on.as.provider.Client.find(SECOND)).toBeDefined();
      const beforeRegistration = await ask(unregistered);
      const afterRegistration = await ask(on);
      expect(beforeRegistration.status).toBe(400);
      expect(beforeRegistration.error).toBe("invalid_target");
      expect(beforeRegistration.access_token).toBeUndefined();
      expect(afterRegistration).toEqual(beforeRegistration);
    } finally {
      unregistered.server.close();
    }
  });

  it("the designation response and the delegated exchange's response carry no refresh_token (@spec mission-base#exchange, Stage 3 W1a C4)", async () => {
    const { accessToken } = await baseMission(on);
    const designation = await designate(on, accessToken, SUBAGENT);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    expect(designation.body.issued_token_type).toBe(DESIGNATION_TOKEN_TYPE);
    expect(designation.body).not.toHaveProperty("refresh_token");
    const delegated = await redeem(on, designation.body.access_token as string);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(delegated.body.issued_token_type).toBe(ACCESS_TOKEN_TOKEN_TYPE);
    expect(delegated.body).not.toHaveProperty("refresh_token");
  });
});
