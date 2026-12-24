/**
 * @spec mission-base#another-client, mission-base#lineage (#2095, D1415): a
 * Mission that does not renew by refresh tokens replays its delivered first
 * response to a later grant only where the delivered token expires no later
 * than that grant, as a token minted at that redemption would. A grant that
 * expires earlier is refused `invalid_grant`, minting and counting nothing,
 * and once the Mission has ended it is refused with its `mission_error`
 * first. Over HTTP, on each path that replays on a presented grant:
 *
 * - the child grant, through a `none` carryover replacement, whose retrieval
 *   mints a fresh child grant while its child actor has redeemed none: the
 *   grant retrieved first expires 180 seconds before the token the second
 *   one delivered;
 * - the Dispatch Handoff grant: the Agent's first token expires at T+300, and
 *   a later handoff grant for the same instance expires at T+120. Every
 *   handoff grant a `none` instance's Dispatcher obtains expires with its one
 *   delivered token, so that grant is signed here with the AS token key.
 *
 * And @spec mission-template#handoff-redemption step 4, RFC 7523 Section 3.1
 * (#2095, D1415): a handoff grant presented while another redemption of it
 * holds its jti is refused `invalid_grant`, counting nothing, and redeems
 * once that redemption releases it.
 *
 * The file runs on a controlled clock (D1091). The browser approvals come
 * before the clock moves, inside the approval floor's age bound.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE, DEV_SERVICE_TOKEN, demoReconciliationTemplate, TOPOLOGY } from "@mission/demo-data";
import {
  type CryptoKey,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  type JWTHeaderParameters,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ALL_PROVIDER_CAPABILITIES } from "../src/adapters/capabilities.js";
import { ACCESS_TOKEN_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DISPATCH_HANDOFF_TOKEN_TYPE } from "../src/adapters/dispatch-handoff.js";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { DEFAULT_SERVICE_TOKEN_PRINCIPALS, ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, CHILD_JWT_BEARER_GRANT_TYPE } from "../src/index.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { FIXTURE_BROWSER_LOGIN, floorApprovalHeaders, renderedRevision } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const REDIRECT_URI = "http://localhost:9999/cb";
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const VERIFIER = "renewal-replay-expiry-verifier-0123456789-0123456789-01";
const SESSIONS = new ApprovalSessionStore();
const JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const CC = "client_credentials";
/** The shipped agent: issued refresh tokens, a listed Dispatcher of the demo template. */
const SHIPPED = "ap-agent";
/** A client issued no refresh tokens that the policy lets end its own Missions: a template's Agent. */
const NONE_AGENT = "renewal-replay-expiry-none-agent";
/** Such a client as a child actor, which retrieves its carryover replacement's child grant. */
const NONE_CARRY = "renewal-replay-expiry-none-carry";
/** How far the shorter grant's expiry falls before the delivered token's: T+120 against T+300. */
const SHORTER_BY_S = 180;

type Json = Record<string, unknown>;
type Reply = { status: number; body: Json };
type DpopKeys = { privateKey: CryptoKey; jwk: JWK };

let as: BuiltAs;
let server: Server;
let issuer = "";
/** The AS token key, held by the test to sign a handoff grant the Dispatcher cannot obtain. */
let tokenKey: CryptoKey;
const clientKeys = new Map<string, CryptoKey>();
let seq = 0;

const readOnly = () => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

async function registration(clientId: string, grantTypes: string[], responseTypes: string[]): Promise<Json> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  clientKeys.set(clientId, pair.privateKey as CryptoKey);
  return {
    client_id: clientId,
    client_name: clientId,
    grant_types: grantTypes,
    response_types: responseTypes,
    redirect_uris: responseTypes.length ? [REDIRECT_URI] : [],
    token_endpoint_auth_method: "private_key_jwt",
    token_endpoint_auth_signing_alg: "ES256",
    authorization_details_types: ["mission_resource_access"],
    jwks: { keys: [{ ...(await exportJWK(pair.publicKey)), kid: `${clientId}-auth`, alg: "ES256", use: "sig" }] },
  };
}

beforeAll(async () => {
  const testClients = [
    await registration(NONE_AGENT, [CHILD_JWT_BEARER_GRANT_TYPE, CC], []),
    await registration(NONE_CARRY, [CHILD_JWT_BEARER_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE, CC], []),
  ];
  const tokenKeys = await generateKeyPair(TOPOLOGY.keys.asToken.alg, { extractable: true });
  tokenKey = tokenKeys.privateKey as CryptoKey;
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    approvalSessions: SESSIONS,
    // The development principal svc:console, registered explicitly for the
    // template routes: a deployment with the record policy loads none by
    // default (D1466).
    serviceTokenPrincipals: { ...DEFAULT_SERVICE_TOKEN_PRINCIPALS },
    capabilities: new Set(ALL_PROVIDER_CAPABILITIES),
    testTokenSigningJwk: (await exportJWK(tokenKeys.privateKey)) as JWK,
    actorProfiles: aiAgents(NONE_CARRY),
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) => (e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), NONE_AGENT] } : e)),
    },
    // The explicit client-wide policy: each client named with exclusive
    // control alone holds its credentials and may end the Missions of every
    // resource owner it serves, by mission:end.
    missionRecords: {
      clients: [
        { id: NONE_AGENT, scopes: ["mission:end"], exclusiveControl: true },
        { id: NONE_CARRY, scopes: ["mission:end"], exclusiveControl: true },
      ],
      operators: [{ id: "renewal-replay-expiry-stop", secret: crypto.randomUUID(), owners: [NONE_AGENT, NONE_CARRY] }],
    },
    testClients,
  } as never);
  server.on("request", as.provider.callback());
  clientKeys.set(SHIPPED, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
});

afterAll(() => {
  server?.closeAllConnections();
  server?.close();
  controlledClock.restore();
});

async function newKeys(): Promise<DpopKeys> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
}

const clientAuth = async (clientId: string): Promise<Record<string, string>> => ({
  client_assertion: await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${clientId}-auth` })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKeys.get(clientId) as CryptoKey),
  client_assertion_type: JWT_BEARER_ASSERTION,
});

/** A token request as `clientId`, DPoP-bound under `keys` (one nonce retry). */
async function tokenAs(clientId: string, keys: DpopKeys, params: Record<string, string>): Promise<Reply> {
  const htu = `${issuer}/token`;
  const proof = (nonce?: string) =>
    new SignJWT({ htu, htm: "POST", ...(nonce ? { nonce } : {}) })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: keys.jwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(keys.privateKey);
  const send = async (nonce?: string) =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(nonce) },
      body: new URLSearchParams({ ...params, ...(await clientAuth(clientId)) }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Json };
}

/** A refusal that issued nothing, with the path's own error code. */
function refusedWith(reply: Reply, error: string): void {
  expect(reply.status, JSON.stringify(reply.body)).toBe(400);
  expect(reply.body.error).toBe(error);
  expect(reply.body).not.toHaveProperty("access_token");
  expect(reply.body).not.toHaveProperty("refresh_token");
}

const expOf = (jwt: unknown): number => decodeJwt(jwt as string).exp as number;

// ---- The authorization code path and the carryover replacement ---------------

interface Issued {
  missionId: string;
  accessToken: string;
  keys: DpopKeys;
}

/** A Mission of `clientId` for Alice, read only, approved by Bob over the browser, its code redeemed. */
async function issueMission(clientId: string): Promise<Issued> {
  const keys = await newKeys();
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const pushed = await fetch(`${issuer}/request`, {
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
      mission_intent: JSON.stringify({ intent: { goal: "Pay Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
      authorization_details: JSON.stringify(readOnly()),
      ...(await clientAuth(clientId)),
    }).toString(),
  });
  const pushedBody = (await pushed.json()) as Json;
  expect(pushed.status, JSON.stringify(pushedBody)).toBe(201);
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: clientId, request_uri: pushedBody.request_uri as string })}`, {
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
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  const redeemed = await tokenAs(clientId, keys, {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: VERIFIER,
    resource: RESOURCE,
  });
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  return { missionId: redeemed.body.mission_id as string, accessToken: redeemed.body.access_token as string, keys };
}

/** A Child Mission of `parent` for `actor`, created by the parent's client. */
const createChild = (creator: string, parent: Issued, actor: string) =>
  tokenAs(creator, parent.keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: parent.accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    creation_request_id: crypto.randomUUID(),
    login_hint: "alice",
    mission_intent: JSON.stringify({ intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    authorization_details: JSON.stringify(readOnly()),
    child_actor: JSON.stringify({ sub: actor, sub_profile: "ai_agent" }),
    parent: parent.missionId,
  });

/** A deferred Expansion of `pred` by its own client, widened to remittance, approved by Bob and polled: the completing response. */
async function expanded(clientId: string, pred: Issued): Promise<Reply> {
  const opened = await tokenAs(clientId, pred.keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: pred.accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    login_hint: "alice",
    mission_intent: JSON.stringify({ intent: { goal: "Read and pay Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    authorization_details: JSON.stringify([{ ...readOnly()[0], actions: ["payments:invoice.read", "payments:remittance.send"] }]),
    creation_request_id: crypto.randomUUID(),
    completion_mode: "deferred",
  });
  const code = opened.body.deferral_code as string;
  expect(typeof code, JSON.stringify(opened.body)).toBe("string");
  as.expansionDeferrals.approve(code, {
    approver: { iss: issuer, sub: "bob" },
    authentication: FIXTURE_BROWSER_LOGIN,
    approvalEventId: `apev-renewal-replay-expiry-${seq++}`,
    approvedUntil: FAR_EXP,
  });
  return tokenAs(clientId, pred.keys, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
}

/** The child actor's retrieval of its carryover replacement's child grant. */
const retrieve = async (actor: string, replacementId: string) =>
  tokenAs(actor, await newKeys(), {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    carryover_replacement: replacementId,
  });

/** A child grant (or a handoff grant) redeemed by `actor` under `keys`. */
const redeem = (actor: string, grant: unknown, keys: DpopKeys) =>
  tokenAs(actor, keys, { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: grant as string });

// ---- Templates -------------------------------------------------------------

/** A demo template (Bob's invoices, read only) with these Dispatchers and Agent. */
async function newTemplate(dispatcher: string, agent: string): Promise<string> {
  const template = demoReconciliationTemplate(issuer);
  template.dispatchers = [dispatcher];
  template.recipients = { ...template.recipients, agents: [agent] };
  const created = await fetch(`${issuer}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({ ...template, approval_event_id: `renewal-replay-expiry-tmpl-${seq++}` }),
  });
  const body = (await created.json()) as Json;
  expect(created.status, JSON.stringify(body)).toBe(201);
  return body.template_id as string;
}

/** The Dispatch of `templateId` by the shipped Dispatcher under `keys`. */
function dispatch(keys: DpopKeys, templateId: string): Promise<Reply> {
  return tokenAs(SHIPPED, keys, {
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id: templateId,
    mission_intent: JSON.stringify({ intent: { goal: "reconcile Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    dispatch_event_id: `renewal-replay-expiry-${seq++}`,
  });
}

/** A Dispatch Handoff grant for the Agent, from the Dispatcher's instance token. */
async function handoffGrant(dispatcher: string, keys: DpopKeys, instanceToken: string): Promise<string> {
  const h = await tokenAs(dispatcher, keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: instanceToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
  });
  expect(h.status, JSON.stringify(h.body)).toBe(200);
  return h.body.access_token as string;
}

/**
 * Another handoff grant for the instance `grant` names, signed with the AS
 * token key as the AS signs one: the same members, a fresh `jti` naming this
 * AS process (#831), and the expiry `exp`.
 */
async function laterHandoffGrant(grant: string, exp: number): Promise<string> {
  const { iat: _iat, exp: _exp, jti, ...claims } = decodeJwt(grant);
  const process = (jti as string).slice(0, (jti as string).indexOf(".") + 1);
  expect(process).toMatch(/^dho_[A-Za-z0-9_-]+\.$/);
  return new SignJWT(claims)
    .setProtectedHeader(decodeProtectedHeader(grant) as JWTHeaderParameters)
    .setIssuedAt(Math.floor(Date.now() / 1000))
    .setExpirationTime(exp)
    .setJti(`${process}${crypto.randomUUID()}`)
    .sign(tokenKey);
}

describe("a none Mission's delivered first response replays to a later grant only where it expires no later than that grant (@spec mission-base#another-client, mission-base#lineage, #2095, D1415)", () => {
  it("a none carryover replacement's child grant retrieved 180 seconds before the one its child actor redeemed, presented under the same key, is refused invalid_grant with no token and nothing counted, while the redeemed grant replays its token; once the replacement ended, it is refused with mission_error revoked (@spec mission-base#another-client, mission-base#lineage, #2095, D1415)", async () => {
    const parent = await issueMission(SHIPPED);
    const created = await createChild(SHIPPED, parent, NONE_CARRY);
    expect(created.status, JSON.stringify(created.body)).toBe(200);
    const completed = await expanded(SHIPPED, parent);
    expect(completed.status, JSON.stringify(completed.body)).toBe(200);
    const replacement = (completed.body.carryover_replacements as { mission_id: string }[])[0]?.mission_id as string;
    expect(as.kernel.renewalOf(replacement)?.form).toBe("none");

    // The first grant, then a second one after the clock moves: both minted
    // while the child actor has redeemed none.
    const early = await retrieve(NONE_CARRY, replacement);
    expect(early.status, JSON.stringify(early.body)).toBe(200);
    controlledClock.advance(SHORTER_BY_S * 1000);
    const late = await retrieve(NONE_CARRY, replacement);
    expect(late.status, JSON.stringify(late.body)).toBe(200);
    const childKeys = await newKeys();
    const first = await redeem(NONE_CARRY, late.body.access_token, childKeys);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(first.body).not.toHaveProperty("refresh_token");

    // The token expires at T+300, the first grant at T+120, still valid.
    const tokenExp = expOf(first.body.access_token);
    const earlyExp = expOf(early.body.access_token);
    expect(tokenExp).toBeLessThanOrEqual(expOf(late.body.access_token));
    expect(tokenExp - earlyExp).toBeGreaterThanOrEqual(SHORTER_BY_S - 1);
    expect(Date.now()).toBeLessThan(earlyExp * 1000);

    const counted = as.kernel.get(replacement)?.derivation_count;
    const refused = await redeem(NONE_CARRY, early.body.access_token, childKeys);
    refusedWith(refused, "invalid_grant");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(as.kernel.get(replacement)).toMatchObject({ state: "active", derivation_count: counted });

    // The redeemed grant, presented again under the same key, replays the same token.
    const replayed = await redeem(NONE_CARRY, late.body.access_token, childKeys);
    expect(replayed.status, JSON.stringify(replayed.body)).toBe(200);
    expect(replayed.body.access_token).toBe(first.body.access_token);
    expect(as.kernel.get(replacement)?.derivation_count).toBe(counted);

    // Ended: the Mission's state is answered first.
    as.kernel.transition(replacement, "revoke");
    const ended = await redeem(NONE_CARRY, early.body.access_token, childKeys);
    refusedWith(ended, "invalid_grant");
    expect(ended.body.mission_error).toBe("revoked");
  });

  it("a none instance's Agent token from a handoff grant expires at T+300; a later handoff grant for the instance that expires at T+120, presented under the Agent's key, is refused invalid_grant with no token and nothing counted, while another grant expiring with the token replays it; once the instance ended, the shorter grant is refused with mission_error revoked (@spec mission-base#another-client, mission-base#lineage, #2095, D1415)", async () => {
    const keys = await newKeys();
    const delivered = await dispatch(keys, await newTemplate(SHIPPED, NONE_AGENT));
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    const instance = delivered.body.mission_id as string;
    expect(as.kernel.renewalOf(instance)?.form).toBe("none");
    const g1 = await handoffGrant(SHIPPED, keys, delivered.body.access_token as string);
    const g2 = await handoffGrant(SHIPPED, keys, delivered.body.access_token as string);
    const agentKeys = await newKeys();
    const first = await redeem(NONE_AGENT, g1, agentKeys);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(first.body).not.toHaveProperty("refresh_token");

    const tokenExp = expOf(first.body.access_token);
    expect(tokenExp).toBeLessThanOrEqual(expOf(g2));
    const shorter = await laterHandoffGrant(g1, tokenExp - SHORTER_BY_S);
    expect(Date.now()).toBeLessThan(expOf(shorter) * 1000);

    const counted = as.kernel.get(instance)?.derivation_count;
    const refused = await redeem(NONE_AGENT, shorter, agentKeys);
    refusedWith(refused, "invalid_grant");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(as.kernel.get(instance)).toMatchObject({ state: "active", derivation_count: counted });

    // Another grant, expiring no earlier than the token, replays it.
    const replayed = await redeem(NONE_AGENT, g2, agentKeys);
    expect(replayed.status, JSON.stringify(replayed.body)).toBe(200);
    expect(replayed.body.access_token).toBe(first.body.access_token);
    expect(as.kernel.get(instance)?.derivation_count).toBe(counted);

    // Ended: the Mission's state is answered first.
    as.kernel.transition(instance, "revoke");
    const ended = await redeem(NONE_AGENT, shorter, agentKeys);
    refusedWith(ended, "invalid_grant");
    expect(ended.body.mission_error).toBe("revoked");
  });
});

describe("a Dispatch Handoff grant presented while another redemption of it is in progress (@spec mission-template#handoff-redemption, RFC 7523 Section 3.1, #2095, D1415)", () => {
  it("is refused invalid_grant with no token and nothing counted, and once that redemption releases the grant having issued nothing, the same grant redeems (@spec mission-template#handoff-redemption, RFC 7523 Section 3.1, #2095, D1415)", async () => {
    const keys = await newKeys();
    const delivered = await dispatch(keys, await newTemplate(SHIPPED, NONE_AGENT));
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    const instance = delivered.body.mission_id as string;
    const grant = await handoffGrant(SHIPPED, keys, delivered.body.access_token as string);
    const { jti } = decodeJwt(grant);
    // Another redemption of the grant holds its jti.
    expect(as.kernel.dispatchHandoffs.reserve({ jti: jti as string, missionId: instance, expMs: expOf(grant) * 1000 })).toBe("reserved");
    const counted = as.kernel.get(instance)?.derivation_count;
    const agentKeys = await newKeys();
    const refused = await redeem(NONE_AGENT, grant, agentKeys);
    refusedWith(refused, "invalid_grant");
    // The description promises no retry: the grant redeems only once that
    // redemption releases it, having issued nothing.
    expect(refused.body.error_description).toBe("another redemption of this dispatch handoff grant is in progress; the grant redeems only if that redemption issues nothing");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(as.kernel.get(instance)).toMatchObject({ state: "active", derivation_count: counted });
    // That redemption issues nothing and releases the grant: it redeems.
    as.kernel.dispatchHandoffs.release(jti as string);
    const redeemed = await redeem(NONE_AGENT, grant, agentKeys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(typeof redeemed.body.access_token).toBe("string");
  });
});
