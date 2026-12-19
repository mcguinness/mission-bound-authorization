/**
 * @spec mission-base#gating (#2095, D1417 P0): a `mission_refused` refusal
 * "MUST leave an otherwise usable grant with its original expiry". On the
 * main authorization server, over HTTP, for each path that answers it:
 *
 * - refresh, under a suspended Mission (`base.continuing-refusals`) and at
 *   an exhausted derivation limit (`derivation-limits.limit`);
 * - the child-bound grant and the Dispatch Handoff grant, each presented
 *   again under a suspended Mission (`base.grants-for-another-client`).
 *
 * Each proves that the refusal keeps the presented credential, leaves its
 * absolute expiry neither shorter nor longer, survives repeated refusals
 * without resetting it, lets the same credential succeed shortly before that
 * expiry once the condition clears, and refuses it after that expiry.
 *
 * The bound tested: a refresh token's own `exp` as the provider stores it,
 * which this server clamps to the Mission's `expires_at` (`RefreshTokenTTL`,
 * the lesser of 14 days and the Mission's remaining whole seconds at the
 * token's issuance, so at most two seconds before `expires_at`); and a grant's
 * JWT `exp`, which no refusal can rewrite, so its success just before and its
 * refusal just after that instant are what show the server bound it there.
 * An exhausted derivation limit never clears on this server, so that path
 * proves every property but the retry once the condition clears.
 *
 * The file runs on a controlled clock (D1091). Every human approval happens
 * in `beforeAll`, before the clock moves, inside the approval floor's age
 * bound; each grant is minted inside its own test, from Missions issued
 * there.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { CANONICAL_RESOURCE, DEV_SERVICE_TOKEN, demoReconciliationTemplate } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ALL_PROVIDER_CAPABILITIES } from "../src/adapters/capabilities.js";
import { ACCESS_TOKEN_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DISPATCH_HANDOFF_TOKEN_TYPE } from "../src/adapters/dispatch-handoff.js";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, CHILD_JWT_BEARER_GRANT_TYPE } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const REDIRECT_URI = "http://localhost:9999/cb";
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const VERIFIER = "refused-keeps-expiry-verifier-0123456789-0123456789-0123";
const SESSIONS = new ApprovalSessionStore();
const JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/** The shipped agent: issued refresh tokens, a Dispatcher of the demo template. */
const AGENT = "ap-agent";
/** The shipped child actor and template Agent: issued refresh tokens too. */
const SUBAGENT = "subagent-invoice-extractor";

type Json = Record<string, unknown>;
type Reply = { status: number; body: Json };
type DpopKeys = { privateKey: CryptoKey; jwk: JWK };

let as: BuiltAs;
let server: Server;
let issuer = "";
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

/** A continuing refusal: `mission_refused` with this `mission_refusal`, nothing issued, no `mission_error`. */
function continuingRefusal(reply: Reply, refusal: string, label: string): void {
  expect(reply.status, `${label} ${JSON.stringify(reply.body)}`).toBe(400);
  expect(reply.body.error, label).toBe("mission_refused");
  expect(reply.body.mission_refusal, label).toBe(refusal);
  for (const member of ["mission_error", "access_token", "refresh_token"]) expect(reply.body, `${label} ${member}`).not.toHaveProperty(member);
}

/** A refusal after the credential's own expiry: `invalid_grant`, nothing issued, no `mission_refused`. */
function expiredRefusal(reply: Reply, label: string): void {
  expect(reply.status, `${label} ${JSON.stringify(reply.body)}`).toBe(400);
  expect(reply.body.error, label).toBe("invalid_grant");
  for (const member of ["mission_refusal", "access_token", "refresh_token"]) expect(reply.body, `${label} ${member}`).not.toHaveProperty(member);
}

/** Move the controlled clock to `atS`, epoch seconds, never backwards. */
function advanceTo(atS: number): void {
  const deltaMs = atS * 1000 - Date.now();
  expect(deltaMs, "the clock only moves forward").toBeGreaterThanOrEqual(0);
  controlledClock.advance(deltaMs);
}

interface Issued {
  missionId: string;
  accessToken: string;
  refreshToken: string;
  keys: DpopKeys;
}

/** A refresh Mission of the shipped agent for Alice, approved by Bob over the browser, its code redeemed. */
async function issueMission(lifetimeS: number, intent: Json = {}): Promise<Issued> {
  const keys = await newKeys();
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const pushed = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: AGENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_expires_in: String(lifetimeS),
      mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP, ...intent } }),
      authorization_details: JSON.stringify(readOnly()),
      ...(await clientAuth(AGENT)),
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
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: AGENT, request_uri: pushedBody.request_uri as string })}`, {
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

const refresh = (m: Issued) => tokenAs(AGENT, m.keys, { grant_type: "refresh_token", refresh_token: m.refreshToken, resource: RESOURCE });

/** The refresh token as the provider stores it: present and its absolute expiry, epoch seconds. */
async function storedRefresh(m: Issued): Promise<{ exp: number; consumed: unknown }> {
  const found = (await as.provider.RefreshToken.find(m.refreshToken)) as unknown as { exp: number; consumed?: unknown } | undefined;
  expect(found, "the refresh token is still stored").toBeDefined();
  return { exp: (found as { exp: number }).exp, consumed: (found as { consumed?: unknown }).consumed };
}

/** A Child Mission of `parent` for the shipped child actor, and its child-bound grant. */
async function childGrant(parent: Issued): Promise<{ grant: string; childId: string }> {
  // A fresh parent access token: the one from the code may have expired as the clock moved.
  const fresh = await refresh(parent);
  expect(fresh.status, JSON.stringify(fresh.body)).toBe(200);
  parent.accessToken = fresh.body.access_token as string;
  if (typeof fresh.body.refresh_token === "string") parent.refreshToken = fresh.body.refresh_token;
  const created = await tokenAs(AGENT, parent.keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: parent.accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    creation_request_id: crypto.randomUUID(),
    login_hint: "alice",
    mission_intent: JSON.stringify({ intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    authorization_details: JSON.stringify(readOnly()),
    child_actor: JSON.stringify({ sub: SUBAGENT, sub_profile: "ai_agent" }),
    parent: parent.missionId,
  });
  expect(created.status, JSON.stringify(created.body)).toBe(200);
  const grant = created.body.access_token as string;
  return { grant, childId: (decodeJwt(grant).mission as { id: string }).id };
}

/** A dispatched instance of the demo template, and a Dispatch Handoff grant for its Agent. */
async function handoff(templateId: string): Promise<{ grant: string; instanceId: string }> {
  const keys = await newKeys();
  const dispatched = await tokenAs(AGENT, keys, {
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id: templateId,
    mission_intent: JSON.stringify({ intent: { goal: "reconcile Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    dispatch_event_id: `refused-keeps-expiry-${seq++}`,
  });
  expect(dispatched.status, JSON.stringify(dispatched.body)).toBe(200);
  const h = await tokenAs(AGENT, keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: dispatched.body.access_token as string,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
  });
  expect(h.status, JSON.stringify(h.body)).toBe(200);
  return { grant: h.body.access_token as string, instanceId: dispatched.body.mission_id as string };
}

/** A grant for another client (child-bound or Dispatch Handoff) redeemed by the shipped child actor. */
const redeemAs = (grant: string, keys: DpopKeys) => tokenAs(SUBAGENT, keys, { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: grant });

let parent: Issued;
let suspendedBefore: Issued;
let suspendedAfter: Issued;
let exhausted: Issued;
let lifted: Issued;
let templateId: string;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  as = await buildAuthorizationServer({
    issuer,
    approvalSessions: SESSIONS,
    capabilities: new Set(ALL_PROVIDER_CAPABILITIES),
  } as never);
  server.on("request", as.provider.callback());
  clientKeys.set(AGENT, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
  clientKeys.set(SUBAGENT, (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey);
  // Every human approval, at the clock's starting instant. The refresh
  // Missions' lifetimes outlast the grant tests, which run first.
  parent = await issueMission(3600);
  suspendedBefore = await issueMission(1800);
  suspendedAfter = await issueMission(1800);
  // A derivation limit of one, which the code's redemption spends.
  exhausted = await issueMission(2400, { requested_derivation_limit: 1 });
  // The same, outlasting the exhausted test, for a limit lifted before its exp.
  lifted = await issueMission(3000, { requested_derivation_limit: 1 });
  const template = demoReconciliationTemplate(issuer);
  template.dispatchers = [AGENT];
  template.recipients = { ...template.recipients, agents: [SUBAGENT] };
  const created = await fetch(`${issuer}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({ ...template, approval_event_id: `refused-keeps-expiry-tmpl-${seq++}` }),
  });
  const body = (await created.json()) as Json;
  expect(created.status, JSON.stringify(body)).toBe(201);
  templateId = body.template_id as string;
}, 60_000);

afterAll(() => {
  server?.closeAllConnections();
  server?.close();
  controlledClock.restore();
});

describe("a continuing refusal leaves an otherwise usable grant with its original expiry (@spec mission-base#gating, #2095, D1417)", { timeout: 30_000 }, () => {
  it("a child-bound grant presented again under its suspended Child Mission is refused mission_refused three times, each later, and still redeems thirty seconds before its exp once the Child Mission resumes; another, refused the same way, is refused invalid_grant one second after its exp (@spec mission-base#gating, mission-base#another-client, #2095, D1417)", async () => {
    const keys = await newKeys();
    const kept = await childGrant(parent);
    const exp = decodeJwt(kept.grant).exp as number;
    as.kernel.transition(kept.childId, "suspend");
    for (let i = 0; i < 3; i++) {
      continuingRefusal(await redeemAs(kept.grant, keys), "suspended", `child grant, refusal ${i + 1}`);
      controlledClock.advance(30_000);
    }
    as.kernel.transition(kept.childId, "resume");
    advanceTo(exp - 30);
    const redeemed = await redeemAs(kept.grant, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body.mission_id).toBe(kept.childId);

    const lapsed = await childGrant(parent);
    const lapsedExp = decodeJwt(lapsed.grant).exp as number;
    as.kernel.transition(lapsed.childId, "suspend");
    for (let i = 0; i < 3; i++) {
      continuingRefusal(await redeemAs(lapsed.grant, keys), "suspended", `lapsing child grant, refusal ${i + 1}`);
      controlledClock.advance(10_000);
    }
    as.kernel.transition(lapsed.childId, "resume");
    advanceTo(lapsedExp + 1);
    expiredRefusal(await redeemAs(lapsed.grant, keys), "child grant after its exp");
  });

  it("a Dispatch Handoff grant presented under its suspended instance is refused mission_refused three times, each later, unconsumed, and still redeems thirty seconds before its exp once the instance resumes; another, refused the same way, is refused invalid_grant one second after its exp (@spec mission-base#gating, mission-base#another-client, mission-template#handoff-redemption, #2095, D1417)", async () => {
    const keys = await newKeys();
    const kept = await handoff(templateId);
    const exp = decodeJwt(kept.grant).exp as number;
    as.kernel.transition(kept.instanceId, "suspend");
    for (let i = 0; i < 3; i++) {
      continuingRefusal(await redeemAs(kept.grant, keys), "suspended", `handoff grant, refusal ${i + 1}`);
      controlledClock.advance(30_000);
    }
    as.kernel.transition(kept.instanceId, "resume");
    advanceTo(exp - 30);
    const redeemed = await redeemAs(kept.grant, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body.mission_id).toBe(kept.instanceId);

    const lapsed = await handoff(templateId);
    const lapsedExp = decodeJwt(lapsed.grant).exp as number;
    as.kernel.transition(lapsed.instanceId, "suspend");
    for (let i = 0; i < 3; i++) {
      continuingRefusal(await redeemAs(lapsed.grant, keys), "suspended", `lapsing handoff grant, refusal ${i + 1}`);
      controlledClock.advance(10_000);
    }
    as.kernel.transition(lapsed.instanceId, "resume");
    advanceTo(lapsedExp + 1);
    expiredRefusal(await redeemAs(lapsed.grant, keys), "handoff grant after its exp");
  });

  it("a refresh token under its suspended Mission is refused mission_refused three times, each later, still stored with the same exp, its Mission's expires_at; once the Mission resumes it refreshes thirty seconds before that exp (@spec mission-base#gating, mission-base#lineage, #2095, D1417)", async () => {
    const { exp } = await storedRefresh(suspendedBefore);
    // The token's lifetime is the Mission's remaining whole seconds at its
    // issuance, so its exp falls at most two seconds before expires_at.
    const missionExp = Math.ceil(Date.parse(as.kernel.get(suspendedBefore.missionId)?.expires_at as string) / 1000);
    expect(exp).toBeLessThanOrEqual(missionExp);
    expect(exp).toBeGreaterThanOrEqual(missionExp - 2);
    as.kernel.transition(suspendedBefore.missionId, "suspend");
    for (let i = 0; i < 3; i++) {
      continuingRefusal(await refresh(suspendedBefore), "suspended", `refresh, refusal ${i + 1}`);
      expect(await storedRefresh(suspendedBefore), `refresh token after refusal ${i + 1}`).toEqual({ exp, consumed: undefined });
      controlledClock.advance(60_000);
    }
    as.kernel.transition(suspendedBefore.missionId, "resume");
    advanceTo(exp - 30);
    const refreshed = await refresh(suspendedBefore);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect((decodeJwt(refreshed.body.access_token as string).mission as Json).id).toBe(suspendedBefore.missionId);
  });

  it("a refresh token refused mission_refused under its suspended Mission keeps its exp, and once the Mission resumes it is refused invalid_grant one second after that exp, issuing nothing (@spec mission-base#gating, mission-base#lineage, #2095, D1417)", async () => {
    const { exp } = await storedRefresh(suspendedAfter);
    as.kernel.transition(suspendedAfter.missionId, "suspend");
    continuingRefusal(await refresh(suspendedAfter), "suspended", "refresh before its exp");
    expect(await storedRefresh(suspendedAfter)).toEqual({ exp, consumed: undefined });
    as.kernel.transition(suspendedAfter.missionId, "resume");
    advanceTo(exp + 1);
    expiredRefusal(await refresh(suspendedAfter), "refresh after its exp");
  });

  it("a refresh token at its Mission's exhausted derivation limit is refused mission_refused derivations_exhausted three times, each later, still stored with the same exp and counting nothing, and is refused invalid_grant one second after that exp (@spec mission-base#gating, derivation-limits#limit, #2095, D1417)", async () => {
    const counted = as.kernel.get(exhausted.missionId)?.derivation_count;
    expect(counted).toBe(as.kernel.get(exhausted.missionId)?.derivation_limit);
    const { exp } = await storedRefresh(exhausted);
    for (let i = 0; i < 3; i++) {
      continuingRefusal(await refresh(exhausted), "derivations_exhausted", `exhausted refresh, refusal ${i + 1}`);
      expect(await storedRefresh(exhausted), `refresh token after refusal ${i + 1}`).toEqual({ exp, consumed: undefined });
      controlledClock.advance(60_000);
    }
    expect(as.kernel.get(exhausted.missionId)?.derivation_count).toBe(counted);
    advanceTo(exp + 1);
    expiredRefusal(await refresh(exhausted), "exhausted refresh after its exp");
  });

  it("a refresh token at its Mission's exhausted derivation limit, refused mission_refused derivations_exhausted three times, each later, still stored with the same exp, refreshes thirty seconds before that exp once the limit is lifted (@spec mission-base#gating, derivation-limits#limit, #2095, D1417)", async () => {
    const { exp } = await storedRefresh(lifted);
    for (let i = 0; i < 3; i++) {
      continuingRefusal(await refresh(lifted), "derivations_exhausted", `lifted refresh, refusal ${i + 1}`);
      expect(await storedRefresh(lifted), `refresh token after refusal ${i + 1}`).toEqual({ exp, consumed: undefined });
      controlledClock.advance(60_000);
    }
    // No path of this server lifts a limit; this store write stands in for a
    // condition that clears, as the Dispatch Handoff release test does.
    as.kernel.db.prepare("UPDATE missions SET derivation_limit = NULL WHERE id = ?").run(lifted.missionId);
    advanceTo(exp - 30);
    const refreshed = await refresh(lifted);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect((decodeJwt(refreshed.body.access_token as string).mission as Json).id).toBe(lifted.missionId);
  });
});
