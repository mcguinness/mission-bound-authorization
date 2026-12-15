/**
 * @spec child-delegation#grant-type, mission-base#token-response,
 * mission-base#subset (#2095, owner rulings D1379 (1) and (2)): the Child
 * Mission's JWT-bearer redemption starts the child's own grant lineage. Every
 * redemption that answers carries a refresh token of that lineage beside
 * `mission_id` and `mission_expires_at`, and only the first carries the
 * Intent and Subject confirmations (D1378 ruling 4). The child refreshes as
 * itself, with its own DPoP key, bounded by its Approved Authority; each
 * refresh is a derivation under the Child Mission and answers to the
 * ancestors' state, and the lineage ends with the Child Mission.
 *
 * The file runs on a controlled clock (D1091). The last describe makes its
 * fixtures, then moves the clock past 70% of their refresh tokens' life, so
 * a refresh that answers there rotates the token it presents.
 */
import type { Server } from "node:http";
import { intentHash, type JsonValue } from "@mission/core";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import {
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  revokeChildrenCreatedByAnotherClient,
} from "../src/index.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15543;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const PARENT_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const VERIFIER = "child-lineage-refresh-verifier-0123456789-0123456789";
const SESSIONS = new ApprovalSessionStore();
const FORM = { "content-type": "application/x-www-form-urlencoded" };
const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/** The parent Mission's client. */
const AGENT = "ap-agent";
/** The child actor: a registered client for jwt-bearer, token-exchange and refresh_token. */
const CHILD = "subagent-invoice-extractor";
/** Another client, which creates children only while a test seeds the parent as its own. */
const OTHER = "ledger-reconciler";
/**
 * The time from now to past 70% of a lineage refresh token's life, which
 * ends at its Mission's `expires_at` (D1384): 75% of it, measured on the
 * stored token.
 */
async function pastSeventyPercentMs(refreshToken: string): Promise<number> {
  const rt = (await as.provider.RefreshToken.find(refreshToken)) as unknown as { iat: number; exp: number };
  return Math.ceil((rt.iat + 0.75 * (rt.exp - rt.iat)) * 1000 - Date.now());
}

type DpopKeys = { privateKey: CryptoKey; jwk: JWK };
type Reply = { status: number; body: Record<string, unknown> };

let as: BuiltAs;
let server: Server;
const clientKeys = new Map<string, CryptoKey>();
/** The child actor's own DPoP key. */
let childKeys: DpopKeys;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    actorProfiles: aiAgents("subagent-other"),
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  clientKeys.set(AGENT, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
  clientKeys.set(CHILD, (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey);
  clientKeys.set(OTHER, (await importJWK(as.ledgerReconcilerClientJwk as never, "ES256")) as CryptoKey);
  childKeys = await newKeys();
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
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
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKeys.get(clientId) as CryptoKey),
  client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
});

/** A token request as `clientId`, DPoP-bound under `keys` (one nonce retry). */
async function tokenAs(clientId: string, keys: DpopKeys, params: Record<string, string>): Promise<Reply> {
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
  const text = await res.text();
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(text) as Record<string, unknown>;
  } catch {
    body = { text };
  }
  return { status: res.status, body };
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

const parentAuthority = () => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read", "payments:remittance.send"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

/** The child's authority: one resource, narrowed by action. */
const childAuthority = () => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

interface Parent {
  missionId: string;
  accessToken: string;
  refreshToken: string;
  keys: DpopKeys;
}

/** A parent Mission approved for Alice over the browser, its code redeemed by `ap-agent`. */
async function issueParent(goal: string): Promise<Parent> {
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
      mission_intent: JSON.stringify({ intent: { goal, target_resources: [RESOURCE], expires_at: PARENT_EXP } }),
      authorization_details: JSON.stringify(parentAuthority()),
      ...(await clientAuth(AGENT)),
    }).toString(),
  });
  expect(pushed.status).toBe(201);
  const { request_uri } = (await pushed.json()) as { request_uri: string };
  const jar: Jar = new Map();
  const opened = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: AGENT, request_uri })}`, { redirect: "manual" });
  keep(jar, opened);
  const uid = (opened.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(SESSIONS, uid, cookieOf(jar)), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  let res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(jar, res);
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

interface Child {
  missionId: string;
  assertion: string;
  intent: Record<string, unknown>;
}

/** A Child Mission of `parent` for the child actor, created by `creator` presenting the parent's access token and key. */
async function createChild(parent: Parent, goal: string, creator = AGENT): Promise<Child> {
  const intent = { goal, target_resources: [RESOURCE], expires_at: PARENT_EXP };
  const created = await tokenAs(creator, parent.keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: parent.accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    creation_request_id: crypto.randomUUID(),
    login_hint: "alice",
    mission_intent: JSON.stringify({ intent }),
    authorization_details: JSON.stringify(childAuthority()),
    child_actor: JSON.stringify({ sub: CHILD, sub_profile: "ai_agent" }),
    parent: parent.missionId,
  });
  expect(created.status, JSON.stringify(created.body)).toBe(200);
  return { missionId: created.body.mission_id as string, assertion: created.body.access_token as string, intent };
}

const redeemChild = (assertion: string) => tokenAs(CHILD, childKeys, { grant_type: JWT_BEARER, assertion });

const refreshChild = (refreshToken: string, extra: Record<string, string> = {}) =>
  tokenAs(CHILD, childKeys, { grant_type: "refresh_token", refresh_token: refreshToken, ...extra });

/** Redeem `child`'s grant, expecting a refresh token of its lineage. */
async function redeemed(child: Child): Promise<{ accessToken: string; refreshToken: string; body: Record<string, unknown> }> {
  const r = await redeemChild(child.assertion);
  expect(r.status, JSON.stringify(r.body)).toBe(200);
  expect(typeof r.body.refresh_token, JSON.stringify(r.body)).toBe("string");
  return { accessToken: r.body.access_token as string, refreshToken: r.body.refresh_token as string, body: r.body };
}

const missionClaim = (accessToken: string) =>
  decodeJwt(accessToken).mission as { id?: string; parent?: { id?: string } } | undefined;

const countOf = (missionId: string) => as.kernel.get(missionId)?.derivation_count as number;

describe("the Child Mission's JWT-bearer redemption starts the child's own grant lineage with a refresh token (@spec child-delegation#grant-type, mission-base#token-response, #2095, D1379)", () => {
  it("every redemption carries a refresh token of the child's lineage, mission_id, mission_expires_at, mission_intent_hash and mission_subject, and counts one derivation: a later redemption confirms the Intent and Subject a missed first one did (N-Q9, D1383 D)", async () => {
    const parent = await issueParent("Pay Acme invoices (redemptions carry the child's lineage)");
    const child = await createChild(parent, "Extract Acme invoices (redeemed twice)");
    const record = as.kernel.get(child.missionId);
    const before = countOf(child.missionId);

    const first = await redeemed(child);
    expect(first.body.mission_id).toBe(child.missionId);
    expect(first.body.mission_expires_at).toBe(record?.expires_at);
    expect(first.body.mission_intent_hash).toBe(intentHash(ISSUER, child.intent as JsonValue));
    expect(first.body.mission_subject).toEqual({ iss: ISSUER, sub: record?.subject.sub });
    expect(countOf(child.missionId)).toBe(before + 1);
    const grantId = as.kernel.get(child.missionId)?.grant_id as string;
    const stored = (await as.provider.RefreshToken.find(first.refreshToken)) as
      | { grantId?: string; clientId?: string; jkt?: string; resource?: unknown; expiresWithSession?: boolean }
      | undefined;
    // The lineage is the child's own: its grant resolves to the Child
    // Mission, never to the parent's grant.
    expect(stored?.grantId).toBe(grantId);
    expect(grantId).not.toBe(as.kernel.get(parent.missionId)?.grant_id);
    expect(as.kernel.findByGrant(grantId)?.id).toBe(child.missionId);
    expect(stored?.clientId).toBe(CHILD);
    expect(stored?.resource).toBe(RESOURCE);
    expect(typeof stored?.jkt).toBe("string");

    const later = await redeemed(child);
    expect(later.refreshToken).not.toBe(first.refreshToken);
    expect(later.body.mission_id).toBe(child.missionId);
    expect(later.body.mission_expires_at).toBe(record?.expires_at);
    expect(later.body.mission_intent_hash).toBe(intentHash(ISSUER, child.intent as JsonValue));
    expect(later.body.mission_subject).toEqual({ iss: ISSUER, sub: record?.subject.sub });
    expect(countOf(child.missionId)).toBe(before + 2);
    expect(((await as.provider.RefreshToken.find(later.refreshToken)) as { grantId?: string } | undefined)?.grantId).toBe(grantId);
  });

  it("the child refreshes its lineage from its redemption as itself, with its own key: the refreshed token is the child's under its parent, keeping the parent member (#61 whole)", async () => {
    const parent = await issueParent("Pay Acme invoices (the child refreshes)");
    const child = await createChild(parent, "Extract Acme invoices (refreshed)");
    const r = await redeemed(child);
    expect(missionClaim(r.accessToken)).toMatchObject({ id: child.missionId, parent: { id: parent.missionId } });

    const refreshed = await refreshChild(r.refreshToken);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    const claims = decodeJwt(refreshed.body.access_token as string) as { client_id?: string; aud?: unknown };
    expect(claims.client_id).toBe(CHILD);
    expect(missionClaim(refreshed.body.access_token as string)).toMatchObject({ id: child.missionId, parent: { id: parent.missionId } });
    expect(refreshed.body).not.toHaveProperty("mission_intent_hash");
    expect(refreshed.body).not.toHaveProperty("mission_subject");

    // Another key cannot refresh it: the refresh token is bound to the child's.
    const stolen = await tokenAs(CHILD, await newKeys(), { grant_type: "refresh_token", refresh_token: r.refreshToken });
    expect(stolen.status, JSON.stringify(stolen.body)).toBe(400);
    expect(stolen.body.error).toBe("invalid_grant");
  });

  it("a refresh token of the child's lineage presented with a DPoP proof from another key is refused invalid_grant, issuing nothing and counting nothing, while the child's own key still refreshes it (F-A1 re-home)", async () => {
    const parent = await issueParent("Pay Acme invoices (the child's lineage is key-bound)");
    const child = await createChild(parent, "Extract Acme invoices (refreshed under another key)");
    const r = await redeemed(child);
    const before = countOf(child.missionId);

    const otherKey = await tokenAs(CHILD, await newKeys(), { grant_type: "refresh_token", refresh_token: r.refreshToken });
    expect(otherKey.status, JSON.stringify(otherKey.body)).toBe(400);
    expect(otherKey.body.error).toBe("invalid_grant");
    expect(otherKey.body).not.toHaveProperty("access_token");
    expect(otherKey.body).not.toHaveProperty("mission_error");
    expect(otherKey.body).not.toHaveProperty("mission_refusal");
    expect(countOf(child.missionId)).toBe(before);
    expect(as.kernel.get(child.missionId)?.state).toBe("active");

    const own = await refreshChild(r.refreshToken);
    expect(own.status, JSON.stringify(own.body)).toBe(200);
    expect(countOf(child.missionId)).toBe(before + 1);
  });

  it("the remediation revokes the children another client created before the check: a remediated child's lineage refresh and its retained grant are refused, while a child the parent's own client created keeps refreshing (#81 whole)", async () => {
    const parent = await issueParent("Pay Acme invoices (children of another client are remediated)");
    const own = await createChild(parent, "Extract Acme invoices (the parent's own client's child)");
    const ownLineage = await redeemed(own);
    // Seeded as children created before the check existed: while the parent
    // briefly names the other client as its own, that client creates two.
    const setClient = (clientId: string) =>
      as.kernel.db.prepare("UPDATE missions SET client_id = ? WHERE id = ?").run(clientId, parent.missionId);
    setClient(OTHER);
    let redeemedChild: Child;
    let heldChild: Child;
    try {
      redeemedChild = await createChild(parent, "Extract Acme invoices (another client's, redeemed)", OTHER);
      heldChild = await createChild(parent, "Extract Acme invoices (another client's, held)", OTHER);
    } finally {
      setClient(AGENT);
    }
    const unauthorizedLineage = await redeemed(redeemedChild);
    // Before the remediation, that child's lineage refreshes.
    const beforeCheck = await refreshChild(unauthorizedLineage.refreshToken);
    expect(beforeCheck.status, JSON.stringify(beforeCheck.body)).toBe(200);

    const revoked =revokeChildrenCreatedByAnotherClient(as.kernel, as.creationIdempotency);
    expect(revoked).toEqual(expect.arrayContaining([redeemedChild.missionId, heldChild.missionId]));
    expect(revoked).not.toContain(own.missionId);
    await as.kernel.drainLifecycleOutbox();
    for (const { missionId } of [redeemedChild, heldChild]) {
      expect(as.kernel.get(missionId)?.termination?.reason).toBe("revoked");
    }

    const refused = await refreshChild(unauthorizedLineage.refreshToken);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expect(refused.body).not.toHaveProperty("access_token");
    const held = await redeemChild(heldChild.assertion);
    expect(held.status, JSON.stringify(held.body)).toBe(400);
    expect(held.body).not.toHaveProperty("access_token");

    expect(as.kernel.get(own.missionId)?.state).toBe("active");
    const ownRefreshed = await refreshChild(ownLineage.refreshToken);
    expect(ownRefreshed.status, JSON.stringify(ownRefreshed.body)).toBe(200);
    expect(revokeChildrenCreatedByAnotherClient(as.kernel, as.creationIdempotency)).toEqual([]);
  });
});

// Last in the file: its setup moves the controlled clock forward.
describe("a lineage revocation whose commit fails still ends the Mission (@spec mission-base#lifecycle, mission-base#gating, #2095, D1383 P0)", () => {
  /** The client's RFC 7009 revocation of `parent`'s lineage refresh token. */
  const revoke = async (parent: Parent): Promise<Response> =>
    fetch(`${ISSUER}/token/revocation`, {
      method: "POST",
      headers: FORM,
      body: new URLSearchParams({ token: parent.refreshToken, token_type_hint: "refresh_token", ...(await clientAuth(AGENT)) }).toString(),
    });

  /** {@link revoke}, while the revoke commit fails once. */
  async function revokeWhileCommitFails(parent: Parent): Promise<void> {
    const transition = vi.spyOn(as.kernel, "transition").mockImplementationOnce(() => {
      throw new Error("injected: the revoke commit cannot be written");
    });
    try {
      expect((await revoke(parent)).status).toBe(200);
      expect(transition).toHaveBeenCalledTimes(1);
    } finally {
      transition.mockRestore();
    }
  }

  /** A second child creation from the parent's access token, returned whatever its outcome. */
  const anotherChild = (parent: Parent) =>
    tokenAs(AGENT, parent.keys, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: parent.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      creation_request_id: crypto.randomUUID(),
      login_hint: "alice",
      mission_intent: JSON.stringify({ intent: { goal: "Extract Acme invoices (after the revocation)", target_resources: [RESOURCE], expires_at: PARENT_EXP } }),
      authorization_details: JSON.stringify(childAuthority()),
      child_actor: JSON.stringify({ sub: CHILD, sub_profile: "ai_agent" }),
      parent: parent.missionId,
    });

  it("the parent's revoke commit fails inside the revocation: no later issuance succeeds under the parent or its Child Mission through any grant (the child's own lineage refresh, an unredeemed child grant, a new child from the parent's access token), nothing is counted, and the end then commits revoked, cascading to the child", async () => {
    const parent = await issueParent("Pay Acme invoices (revoked while its commit fails)");
    const child = await createChild(parent, "Extract Acme invoices (under a revoked parent)");
    const childTokens = await redeemed(child);
    const unredeemed = await createChild(parent, "Extract Acme invoices (created, never redeemed)");
    const parentCount = countOf(parent.missionId);
    const childCount = countOf(child.missionId);

    await revokeWhileCommitFails(parent);

    const childRefresh = await refreshChild(childTokens.refreshToken);
    expect(childRefresh.status, JSON.stringify(childRefresh.body)).toBe(400);
    expect(childRefresh.body).not.toHaveProperty("access_token");
    const lateRedemption = await redeemChild(unredeemed.assertion);
    expect(lateRedemption.status, JSON.stringify(lateRedemption.body)).toBe(400);
    expect(lateRedemption.body).not.toHaveProperty("access_token");
    const second = await anotherChild(parent);
    expect(second.status, JSON.stringify(second.body)).toBe(400);
    expect(second.body).not.toHaveProperty("access_token");
    expect(second.body.mission_denial_reason).toBe("parent_not_active");

    expect(countOf(parent.missionId)).toBe(parentCount);
    expect(countOf(child.missionId)).toBe(childCount);
    // The next read of the parent commits its end, cascading to the child.
    expect(as.kernel.currentRecord(parent.missionId)?.termination?.reason).toBe("revoked");
    expect(as.kernel.get(parent.missionId)?.state).toBe("terminated");
    expect(as.kernel.get(parent.missionId)?.termination?.reason).toBe("revoked");
    expect(as.kernel.get(child.missionId)?.state).toBe("terminated");
    expect(as.kernel.get(child.missionId)?.termination?.reason).toBe("parent_terminated");
  });

  it("while the end cannot be committed either, every request under the revoked lineage is refused with the Mission stored active, and once the store writes again the next read commits the parent revoked and its child parent_terminated", async () => {
    const parent = await issueParent("Pay Acme invoices (revoked; the store refuses writes)");
    const child = await createChild(parent, "Extract Acme invoices (the store refuses writes)");
    const childTokens = await redeemed(child);
    await revokeWhileCommitFails(parent);

    const kernel = as.kernel as unknown as { setState: (...args: unknown[]) => unknown };
    const writes = vi.spyOn(kernel, "setState").mockImplementation(() => {
      throw new Error("injected: the store refuses writes");
    });
    try {
      const childRefresh = await refreshChild(childTokens.refreshToken);
      expect(childRefresh.status, JSON.stringify(childRefresh.body)).toBeGreaterThanOrEqual(400);
      expect(childRefresh.body).not.toHaveProperty("access_token");
      const second = await anotherChild(parent);
      expect(second.status, JSON.stringify(second.body)).toBeGreaterThanOrEqual(400);
      expect(second.body).not.toHaveProperty("access_token");
      expect(as.kernel.get(parent.missionId)?.state).toBe("active");
    } finally {
      writes.mockRestore();
    }
    const after = await anotherChild(parent);
    expect(after.status, JSON.stringify(after.body)).toBe(400);
    expect(after.body.mission_denial_reason).toBe("parent_not_active");
    expect(as.kernel.currentRecord(parent.missionId)?.termination?.reason).toBe("revoked");
    expect(as.kernel.get(parent.missionId)?.state).toBe("terminated");
    expect(as.kernel.get(parent.missionId)?.termination?.reason).toBe("revoked");
    const childAfter = await refreshChild(childTokens.refreshToken);
    expect(childAfter.status, JSON.stringify(childAfter.body)).toBe(400);
    expect(as.kernel.get(child.missionId)?.termination?.reason).toBe("parent_terminated");
  });
  it("a revocation the AS can record neither as its end nor as a request is not answered as done", async () => {
    const parent = await issueParent("Pay Acme invoices (the revocation cannot be recorded)");
    const request = vi.spyOn(as.kernel, "requestLineageRevocation").mockImplementationOnce(() => {
      throw new Error("injected: the store refuses writes");
    });
    try {
      const res = await revoke(parent);
      expect(res.status).toBeGreaterThanOrEqual(500);
      expect(request).toHaveBeenCalledTimes(1);
    } finally {
      request.mockRestore();
    }
  });

  it("a parent access token whose grant no longer exists creates no child while the parent is active: refused invalid_request with neither Mission member and nothing counted", async () => {
    const parent = await issueParent("Pay Acme invoices (its grant lost)");
    const grantId = as.kernel.get(parent.missionId)?.grant_id as string;
    await as.provider.Grant.adapter.destroy(grantId);
    const count = countOf(parent.missionId);
    const refused = await anotherChild(parent);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_request");
    expect(refused.body.error_description).toBe("the presented token's grant is no longer valid");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(refused.body).not.toHaveProperty("mission_denial_reason");
    expect(refused.body).not.toHaveProperty("access_token");
    expect(countOf(parent.missionId)).toBe(count);
    expect(as.kernel.currentRecord(parent.missionId)?.state).toBe("active");
  });
});

describe("the child's lineage over time: rotation and reuse (@spec child-delegation#grant-type, mission-base#gating, mission-base#lifecycle, #2095, D1379)", () => {
  type Lineage = { parent: Parent; child: Child; refreshToken: string };
  let single: Lineage;
  let wiped: Lineage;
  let capped: Lineage;
  let paused: Lineage;

  /** A parent, its Child Mission and the refresh token of the child's first redemption. */
  async function lineage(parentGoal: string, childGoal: string): Promise<Lineage> {
    const parent = await issueParent(parentGoal);
    const child = await createChild(parent, childGoal);
    return { parent, child, refreshToken: (await redeemed(child)).refreshToken };
  }

  // Every fixture is made first; then the clock moves past 70% of the
  // fixtures' refresh-token life, so each refresh that answers here rotates
  // the token it presents, and a refusal that consumed it would leave it dead.
  beforeAll(async () => {
    single = await lineage("Pay Acme invoices (the child's lineage rotates)", "Extract Acme invoices (one resource, rotated)");
    wiped = await lineage("Pay Acme invoices (the child's lineage is replayed)", "Extract Acme invoices (replayed after rotation)");
    capped = await lineage("Pay Acme invoices (the child's refreshes count)", "Extract Acme invoices (counted refreshes)");
    paused = await lineage("Pay Acme invoices (the parent pauses, then ends)", "Extract Acme invoices (under a paused parent)");
    // The first fixture's token is the oldest, so every fixture is past 70%.
    controlledClock.advance(await pastSeventyPercentMs(single.refreshToken));
  });

  it("a Child Mission naming one resource: past 70% of its refresh token's life, a lineage refresh naming no resource gets an access token for that resource and a rotated refresh token, which refreshes in turn (#31 re-home)", async () => {
    const refreshed = await refreshChild(single.refreshToken);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect(decodeJwt(refreshed.body.access_token as string).aud).toBe(RESOURCE);
    expect(missionClaim(refreshed.body.access_token as string)?.id).toBe(single.child.missionId);
    const rotated = refreshed.body.refresh_token as string;
    expect(typeof rotated).toBe("string");
    expect(rotated).not.toBe(single.refreshToken);
    const next = await refreshChild(rotated);
    expect(next.status, JSON.stringify(next.body)).toBe(200);
  });

  it("a replaced refresh token of the child's rotated lineage presented again revokes that lineage: the Child Mission ends revoked, while the parent's lineage refreshes and the parent creates another child (N-Q8, the #52 analogue)", async () => {
    const rotatedOnce = await refreshChild(wiped.refreshToken);
    expect(rotatedOnce.status, JSON.stringify(rotatedOnce.body)).toBe(200);
    const current = rotatedOnce.body.refresh_token as string;
    expect(current).not.toBe(wiped.refreshToken);

    const replay = await refreshChild(wiped.refreshToken);
    expect(replay.status, JSON.stringify(replay.body)).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    expect(replay.body).not.toHaveProperty("access_token");
    const ended = as.kernel.observedRecord(wiped.child.missionId);
    expect([ended?.state, ended?.termination?.reason]).toEqual(["terminated", "revoked"]);
    const afterWipe = await refreshChild(current);
    expect(afterWipe.status, JSON.stringify(afterWipe.body)).toBe(400);
    expect(afterWipe.body).not.toHaveProperty("access_token");

    expect(as.kernel.get(wiped.parent.missionId)?.state).toBe("active");
    const parentRefreshed = await tokenAs(AGENT, wiped.parent.keys, {
      grant_type: "refresh_token",
      refresh_token: wiped.parent.refreshToken,
      resource: RESOURCE,
    });
    expect(parentRefreshed.status, JSON.stringify(parentRefreshed.body)).toBe(200);
    const another = await createChild(
      { ...wiped.parent, accessToken: parentRefreshed.body.access_token as string },
      "Extract Acme invoices (created after the wipe)",
    );
    expect(as.kernel.get(another.missionId)?.state).toBe("active");
  });

  it("each refresh of the child's lineage counts one derivation against the Child Mission; at its limit a refresh that would rotate the refresh token is refused mission_refused derivations_exhausted, counting nothing and keeping that refresh token, which refreshes once the limit allows (N-Q10)", async () => {
    const { parent, child } = capped;
    const parentCount = countOf(parent.missionId);
    const atLimit = countOf(child.missionId);
    as.kernel.db.prepare("UPDATE missions SET derivation_limit = ? WHERE id = ?").run(atLimit, child.missionId);
    const exhausted = await refreshChild(capped.refreshToken);
    expect(exhausted.status, JSON.stringify(exhausted.body)).toBe(400);
    expect(exhausted.body.error).toBe("mission_refused");
    expect(exhausted.body.mission_refusal).toBe("derivations_exhausted");
    expect(exhausted.body).not.toHaveProperty("access_token");
    expect(exhausted.body).not.toHaveProperty("refresh_token");
    expect(countOf(child.missionId)).toBe(atLimit);

    // The refused refresh consumed nothing: the same token refreshes and
    // rotates, and each refresh counts one derivation against the child alone.
    as.kernel.db.prepare("UPDATE missions SET derivation_limit = ? WHERE id = ?").run(atLimit + 2, child.missionId);
    const again = await refreshChild(capped.refreshToken);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    const rotated = again.body.refresh_token as string;
    expect(typeof rotated).toBe("string");
    expect(rotated).not.toBe(capped.refreshToken);
    expect(countOf(child.missionId)).toBe(atLimit + 1);
    const next = await refreshChild(rotated);
    expect(next.status, JSON.stringify(next.body)).toBe(200);
    expect(countOf(child.missionId)).toBe(atLimit + 2);
    expect(countOf(parent.missionId)).toBe(parentCount);
    expect(as.kernel.get(child.missionId)?.state).toBe("active");
  });

  it("a refresh that would rotate the child's refresh token while the parent's suspension holds the child suspended is refused mission_refused suspended and keeps that refresh token, which refreshes once the parent resumes; once the parent ends, the refresh is refused with the cascade's parent_terminated (N-Q7)", async () => {
    const { parent, child } = paused;
    as.kernel.transition(parent.missionId, "suspend");
    const refused = await refreshChild(paused.refreshToken);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("mission_refused");
    // The parent's suspension projects onto the child as its own state.
    expect(refused.body.mission_refusal).toBe("suspended");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(refused.body).not.toHaveProperty("access_token");
    expect(refused.body).not.toHaveProperty("refresh_token");
    expect(as.kernel.get(child.missionId)?.state).toBe("suspended");

    // The refused refresh consumed nothing: the same token refreshes and rotates.
    as.kernel.transition(parent.missionId, "resume");
    expect(as.kernel.get(child.missionId)?.state).toBe("active");
    const resumed = await refreshChild(paused.refreshToken);
    expect(resumed.status, JSON.stringify(resumed.body)).toBe(200);
    const current = resumed.body.refresh_token as string;
    expect(current).not.toBe(paused.refreshToken);

    as.kernel.transition(parent.missionId, "revoke");
    const ended = await refreshChild(current);
    expect(ended.status, JSON.stringify(ended.body)).toBe(400);
    expect(ended.body.error).toBe("invalid_grant");
    expect(ended.body.mission_error).toBe("parent_terminated");
    expect(ended.body).not.toHaveProperty("access_token");
    expect(as.kernel.observedRecord(child.missionId)?.termination?.reason).toBe("parent_terminated");
  });
});
