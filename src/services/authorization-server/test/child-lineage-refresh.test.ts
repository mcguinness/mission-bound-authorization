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
 * The file runs on a controlled clock (D1091). The last describe moves it
 * forward past 70% of a refresh token's life, so its fixtures are made
 * before it moves.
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
const PARENT_EXP = "2027-01-01T00:00:00Z";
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
/** Past 70% of a 14-day refresh token's life. */
const PAST_SEVENTY_PERCENT_MS = 10 * 24 * 60 * 60 * 1000;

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
  it("every redemption carries a refresh token of the child's lineage, mission_id and mission_expires_at, and counts one derivation; only the first carries mission_intent_hash and mission_subject (N-Q9)", async () => {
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
    expect(later.body).not.toHaveProperty("mission_intent_hash");
    expect(later.body).not.toHaveProperty("mission_subject");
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

  it("each refresh of the child's lineage counts one derivation against the Child Mission; at its limit a refresh is refused mission_refused derivations_exhausted, counting nothing and keeping the refresh token, which refreshes once the limit allows (N-Q10)", async () => {
    const parent = await issueParent("Pay Acme invoices (the child's refreshes count)");
    const child = await createChild(parent, "Extract Acme invoices (counted refreshes)");
    const r = await redeemed(child);
    const parentCount = countOf(parent.missionId);
    const start = countOf(child.missionId);
    for (const n of [1, 2]) {
      const refreshed = await refreshChild(r.refreshToken);
      expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
      expect(countOf(child.missionId)).toBe(start + n);
    }
    expect(countOf(parent.missionId)).toBe(parentCount);

    const atLimit = countOf(child.missionId);
    as.kernel.db.prepare("UPDATE missions SET derivation_limit = ? WHERE id = ?").run(atLimit, child.missionId);
    const exhausted = await refreshChild(r.refreshToken);
    expect(exhausted.status, JSON.stringify(exhausted.body)).toBe(400);
    expect(exhausted.body.error).toBe("mission_refused");
    expect(exhausted.body.mission_refusal).toBe("derivations_exhausted");
    expect(exhausted.body).not.toHaveProperty("access_token");
    expect(countOf(child.missionId)).toBe(atLimit);

    as.kernel.db.prepare("UPDATE missions SET derivation_limit = ? WHERE id = ?").run(atLimit + 1, child.missionId);
    const again = await refreshChild(r.refreshToken);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    expect(countOf(child.missionId)).toBe(atLimit + 1);
  });

  it("a refresh while the parent's suspension holds the child suspended is refused mission_refused suspended and keeps the refresh token, which refreshes once the parent resumes; once the parent ends, the refresh is refused with the cascade's parent_terminated (N-Q7)", async () => {
    const parent = await issueParent("Pay Acme invoices (the parent pauses, then ends)");
    const child = await createChild(parent, "Extract Acme invoices (under a paused parent)");
    const r = await redeemed(child);

    as.kernel.transition(parent.missionId, "suspend");
    const paused = await refreshChild(r.refreshToken);
    expect(paused.status, JSON.stringify(paused.body)).toBe(400);
    expect(paused.body.error).toBe("mission_refused");
    // The parent's suspension projects onto the child as its own state.
    expect(paused.body.mission_refusal).toBe("suspended");
    expect(paused.body).not.toHaveProperty("mission_error");
    expect(paused.body).not.toHaveProperty("access_token");
    expect(as.kernel.get(child.missionId)?.state).toBe("suspended");

    as.kernel.transition(parent.missionId, "resume");
    expect(as.kernel.get(child.missionId)?.state).toBe("active");
    const resumed = await refreshChild(r.refreshToken);
    expect(resumed.status, JSON.stringify(resumed.body)).toBe(200);

    as.kernel.transition(parent.missionId, "revoke");
    const ended = await refreshChild(r.refreshToken);
    expect(ended.status, JSON.stringify(ended.body)).toBe(400);
    expect(ended.body.error).toBe("invalid_grant");
    expect(ended.body.mission_error).toBe("parent_terminated");
    expect(ended.body).not.toHaveProperty("access_token");
    expect(as.kernel.observedRecord(child.missionId)?.termination?.reason).toBe("parent_terminated");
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

    const revoked = revokeChildrenCreatedByAnotherClient(as.kernel, as.creationIdempotency);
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

// Last in the file: it moves the controlled clock forward, and its fixtures
// are made before it does.
describe("the child's lineage over time: rotation and reuse (@spec child-delegation#grant-type, mission-base#gating, mission-base#lifecycle, #2095, D1379)", () => {
  let single: { child: Child; refreshToken: string };
  let wiped: { parent: Parent; child: Child; refreshToken: string };

  beforeAll(async () => {
    const p1 = await issueParent("Pay Acme invoices (the child's lineage rotates)");
    const c1 = await createChild(p1, "Extract Acme invoices (one resource, rotated)");
    single = { child: c1, refreshToken: (await redeemed(c1)).refreshToken };
    const p2 = await issueParent("Pay Acme invoices (the child's lineage is replayed)");
    const c2 = await createChild(p2, "Extract Acme invoices (replayed after rotation)");
    wiped = { parent: p2, child: c2, refreshToken: (await redeemed(c2)).refreshToken };
  });

  it("a Child Mission naming one resource: past 70% of its refresh token's life, a lineage refresh naming no resource gets an access token for that resource and a rotated refresh token, which refreshes in turn (#31 re-home)", async () => {
    controlledClock.advance(PAST_SEVENTY_PERCENT_MS);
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
    // The clock already stands past 70% of this refresh token's life.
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
});
