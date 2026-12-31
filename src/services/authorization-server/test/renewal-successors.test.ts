/**
 * @spec mission-base#creation-paths, mission-base#lineage,
 * mission-base#token-response (#2095, D1411): a Mission created from another
 * decides its own renewal form, for its own client, over HTTP.
 *
 * - An Expansion successor keeps its predecessor's renewal constraints: a
 *   successor of a `none` Mission completes with no refresh token and renews
 *   by nothing; a successor of a `refresh` Mission is evaluated for its client
 *   now and completes with one.
 * - A Child Mission is evaluated for the child's own client, whatever its
 *   parent's form: a child client the record policy lets end its own Missions
 *   and that is issued no refresh tokens redeems with none; a child client
 *   issued refresh tokens redeems with one, under a `none` parent too; a
 *   child client that can be given no form gets no child.
 * - A `none` Child Mission renews by nothing: once its first token response
 *   is delivered, its child grant redeemed again issues no fresh token.
 * - A child creation's recovery re-mints an expired child grant for a `none`
 *   Child Mission only while its child actor has redeemed none; a `refresh`
 *   child's recovery keeps re-minting.
 * - A carryover replacement's retrieval mints a child grant for a `none`
 *   replacement only while its child actor has redeemed none; a `refresh`
 *   replacement's retrieval keeps minting one.
 *
 * One authorization server, its record policy naming the `none` clients with
 * `mission:end`. The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, CHILD_JWT_BEARER_GRANT_TYPE } from "../src/index.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { FIXTURE_BROWSER_LOGIN, floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const REDIRECT_URI = "http://localhost:9999/cb";
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const VERIFIER = "renewal-successors-verifier-0123456789-0123456789-0123";
const SESSIONS = new ApprovalSessionStore();
const JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/** The shipped agent: issued refresh tokens, so its Missions are `refresh`. */
const SHIPPED = "ap-agent";
/** The shipped child actor: issued refresh tokens. */
const CHILD = "subagent-invoice-extractor";
/** An agent issued no refresh tokens that the policy lets end its own Missions: its Missions are `none`. */
const NONE_AGENT = "renewal-successors-none-agent";
/** A child actor issued no refresh tokens that the policy lets end its own Missions. */
const NONE_CHILD = "renewal-successors-none-child";
/** A child actor issued no refresh tokens that the policy does not name: it can be given no form. */
const UNNAMED_CHILD = "renewal-successors-unnamed-child";
/**
 * A child actor issued no refresh tokens that the policy lets end its own
 * Missions, registered for the token exchange that retrieves a carryover
 * replacement.
 */
const NONE_CARRY = "renewal-successors-none-carry";

type Json = Record<string, unknown>;
type Reply = { status: number; body: Json };
type DpopKeys = { privateKey: CryptoKey; jwk: JWK };

let as: BuiltAs;
let server: Server;
let issuer = "";
const clientKeys = new Map<string, CryptoKey>();
let apev = 0;

const parentAuthority = () => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read", "payments:remittance.send"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];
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
    // Each client the policy names lists the client credentials grant itself.
    await registration(NONE_AGENT, ["authorization_code", TOKEN_EXCHANGE_GRANT_TYPE, DEFERRED_GRANT_TYPE, "client_credentials"], ["code"]),
    await registration(NONE_CHILD, [CHILD_JWT_BEARER_GRANT_TYPE, "client_credentials"], []),
    await registration(UNNAMED_CHILD, [CHILD_JWT_BEARER_GRANT_TYPE], []),
    await registration(NONE_CARRY, [CHILD_JWT_BEARER_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE, "client_credentials"], []),
  ];
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    actorProfiles: aiAgents(NONE_CHILD, UNNAMED_CHILD, NONE_CARRY),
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
        { id: NONE_CHILD, scopes: ["mission:end"], exclusiveControl: true },
        { id: NONE_CARRY, scopes: ["mission:end"], exclusiveControl: true },
      ],
      operators: [{ id: "renewal-successors-stop", secret: crypto.randomUUID(), owners: [NONE_AGENT, NONE_CHILD, NONE_CARRY] }],
    },
    testClients,
  } as never);
  server.on("request", as.provider.callback());
  clientKeys.set(SHIPPED, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
  clientKeys.set(CHILD, (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey);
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

interface Issued {
  missionId: string;
  accessToken: string;
  body: Json;
  keys: DpopKeys;
}

/** A Mission of `clientId` for Alice, approved by Bob over the browser, its code redeemed. */
async function issueMission(clientId: string, authority = parentAuthority()): Promise<Issued> {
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
      authorization_details: JSON.stringify(authority),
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
  return { missionId: redeemed.body.mission_id as string, accessToken: redeemed.body.access_token as string, body: redeemed.body, keys };
}

/** The exchange that opens a deferred Expansion of `pred` (read only), widened to remittance, under `creationRequestId`. */
function expansionRequest(pred: Issued, creationRequestId: string): Record<string, string> {
  const wide = ["payments:invoice.read", "payments:remittance.send"];
  return {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: pred.accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    login_hint: "alice",
    mission_intent: JSON.stringify({ intent: { goal: "Read and pay Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    authorization_details: JSON.stringify([{ ...parentAuthority()[0], actions: wide }]),
    creation_request_id: creationRequestId,
    completion_mode: "deferred",
  };
}

/** A deferred Expansion of `pred` by its own client, approved by Bob, then polled: the completing response. */
async function expanded(clientId: string, pred: Issued, creationRequestId: string = crypto.randomUUID()): Promise<Reply> {
  const opened = await tokenAs(clientId, pred.keys, expansionRequest(pred, creationRequestId));
  const code = opened.body.deferral_code as string;
  expect(typeof code, JSON.stringify(opened.body)).toBe("string");
  as.expansionDeferrals.approve(code, {
    approver: { iss: issuer, sub: "bob" },
    authentication: FIXTURE_BROWSER_LOGIN,
    approvalEventId: `apev-renewal-successors-${apev++}`,
    approvedUntil: FAR_EXP,
  });
  return tokenAs(clientId, pred.keys, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
}

/**
 * A Child Mission of `parent` for `actor`, created by the parent's client: the
 * exchange's response. Presented again with the same `creationRequestId`, the
 * same request is a recovery.
 */
const createChild = (
  creator: string,
  parent: Issued,
  actor: string,
  authority: unknown[] = readOnly(),
  creationRequestId: string = crypto.randomUUID(),
) =>
  tokenAs(creator, parent.keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: parent.accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    creation_request_id: creationRequestId,
    login_hint: "alice",
    mission_intent: JSON.stringify({ intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    authorization_details: JSON.stringify(authority),
    child_actor: JSON.stringify({ sub: actor, sub_profile: "ai_agent" }),
    parent: parent.missionId,
  });

/** The child actor's redemption of its child grant, under a key of its own. */
async function redeemChild(actor: string, assertion: string, keys?: DpopKeys): Promise<Reply> {
  return tokenAs(actor, keys ?? (await newKeys()), { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion });
}

/** A refresh_token grant presenting `value` as `clientId`: a Mission that does not renew issues nothing. */
const refreshWith = async (clientId: string, keys: DpopKeys, value: string) =>
  tokenAs(clientId, keys, { grant_type: "refresh_token", refresh_token: value });

describe("an Expansion successor keeps its predecessor's renewal constraints (@spec mission-base#creation-paths, mission-base#lineage, #2095, D1411)", () => {
  it("a successor of a none Mission completes 200 with no refresh token, and a refresh with its access token issues nothing (@spec mission-base#creation-paths, #2095, D1411)", async () => {
    const pred = await issueMission(NONE_AGENT, readOnly());
    expect(pred.body).not.toHaveProperty("refresh_token");
    const completed = await expanded(NONE_AGENT, pred);
    expect(completed.status, JSON.stringify(completed.body)).toBe(200);
    expect(typeof completed.body.access_token).toBe("string");
    expect(completed.body).not.toHaveProperty("refresh_token");
    const successor = completed.body.mission_id as string;
    expect(successor).not.toBe(pred.missionId);
    expect(as.kernel.get(successor)?.predecessor).toBe(pred.missionId);
    const renewal = await refreshWith(NONE_AGENT, pred.keys, completed.body.access_token as string);
    expect(renewal.status, JSON.stringify(renewal.body)).toBe(400);
    expect(renewal.body).not.toHaveProperty("access_token");
    expect(as.kernel.renewalOf(successor)).toEqual({ form: "none", ending: { client_id: NONE_AGENT, breadth: "client-wide" } });
  });

  it("a successor of a refresh Mission is evaluated for its client now: a client issued refresh tokens completes 200 with a refresh token (@spec mission-base#creation-paths, #2095, D1411)", async () => {
    const pred = await issueMission(SHIPPED, readOnly());
    expect(typeof pred.body.refresh_token).toBe("string");
    const completed = await expanded(SHIPPED, pred);
    expect(completed.status, JSON.stringify(completed.body)).toBe(200);
    expect(typeof completed.body.refresh_token).toBe("string");
    expect(as.kernel.renewalOf(completed.body.mission_id as string)).toEqual({ form: "refresh" });
  });
});

describe("an Expansion deferral cancelled in its crash window, under a none predecessor (@spec deferred-approval#approved-pending, expansion#creation-recovery, mission-base#lineage, D1460)", () => {
  it("a cancellation after the completion committed and before its release leaves a none successor reachable: the same-fingerprint retry delivers it, 200 with no refresh token", async () => {
    const pred = await issueMission(NONE_AGENT, readOnly());
    const creationRequestId = crypto.randomUUID();
    const opened = await tokenAs(NONE_AGENT, pred.keys, expansionRequest(pred, creationRequestId));
    const code = opened.body.deferral_code as string;
    expect(typeof code, JSON.stringify(opened.body)).toBe("string");
    const approvalEventId = `apev-renewal-successors-${apev++}`;
    as.expansionDeferrals.approve(code, {
      approver: { iss: issuer, sub: "bob" },
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId,
      approvedUntil: FAR_EXP,
    });
    // FAILPOINT: publication throws right after the completion commits, before its release.
    const kernelAny = as.kernel as unknown as {
      opts: { onLifecycleCommit?: ((c: { id: string; event_id?: string; committed_at: string }) => void) | undefined };
    };
    const realHook = kernelAny.opts.onLifecycleCommit;
    kernelAny.opts.onLifecycleCommit = () => {
      throw new Error("failpoint: crash before publication");
    };
    try {
      const crashed = await tokenAs(NONE_AGENT, pred.keys, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
      expect(crashed.status, JSON.stringify(crashed.body)).not.toBe(200);
    } finally {
      kernelAny.opts.onLifecycleCommit = realHook;
    }
    try {
      expect(as.kernel.db.prepare("SELECT redeemed, completion_released FROM expansion_deferrals WHERE deferral_code = ?").get(code)).toEqual({
        redeemed: 1,
        completion_released: 0,
      });
      const successor = as.kernel.successorByApprovalEvent(pred.missionId, approvalEventId);
      expect(successor?.state).toBe("active");
      expect(as.kernel.renewalOf(successor?.id as string)?.form).toBe("none");
      const revoked = await fetch(`${issuer}/token/revocation`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          token: code,
          token_type_hint: "urn:ietf:params:oauth:token-type:deferral-code",
          ...(await clientAuth(NONE_AGENT)),
        }).toString(),
      });
      expect(revoked.status).toBe(200);
      const polled = await tokenAs(NONE_AGENT, pred.keys, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
      expect(polled.body.error, JSON.stringify(polled.body)).toBe("access_denied");
      expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
      const retried = await tokenAs(NONE_AGENT, pred.keys, expansionRequest(pred, creationRequestId));
      expect(retried.status, JSON.stringify(retried.body)).toBe(200);
      expect(retried.body.mission_id).toBe(successor?.id);
      expect(typeof retried.body.access_token).toBe("string");
      expect(retried.body).not.toHaveProperty("refresh_token");
      expect(as.kernel.get(successor?.id as string)?.state).toBe("active");
    } finally {
      as.kernel.publishPendingCommits();
    }
  });
});

describe("a Child Mission is evaluated for the child's own client (@spec mission-base#creation-paths, mission-base#lineage, #2095, D1411)", () => {
  it("a child client issued no refresh tokens that the policy lets end its own Missions redeems its child grant 200 with no refresh token (@spec mission-base#creation-paths, #2095, D1411)", async () => {
    const parent = await issueMission(SHIPPED);
    const created = await createChild(SHIPPED, parent, NONE_CHILD);
    expect(created.status, JSON.stringify(created.body)).toBe(200);
    const redeemed = await redeemChild(NONE_CHILD, created.body.access_token as string);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(typeof redeemed.body.access_token).toBe("string");
    expect(redeemed.body.mission_id).toBe(created.body.mission_id);
    expect(redeemed.body).not.toHaveProperty("refresh_token");
    expect(as.kernel.renewalOf(created.body.mission_id as string)).toEqual({ form: "none", ending: { client_id: NONE_CHILD, breadth: "client-wide" } });
  });

  it("a child client issued refresh tokens redeems with a refresh token, under a none parent too: the parent's form is not the child's (@spec mission-base#creation-paths, #2095, D1411)", async () => {
    for (const parentClient of [SHIPPED, NONE_AGENT]) {
      const parent = await issueMission(parentClient);
      const created = await createChild(parentClient, parent, CHILD);
      expect(created.status, `${parentClient}: ${JSON.stringify(created.body)}`).toBe(200);
      const redeemed = await redeemChild(CHILD, created.body.access_token as string);
      expect(redeemed.status, `${parentClient}: ${JSON.stringify(redeemed.body)}`).toBe(200);
      expect(typeof redeemed.body.refresh_token, parentClient).toBe("string");
    }
  });

  it("a child client that can be given no form, issued no refresh tokens and not named by the policy, gets no child: the creation is refused unauthorized_client and nothing is created (@spec mission-base#creation-paths, #2095, D1411)", async () => {
    const parent = await issueMission(SHIPPED);
    const before = as.kernel.allMissions().length;
    const created = await createChild(SHIPPED, parent, UNNAMED_CHILD);
    expect(created.status, JSON.stringify(created.body)).toBe(400);
    expect(created.body.error).toBe("unauthorized_client");
    expect(created.body).not.toHaveProperty("access_token");
    expect(as.kernel.allMissions()).toHaveLength(before);
    expect(as.kernel.allMissions().filter((m) => m.client_id === UNNAMED_CHILD)).toEqual([]);
  });
});

describe("a carryover replacement's retrieval mints a none replacement's child grant only while its child actor has redeemed none (@spec child-delegation#carryover-commit, child-delegation#creation-idempotency, mission-base#lineage, #2095, D1413)", () => {
  it("a none replacement's retrieval mints a fresh child grant each time before its child actor redeems one, and once it has, is refused invalid_request with no grant and neither Mission member, and with mission_error revoked once the replacement ended; a refresh replacement's retrieval keeps minting one after its redemption (@spec child-delegation#carryover-commit, mission-base#lineage, #2095, D1413, D1415)", async () => {
    const parent = await issueMission(SHIPPED, readOnly());
    const olds = new Map<string, string>();
    for (const actor of [NONE_CARRY, CHILD]) {
      const created = await createChild(SHIPPED, parent, actor);
      expect(created.status, `${actor}: ${JSON.stringify(created.body)}`).toBe(200);
      olds.set(created.body.mission_id as string, actor);
    }
    const completed = await expanded(SHIPPED, parent);
    expect(completed.status, JSON.stringify(completed.body)).toBe(200);
    const replacements = completed.body.carryover_replacements as { mission_id: string; related_to: string }[];
    expect(replacements).toHaveLength(2);
    const replacementOf = (actor: string) =>
      replacements.find((r) => olds.get(r.related_to) === actor)?.mission_id as string;
    const none = replacementOf(NONE_CARRY);
    const refresh = replacementOf(CHILD);
    expect(as.kernel.renewalOf(none)).toEqual({ form: "none", ending: { client_id: NONE_CARRY, breadth: "client-wide" } });
    expect(as.kernel.renewalOf(refresh)).toEqual({ form: "refresh" });
    const retrieve = async (actor: string, replacementId: string) =>
      tokenAs(actor, await newKeys(), {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        requested_token_type: JWT_TOKEN_TYPE,
        carryover_replacement: replacementId,
      });

    // Before the replacement's first redemption, each retrieval mints a fresh grant.
    const first = await retrieve(NONE_CARRY, none);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const second = await retrieve(NONE_CARRY, none);
    expect(second.status, JSON.stringify(second.body)).toBe(200);
    expect(second.body.mission_id).toBe(none);
    expect(second.body.access_token).not.toBe(first.body.access_token);
    const redeemed = await redeemChild(NONE_CARRY, second.body.access_token as string);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body).not.toHaveProperty("refresh_token");

    // Once it has redeemed one: refused, with no grant, as a Token Exchange
    // refuses (RFC 8693 Section 2.2.2, D1415).
    const refused = await retrieve(NONE_CARRY, none);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_request");
    expect(refused.body).not.toHaveProperty("access_token");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(refused.body).not.toHaveProperty("mission_refusal");
    expect(as.kernel.get(none)?.state).toBe("active");

    // A refresh replacement keeps receiving a fresh grant after its redemption.
    const refreshGrant = await retrieve(CHILD, refresh);
    expect(refreshGrant.status, JSON.stringify(refreshGrant.body)).toBe(200);
    const refreshRedeemed = await redeemChild(CHILD, refreshGrant.body.access_token as string);
    expect(refreshRedeemed.status, JSON.stringify(refreshRedeemed.body)).toBe(200);
    expect(typeof refreshRedeemed.body.refresh_token).toBe("string");
    const again = await retrieve(CHILD, refresh);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    expect(again.body.access_token).not.toBe(refreshGrant.body.access_token);
    const redeemedAgain = await redeemChild(CHILD, again.body.access_token as string);
    expect(redeemedAgain.status, JSON.stringify(redeemedAgain.body)).toBe(200);

    // Ended: the replacement's state is answered first.
    as.kernel.transition(none, "revoke");
    const ended = await retrieve(NONE_CARRY, none);
    expect(ended.status, JSON.stringify(ended.body)).toBe(400);
    expect(ended.body.error).toBe("invalid_request");
    expect(ended.body.mission_error).toBe("revoked");
    expect(ended.body).not.toHaveProperty("access_token");
  });
});

describe("every response delivering a child-bound grant carries no refresh token (@spec mission-base#exchange, child-delegation#child-creation, child-delegation#creation-idempotency, child-delegation#carryover-commit, Stage 3 W1a C4)", () => {
  it("the child-creation response, its lost-response recovery under the same creation_request_id, and a carryover replacement's retrieval each issue a JWT grant with no refresh_token, for a refresh parent and a child actor issued refresh tokens", async () => {
    const parent = await issueMission(SHIPPED, readOnly());
    expect(typeof parent.body.refresh_token).toBe("string");
    const creationRequestId = crypto.randomUUID();
    const created = await createChild(SHIPPED, parent, CHILD, readOnly(), creationRequestId);
    expect(created.status, JSON.stringify(created.body)).toBe(200);
    expect(created.body.issued_token_type).toBe(JWT_TOKEN_TYPE);
    expect(created.body).not.toHaveProperty("refresh_token");
    const recovered = await createChild(SHIPPED, parent, CHILD, readOnly(), creationRequestId);
    expect(recovered.status, JSON.stringify(recovered.body)).toBe(200);
    expect(recovered.body.mission_id).toBe(created.body.mission_id);
    expect(recovered.body.issued_token_type).toBe(JWT_TOKEN_TYPE);
    expect(recovered.body).not.toHaveProperty("refresh_token");
    const completed = await expanded(SHIPPED, parent);
    expect(completed.status, JSON.stringify(completed.body)).toBe(200);
    const [replacement] = completed.body.carryover_replacements as { mission_id: string; related_to: string }[];
    expect(replacement?.related_to).toBe(created.body.mission_id);
    const retrieved = await tokenAs(CHILD, await newKeys(), {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      carryover_replacement: replacement?.mission_id as string,
    });
    expect(retrieved.status, JSON.stringify(retrieved.body)).toBe(200);
    expect(retrieved.body.mission_id).toBe(replacement?.mission_id);
    expect(retrieved.body.issued_token_type).toBe(JWT_TOKEN_TYPE);
    expect(retrieved.body).not.toHaveProperty("refresh_token");
  });
});

describe("a none Child Mission renews by nothing once its first token response is delivered (@spec mission-base#lineage, #2095, D1411)", () => {
  it("a none child's grant presented again a minute later replays its first response under the same key, with no fresh token and nothing counted, and is refused invalid_grant under another key, while a refresh child's grant mints again (@spec mission-base#lineage, #2095, D1411)", async () => {
    const parent = await issueMission(SHIPPED);
    const none = await createChild(SHIPPED, parent, NONE_CHILD);
    const refresh = await createChild(SHIPPED, parent, CHILD);
    const childKeys = await newKeys();
    const first = await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const refreshFirst = await redeemChild(CHILD, refresh.body.access_token as string);
    expect(refreshFirst.status).toBe(200);
    controlledClock.advance(60_000);
    // The first response, lost to the child, is recovered: the same token,
    // with its remaining lifetime at the replay. The controlled clock runs
    // in real time, so the bounds are the seconds before and after the call.
    const before = Math.floor(Date.now() / 1000);
    const replayed = await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys);
    const after = Math.floor(Date.now() / 1000);
    expect(replayed.status, JSON.stringify(replayed.body)).toBe(200);
    expect(replayed.body.access_token).toBe(first.body.access_token);
    const exp = decodeJwt(first.body.access_token as string).exp as number;
    expect(replayed.body.expires_in).toBeGreaterThanOrEqual(exp - after);
    expect(replayed.body.expires_in).toBeLessThanOrEqual(exp - before);
    expect(as.kernel.get(none.body.mission_id as string)?.derivation_count).toBe(1);
    const otherKey = await redeemChild(NONE_CHILD, none.body.access_token as string);
    expect(otherKey.status, JSON.stringify(otherKey.body)).toBe(400);
    expect(otherKey.body.error).toBe("invalid_grant");
    expect(otherKey.body).not.toHaveProperty("access_token");
    const refreshAgain = await redeemChild(CHILD, refresh.body.access_token as string);
    expect(refreshAgain.status, JSON.stringify(refreshAgain.body)).toBe(200);
    expect(refreshAgain.body.access_token).not.toBe(refreshFirst.body.access_token);
  });

  it("a none child's token redeemed a minute after its grant was issued expires no later than the grant, while a refresh child's token keeps its own lifetime past its grant (@spec mission-base#another-client, #2095, D1411)", async () => {
    const parent = await issueMission(SHIPPED);
    const none = await createChild(SHIPPED, parent, NONE_CHILD);
    const refresh = await createChild(SHIPPED, parent, CHILD);
    controlledClock.advance(60_000);
    for (const [created, actor, bounded] of [
      [none, NONE_CHILD, true],
      [refresh, CHILD, false],
    ] as const) {
      const grantExp = decodeJwt(created.body.access_token as string).exp as number;
      const redeemed = await redeemChild(actor, created.body.access_token as string);
      expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
      const exp = decodeJwt(redeemed.body.access_token as string).exp as number;
      if (bounded) expect(exp).toBeLessThanOrEqual(grantExp);
      else expect(exp).toBeGreaterThan(grantExp);
    }
  });

  it("a none child's grant presented again under the same key replays nothing while the Mission is suspended, refused mission_refused suspended, replays its first token once it resumes, and is refused with mission_error revoked once it ended (@spec mission-base#lineage, mission-base#gating, #2095, D1411)", async () => {
    const parent = await issueMission(SHIPPED);
    const none = await createChild(SHIPPED, parent, NONE_CHILD);
    const childKeys = await newKeys();
    const first = await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const childId = none.body.mission_id as string;
    as.kernel.transition(parent.missionId, "suspend");
    const suspended = await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys);
    expect(suspended.status, JSON.stringify(suspended.body)).toBe(400);
    expect(suspended.body.error).toBe("mission_refused");
    expect(suspended.body.mission_refusal).toBe("suspended");
    expect(suspended.body).not.toHaveProperty("access_token");
    as.kernel.transition(parent.missionId, "resume");
    const resumed = await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys);
    expect(resumed.status, JSON.stringify(resumed.body)).toBe(200);
    expect(resumed.body.access_token).toBe(first.body.access_token);
    as.kernel.transition(childId, "revoke");
    const ended = await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys);
    expect(ended.status, JSON.stringify(ended.body)).toBe(400);
    expect(ended.body.error).toBe("invalid_grant");
    expect(ended.body.mission_error).toBe("revoked");
    expect(ended.body).not.toHaveProperty("access_token");
  });

  it("a none child's grant presented again under the same key once the Child Mission's lineage grant is gone is refused invalid_grant, replaying nothing (@spec mission-base#lineage, #2095, D1411)", async () => {
    const parent = await issueMission(SHIPPED);
    const none = await createChild(SHIPPED, parent, NONE_CHILD);
    const childKeys = await newKeys();
    expect((await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys)).status).toBe(200);
    const lineage = as.kernel.get(none.body.mission_id as string)?.grant_id as string;
    await (await as.provider.Grant.find(lineage))?.destroy();
    const again = await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys);
    expect(again.status, JSON.stringify(again.body)).toBe(400);
    expect(again.body.error).toBe("invalid_grant");
    expect(again.body).not.toHaveProperty("access_token");
  });

  it("a none child's grant presented again under the same key once containment narrowed the Child Mission below its first token is refused invalid_grant, replaying nothing (@spec mission-base#lineage, mission-base#subset, #2095, D1411)", async () => {
    const parent = await issueMission(SHIPPED);
    const none = await createChild(SHIPPED, parent, NONE_CHILD, parentAuthority());
    const childKeys = await newKeys();
    const first = await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    as.kernel.contain(none.body.mission_id as string, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: "2026-07-02T00:00:00Z",
        event_id: `renewal-successors-${crypto.randomUUID()}`,
      },
      remove: [{ resource: RESOURCE, actions: ["payments:remittance.send"] }],
    });
    const again = await redeemChild(NONE_CHILD, none.body.access_token as string, childKeys);
    expect(again.status, JSON.stringify(again.body)).toBe(400);
    expect(again.body.error).toBe("invalid_grant");
    expect(again.body).not.toHaveProperty("access_token");
  });

  it("five presentations of a none child's grant at once mint exactly one token: every other answer replays that token or is refused, and one derivation is counted (@spec mission-base#lineage, #2095, D1411)", async () => {
    const parent = await issueMission(SHIPPED);
    const none = await createChild(SHIPPED, parent, NONE_CHILD);
    const childKeys = await newKeys();
    const replies = await Promise.all(
      Array.from({ length: 5 }, () => redeemChild(NONE_CHILD, none.body.access_token as string, childKeys)),
    );
    const minted = new Set(replies.filter((r) => r.status === 200).map((r) => r.body.access_token));
    expect(minted.size, JSON.stringify(replies.map((r) => r.status))).toBe(1);
    for (const r of replies) {
      if (r.status !== 200) {
        expect(r.status, JSON.stringify(r.body)).toBe(400);
        expect(r.body.error).toBe("invalid_grant");
      }
    }
    expect(as.kernel.get(none.body.mission_id as string)?.derivation_count).toBe(1);
  });

  it("a none child's first redemption refused while its parent is suspended issues nothing, so its retry once the parent resumes still redeems, 200 with no refresh token (@spec mission-base#lineage, #2095, D1411)", async () => {
    const parent = await issueMission(SHIPPED);
    const created = await createChild(SHIPPED, parent, NONE_CHILD);
    as.kernel.transition(parent.missionId, "suspend");
    const refused = await redeemChild(NONE_CHILD, created.body.access_token as string);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body).not.toHaveProperty("access_token");
    as.kernel.transition(parent.missionId, "resume");
    const redeemed = await redeemChild(NONE_CHILD, created.body.access_token as string);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body).not.toHaveProperty("refresh_token");
  });
});

// Last in the file: it moves the controlled clock past the child grant's lifetime.
describe("a child creation's recovery re-mints a none Child Mission's grant only while its child actor has redeemed none (@spec child-delegation#creation-idempotency, mission-base#lineage, #2095, D1413)", () => {
  it("once the original grants expired, a recovery re-mints the grant of a none child whose actor redeemed none, and the re-minted grant redeems; a recovery of a none child whose actor redeemed is refused invalid_request with neither Mission member and mints nothing, and with mission_error revoked once that child ended; a refresh child's recovery re-mints after its redemption (@spec child-delegation#creation-idempotency, mission-base#lineage, #2095, D1413, D1415)", async () => {
    const parent = await issueMission(SHIPPED);
    expect(typeof parent.body.refresh_token).toBe("string");
    const children = [];
    for (const [actor, redeemFirst] of [
      [NONE_CHILD, false],
      [NONE_CHILD, true],
      [CHILD, true],
    ] as const) {
      const creationRequestId = crypto.randomUUID();
      const created = await createChild(SHIPPED, parent, actor, readOnly(), creationRequestId);
      expect(created.status, `${actor}: ${JSON.stringify(created.body)}`).toBe(200);
      const original = created.body.access_token as string;
      if (redeemFirst) {
        const first = await redeemChild(actor, original);
        expect(first.status, `${actor}: ${JSON.stringify(first.body)}`).toBe(200);
      }
      children.push({ actor, creationRequestId, missionId: created.body.mission_id as string, original });
    }
    const [unredeemed, redeemed, refreshChild] = children as [(typeof children)[number], (typeof children)[number], (typeof children)[number]];
    expect(as.kernel.renewalOf(unredeemed.missionId)?.form).toBe("none");
    expect(as.kernel.renewalOf(redeemed.missionId)?.form).toBe("none");
    expect(as.kernel.renewalOf(refreshChild.missionId)?.form).toBe("refresh");

    // Past the child grants' lifetime; the parent's access token is renewed by refresh, under its key.
    controlledClock.advance(301_000);
    const refreshed = await refreshWith(SHIPPED, parent.keys, parent.body.refresh_token as string);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    const renewedParent = { ...parent, accessToken: refreshed.body.access_token as string };
    const recover = (c: (typeof children)[number]) => createChild(SHIPPED, renewedParent, c.actor, readOnly(), c.creationRequestId);

    // Before any redemption: the recovery re-mints, and the new grant redeems once.
    const reminted = await recover(unredeemed);
    expect(reminted.status, JSON.stringify(reminted.body)).toBe(200);
    expect(reminted.body.mission_id).toBe(unredeemed.missionId);
    expect(reminted.body.access_token).not.toBe(unredeemed.original);
    const late = await redeemChild(NONE_CHILD, reminted.body.access_token as string);
    expect(late.status, JSON.stringify(late.body)).toBe(200);
    expect(late.body).not.toHaveProperty("refresh_token");

    // After the redemption: refused, and the recorded delivery is unchanged.
    const recorded = as.creationIdempotency.find(SHIPPED, redeemed.creationRequestId)?.delivery;
    const refused = await recover(redeemed);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    // A Token Exchange refusal (RFC 8693 Section 2.2.2, D1415).
    expect(refused.body.error).toBe("invalid_request");
    expect(refused.body).not.toHaveProperty("access_token");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(refused.body).not.toHaveProperty("mission_refusal");
    expect(as.creationIdempotency.find(SHIPPED, redeemed.creationRequestId)?.delivery).toEqual(recorded);
    expect(as.kernel.get(redeemed.missionId)?.state).toBe("active");

    // A refresh child keeps re-minting.
    const again = await recover(refreshChild);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    expect(again.body.access_token).not.toBe(refreshChild.original);
    const renewed = await redeemChild(CHILD, again.body.access_token as string);
    expect(renewed.status, JSON.stringify(renewed.body)).toBe(200);
    expect(typeof renewed.body.refresh_token).toBe("string");

    // Ended: the child's state is answered first.
    as.kernel.transition(redeemed.missionId, "revoke");
    const ended = await recover(redeemed);
    expect(ended.status, JSON.stringify(ended.body)).toBe(400);
    expect(ended.body.error).toBe("invalid_request");
    expect(ended.body.mission_error).toBe("revoked");
    expect(ended.body).not.toHaveProperty("access_token");
  });
});
