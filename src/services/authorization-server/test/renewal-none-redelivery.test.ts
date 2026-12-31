/**
 * @spec mission-base#lineage, mission-base#token-response (#2095, D1411): a
 * `none` Mission renews by nothing. Once its first token response is
 * delivered, presenting its creating credential again returns the original
 * stored response or is refused with the error the path already uses for a
 * delivery that is spent or no longer valid; it never mints a token with a
 * fresh period. Over HTTP, on each path that could:
 *
 * - a self-dispatched template instance: a Dispatch retry whose recorded
 *   delivery has expired;
 * - a template instance handed off to its Agent: a second handoff grant's
 *   redemption;
 * - a deferred Mission approval: a poll after the delivery;
 * - an Expansion successor: a recovery whose recorded delivery no longer
 *   replays because containment narrowed the successor.
 *
 * Each beside a `refresh` control on the same path.
 *
 * And the grant-expiry chain on the Dispatch Handoff path under `none`: the
 * Agent's token expires no later than the handoff grant it redeems, which
 * expires no later than its subject token, which expires no later than the
 * Mission, at a redemption a second before the grant expires; a redemption a
 * second after it is refused.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE, DEV_SERVICE_TOKEN, demoReconciliationTemplate } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ALL_PROVIDER_CAPABILITIES } from "../src/adapters/capabilities.js";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DISPATCH_HANDOFF_TOKEN_TYPE } from "../src/adapters/dispatch-handoff.js";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { DEFAULT_SERVICE_TOKEN_PRINCIPALS, ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, CHILD_JWT_BEARER_GRANT_TYPE } from "../src/index.js";
import { FIXTURE_BROWSER_LOGIN, floorApprovalHeaders, renderedRevision } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const REDIRECT_URI = "http://localhost:9999/cb";
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const VERIFIER = "renewal-none-redelivery-verifier-0123456789-0123456789";
const SESSIONS = new ApprovalSessionStore();
const JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const CC = "client_credentials";
/** Past an access token's 300-second lifetime. */
const PAST_TOKEN_LIFETIME_MS = 301_000;
/** The shipped agent: issued refresh tokens, a listed Dispatcher of the demo template. */
const SHIPPED = "ap-agent";
/** The shipped child actor: issued refresh tokens, the demo template's Agent. */
const CHILD = "subagent-invoice-extractor";
/** A client issued no refresh tokens that the policy lets end its own Missions: it dispatches a template to itself. */
const NONE_SELF = "renewal-redelivery-none-self";
/** Such a client as a template's Agent, handed off to by the shipped Dispatcher. */
const NONE_AGENT = "renewal-redelivery-none-agent";
/** Such a client on the authorization code path: a deferred approval and an Expansion. */
const NONE_CLIENT = "renewal-redelivery-none-client";

type Json = Record<string, unknown>;
type Reply = { status: number; body: Json };
type DpopKeys = { privateKey: CryptoKey; jwk: JWK };

let as: BuiltAs;
let server: Server;
let issuer = "";
const clientKeys = new Map<string, CryptoKey>();
let seq = 0;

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
    await registration(NONE_SELF, [MISSION_DISPATCH_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE, CC], []),
    await registration(NONE_AGENT, [CHILD_JWT_BEARER_GRANT_TYPE, CC], []),
    await registration(NONE_CLIENT, ["authorization_code", TOKEN_EXCHANGE_GRANT_TYPE, DEFERRED_GRANT_TYPE, CC], ["code"]),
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
    approvalSessions: SESSIONS,
    // The development principal svc:console, registered explicitly for the
    // template routes: a deployment with the record policy loads none by
    // default (D1466).
    serviceTokenPrincipals: { ...DEFAULT_SERVICE_TOKEN_PRINCIPALS },
    capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "deferred-approval"]),
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), NONE_SELF, NONE_AGENT, NONE_CLIENT] } : e,
      ),
    },
    // The explicit client-wide policy: each client named with exclusive
    // control alone holds its credentials and may end the Missions of every
    // resource owner it serves, by mission:end.
    missionRecords: {
      clients: [
        { id: NONE_SELF, scopes: ["mission:end"], exclusiveControl: true },
        { id: NONE_AGENT, scopes: ["mission:end"], exclusiveControl: true },
        { id: NONE_CLIENT, scopes: ["mission:end"], exclusiveControl: true },
      ],
      operators: [{ id: "renewal-redelivery-stop", secret: crypto.randomUUID(), owners: [NONE_SELF, NONE_AGENT, NONE_CLIENT] }],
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

/** A refusal that issued nothing, with the path's own error code. */
function refusedWith(reply: Reply, error: string): void {
  expect(reply.status, JSON.stringify(reply.body)).toBe(400);
  expect(reply.body.error).toBe(error);
  expect(reply.body).not.toHaveProperty("access_token");
  expect(reply.body).not.toHaveProperty("refresh_token");
}

// ---- Templates -------------------------------------------------------------

/** A demo template (Bob's invoices, read only) with these Dispatchers and Agent. */
async function newTemplate(dispatcher: string, agent: string): Promise<string> {
  const template = demoReconciliationTemplate(issuer);
  template.dispatchers = [dispatcher];
  template.recipients = { ...template.recipients, agents: [agent] };
  const created = await fetch(`${issuer}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({ ...template, approval_event_id: `renewal-redelivery-tmpl-${seq++}` }),
  });
  const body = (await created.json()) as Json;
  expect(created.status, JSON.stringify(body)).toBe(201);
  return body.template_id as string;
}

/** The Dispatch under `templateId` with the reservation key `evt`, by `dispatcher` under `keys`. */
const dispatch = (dispatcher: string, keys: DpopKeys, templateId: string, evt: string) =>
  tokenAs(dispatcher, keys, {
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id: templateId,
    mission_intent: JSON.stringify({ intent: { goal: "reconcile Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    dispatch_event_id: evt,
  });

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

const redeemHandoff = async (agent: string, grant: string, keys?: DpopKeys) =>
  tokenAs(agent, keys ?? (await newKeys()), { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: grant });

// ---- The authorization code path ---------------------------------------------

const readOnly = (actions = ["payments:invoice.read"]) => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions,
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

const jarFor = () => {
  const jar = new Map<string, string>();
  return {
    keep(res: Response) {
      for (const line of res.headers.getSetCookie()) {
        const [pair] = line.split(";");
        const eq = (pair as string).indexOf("=");
        jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
      }
    },
    cookie: () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; "),
  };
};

/** PAR for `clientId`, with `extra` parameters: the request_uri. */
async function pushed(clientId: string, extra: Record<string, string> = {}): Promise<string> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const res = await fetch(`${issuer}/request`, {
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
      ...extra,
      ...(await clientAuth(clientId)),
    }).toString(),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(201);
  return body.request_uri as string;
}

/** Follow redirects on this issuer; the final Location. */
async function follow(res: Response, jar: ReturnType<typeof jarFor>): Promise<string> {
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer) || location.startsWith("/")) {
    const next = await fetch(new URL(location, issuer), { redirect: "manual", headers: { cookie: jar.cookie() } });
    jar.keep(next);
    location = next.headers.get("location") ?? "";
  }
  return location;
}

interface Issued {
  missionId: string;
  accessToken: string;
  keys: DpopKeys;
}

/** A Mission of `clientId` for Alice, read only, approved by Bob over the browser, its code redeemed. */
async function issueMission(clientId: string): Promise<Issued> {
  const keys = await newKeys();
  const jar = jarFor();
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: clientId, request_uri: await pushed(clientId) })}`, {
    redirect: "manual",
  });
  jar.keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(SESSIONS, uid, jar.cookie()), "content-type": "application/json" };
  const render_revision = await renderedRevision(issuer, uid, headers);
  res = await fetch(`${issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  jar.keep(res);
  const code = new URL(await follow(res, jar)).searchParams.get("code") as string;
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

/** A deferred Mission approval opened by `clientId`, no End-User present: its deferral code. */
async function openDeferral(clientId: string, keys: DpopKeys): Promise<string> {
  const jar = jarFor();
  const request_uri = await pushed(clientId, { completion_mode: "deferred" });
  const res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: clientId, request_uri })}`, { redirect: "manual" });
  jar.keep(res);
  const code = new URL(await follow(res, jar)).searchParams.get("code") as string;
  expect(code).toBeTruthy();
  const redeemed = await tokenAs(clientId, keys, {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: VERIFIER,
    completion_mode: "deferred",
  });
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(400);
  expect(redeemed.body.error).toBe("authorization_pending");
  return redeemed.body.deferral_code as string;
}

/** The exchange opening a deferred Expansion of `pred`, widened to remittance. */
const expansionRequest = (pred: Issued, creationRequestId: string): Record<string, string> => ({
  grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
  subject_token: pred.accessToken,
  subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
  requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
  login_hint: "alice",
  mission_intent: JSON.stringify({ intent: { goal: "Read and pay Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
  authorization_details: JSON.stringify(readOnly(["payments:invoice.read", "payments:remittance.send"])),
  creation_request_id: creationRequestId,
  completion_mode: "deferred",
});

/** The Expansion of `pred` by its own client, approved by Bob and polled: the completing response. */
async function expanded(clientId: string, pred: Issued, creationRequestId: string): Promise<Reply> {
  const opened = await tokenAs(clientId, pred.keys, expansionRequest(pred, creationRequestId));
  const code = opened.body.deferral_code as string;
  expect(typeof code, JSON.stringify(opened.body)).toBe("string");
  as.expansionDeferrals.approve(code, {
    approver: { iss: issuer, sub: "bob" },
    authentication: FIXTURE_BROWSER_LOGIN,
    approvalEventId: `apev-renewal-redelivery-${seq++}`,
    approvedUntil: FAR_EXP,
  });
  return tokenAs(clientId, pred.keys, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
}

describe("a none Mission's creating credential presented again never mints a token with a fresh period (@spec mission-base#lineage, #2095, D1411)", () => {
  it("a none Expansion successor narrowed after its delivery: a recovery is refused invalid_request with neither Mission member, since the delivered token no longer replays, and with mission_error revoked once the successor ended, while a refresh successor's recovery mints again (@spec mission-base#lineage, expansion#creation-recovery, #2095, D1411, D1415)", async () => {
    for (const [clientId, renews] of [
      [NONE_CLIENT, false],
      [SHIPPED, true],
    ] as const) {
      const pred = await issueMission(clientId);
      const request = crypto.randomUUID();
      const completed = await expanded(clientId, pred, request);
      expect(completed.status, `${clientId}: ${JSON.stringify(completed.body)}`).toBe(200);
      const successor = completed.body.mission_id as string;
      // Before the narrowing, a recovery replays the delivered token.
      const replay = await tokenAs(clientId, pred.keys, expansionRequest(pred, request));
      expect(replay.status, `${clientId}: ${JSON.stringify(replay.body)}`).toBe(200);
      expect(replay.body.access_token).toBe(completed.body.access_token);
      as.kernel.contain(successor, {
        event: {
          type: "tainted_read",
          source: "https://siem.example/detections",
          observed_at: "2026-07-02T00:00:00Z",
          event_id: `renewal-redelivery-${seq++}`,
        },
        remove: [{ resource: RESOURCE, actions: ["payments:remittance.send"] }],
      });
      const recovery = await tokenAs(clientId, pred.keys, expansionRequest(pred, request));
      if (renews) {
        expect(recovery.status, `${clientId}: ${JSON.stringify(recovery.body)}`).toBe(200);
        expect(recovery.body.access_token).not.toBe(completed.body.access_token);
      } else {
        expect(completed.body).not.toHaveProperty("refresh_token");
        // A Token Exchange refusal (RFC 8693 Section 2.2.2, D1415).
        refusedWith(recovery, "invalid_request");
        expect(recovery.body).not.toHaveProperty("mission_error");
        expect(recovery.body).not.toHaveProperty("mission_refusal");
        // Ended: the successor's state is answered first.
        as.kernel.transition(successor, "revoke");
        const ended = await tokenAs(clientId, pred.keys, expansionRequest(pred, request));
        refusedWith(ended, "invalid_request");
        expect(ended.body.mission_error).toBe("revoked");
      }
    }
  });

  it("a none Expansion successor's recovery that arrives while the completing poll mints its first token mints nothing: refused invalid_request with neither Mission member, and the poll delivers the one token (@spec mission-base#lineage, expansion#creation-recovery, #2095, D1415)", async () => {
    const pred = await issueMission(NONE_CLIENT);
    const request = crypto.randomUUID();
    const opened = await tokenAs(NONE_CLIENT, pred.keys, expansionRequest(pred, request));
    const code = opened.body.deferral_code as string;
    expect(typeof code, JSON.stringify(opened.body)).toBe("string");
    as.expansionDeferrals.approve(code, {
      approver: { iss: issuer, sub: "bob" },
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId: `apev-renewal-redelivery-${seq++}`,
      approvedUntil: FAR_EXP,
    });
    // The poll sends the recovery as it saves the successor's provider Grant,
    // after it claimed the successor's first response and before it recorded
    // the delivery, and waits for the recovery's answer there.
    let recovery: Reply | undefined;
    const save = as.provider.Grant.prototype.save;
    const pause = vi.spyOn(as.provider.Grant.prototype, "save").mockImplementationOnce(async function (this: unknown) {
      const pending = tokenAs(NONE_CLIENT, pred.keys, expansionRequest(pred, request));
      recovery = await Promise.race([pending, new Promise<undefined>((r) => setTimeout(() => r(undefined), 5000))]);
      return save.call(this as never);
    });
    try {
      const completed = await tokenAs(NONE_CLIENT, pred.keys, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
      expect(completed.status, JSON.stringify(completed.body)).toBe(200);
      expect(recovery, "the recovery answered while the poll was minting").toBeDefined();
      refusedWith(recovery as Reply, "invalid_request");
      expect(recovery?.body).not.toHaveProperty("mission_error");
      expect(recovery?.body).not.toHaveProperty("mission_refusal");
      const successor = completed.body.mission_id as string;
      expect(as.kernel.renewalOf(successor)?.form).toBe("none");
      expect(as.kernel.get(successor)?.derivation_count).toBe(1);
    } finally {
      pause.mockRestore();
    }
  });

  it("a none instance's Agent token redeemed a minute after its handoff grant was issued expires no later than the grant, while a refresh instance's Agent token keeps its own lifetime past it (@spec mission-base#another-client, #2095, D1411)", async () => {
    const pending = [];
    for (const [agent, bounded] of [
      [NONE_AGENT, true],
      [CHILD, false],
    ] as const) {
      const keys = await newKeys();
      const delivered = await dispatch(SHIPPED, keys, await newTemplate(SHIPPED, agent), `renewal-redelivery-${seq++}`);
      expect(delivered.status, `${agent}: ${JSON.stringify(delivered.body)}`).toBe(200);
      pending.push({ agent, bounded, grant: await handoffGrant(SHIPPED, keys, delivered.body.access_token as string) });
    }
    controlledClock.advance(60_000);
    for (const { agent, bounded, grant } of pending) {
      const grantExp = decodeJwt(grant).exp as number;
      const redeemed = await redeemHandoff(agent, grant);
      expect(redeemed.status, `${agent}: ${JSON.stringify(redeemed.body)}`).toBe(200);
      const exp = decodeJwt(redeemed.body.access_token as string).exp as number;
      if (bounded) expect(exp, agent).toBeLessThanOrEqual(grantExp);
      else expect(exp, agent).toBeGreaterThan(grantExp);
    }
  });

  // The Approver's recorded login must stay inside the approval floor's age
  // bound, so the Expansion's browser approvals come before the clock moves.
  it("a self-dispatched none instance: a retry replays the delivered token while it is valid, and once it has expired is refused invalid_grant, while a refresh instance's retry mints again (@spec mission-base#lineage, #2095, D1411)", async () => {
    const runs = [];
    for (const dispatcher of [NONE_SELF, SHIPPED]) {
      const keys = await newKeys();
      const template = await newTemplate(dispatcher, dispatcher);
      const evt = `renewal-redelivery-${seq++}`;
      const first = await dispatch(dispatcher, keys, template, evt);
      expect(first.status, `${dispatcher}: ${JSON.stringify(first.body)}`).toBe(200);
      const replay = await dispatch(dispatcher, keys, template, evt);
      expect(replay.status, `${dispatcher}: ${JSON.stringify(replay.body)}`).toBe(200);
      expect(replay.body.access_token, dispatcher).toBe(first.body.access_token);
      runs.push({ dispatcher, keys, template, evt, first });
    }
    const [none, refresh] = runs as [(typeof runs)[number], (typeof runs)[number]];
    expect(none.first.body).not.toHaveProperty("refresh_token");
    expect(as.kernel.renewalOf(none.first.body.mission_id as string)?.form).toBe("none");
    expect(typeof refresh.first.body.refresh_token).toBe("string");
    // Past the delivered token's lifetime, so no retry can replay it.
    controlledClock.advance(PAST_TOKEN_LIFETIME_MS);
    refusedWith(await dispatch(none.dispatcher, none.keys, none.template, none.evt), "invalid_grant");
    const again = await dispatch(refresh.dispatcher, refresh.keys, refresh.template, refresh.evt);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    expect(again.body.access_token).not.toBe(refresh.first.body.access_token);
  });

  it("a none instance handed off to its Agent: a second handoff grant redeemed under the Agent's key replays its first token, one redeemed under another key is refused invalid_grant, and once the instance ended one is refused with mission_error revoked; a refresh instance's Agent mints again for a second grant (@spec mission-base#lineage, mission-base#gating, #2095, D1411)", async () => {
    for (const [agent, renews] of [
      [NONE_AGENT, false],
      [CHILD, true],
    ] as const) {
      const keys = await newKeys();
      const delivered = await dispatch(SHIPPED, keys, await newTemplate(SHIPPED, agent), `renewal-redelivery-${seq++}`);
      expect(delivered.status, `${agent}: ${JSON.stringify(delivered.body)}`).toBe(200);
      const instanceToken = delivered.body.access_token as string;
      const grants = [];
      for (let i = 0; i < 4; i++) grants.push(await handoffGrant(SHIPPED, keys, instanceToken));
      const [g1, g2, g3, g4] = grants as [string, string, string, string];
      const agentKeys = await newKeys();
      const first = await redeemHandoff(agent, g1, agentKeys);
      expect(first.status, `${agent}: ${JSON.stringify(first.body)}`).toBe(200);
      const second = await redeemHandoff(agent, g2, agentKeys);
      expect(second.status, `${agent}: ${JSON.stringify(second.body)}`).toBe(200);
      if (renews) {
        expect(second.body.access_token).not.toBe(first.body.access_token);
        continue;
      }
      expect(first.body).not.toHaveProperty("refresh_token");
      expect(as.kernel.renewalOf(first.body.mission_id as string)?.form).toBe("none");
      expect(second.body.access_token).toBe(first.body.access_token);
      refusedWith(await redeemHandoff(agent, g3), "invalid_grant");
      as.kernel.transition(first.body.mission_id as string, "revoke");
      const ended = await redeemHandoff(agent, g4, agentKeys);
      refusedWith(ended, "invalid_grant");
      expect(ended.body.mission_error).toBe("revoked");
    }
  });

  it("five identical Dispatches of a none template to its Dispatcher at once mint exactly one token: every other answer replays that token or is refused, and one derivation is counted (@spec mission-base#lineage, #2095, D1411)", async () => {
    const keys = await newKeys();
    const template = await newTemplate(NONE_SELF, NONE_SELF);
    const evt = `renewal-redelivery-${seq++}`;
    const replies = await Promise.all(Array.from({ length: 5 }, () => dispatch(NONE_SELF, keys, template, evt)));
    const minted = new Set(replies.filter((r) => r.status === 200).map((r) => r.body.access_token));
    expect(minted.size, JSON.stringify(replies.map((r) => [r.status, r.body.error]))).toBe(1);
    for (const r of replies) if (r.status !== 200) expect(r.status, JSON.stringify(r.body)).toBe(400);
    const instance = replies.find((r) => r.status === 200)?.body.mission_id as string;
    expect(as.kernel.get(instance)?.derivation_count).toBe(1);
  });

  it("five identical Dispatches of a none template to a Dispatcher that is not its Agent at once deliver exactly one token to the Dispatcher: every other answer replays that token or is refused, and one derivation is counted (@spec mission-base#lineage, #2095, D1411)", async () => {
    const keys = await newKeys();
    const template = await newTemplate(SHIPPED, NONE_AGENT);
    const evt = `renewal-redelivery-${seq++}`;
    const replies = await Promise.all(Array.from({ length: 5 }, () => dispatch(SHIPPED, keys, template, evt)));
    const delivered = new Set(replies.filter((r) => r.status === 200).map((r) => r.body.access_token));
    expect(delivered.size, JSON.stringify(replies.map((r) => [r.status, r.body.error]))).toBe(1);
    for (const r of replies) if (r.status !== 200) expect(r.status, JSON.stringify(r.body)).toBe(400);
    const instance = replies.find((r) => r.status === 200)?.body.mission_id as string;
    expect(as.kernel.renewalOf(instance)?.form).toBe("none");
    expect(as.kernel.get(instance)?.derivation_count).toBe(1);
  });

  it("a none instance's handoff redemption that fails after its mint, before its first response is recorded, releases its claim at once: the Agent's next grant mints, and one derivation stands (@spec mission-base#lineage, #2095, D1411)", async () => {
    const keys = await newKeys();
    const delivered = await dispatch(SHIPPED, keys, await newTemplate(SHIPPED, NONE_AGENT), `renewal-redelivery-${seq++}`);
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    const first = await handoffGrant(SHIPPED, keys, delivered.body.access_token as string);
    const second = await handoffGrant(SHIPPED, keys, delivered.body.access_token as string);
    const agentKeys = await newKeys();
    const instance = delivered.body.mission_id as string;
    const counted = as.kernel.get(instance)?.derivation_count as number;
    const confirm = vi.spyOn(as.kernel.dispatchHandoffs, "confirm").mockImplementationOnce(() => {
      throw new Error("a store fault after the mint");
    });
    try {
      const failed = await redeemHandoff(NONE_AGENT, first, agentKeys);
      expect(failed.status, JSON.stringify(failed.body)).toBe(500);
      expect(failed.body).not.toHaveProperty("access_token");
    } finally {
      confirm.mockRestore();
    }
    const next = await redeemHandoff(NONE_AGENT, second, agentKeys);
    expect(next.status, JSON.stringify(next.body)).toBe(200);
    expect(typeof next.body.access_token).toBe("string");
    // The failed attempt's count was settled as not accepted: one derivation stands for the delivered token.
    expect(as.kernel.get(instance)?.derivation_count).toBe(counted + 1);
  });

  it("a duplicate Dispatch of a none instance sent while the first is between the instance's creation and its delivery's record waits for the first, in this process, and replays its delivery: one token, one derivation, to the Agent's Dispatcher and to any other (@spec mission-base#lineage, #2095, D1411)", async () => {
    for (const [dispatcher, agent] of [
      [NONE_SELF, NONE_SELF],
      [SHIPPED, NONE_AGENT],
    ] as const) {
      const keys = await newKeys();
      const template = await newTemplate(dispatcher, agent);
      const evt = `renewal-redelivery-${seq++}`;
      // The first Dispatch sends the duplicate as it saves its provider
      // Grant, after the instance is created and before its delivery is
      // recorded, and gives it a second to finish there.
      let pending: Promise<Reply> | undefined;
      let settledInWindow = false;
      const save = as.provider.Grant.prototype.save;
      const pause = vi.spyOn(as.provider.Grant.prototype, "save").mockImplementationOnce(async function (this: unknown) {
        pending = dispatch(dispatcher, keys, template, evt);
        settledInWindow = (await Promise.race([pending.then(() => true), new Promise<boolean>((r) => setTimeout(() => r(false), 1000))])) === true;
        return save.call(this as never);
      });
      try {
        const first = await dispatch(dispatcher, keys, template, evt);
        expect(first.status, `${dispatcher}: ${JSON.stringify(first.body)}`).toBe(200);
        const duplicate = (await pending) as Reply;
        expect(settledInWindow, dispatcher).toBe(false);
        expect(duplicate.status, `${dispatcher}: ${JSON.stringify(duplicate.body)}`).toBe(200);
        expect(duplicate.body.access_token, dispatcher).toBe(first.body.access_token);
        expect(as.kernel.get(first.body.mission_id as string)?.derivation_count, dispatcher).toBe(1);
      } finally {
        pause.mockRestore();
      }
    }
  });

  it("five handoff grants of a none instance redeemed at once by its Agent mint exactly one token: every other answer replays that token or is refused, and one derivation is counted for them (@spec mission-base#lineage, #2095, D1411)", async () => {
    const keys = await newKeys();
    const delivered = await dispatch(SHIPPED, keys, await newTemplate(SHIPPED, NONE_AGENT), `renewal-redelivery-${seq++}`);
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    const instance = delivered.body.mission_id as string;
    const grants: string[] = [];
    for (let i = 0; i < 5; i++) grants.push(await handoffGrant(SHIPPED, keys, delivered.body.access_token as string));
    const counted = as.kernel.get(instance)?.derivation_count as number;
    const agentKeys = await newKeys();
    const replies = await Promise.all(grants.map((g) => redeemHandoff(NONE_AGENT, g, agentKeys)));
    const minted = new Set(replies.filter((r) => r.status === 200).map((r) => r.body.access_token));
    expect(minted.size, JSON.stringify(replies.map((r) => r.status))).toBe(1);
    for (const r of replies) if (r.status !== 200) refusedWith(r, "invalid_grant");
    expect(as.kernel.get(instance)?.derivation_count).toBe(counted + 1);
  });

  it("a none deferred Mission approval: the resolving poll delivers once with no refresh token, and a poll after the delivery is refused invalid_grant (@spec mission-base#lineage, #2095, D1411)", async () => {
    const keys = await newKeys();
    const code = await openDeferral(NONE_CLIENT, keys);
    const deferrals = as.missionApprovalDeferrals;
    if (!deferrals) throw new Error("the deferred-approval capability is on");
    deferrals.approveDirect(code, { approver: { iss: issuer, sub: "bob" }, subject: { iss: issuer, sub: "alice" } });
    const delivered = await tokenAs(NONE_CLIENT, keys, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    expect(delivered.body).not.toHaveProperty("refresh_token");
    expect(as.kernel.renewalOf(delivered.body.mission_id as string)?.form).toBe("none");
    controlledClock.advance(60_000);
    refusedWith(await tokenAs(NONE_CLIENT, keys, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code }), "invalid_grant");
  });
});

describe("the grant-expiry chain on the Dispatch Handoff path under none (@spec mission-base#another-client, mission-base#exchange, #2095, D1413)", () => {
  it("a none instance's Agent token redeemed a second before its handoff grant expires expires no later than the grant, which expires no later than its subject token, which expires no later than the Mission; a grant of another none instance redeemed a second after it expires is refused invalid_grant, claiming and counting nothing (@spec mission-base#another-client, mission-base#exchange, #2095, D1413)", async () => {
    const runs = [];
    for (let i = 0; i < 2; i++) {
      const keys = await newKeys();
      const delivered = await dispatch(SHIPPED, keys, await newTemplate(SHIPPED, NONE_AGENT), `renewal-redelivery-${seq++}`);
      expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
      const instance = delivered.body.mission_id as string;
      expect(as.kernel.renewalOf(instance)?.form).toBe("none");
      runs.push({ keys, instance, subject: delivered.body.access_token as string });
    }
    // Later than the Dispatch, so the handoff grant's own lifetime would
    // outlast its subject token.
    controlledClock.advance(60_000);
    const chains = [];
    for (const run of runs) {
      const grant = await handoffGrant(SHIPPED, run.keys, run.subject);
      const grantExp = decodeJwt(grant).exp as number;
      const subjectExp = decodeJwt(run.subject).exp as number;
      const missionExp = Date.parse(as.kernel.get(run.instance)?.expires_at as string) / 1000;
      expect(grantExp).toBeLessThanOrEqual(subjectExp);
      expect(subjectExp).toBeLessThanOrEqual(missionExp);
      chains.push({ ...run, grant, grantExp, missionExp });
    }
    const [early, late] = chains as [(typeof chains)[number], (typeof chains)[number]];

    // A second before the grant expires, the Agent's key made beforehand.
    const agentKeys = await newKeys();
    controlledClock.advance(early.grantExp * 1000 - 1000 - Date.now());
    const redeemed = await redeemHandoff(NONE_AGENT, early.grant, agentKeys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body).not.toHaveProperty("refresh_token");
    expect(redeemed.body.mission_id).toBe(early.instance);
    const tokenExp = decodeJwt(redeemed.body.access_token as string).exp as number;
    expect(tokenExp).toBeGreaterThan(Math.floor(Date.now() / 1000));
    expect(tokenExp).toBeLessThanOrEqual(early.grantExp);

    // A second after the other grant expires, its instance still active and
    // its Agent never delivered a token.
    controlledClock.advance(late.grantExp * 1000 + 1000 - Date.now());
    expect(Date.now()).toBeLessThan(late.missionExp * 1000);
    const counted = as.kernel.get(late.instance)?.derivation_count;
    const refused = await redeemHandoff(NONE_AGENT, late.grant);
    refusedWith(refused, "invalid_grant");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(as.kernel.get(late.instance)).toMatchObject({ state: "active", derivation_count: counted });
    const claims = as.kernel.db
      .prepare("SELECT COUNT(*) AS n FROM none_first_deliveries WHERE mission_id = ? AND channel = 'client'")
      .get(late.instance) as { n: number };
    expect(claims.n).toBe(0);
  });
});
