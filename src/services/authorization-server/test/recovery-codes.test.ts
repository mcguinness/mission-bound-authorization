/**
 * @spec child-delegation#creation-idempotency, mission-base#gating (#2095,
 * D1417 call 4, superseding D1383's `invalid_grant`): a child creation's
 * recovery that delivers nothing is a Token Exchange refusal,
 * `invalid_request` (RFC 8693 Section 2.2.2), with neither Mission member;
 * a recorded child that has ended is refused with its `mission_error` first.
 * Over HTTP, against the recovery of a committed child creation (the same
 * `creation_request_id`, client, key and request):
 *
 * - a recorded child the store no longer holds: `invalid_request`, neither
 *   Mission member;
 * - a recorded child that has ended: its `mission_error`, to the parent's
 *   own client.
 *
 * The recovery's refusal for a key other than the recorded one cannot be
 * reached over HTTP: the creation fingerprint commits the key, so another
 * key is refused first as a different request.
 *
 * The file runs on a controlled clock (D1091). Its one human approval
 * happens in `beforeAll`.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ALL_PROVIDER_CAPABILITIES } from "../src/adapters/capabilities.js";
import { ACCESS_TOKEN_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const REDIRECT_URI = "http://localhost:9999/cb";
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const VERIFIER = "recovery-codes-verifier-0123456789-0123456789-0123456789";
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


/** The child creation request of `parent` for the shipped child actor, under `creationRequestId`. */
const childCreation = (parent: Issued, creationRequestId: string) =>
  tokenAs(AGENT, parent.keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: parent.accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    creation_request_id: creationRequestId,
    login_hint: "alice",
    mission_intent: JSON.stringify({ intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    authorization_details: JSON.stringify(readOnly()),
    child_actor: JSON.stringify({ sub: SUBAGENT, sub_profile: "ai_agent" }),
    parent: parent.missionId,
  });

/** A committed child creation and its recorded child. */
async function committedChild(parent: Issued): Promise<{ creationRequestId: string; childId: string }> {
  const creationRequestId = crypto.randomUUID();
  const created = await childCreation(parent, creationRequestId);
  expect(created.status, JSON.stringify(created.body)).toBe(200);
  return { creationRequestId, childId: (decodeJwt(created.body.access_token as string).mission as { id: string }).id };
}

let parent: Issued;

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
  parent = await issueMission(3600);
}, 60_000);

afterAll(() => {
  server?.closeAllConnections();
  server?.close();
  controlledClock.restore();
});

describe("a child creation's recovery that delivers nothing answers invalid_request (@spec child-delegation#creation-idempotency, mission-base#gating, #2095, D1417)", { timeout: 30_000 }, () => {
  it("recovers a committed child creation, and once the store no longer holds its recorded child refuses the recovery invalid_request with neither Mission member, delivering nothing (@spec child-delegation#creation-idempotency, #2095, D1417)", async () => {
    const { creationRequestId, childId } = await committedChild(parent);
    const recovered = await childCreation(parent, creationRequestId);
    expect(recovered.status, JSON.stringify(recovered.body)).toBe(200);
    as.kernel.db.prepare("DELETE FROM missions WHERE id = ?").run(childId);
    const refused = await childCreation(parent, creationRequestId);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body).toMatchObject({ error: "invalid_request", error_description: "recorded child mission not found" });
    for (const member of ["mission_error", "mission_refusal", "access_token"]) expect(refused.body, member).not.toHaveProperty(member);
  });

  it("refuses the recovery of a child creation whose recorded child has ended with that child's mission_error, to the parent's own client, delivering nothing (@spec child-delegation#creation-idempotency, mission-base#gating, #2095, D1417)", async () => {
    const { creationRequestId, childId } = await committedChild(parent);
    as.kernel.transition(childId, "revoke");
    const refused = await childCreation(parent, creationRequestId);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body).toMatchObject({ error: "invalid_request", mission_error: "revoked" });
    expect(refused.body).not.toHaveProperty("access_token");
  });
});
