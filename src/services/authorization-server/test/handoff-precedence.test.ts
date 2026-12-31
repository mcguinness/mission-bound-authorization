/**
 * @spec mission-template#handoff-redemption, mission-base#gating (#2095,
 * D1417 call 8): a Dispatch Handoff redemption reads the instance's state
 * after it validates the grant and its presenter, and before it takes the
 * grant. Over HTTP, one test per row:
 *
 * | Condition | Response |
 * |---|---|
 * | Invalid, expired or wrongly presented grant | Credential error, no Mission diagnostic |
 * | Validly presented handoff, ended Mission | `invalid_grant` with `mission_error` |
 * | Valid, otherwise usable handoff, suspended Mission | `mission_refused` with `mission_refusal` |
 * | Already consumed handoff, active Mission | `invalid_grant`, no diagnostic |
 * | Valid handoff, active Mission | Normal redemption |
 *
 * and the combination of a consumed grant and a suspended instance: a
 * consumed grant is never shown as usable, so it is refused `invalid_grant`
 * as already redeemed, with no Mission diagnostic. The atomic single-use
 * reservation and the release-time check are witnessed in
 * dispatch-handoff.test.ts.
 *
 * The file runs on a controlled clock (D1091). No human approval is made:
 * a template's dispatch is unattended. The one test that moves the clock
 * runs last.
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
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DISPATCH_HANDOFF_TOKEN_TYPE } from "../src/adapters/dispatch-handoff.js";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { buildAuthorizationServer, type BuiltAs, CHILD_JWT_BEARER_GRANT_TYPE } from "../src/index.js";
import { tokenRequestOnce } from "./subject-possession.helper.js";

const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/** The shipped Dispatcher. */
const DISPATCHER = "ap-agent";
/** The shipped template Agent, which redeems the handoff grant. */
const AGENT = "subagent-invoice-extractor";
/** Another client that redeems JWT bearer grants: never the Agent a grant names. */
const OTHER = "handoff-precedence-other";
/** The Mission members no credential error carries. */
const MISSION_MEMBERS = ["mission_error", "mission_refusal"] as const;

type Json = Record<string, unknown>;
type Reply = { status: number; body: Json };
type DpopKeys = { privateKey: CryptoKey; jwk: JWK };

let as: BuiltAs;
let server: Server;
let issuer = "";
let templateId = "";
const clientKeys = new Map<string, CryptoKey>();
let seq = 0;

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

/** A token request as `clientId`, DPoP-bound under `keys` (one nonce retry); `htu` names another endpoint for a wrong proof. */
async function tokenAs(clientId: string, keys: DpopKeys, params: Record<string, string>, htu = `${issuer}/token`): Promise<Reply> {
  const proof = (nonce?: string) =>
    new SignJWT({ htu, htm: "POST", ...(nonce ? { nonce } : {}) })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: keys.jwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(keys.privateKey);
  const send = async (nonce?: string) =>
    fetch(`${issuer}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(nonce) },
      body: new URLSearchParams({ ...params, ...(await clientAuth(clientId)) }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Json };
}

/** A dispatched instance of the demo template and a Dispatch Handoff grant for its Agent. */
async function handoff(): Promise<{ grant: string; jti: string; instanceId: string }> {
  const keys = await newKeys();
  const dispatched = await tokenAs(DISPATCHER, keys, {
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id: templateId,
    mission_intent: JSON.stringify({ intent: { goal: "reconcile Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
    dispatch_event_id: `handoff-precedence-${seq++}`,
  });
  expect(dispatched.status, JSON.stringify(dispatched.body)).toBe(200);
  const h = await tokenAs(DISPATCHER, keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: dispatched.body.access_token as string,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
  });
  expect(h.status, JSON.stringify(h.body)).toBe(200);
  const grant = h.body.access_token as string;
  return { grant, jti: decodeJwt(grant).jti as string, instanceId: dispatched.body.mission_id as string };
}

/** The Agent's redemption of `grant` under `keys`, its proof naming `htu`; or `client`'s, which the grant does not name. */
const redeem = (grant: string, keys: DpopKeys, htu?: string, client = AGENT) =>
  tokenAs(client, keys, { grant_type: CHILD_JWT_BEARER_GRANT_TYPE, assertion: grant }, htu);

/** A refusal with this code that carries no Mission member and issues nothing. */
function refusedWithout(reply: Reply, error: string, label: string): void {
  expect(reply.status, `${label} ${JSON.stringify(reply.body)}`).toBe(400);
  expect(reply.body.error, label).toBe(error);
  for (const member of [...MISSION_MEMBERS, "access_token", "refresh_token"]) expect(reply.body, `${label} ${member}`).not.toHaveProperty(member);
}

const counted = (missionId: string) => as.kernel.get(missionId)?.derivation_count;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const other = await generateKeyPair("ES256", { extractable: true });
  clientKeys.set(OTHER, other.privateKey as CryptoKey);
  as = await buildAuthorizationServer({
    issuer,
    capabilities: new Set(ALL_PROVIDER_CAPABILITIES),
    testClients: [
      {
        client_id: OTHER,
        client_name: OTHER,
        grant_types: [CHILD_JWT_BEARER_GRANT_TYPE],
        response_types: [],
        redirect_uris: [],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [{ ...(await exportJWK(other.publicKey)), kid: `${OTHER}-auth`, alg: "ES256", use: "sig" }] },
      },
    ],
  } as never);
  server.on("request", as.provider.callback());
  clientKeys.set(DISPATCHER, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
  clientKeys.set(AGENT, (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey);
  const template = demoReconciliationTemplate(issuer);
  template.dispatchers = [DISPATCHER];
  template.recipients = { ...template.recipients, agents: [AGENT] };
  // Every test dispatches its own instances, some left active or suspended.
  template.max_active = 20;
  const created = await fetch(`${issuer}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({ ...template, approval_event_id: `handoff-precedence-tmpl-${seq++}` }),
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

describe("a Dispatch without a DPoP proof is refused invalid_dpop_proof, taking nothing (@spec mission-template#dispatch, RFC 9449 Section 4.3, D1419 (5), D1478)", { timeout: 30_000 }, () => {
  it("the Dispatcher's dispatch without a proof is refused invalid_dpop_proof with neither Mission member, creating no instance and leaving its dispatch_event_id unused; the same dispatch with a proof then creates the instance", async () => {
    const params = {
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id: templateId,
      mission_intent: JSON.stringify({ intent: { goal: "reconcile Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
      dispatch_event_id: `handoff-precedence-${seq++}`,
    };
    const missions = as.kernel.allMissions().length;
    const refused = await tokenRequestOnce(issuer, params, (await clientAuth(DISPATCHER)).client_assertion as string, null);
    const body = (await refused.json()) as Json;
    expect(refused.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_dpop_proof");
    expect(Object.keys(body).sort()).toEqual(["error", "error_description"]);
    expect(as.kernel.allMissions().length).toBe(missions);
    const dispatched = await tokenAs(DISPATCHER, await newKeys(), params);
    expect(dispatched.status, JSON.stringify(dispatched.body)).toBe(200);
    expect(as.kernel.get(dispatched.body.mission_id as string)?.state).toBe("active");
    expect(as.kernel.allMissions().length).toBe(missions + 1);
  });
});

describe("a Dispatch Handoff redemption reads the instance's state after validating the grant and its presenter, and before taking the grant (@spec mission-template#handoff-redemption, mission-base#gating, #2095, D1417)", { timeout: 30_000 }, () => {
  it("a validly presented handoff under an ended instance is refused invalid_grant with mission_error revoked, taking and counting nothing, and so is a consumed one, the ended Mission read before the grant's consumption (@spec mission-template#handoff-redemption, mission-base#gating, #2095, D1417)", async () => {
    const keys = await newKeys();
    const unconsumed = await handoff();
    as.kernel.transition(unconsumed.instanceId, "revoke");
    const before = counted(unconsumed.instanceId);
    const refused = await redeem(unconsumed.grant, keys);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body).toMatchObject({ error: "invalid_grant", mission_error: "revoked" });
    expect(refused.body).not.toHaveProperty("access_token");
    expect(as.kernel.dispatchHandoffs.consumed(unconsumed.jti)).toBe(false);
    expect(counted(unconsumed.instanceId)).toBe(before);

    const consumed = await handoff();
    expect((await redeem(consumed.grant, keys)).status).toBe(200);
    as.kernel.transition(consumed.instanceId, "revoke");
    const again = await redeem(consumed.grant, keys);
    expect(again.status, JSON.stringify(again.body)).toBe(400);
    expect(again.body).toMatchObject({ error: "invalid_grant", mission_error: "revoked" });
    expect(again.body).not.toHaveProperty("access_token");
  });

  it("a valid, otherwise usable handoff under a suspended instance is refused mission_refused with mission_refusal suspended, taking and counting nothing, and redeems once the instance resumes (@spec mission-template#handoff-redemption, mission-base#gating, #2095, D1417)", async () => {
    const keys = await newKeys();
    const usable = await handoff();
    as.kernel.transition(usable.instanceId, "suspend");
    const before = counted(usable.instanceId);
    const refused = await redeem(usable.grant, keys);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body).toMatchObject({ error: "mission_refused", mission_refusal: "suspended" });
    for (const member of ["mission_error", "access_token"]) expect(refused.body, member).not.toHaveProperty(member);
    expect(as.kernel.dispatchHandoffs.consumed(usable.jti)).toBe(false);
    expect(counted(usable.instanceId)).toBe(before);
    as.kernel.transition(usable.instanceId, "resume");
    expect((await redeem(usable.grant, keys)).status).toBe(200);
  });

  it("an already consumed handoff under an active instance is refused invalid_grant with no Mission diagnostic (@spec mission-template#handoff-redemption, #2095, D1417)", async () => {
    const keys = await newKeys();
    const used = await handoff();
    expect((await redeem(used.grant, keys)).status).toBe(200);
    const again = await redeem(used.grant, keys);
    refusedWithout(again, "invalid_grant", "consumed handoff, active instance");
    expect(again.body.error_description).toBe("dispatch handoff grant was already redeemed");
  });

  it("a valid handoff under an active instance redeems: the instance's token, its refresh token and the grant consumed (@spec mission-template#handoff-redemption, #2095, D1417)", async () => {
    const keys = await newKeys();
    const valid = await handoff();
    const redeemed = await redeem(valid.grant, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body.mission_id).toBe(valid.instanceId);
    expect(typeof redeemed.body.access_token).toBe("string");
    expect(as.kernel.dispatchHandoffs.consumed(valid.jti)).toBe(true);
  });

  it("a consumed handoff under a suspended instance is never shown as usable: refused invalid_grant as already redeemed, with neither mission_refused, mission_refusal nor mission_error (@spec mission-template#handoff-redemption, mission-base#gating, #2095, D1417)", async () => {
    const keys = await newKeys();
    const used = await handoff();
    expect((await redeem(used.grant, keys)).status).toBe(200);
    as.kernel.transition(used.instanceId, "suspend");
    const refused = await redeem(used.grant, keys);
    refusedWithout(refused, "invalid_grant", "consumed handoff, suspended instance");
    expect(refused.body.error_description).toBe("dispatch handoff grant was already redeemed");
  });

  it("a valid grant presented by a client it does not name gets invalid_grant as a redeemer mismatch and no Mission diagnostic, under an ended and under a suspended instance, taking nothing (@spec mission-template#handoff-redemption, mission-base#gating, #2095, D1417)", async () => {
    const keys = await newKeys();
    for (const transition of ["revoke", "suspend"] as const) {
      const presented = await handoff();
      as.kernel.transition(presented.instanceId, transition);
      const refused = await redeem(presented.grant, keys, undefined, OTHER);
      refusedWithout(refused, "invalid_grant", `another client, ${transition}`);
      expect(refused.body.error_description, transition).toBe("dispatch handoff grant redeemer does not match the authenticated client");
      expect(as.kernel.dispatchHandoffs.consumed(presented.jti), transition).toBe(false);
    }
  });

  it("a handoff another redemption holds unconfirmed, presented under a suspended instance, is refused invalid_grant as in progress with no Mission diagnostic, never mission_refused; once that redemption releases it, it is refused mission_refused, and it redeems once the instance resumes (@spec mission-template#handoff-redemption, mission-base#gating, #2095, D1417)", async () => {
    const keys = await newKeys();
    const held = await handoff();
    // Another redemption has taken the jti and has not yet confirmed or released it.
    expect(as.kernel.dispatchHandoffs.reserve({ jti: held.jti, missionId: held.instanceId, expMs: (decodeJwt(held.grant).exp as number) * 1000 })).toBe("reserved");
    as.kernel.transition(held.instanceId, "suspend");
    const refused = await redeem(held.grant, keys);
    refusedWithout(refused, "invalid_grant", "held handoff, suspended instance");
    expect(refused.body.error_description).toMatch(/in progress/);
    as.kernel.dispatchHandoffs.release(held.jti);
    const usable = await redeem(held.grant, keys);
    expect(usable.status, JSON.stringify(usable.body)).toBe(400);
    expect(usable.body).toMatchObject({ error: "mission_refused", mission_refusal: "suspended" });
    as.kernel.transition(held.instanceId, "resume");
    expect((await redeem(held.grant, keys)).status).toBe(200);
  });

  it("an invalid, expired or wrongly presented grant gets its credential error and no Mission diagnostic, whatever the instance's state: a proof for another endpoint invalid_dpop_proof, a grant whose signature fails invalid_grant, and a grant past its exp invalid_grant, each under an ended and under a suspended instance (@spec mission-template#handoff-redemption, mission-base#gating, #2095, D1417)", async () => {
    const keys = await newKeys();
    for (const transition of ["revoke", "suspend"] as const) {
      const presented = await handoff();
      as.kernel.transition(presented.instanceId, transition);
      refusedWithout(await redeem(presented.grant, keys, `${issuer}/elsewhere`), "invalid_dpop_proof", `proof for another endpoint, ${transition}`);
      const [header, payload, signature] = presented.grant.split(".") as [string, string, string];
      const tampered = `${header}.${payload}.${signature.slice(0, -4)}${signature.slice(-4) === "AAAA" ? "BBBB" : "AAAA"}`;
      refusedWithout(await redeem(tampered, keys), "invalid_grant", `grant whose signature fails, ${transition}`);
      expect(as.kernel.dispatchHandoffs.consumed(presented.jti), transition).toBe(false);
    }
    for (const transition of ["revoke", "suspend"] as const) {
      const lapsed = await handoff();
      as.kernel.transition(lapsed.instanceId, transition);
      controlledClock.advance(((decodeJwt(lapsed.grant).exp as number) + 1) * 1000 - Date.now());
      refusedWithout(await redeem(lapsed.grant, keys), "invalid_grant", `grant past its exp, ${transition}`);
    }
  });
});
