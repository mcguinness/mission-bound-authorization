/**
 * @spec mission-base#lineage, mission-base#lifecycle, mission-base#gating,
 * mission#grant-binding (#2095, D1380, D1383 H): a Mission's grant lineage can
 * hold several live refresh tokens. Each rotates on its own and issuing one
 * revokes none, but the lineage ends as one: revoking any refresh token of it
 * (RFC 7009), or presenting one that rotation replaced, ends the Mission, and
 * every other refresh token of the lineage is then refused.
 *
 * Two siblings come from a self-dispatched instance: the Dispatch issues the
 * first, and a lost-response retry of the same Dispatch issues the second
 * (D1380: recovery adds a token and revokes none).
 *
 * The file runs on a controlled clock (D1091), moved forward only within the
 * instance's lifetime, past 70% of a refresh token's life so that a refresh
 * rotates it.
 */
import type { Server } from "node:http";
import { CANONICAL_RESOURCE, demoReconciliationTemplate, DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { calculateJwkThumbprint, decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { MISSION_DISPATCH_GRANT_TYPE } from "../src/adapters/provider.js";
import { buildAuthorizationServer, type BuiltAs } from "../src/index.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15938;
const ISSUER = `http://localhost:${PORT}`;
const TOKEN_ENDPOINT = `${ISSUER}/token`;
const RESOURCE = CANONICAL_RESOURCE;
const INTENT_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
/** The template's Dispatcher. */
const DISPATCHER = "ap-agent";
/** The template's selected Agent, when it is not the Dispatcher. */
const AGENT = "subagent-invoice-extractor";

type DpopKeys = { privateKey: CryptoKey; jwk: JWK };
type Body = Record<string, unknown>;

let as: BuiltAs;
let server: Server;
const clientKeys = new Map<string, CryptoKey>();
let dispatcherKeys: DpopKeys;
let dispatcherJkt: string;
let seq = 0;

beforeAll(async () => {
  as = await buildAuthorizationServer({ issuer: ISSUER, allowHeadlessAdjudication: true });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  clientKeys.set(DISPATCHER, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey);
  clientKeys.set(AGENT, (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey);
  const pair = await generateKeyPair("ES256", { extractable: true });
  dispatcherKeys = { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
  dispatcherJkt = await calculateJwkThumbprint(dispatcherKeys.jwk);
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  controlledClock.restore();
});

const nowS = (): number => Math.floor(Date.now() / 1000);

/** A token request as `clientId` under `keys`, with the dpop-nonce retry. */
async function tokenAs(clientId: string, keys: DpopKeys, params: Record<string, string>): Promise<{ status: number; body: Body }> {
  const proof = (nonce?: string) =>
    new SignJWT({ htu: TOKEN_ENDPOINT, htm: "POST", ...(nonce ? { nonce } : {}) })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: keys.jwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(keys.privateKey);
  const send = async (nonce?: string) =>
    fetch(TOKEN_ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(nonce) },
      body: new URLSearchParams({
        ...params,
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
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Body };
}

/** A fresh template whose selected Agent is `agent`. */
async function newTemplate(agent: string): Promise<string> {
  const template = demoReconciliationTemplate(ISSUER);
  template.recipients = { ...template.recipients, agents: [agent] };
  const created = await fetch(`${ISSUER}/templates`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({ ...template, approval_event_id: `siblings-tmpl-${seq++}` }),
  });
  const body = (await created.json()) as { template_id?: string };
  expect(created.status, JSON.stringify(body)).toBe(201);
  return body.template_id as string;
}

/** The Dispatch under `templateId` with the reservation key `evt`, by the Dispatcher under its key. */
const dispatch = (templateId: string, evt: string) =>
  tokenAs(DISPATCHER, dispatcherKeys, {
    grant_type: MISSION_DISPATCH_GRANT_TYPE,
    template_id: templateId,
    mission_intent: JSON.stringify({
      intent: { goal: "reconcile Acme invoices", target_resources: [RESOURCE], expires_at: INTENT_EXP },
    }),
    dispatch_event_id: evt,
  });


/** RFC 7009 revocation of a refresh token as the Dispatcher, at the endpoint the AS advertises. */
async function revoke(refreshToken: string): Promise<number> {
  const meta = (await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json()) as Body;
  const res = await fetch(meta.revocation_endpoint as string, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      token: refreshToken,
      token_type_hint: "refresh_token",
      client_assertion: await new SignJWT({})
        .setProtectedHeader({ alg: "ES256", kid: `${DISPATCHER}-auth` })
        .setIssuer(DISPATCHER)
        .setSubject(DISPATCHER)
        .setAudience(ISSUER)
        .setIssuedAt()
        .setExpirationTime("2m")
        .setJti(crypto.randomUUID())
        .sign(clientKeys.get(DISPATCHER) as CryptoKey),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  return res.status;
}

const refresh = (refreshToken: string) =>
  tokenAs(DISPATCHER, dispatcherKeys, { grant_type: "refresh_token", refresh_token: refreshToken });

/** A self-dispatched instance with two live refresh tokens of its one lineage. */
async function siblings(): Promise<{ missionId: string; first: string; second: string }> {
  const templateId = await newTemplate(DISPATCHER);
  const evt = `siblings-evt-${seq++}`;
  const dispatched = await dispatch(templateId, evt);
  expect(dispatched.status, JSON.stringify(dispatched.body)).toBe(200);
  const retried = await dispatch(templateId, evt);
  expect(retried.status, JSON.stringify(retried.body)).toBe(200);
  const first = dispatched.body.refresh_token as string;
  const second = retried.body.refresh_token as string;
  expect([typeof first, typeof second]).toEqual(["string", "string"]);
  expect(second).not.toBe(first);
  const missionId = dispatched.body.mission_id as string;
  const lineage = as.kernel.get(missionId)?.grant_id;
  for (const rt of [first, second]) {
    expect(((await as.provider.RefreshToken.find(rt)) as { grantId?: string } | undefined)?.grantId).toBe(lineage);
  }
  return { missionId, first, second };
}

/** Move the controlled clock to 75% of `refreshToken`'s life, the instance still active. */
async function pastRotationPoint(refreshToken: string, missionId: string): Promise<void> {
  const stored = (await as.provider.RefreshToken.find(refreshToken)) as { iat?: number; exp?: number };
  const target = (stored.iat as number) + Math.ceil(((stored.exp as number) - (stored.iat as number)) * 0.75);
  controlledClock.advance((target - nowS()) * 1000);
  expect(as.kernel.applyExpiry(as.kernel.get(missionId) as never).state).toBe("active");
}

function expectEndedRevoked(missionId: string): void {
  const ended = as.kernel.observedRecord(missionId);
  expect([ended?.state, ended?.termination?.reason]).toEqual(["terminated", "revoked"]);
}

/**
 * A refresh token of the ended lineage is refused invalid_grant, issuing nothing, and never with
 * `mission_refusal`. The base requires `mission_error` while the authorization server still
 * recognizes the token and rotation has not replaced it (Issuance Gating), and neither member for a
 * replaced one; a caller asserts which applies where its setup makes it deterministic.
 */
function expectRefusedRevoked(res: { status: number; body: Body }): void {
  expect(res.status, JSON.stringify(res.body)).toBe(400);
  expect(res.body.error).toBe("invalid_grant");
  expect([undefined, "revoked"]).toContain(res.body.mission_error);
  expect(res.body).not.toHaveProperty("mission_refusal");
  expect(res.body).not.toHaveProperty("access_token");
  expect(res.body).not.toHaveProperty("refresh_token");
}

describe("a grant lineage holds several live refresh tokens and ends as one (@spec mission-base#lineage, mission-base#lifecycle, #2095, D1380, D1383 H)", () => {
  it("each sibling refreshes, issuing one revoking none; RFC 7009 revocation of one ends the Mission revoked and the other is then refused invalid_grant, issuing nothing", async () => {
    const { missionId, first, second } = await siblings();
    for (const rt of [first, second]) {
      const refreshed = await refresh(rt);
      expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    }
    expect(await revoke(first)).toBe(200);
    expectEndedRevoked(missionId);
    expect(await as.provider.RefreshToken.find(second)).toBeUndefined();
    // The provider discarded it with the lineage, but the AS still recognizes it, and the refresh
    // above did not rotate it (before the rotation point): refused with the Mission's reason.
    const forgotten = await refresh(second);
    expectRefusedRevoked(forgotten);
    expect(forgotten.body.mission_error).toBe("revoked");
  });

  it("signals the ended Mission on a retained sibling and reveals nothing for an unknown token", async () => {
    const { missionId, second } = await siblings();
    as.kernel.transition(missionId, "revoke");
    expect(await as.provider.RefreshToken.find(second)).toBeDefined();
    const retained = await refresh(second);
    expectRefusedRevoked(retained);
    expect(retained.body.mission_error).toBe("revoked");
    const unknown = await refresh(crypto.randomUUID());
    expectRefusedRevoked(unknown);
    expect(unknown.body).not.toHaveProperty("mission_error");
  });

  it("each sibling rotates on its own; presenting a refresh token that rotation replaced ends the Mission revoked, and every other refresh token of the lineage, rotated or not, is then refused", async () => {
    const { missionId, first, second } = await siblings();
    await pastRotationPoint(first, missionId);
    const rotatedFirst = await refresh(first);
    expect(rotatedFirst.status, JSON.stringify(rotatedFirst.body)).toBe(200);
    const firstNext = rotatedFirst.body.refresh_token as string;
    expect(firstNext).not.toBe(first);
    const rotatedSecond = await refresh(second);
    expect(rotatedSecond.status, JSON.stringify(rotatedSecond.body)).toBe(200);
    const secondNext = rotatedSecond.body.refresh_token as string;
    expect(secondNext).not.toBe(second);
    expect(as.kernel.get(missionId)?.state).toBe("active");

    const replay = await refresh(first);
    expect(replay.status, JSON.stringify(replay.body)).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    expect(replay.body).not.toHaveProperty("access_token");
    expectEndedRevoked(missionId);
    expectRefusedRevoked(await refresh(secondNext));
    expectRefusedRevoked(await refresh(firstNext));
  });
});
