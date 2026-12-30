/**
 * @spec mission-template#grant-type, mission-template#dispatch,
 * mission-template#dispatcher-as-agent, mission-base#token-response (#2095,
 * owner ruling D1379 (1)): who holds which grant at a Dispatch.
 *
 * A Dispatcher that is not the instance's selected Agent receives the
 * instance's token under a delivery grant of its own (kind
 * `dispatch-delivery`), counted as the Dispatch, and binds no grant to the
 * instance: the instance's grant lineage, whose client is the Agent, starts
 * at the Agent's redemption. A re-mint after the delivered token expired
 * stays under that delivery grant, never the instance's lineage grant
 * (design-q2 risk 8). A Dispatcher that is the selected Agent is the
 * instance's client, so its Dispatch response starts the instance's lineage
 * with a refresh token, and a recovered delivery carries a fresh one that
 * the Mission Issuer never stores.
 *
 * The file runs on a controlled clock (D1091), moved forward only past a
 * delivered token's expiry.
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

const PORT = 15545;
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
    body: JSON.stringify({ ...template, approval_event_id: `delivery-tmpl-${seq++}` }),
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

/** RFC 7662 introspection as the payments resource's registered principal. */
async function introspect(token: string): Promise<Body> {
  const res = await fetch(`${ISSUER}/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from("rs-payments:dev-introspection-rs-payments").toString("base64")}`,
    },
    body: new URLSearchParams({ token }).toString(),
  });
  return (await res.json()) as Body;
}

/** The grant an access token this AS minted was saved under. */
const issuedUnder = (token: string): string | undefined =>
  as.tokenIssuanceStore.resolve(ISSUER, decodeJwt(token).jti as string)?.grantId;

const countOf = (missionId: string): number | undefined => as.kernel.get(missionId)?.derivation_count;

/** The access tokens the provider issues while `fn` runs. */
async function issuedDuring<T>(fn: () => Promise<T>): Promise<[T, number]> {
  let issued = 0;
  const listener = (): void => {
    issued++;
  };
  as.provider.on("access_token.issued", listener);
  try {
    return [await fn(), issued];
  } finally {
    as.provider.removeListener("access_token.issued", listener);
  }
}

/** Move the controlled clock one second past the delivered token's expiry, the instance still active. */
function lapse(token: string, missionId: string): void {
  controlledClock.advance(((decodeJwt(token).exp as number) - nowS() + 1) * 1000);
  expect(as.kernel.applyExpiry(as.kernel.get(missionId) as never).state).toBe("active");
}

describe("a Dispatcher that is not the selected Agent receives the instance's token under a delivery grant of its own (@spec mission-template#grant-type, mission-template#dispatch, #2095, D1379)", () => {
  it("the Dispatch delivers under the Dispatcher's own delivery grant, counted once, binding no grant to the instance and carrying no refresh token; once the instance's lineage is bound to its Agent, a retry after the delivered token expired re-mints under that same delivery grant, counted once as a delivery, and the re-minted token introspects active for the Dispatcher (N-Q5)", async () => {
    const templateId = await newTemplate(AGENT);
    const evt = `delivery-evt-${seq++}`;
    const first = await dispatch(templateId, evt);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const missionId = first.body.mission_id as string;
    const record = as.kernel.get(missionId);
    expect(record?.client_id).toBe(AGENT);
    expect(first.body).not.toHaveProperty("refresh_token");
    expect(countOf(missionId)).toBe(1);
    // The instance has no grant lineage yet; the Dispatcher's token rides its delivery grant.
    expect(record?.grant_id ?? undefined).toBeUndefined();
    const deliveryGrant = as.creationIdempotency.find(DISPATCHER, evt)?.delivery?.grant_id as string;
    expect(typeof deliveryGrant).toBe("string");
    expect(as.kernel.missionBoundGrants.resolve(deliveryGrant)).toEqual({ missionId, kind: "dispatch-delivery" });
    expect(((await as.provider.Grant.find(deliveryGrant)) as { clientId?: string } | undefined)?.clientId).toBe(DISPATCHER);
    expect(issuedUnder(first.body.access_token as string)).toBe(deliveryGrant);
    expect(await introspect(first.body.access_token as string)).toMatchObject({ active: true, client_id: DISPATCHER });

    // The Agent's redemption binds the instance's lineage to an Agent-owned
    // grant (seeded here as that redemption leaves it).
    const agentGrant = await new as.provider.Grant({ accountId: record?.subject.sub as string, clientId: AGENT }).save();
    expect(as.kernel.bindFirstGrant(missionId, agentGrant)).toBe(agentGrant);

    lapse(first.body.access_token as string, missionId);
    const [remint, issued] = await issuedDuring(() => dispatch(templateId, evt));
    expect(remint.status, JSON.stringify(remint.body)).toBe(200);
    expect(remint.body.mission_id).toBe(missionId);
    expect(remint.body.access_token).not.toBe(first.body.access_token);
    expect(remint.body).not.toHaveProperty("refresh_token");
    expect(issued).toBe(1);
    expect(countOf(missionId)).toBe(2);
    expect(issuedUnder(remint.body.access_token as string)).toBe(deliveryGrant);
    expect(as.kernel.get(missionId)?.grant_id).toBe(agentGrant);
    expect(await introspect(remint.body.access_token as string)).toMatchObject({ active: true, client_id: DISPATCHER });

    // A further retry recovers the re-minted token, counting nothing.
    const again = await dispatch(templateId, evt);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    expect(again.body.access_token).toBe(remint.body.access_token);
    expect(again.body).not.toHaveProperty("refresh_token");
    expect(countOf(missionId)).toBe(2);
  });

  it("a re-mint whose delivery grant no longer exists, as after a restart, mints under a new delivery grant of the Dispatcher's, recorded for the instance, and the token introspects active", async () => {
    const templateId = await newTemplate(AGENT);
    const evt = `delivery-evt-${seq++}`;
    const first = await dispatch(templateId, evt);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const missionId = first.body.mission_id as string;
    const gone = as.creationIdempotency.find(DISPATCHER, evt)?.delivery?.grant_id as string;
    await as.provider.Grant.adapter.destroy(gone);

    lapse(first.body.access_token as string, missionId);
    const remint = await dispatch(templateId, evt);
    expect(remint.status, JSON.stringify(remint.body)).toBe(200);
    const renewed = issuedUnder(remint.body.access_token as string) as string;
    expect(renewed).not.toBe(gone);
    expect(as.creationIdempotency.find(DISPATCHER, evt)?.delivery?.grant_id).toBe(renewed);
    expect(as.kernel.missionBoundGrants.resolve(renewed)).toEqual({ missionId, kind: "dispatch-delivery" });
    expect(await introspect(remint.body.access_token as string)).toMatchObject({ active: true, client_id: DISPATCHER });
    expect(countOf(missionId)).toBe(2);
  });

  it("once the instance is revoked, the Dispatcher's delivered token introspects inactive while its delivery grant still exists", async () => {
    const templateId = await newTemplate(AGENT);
    const evt = `delivery-evt-${seq++}`;
    const first = await dispatch(templateId, evt);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const missionId = first.body.mission_id as string;
    const deliveryGrant = as.creationIdempotency.find(DISPATCHER, evt)?.delivery?.grant_id as string;
    as.kernel.transition(missionId, "revoke");
    await as.kernel.drainLifecycleOutbox();
    expect(await as.provider.Grant.find(deliveryGrant)).toBeDefined();
    const answered = await introspect(first.body.access_token as string);
    expect(answered.active).toBe(false);
    expect(answered).toMatchObject({ mission: { id: missionId, state: "terminated" } });
    expect(answered).not.toHaveProperty("client_id");
  });
});

describe("a Dispatcher that is the selected Agent starts the instance's grant lineage at the Dispatch (@spec mission-template#dispatcher-as-agent, mission-template#dispatch, mission-base#token-response, #2095, D1379)", () => {
  it("the Dispatch response carries the first refresh token of the instance's lineage, under the instance's grant and the Dispatcher's key, which refreshes; a lost-response retry returns the delivered access token with a fresh refresh token of the same lineage, saving no access token, storing no refresh token with the delivery and counting nothing (N-Q6)", async () => {
    const templateId = await newTemplate(DISPATCHER);
    const evt = `delivery-evt-${seq++}`;
    const first = await dispatch(templateId, evt);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const missionId = first.body.mission_id as string;
    const record = as.kernel.get(missionId);
    expect(record?.client_id).toBe(DISPATCHER);
    expect(first.body.mission_expires_at).toBe(record?.expires_at);
    const lineage = record?.grant_id as string;
    expect(typeof lineage).toBe("string");
    expect(issuedUnder(first.body.access_token as string)).toBe(lineage);
    const firstRefresh = first.body.refresh_token as string;
    expect(typeof firstRefresh).toBe("string");
    const stored = (await as.provider.RefreshToken.find(firstRefresh)) as
      | { grantId?: string; clientId?: string; jkt?: string; resource?: unknown }
      | undefined;
    expect(stored?.grantId).toBe(lineage);
    expect(stored?.clientId).toBe(DISPATCHER);
    expect(stored?.jkt).toBe(dispatcherJkt);
    expect(stored?.resource).toBe(RESOURCE);
    expect(countOf(missionId)).toBe(1);

    const [retry, issued] = await issuedDuring(() => dispatch(templateId, evt));
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    expect(retry.body.access_token).toBe(first.body.access_token);
    expect(issued).toBe(0);
    expect(countOf(missionId)).toBe(1);
    const fresh = retry.body.refresh_token as string;
    expect(typeof fresh).toBe("string");
    expect(fresh).not.toBe(firstRefresh);
    expect(((await as.provider.RefreshToken.find(fresh)) as { grantId?: string } | undefined)?.grantId).toBe(lineage);
    const delivery = as.creationIdempotency.find(DISPATCHER, evt)?.delivery;
    expect(delivery?.access_token).toBe(first.body.access_token);
    expect(delivery).not.toHaveProperty("refresh_token");
    expect(JSON.stringify(delivery)).not.toContain(firstRefresh);
    expect(JSON.stringify(delivery)).not.toContain(fresh);

    // Each refresh token of the lineage refreshes as the Dispatcher, each refresh counted.
    for (const [n, presented] of [firstRefresh, fresh].entries()) {
      const refreshed = await tokenAs(DISPATCHER, dispatcherKeys, { grant_type: "refresh_token", refresh_token: presented });
      expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
      expect((decodeJwt(refreshed.body.access_token as string).mission as { id?: string }).id).toBe(missionId);
      expect(countOf(missionId)).toBe(2 + n);
    }
  });
  it("a retry of a Dispatch whose instance lineage grant no longer exists delivers nothing while the instance is active, the recovered delivery and a re-mint alike: refused invalid_grant with neither Mission member, issuing and counting nothing (#2095, D1383 P0)", async () => {
    const templateId = await newTemplate(DISPATCHER);
    const evt = `delivery-evt-${seq++}`;
    const first = await dispatch(templateId, evt);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const missionId = first.body.mission_id as string;
    await as.provider.Grant.adapter.destroy(as.kernel.get(missionId)?.grant_id as string);
    const recovered = await issuedDuring(() => dispatch(templateId, evt));
    lapse(first.body.access_token as string, missionId);
    const reminted = await issuedDuring(() => dispatch(templateId, evt));
    for (const [refused, issued] of [recovered, reminted]) {
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.error).toBe("invalid_grant");
      expect(refused.body.error_description).toBe("the instance's grant is no longer valid");
      expect(refused.body).not.toHaveProperty("mission_error");
      expect(refused.body).not.toHaveProperty("mission_refusal");
      expect(refused.body).not.toHaveProperty("access_token");
      expect(issued).toBe(0);
    }
    expect(countOf(missionId)).toBe(1);
  });
});

describe("each grant a Dispatch makes lives as long as the instance (@spec mission#mission-bound-tokens, mission-template#grant-type, #2095, D1379)", () => {
  /** The stored provider Grant `grantId`, read whatever its expiry. */
  const grantExp = async (grantId: string): Promise<number | undefined> =>
    ((await as.provider.Grant.find(grantId, { ignoreExpiration: true } as never)) as unknown as { exp?: number } | undefined)?.exp;
  /** The first whole second at or after the instance's `expires_at`. */
  const instanceEnd = (missionId: string): number => Math.ceil(Date.parse(as.kernel.get(missionId)?.expires_at as string) / 1000);

  it("a Dispatcher's delivery grant and a self-dispatched instance's lineage grant each end at the instance's expires_at, not at the provider's 14-day Grant default", async () => {
    const delivered = await dispatch(await newTemplate(AGENT), `delivery-evt-${seq++}`);
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    const deliveredMission = delivered.body.mission_id as string;
    const deliveryGrant = issuedUnder(delivered.body.access_token as string) as string;
    expect(as.kernel.missionBoundGrants.resolve(deliveryGrant)?.kind).toBe("dispatch-delivery");
    expect(await grantExp(deliveryGrant)).toBe(instanceEnd(deliveredMission));

    const selfDispatched = await dispatch(await newTemplate(DISPATCHER), `delivery-evt-${seq++}`);
    expect(selfDispatched.status, JSON.stringify(selfDispatched.body)).toBe(200);
    const selfMission = selfDispatched.body.mission_id as string;
    const lineage = as.kernel.get(selfMission)?.grant_id as string;
    expect(issuedUnder(selfDispatched.body.access_token as string)).toBe(lineage);
    expect(await grantExp(lineage)).toBe(instanceEnd(selfMission));
  });
});

describe("a lineage refresh token records the scope its authority projects to, so a refresh naming each resource of the lineage is issued (@spec mission#scope-projection, mission-template#dispatcher-as-agent, mission-base#token-response, #2095, design-q2 L6)", () => {
  /** The scope-only reports resource (config/scope-projection.json). */
  const REPORTS = "http://localhost:4410/api";
  const payments = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } };
  const reports = (actions: string[]) => ({ type: "mission_resource_access", resource: REPORTS, actions });

  /**
   * A self-dispatched instance approved for `entries`, payments and reports in
   * that order, its Dispatch carrying `extra`. The ceiling holds
   * `reports:report.write`, a consequential write, so Bob, holding the
   * approver role, consents for Alice, its one listed Subject (D37, D1498).
   */
  async function selfDispatched(entries: Record<string, unknown>[], extra: Record<string, string> = {}): Promise<{ missionId: string; body: Body }> {
    const template = demoReconciliationTemplate(ISSUER);
    template.recipients = { ...template.recipients, subjects: [{ iss: ISSUER, sub: "alice" }], agents: [DISPATCHER] };
    const created = await fetch(`${ISSUER}/templates`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
      body: JSON.stringify({ ...template, ceiling: [payments, reports(["reports:report.read", "reports:report.write"])], approval_event_id: `delivery-tmpl-${seq++}` }),
    });
    const { template_id } = (await created.json()) as { template_id: string };
    expect(created.status, template_id).toBe(201);
    const res = await tokenAs(DISPATCHER, dispatcherKeys, {
      grant_type: MISSION_DISPATCH_GRANT_TYPE,
      template_id,
      mission_intent: JSON.stringify({
        intent: { goal: "reconcile Acme invoices against the quarterly reports", target_resources: [RESOURCE, REPORTS], expires_at: INTENT_EXP },
      }),
      authorization_details: JSON.stringify(entries),
      dispatch_event_id: `delivery-evt-${seq++}`,
      ...extra,
    });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    return { missionId: res.body.mission_id as string, body: res.body };
  }

  const refresh = (refreshToken: string, params: Record<string, string>) =>
    tokenAs(DISPATCHER, dispatcherKeys, { grant_type: "refresh_token", refresh_token: refreshToken, ...params });
  const stored = async (refreshToken: string) =>
    (await as.provider.RefreshToken.find(refreshToken)) as { scope?: string; resource?: unknown; exp?: number } | undefined;

  /** A refresh naming each resource of the lineage is issued that resource's token; returns the refresh token to present next. */
  async function refreshesEachResource(missionId: string, refreshToken: string, label: string): Promise<string> {
    let presented = refreshToken;
    for (const [resource, scope] of [[REPORTS, undefined], [REPORTS, "reports.read"], [RESOURCE, undefined]] as const) {
      const res = await refresh(presented, { resource, ...(scope ? { scope } : {}) });
      const step = `${label}: ${resource}${scope ? ` scope=${scope}` : ""}`;
      expect(res.status, `${step}: ${JSON.stringify(res.body)}`).toBe(200);
      const token = decodeJwt(res.body.access_token as string);
      expect(token.aud, step).toBe(resource);
      expect((token.mission as { id?: string }).id, step).toBe(missionId);
      expect(new Set((token.authorization_details as { resource?: string }[]).map((e) => e.resource)), step).toEqual(new Set([resource]));
      if (resource === REPORTS) {
        expect(token.scope, step).toBe("reports.read");
        expect(res.body.scope, step).toBe("reports.read");
      } else {
        expect(token.scope, step).toBeUndefined();
        expect(res.body, step).not.toHaveProperty("scope");
      }
      if (typeof res.body.refresh_token === "string") presented = res.body.refresh_token;
    }
    return presented;
  }

  it.each([
    ["payments first", () => [payments, reports(["reports:report.read"])]],
    ["reports first", () => [reports(["reports:report.read"]), payments]],
  ] as const)(
    "%s: the Dispatch's refresh token records both resources and reports.read, and a refresh naming the scope-only reports resource, with or without scope, and one naming the payments resource are each issued, before and after the refresh token rotates",
    async (label, entries) => {
      const { missionId, body } = await selfDispatched(entries());
      const first = body.refresh_token as string;
      const record = await stored(first);
      expect(new Set([record?.resource].flat())).toEqual(new Set([RESOURCE, REPORTS]));
      expect(record?.scope).toBe("reports.read");
      // With several resources, a refresh names the one it needs.
      const unnamed = await refresh(first, {});
      expect(unnamed.status, JSON.stringify(unnamed.body)).toBe(400);
      expect(unnamed.body.error).toBe("invalid_target");
      expect(unnamed.body).not.toHaveProperty("access_token");
      await refreshesEachResource(missionId, first, label);

      // Past 70% of the refresh token's life, a refresh rotates it; the rotated token keeps the record.
      const exp = record?.exp as number;
      controlledClock.advance(Math.ceil((exp - nowS()) * 0.75) * 1000);
      expect(as.kernel.applyExpiry(as.kernel.get(missionId) as never).state).toBe("active");
      const rotating = await refresh(first, { resource: RESOURCE });
      expect(rotating.status, JSON.stringify(rotating.body)).toBe(200);
      const rotated = rotating.body.refresh_token as string;
      expect(typeof rotated).toBe("string");
      expect(rotated).not.toBe(first);
      expect((await stored(rotated))?.scope).toBe("reports.read");
      await refreshesEachResource(missionId, rotated, `${label}, rotated`);
    },
  );

  it("a Dispatch naming a narrower scope is granted it, and its refresh token records that scope, not the lineage's whole projection: a refresh asking for a value the Dispatch did not request is refused invalid_scope", async () => {
    const { missionId, body } = await selfDispatched([reports(["reports:report.read", "reports:report.write"]), payments], { scope: "reports.read" });
    expect(body.scope).toBe("reports.read");
    const refreshToken = body.refresh_token as string;
    expect((await stored(refreshToken))?.scope).toBe("reports.read");
    const wider = await refresh(refreshToken, { resource: REPORTS, scope: "reports.write" });
    expect(wider.status, JSON.stringify(wider.body)).toBe(400);
    expect(wider.body.error).toBe("invalid_scope");
    expect(wider.body).not.toHaveProperty("access_token");
    const inherited = await refresh(refreshToken, { resource: REPORTS });
    expect(inherited.status, JSON.stringify(inherited.body)).toBe(200);
    expect(decodeJwt(inherited.body.access_token as string).scope).toBe("reports.read");
    expect((decodeJwt(inherited.body.access_token as string).mission as { id?: string }).id).toBe(missionId);
  });
});
