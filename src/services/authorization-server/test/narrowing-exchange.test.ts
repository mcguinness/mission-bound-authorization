/**
 * @spec mission-base#exchange, mission#self-exchange (#2095, D1378 ruling 1):
 * the narrowing exchange at the token endpoint. The Mission's client presents
 * a Mission access token it holds and receives one access token for the same
 * Mission, no broader, with no refresh token, counting one derivation; the
 * checks run in the base's order; an operation is selected by a parameter it
 * names or by a verified property of the subject token.
 */
import { browserApprovalHeaders, floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { ApprovalSessionStore } from "../src/index.js";

import type { Server } from "node:http";
import {
  type AuthorityDependencyDeclaration,
  AuthorityDependencyEvidence,
  AuthorityDependencyResolver,
} from "@mission/core";
import { AUTHORITY_DEPENDENCIES, CANONICAL_RESOURCE, parseIdentityState, TOPOLOGY } from "@mission/demo-data";
import { calculateJwkThumbprint, decodeJwt, exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { DESIGNATION_TOKEN_TYPE } from "../src/adapters/delegation-exchange.js";
import { ALL_PROVIDER_CAPABILITIES, buildAuthorizationServer, type BuiltAs, SourceUnavailableError } from "../src/index.js";
import { GateError } from "../src/kernel/kernel.js";
import { delegationWithMatcher, MATCHER_LIST_CASES, MATCHER_REPRODUCTION, WELL_FORMED_MATCHER } from "./malformed-matcher.helper.js";
import {
  asTokenSigningKeyPair,
  BARE_REFUSAL_MEMBERS,
  INVALID_SUBJECT_TOKENS,
  resignWith,
  type SubjectTokenCase,
} from "./subject-possession.helper.js";

/**
 * The controlled clock every component here reads, installed before any
 * import runs (D1091): nothing asserted here moves with the host's date.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

/** The ports this file binds, one per authorization server. */
const PORTS = { main: 15551, dependency: 15552, delegationOnly: 15553 } as const;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const PLAIN = TOPOLOGY.resources.plainRs;
const SUBAGENT = "subagent-invoice-extractor";
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
/** The `Retry-After` seconds the main harness stamps on a `temporarily_unavailable`. */
const RETRY_AFTER_SECONDS = 7;

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Body = Record<string, unknown>;
type Client = "ap-agent" | typeof SUBAGENT;
type Reply = { status: number; body: Body; headers: Headers };

const sessions = new ApprovalSessionStore();

/** One authorization server under test, with its client keys. */
interface Harness {
  as: BuiltAs;
  server: Server;
  issuer: string;
  keys: Map<Client, CryptoKey>;
}

/** The test-held AS access-token signing key, so a test can re-sign a real token's claims. */
let asTokenKey: CryptoKey;
let asTokenJwk: JWK;
const dpop = new Map<Client, Keys>();

/** While set, the harness's authority source is unreachable with this reason (issuance-grant#effective-set-projection). */
let sourceOutage: string | undefined;

async function harness(port: number, options: Record<string, unknown>): Promise<Harness> {
  const issuer = `http://localhost:${port}`;
  const as: BuiltAs = await buildAuthorizationServer({
    issuer,
    authoritySource: {
      effectiveAuthoritySet: (record: Parameters<BuiltAs["kernel"]["effectiveAuthoritySet"]>[0]) => {
        if (sourceOutage !== undefined) throw new SourceUnavailableError(sourceOutage);
        return as.kernel.effectiveAuthoritySet(record);
      },
    },
    testTokenSigningJwk: asTokenJwk,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: sessions,
    designableClients: [SUBAGENT],
    ...options,
  } as never);
  const server = as.provider.listen(port);
  const keys = new Map<Client, CryptoKey>([
    ["ap-agent", (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey],
    [SUBAGENT, (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey],
  ]);
  return { as, server, issuer, keys };
}

const assertion = (h: Harness, client: Client) =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client}-auth` })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(h.issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(h.keys.get(client) as CryptoKey);

async function proof(h: Harness, keys: Keys, extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htu: `${h.issuer}/token`, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

async function token(h: Harness, client: Client, keys: Keys, params: Record<string, string>): Promise<Reply> {
  const send = async (extra: Record<string, unknown> = {}) =>
    fetch(`${h.issuer}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(h, keys, extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await assertion(h, client),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Body, headers: res.headers };
}

function storeCookies(res: Response, jar: Map<string, string>): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}
const cookieHeader = (jar: Map<string, string>) => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");

/** The Mission's payments entry: two actions, delegable to an `ai_agent` sub-agent. */
const payments = () => ({
  type: "mission_resource_access",
  resource: RESOURCE,
  actions: ["payments:invoice.read", "payments:remittance.send"],
  constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  delegation: { max_depth: 2, allowed_delegates: [{ sub_profile: "ai_agent" }] },
});

/**
 * PAR, approval and code exchange as ap-agent: an active Mission and its
 * access token. `also` adds entries (and their targets) beside the payments one.
 */
async function baseMission(
  h: Harness,
  expiresAt: string = FAR_EXP,
  also: { entries: unknown[]; targets: string[] } = { entries: [], targets: [] },
): Promise<{ missionId: string; accessToken: string; refreshToken: string }> {
  const jar = new Map<string, string>();
  const verifier = "narrowing-exchange-verifier-0123456789-0123456789-0123";
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
  const par = await fetch(`${h.issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: "ap-agent",
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Pay Acme invoices", target_resources: [RESOURCE, ...also.targets], expires_at: expiresAt },
      }),
      authorization_details: JSON.stringify([payments(), ...also.entries]),
      client_assertion: await assertion(h, "ap-agent"),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const pushed = (await par.json()) as { request_uri?: string };
  expect(par.status, JSON.stringify(pushed)).toBe(201);
  let res = await fetch(`${h.issuer}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: pushed.request_uri as string })}`, { redirect: "manual" });
  storeCookies(res, jar);
  let location = res.headers.get("location") as string;
  const uid = location.split("/interaction/")[1] as string;
  const decideHeaders = { ...floorApprovalHeaders(sessions, uid, cookieHeader(jar)), "content-type": "application/json" };
  const render_revision = await renderedRevision(h.issuer, uid, decideHeaders);
  res = await fetch(`${h.issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  storeCookies(res, jar);
  location = res.headers.get("location") as string;
  while (location?.startsWith(h.issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader(jar) } });
    storeCookies(res, jar);
    location = res.headers.get("location") as string;
  }
  const code = new URL(location).searchParams.get("code") as string;
  const tok = await token(h, "ap-agent", dpop.get("ap-agent") as Keys, {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
    resource: RESOURCE,
  });
  expect(tok.status, JSON.stringify(tok.body)).toBe(200);
  const accessToken = tok.body.access_token as string;
  return {
    missionId: (decodeJwt(accessToken) as { mission: { id: string } }).mission.id,
    accessToken,
    refreshToken: tok.body.refresh_token as string,
  };
}

interface NarrowOpts {
  /** Extra or replacing request parameters. */
  extra?: Record<string, string>;
  /** Request parameters to leave out. */
  omit?: string[];
  /** The requested entries (sent as `authorization_details`). */
  details?: unknown[];
  client?: Client;
  keys?: Keys;
}

/** A narrowing exchange: `subjectToken` for `resource` RESOURCE, as ap-agent under its own key. */
function narrow(h: Harness, subjectToken: string, o: NarrowOpts = {}): Promise<Reply> {
  const params: Record<string, string> = {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    resource: RESOURCE,
    ...(o.details ? { authorization_details: JSON.stringify(o.details) } : {}),
    ...o.extra,
  };
  for (const p of o.omit ?? []) delete params[p];
  const client = o.client ?? "ap-agent";
  return token(h, client, o.keys ?? (dpop.get(client) as Keys), params);
}

/** A designation: ap-agent names `designee` for the presented token. */
const designate = (h: Harness, subjectToken: string, designee: string = SUBAGENT) =>
  token(h, "ap-agent", dpop.get("ap-agent") as Keys, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: DESIGNATION_TOKEN_TYPE,
    audience: designee,
  });

/** A delegated exchange: the sub-agent redeems the designation for RESOURCE. */
const redeem = (h: Harness, designation: string, extra: Record<string, string> = {}, omit: string[] = []) => {
  const params: Record<string, string> = {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: designation,
    subject_token_type: DESIGNATION_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    resource: RESOURCE,
    ...extra,
  };
  for (const p of omit) delete params[p];
  return token(h, SUBAGENT, dpop.get(SUBAGENT) as Keys, params);
};

const derivations = (h: Harness, missionId: string) => (h.as.kernel.get(missionId) as { derivation_count?: number }).derivation_count ?? 0;
const jktOf = async (keys: Keys) => calculateJwkThumbprint(await exportJWK(keys.publicKey));
const claimsOf = (jwt: string) => decodeJwt(jwt) as Body & { exp: number; mission: unknown; authorization_details: Body[] };

/** A refusal that carries neither Mission member and no token. */
function expectBareRefusal(reply: Reply, status: number, error: string, label = ""): void {
  expect(reply.status, `${label} ${JSON.stringify(reply.body)}`).toBe(status);
  expect(reply.body.error, label).toBe(error);
  expect(reply.body, label).not.toHaveProperty("mission_error");
  expect(reply.body, label).not.toHaveProperty("mission_refusal");
  expect(reply.body, label).not.toHaveProperty("access_token");
  expect(reply.body, label).not.toHaveProperty("refresh_token");
}

/** Make the Mission's stored lifecycle unreadable, and restore it. */
const corruptLifecycle = (h: Harness, missionId: string) =>
  h.as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", missionId);
const restoreLifecycle = (h: Harness, missionId: string) =>
  h.as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(missionId);

/** Run `request` with Date fixed at `atMs`. */
async function at<T>(atMs: number, request: () => Promise<T>): Promise<T> {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(atMs);
  try {
    return await request();
  } finally {
    vi.useRealTimers();
  }
}

let main: Harness;
let delegationOnly: Harness;

beforeAll(async () => {
  const signing = await asTokenSigningKeyPair();
  asTokenKey = signing.privateKey;
  asTokenJwk = (await exportJWK(signing.privateKey)) as JWK;
  for (const c of ["ap-agent", SUBAGENT] as Client[]) dpop.set(c, await generateKeyPair("ES256", { extractable: true }));
  main = await harness(PORTS.main, {
    capabilities: new Set([...ALL_PROVIDER_CAPABILITIES, "delegation"]),
    stateRecoveryRetryAfter: RETRY_AFTER_SECONDS,
  });
  delegationOnly = await harness(PORTS.delegationOnly, { capabilities: new Set(["delegation"]) });
});
afterAll(() => {
  for (const h of [main, delegationOnly]) h?.server.close();
  controlledClock.restore();
});

describe("the narrowing exchange's response (@spec mission-base#exchange, mission#self-exchange, #2095)", () => {
  it("issues one access token for the same Mission and no refresh token: issued_token_type, DPoP-bound to the proof key, the issued entries exactly, the Mission's identifier and expiry, no-store", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const read = (claimsOf(accessToken).authorization_details as Body[]).filter((e) =>
      (e.actions as string[]).includes("payments:invoice.read"),
    );
    expect(read).toHaveLength(1);
    const reply = await narrow(main, accessToken, { details: read });
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    expect(reply.headers.get("cache-control")).toBe("no-store");
    expect(reply.body.issued_token_type).toBe(ACCESS_TOKEN_TOKEN_TYPE);
    expect(reply.body.token_type).toBe("DPoP");
    expect(reply.body).not.toHaveProperty("refresh_token");
    expect(typeof reply.body.expires_in).toBe("number");
    expect(reply.body.expires_in as number).toBeGreaterThan(0);
    const record = main.as.kernel.get(missionId);
    expect(reply.body.mission_id).toBe(missionId);
    expect(reply.body.mission_expires_at).toBe(record?.expires_at);
    expect(reply.body.authorization_details).toEqual(read);
    const issued = claimsOf(reply.body.access_token as string);
    expect(issued.authorization_details).toEqual(read);
    expect(issued.aud).toBe(RESOURCE);
    expect(issued.client_id).toBe("ap-agent");
    expect(issued.mission).toEqual(claimsOf(accessToken).mission);
    expect((issued.cnf as { jkt: string }).jkt).toBe(await jktOf(dpop.get("ap-agent") as Keys));
    expect(issued.act).toBeUndefined();
  });

  it("issues a token that expires no later than the presented token, for the Mission the presented token names", async () => {
    const { accessToken } = await baseMission(main);
    const presented = claimsOf(accessToken);
    // The same token, its expiry 60 s out: shorter than the access-token lifetime.
    const shortLived = await resignWith(accessToken, asTokenKey, (c) => {
      c.exp = (c.iat as number) + 60;
    });
    const reply = await narrow(main, shortLived);
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    const issued = claimsOf(reply.body.access_token as string);
    expect(issued.exp).toBe((presented.iat as number) + 60);
    expect(issued.mission).toEqual(presented.mission);
    // The original token, with its full lifetime, narrows to no later than its own expiry either.
    const full = await narrow(main, accessToken);
    expect(full.status, JSON.stringify(full.body)).toBe(200);
    expect(claimsOf(full.body.access_token as string).exp).toBeLessThanOrEqual(presented.exp);
  });

  it("names its target: with neither resource nor audience, the presented token's own single resource audience; an actor_token is refused invalid_request", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const assigned = await narrow(main, accessToken, { omit: ["resource"] });
    expect(assigned.status, JSON.stringify(assigned.body)).toBe(200);
    expect(claimsOf(assigned.body.access_token as string).aud).toBe(RESOURCE);
    const before = derivations(main, missionId);
    const actor = await narrow(main, accessToken, {
      extra: { actor_token: accessToken, actor_token_type: ACCESS_TOKEN_TOKEN_TYPE },
    });
    expectBareRefusal(actor, 400, "invalid_request", "actor_token");
    expect(actor.body.error_description).toBe("actor_token is not supported on this exchange");
    expect(derivations(main, missionId)).toBe(before);
  });

  it("names its target by audience as by resource: an audience alone is issued for that target; resource and audience naming different targets are refused invalid_target, and an OIDC scope value invalid_scope, each counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const byAudience = await narrow(main, accessToken, { extra: { audience: RESOURCE }, omit: ["resource"] });
    expect(byAudience.status, JSON.stringify(byAudience.body)).toBe(200);
    expect(claimsOf(byAudience.body.access_token as string).aud).toBe(RESOURCE);
    const before = derivations(main, missionId);
    const unequal = await narrow(main, accessToken, { extra: { audience: PLAIN } });
    expectBareRefusal(unequal, 400, "invalid_target", "resource and audience unequal");
    expect(unequal.body.error_description).toBe("resource and audience name different targets");
    const scoped = await narrow(main, accessToken, { extra: { scope: "openid" } });
    expectBareRefusal(scoped, 400, "invalid_scope", "an OIDC scope value");
    expect(derivations(main, missionId)).toBe(before);
  });
});

describe("the narrowing exchange counts one derivation per success (@spec mission-base#exchange, derivation-limits#counted-operations, #2095)", () => {
  it("counts exactly one derivation for each success, a retry included, and returns the count when the token's save fails after it", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const before = derivations(main, missionId);
    expect((await narrow(main, accessToken)).status).toBe(200);
    expect(derivations(main, missionId)).toBe(before + 1);
    // The same request again: a new exchange, counted again (no idempotent replay).
    expect((await narrow(main, accessToken)).status).toBe(200);
    expect(derivations(main, missionId)).toBe(before + 2);
    const save = vi
      .spyOn(main.as.provider.AccessToken.prototype, "save")
      .mockRejectedValueOnce(new Error("storage failure after the count"));
    try {
      const failed = await narrow(main, accessToken);
      expect(failed.status, JSON.stringify(failed.body)).toBeGreaterThanOrEqual(400);
      expect(failed.body).not.toHaveProperty("access_token");
    } finally {
      save.mockRestore();
    }
    expect(derivations(main, missionId)).toBe(before + 2);
  });
});

describe("the narrowing exchange checks in the base's order (@spec mission-base#exchange, #2095)", () => {
  it("issuance gating precedes the token's own validity: an expired token under an ended Mission gets mission_error, the same expired token under an active Mission gets no Mission member", async () => {
    const ended = await baseMission(main);
    const live = await baseMission(main);
    // Each token re-signed with its expiry in the past, its jti kept.
    const expire = (jwt: string) =>
      resignWith(jwt, asTokenKey, (c) => {
        c.exp = (c.iat as number) - 1;
      });
    main.as.kernel.transition(ended.missionId, "revoke");
    const revoked = await narrow(main, await expire(ended.accessToken));
    expect(revoked.status, JSON.stringify(revoked.body)).toBe(400);
    expect(revoked.body.error).toBe("invalid_request");
    expect(revoked.body.mission_error).toBe("revoked");
    expect(revoked.body).not.toHaveProperty("access_token");

    const before = derivations(main, live.missionId);
    const expired = await narrow(main, await expire(live.accessToken));
    expectBareRefusal(expired, 400, "invalid_request", "expired token, active Mission");
    expect(derivations(main, live.missionId)).toBe(before);

    // A Mission whose expires_at has passed ends `expired`, and that answers first too.
    const lapsed = await baseMission(main);
    main.as.kernel.db.prepare("UPDATE missions SET expires_at = ? WHERE id = ?").run("2026-01-01T00:00:00Z", lapsed.missionId);
    const past = await narrow(main, await expire(lapsed.accessToken));
    expect(past.status, JSON.stringify(past.body)).toBe(400);
    expect(past.body.error).toBe("invalid_request");
    expect(past.body.mission_error).toBe("expired");
  });

  it("the subset rule's member and matcher refusals wait for issuance gating and the token's own validity: under an ended Mission a request carrying locations, an unsupported member or a malformed matcher gets mission_error, and with an expired token under an active Mission it is refused invalid_request with no Mission member (#2096, D1405)", async () => {
    const expire = (jwt: string) =>
      resignWith(jwt, asTokenKey, (c) => {
        c.exp = (c.iat as number) - 1;
      });
    const faults: ReadonlyArray<readonly [string, (e: Body) => Body]> = [
      ["locations", (e) => ({ ...e, locations: [RESOURCE] })],
      ["an unsupported member", (e) => ({ ...e, invoice_ids: ["INV-7"] })],
      ["a malformed matcher", (e) => ({ ...e, delegation: delegationWithMatcher(MATCHER_REPRODUCTION, (MATCHER_LIST_CASES[0] as (typeof MATCHER_LIST_CASES)[number])[0]) })],
    ];
    for (const [label, fault] of faults) {
      const ended = await baseMission(main);
      const endedRequest = entriesWith(ended.accessToken, "payments:invoice.read").map(fault);
      main.as.kernel.transition(ended.missionId, "revoke");
      const revoked = await narrow(main, ended.accessToken, { details: endedRequest });
      expect(revoked.status, `${label} ${JSON.stringify(revoked.body)}`).toBe(400);
      expect(revoked.body.error, label).toBe("invalid_request");
      expect(revoked.body.mission_error, label).toBe("revoked");
      expect(revoked.body, label).not.toHaveProperty("access_token");

      const live = await baseMission(main);
      const liveRequest = entriesWith(live.accessToken, "payments:invoice.read").map(fault);
      const before = derivations(main, live.missionId);
      const expired = await narrow(main, await expire(live.accessToken), { details: liveRequest });
      expectBareRefusal(expired, 400, "invalid_request", `${label}, expired token, active Mission`);
      // Control: with the token valid, the same request reaches the subset rule's step and is refused there.
      const refused = await narrow(main, live.accessToken, { details: liveRequest });
      expectBareRefusal(refused, 400, "invalid_authorization_details", `${label}, valid token`);
      expect(derivations(main, live.missionId)).toBe(before);
    }
  });

  it("a Mission still active with under one second left is refused invalid_request with neither Mission member, a token-lifetime condition (D1384 G); a presented token with under one second left, under a live Mission, is refused with no Mission member", async () => {
    // A Mission expires_at at a whole second plus 500 ms, 30 s out.
    const expiryMs = (Math.floor(Date.now() / 1000) + 30) * 1000 + 500;
    const short = await baseMission(main, new Date(expiryMs).toISOString());
    const shortBefore = derivations(main, short.missionId);
    const lastSecond = await at(expiryMs - 900, () => narrow(main, short.accessToken));
    expect(lastSecond.status, JSON.stringify(lastSecond.body)).toBe(400);
    expect(lastSecond.body.error).toBe("invalid_request");
    expect(lastSecond.body).not.toHaveProperty("mission_error");
    expect(lastSecond.body).not.toHaveProperty("mission_refusal");
    expect(lastSecond.body.error_description).toContain("no token lifetime fits");
    expect(lastSecond.body).not.toHaveProperty("access_token");
    expect(lastSecond.body).not.toHaveProperty("refresh_token");
    expect(main.as.kernel.get(short.missionId)?.state).toBe("active");
    expect(derivations(main, short.missionId)).toBe(shortBefore);

    const { missionId, accessToken } = await baseMission(main);
    const exp = claimsOf(accessToken).exp;
    const before = derivations(main, missionId);
    const tokenLastSecond = await at(exp * 1000 - 500, () => narrow(main, accessToken));
    expectBareRefusal(tokenLastSecond, 400, "invalid_request", "token under one second");
    expect(derivations(main, missionId)).toBe(before);
    // With a second and a half left, the token narrows and the result expires with it.
    const inTime = await at(exp * 1000 - 1_500, () => narrow(main, accessToken));
    expect(inTime.status, JSON.stringify(inTime.body)).toBe(200);
    expect(claimsOf(inTime.body.access_token as string).exp).toBe(exp);
  });

  it("a presented token whose issuance is not recorded for the Mission it names is refused invalid_request with no Mission member, counting nothing", async () => {
    const own = await baseMission(main);
    const other = await baseMission(main);
    const before = derivations(main, own.missionId);
    // Signed by this AS, naming its own Mission: one under a jti never issued,
    // one under the jti of another Mission's token.
    const unissued = await resignWith(own.accessToken, asTokenKey, (c) => {
      c.jti = crypto.randomUUID();
    });
    const borrowed = await resignWith(own.accessToken, asTokenKey, (c) => {
      c.jti = claimsOf(other.accessToken).jti;
    });
    for (const [label, subject] of [
      ["unissued jti", unissued],
      ["another Mission's jti", borrowed],
    ] as const) {
      const reply = await narrow(main, subject);
      expectBareRefusal(reply, 400, "invalid_request", label);
      expect(reply.body.error_description, label).toMatch(/issuance is not recorded for its Mission/);
    }
    expect(derivations(main, own.missionId)).toBe(before);
    expect((await narrow(main, own.accessToken)).status).toBe(200);
  });

  it("a stored lifecycle the AS cannot read is refused 503 temporarily_unavailable with neither Mission member, counting nothing, at the narrowing, the designation and the delegated exchange; once readable, each is served", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const designation = await designate(main, accessToken);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const before = derivations(main, missionId);
    corruptLifecycle(main, missionId);
    try {
      for (const [label, request] of [
        ["narrowing", () => narrow(main, accessToken)],
        ["designation", () => designate(main, accessToken)],
        ["delegated", () => redeem(main, designation.body.access_token as string)],
      ] as const) {
        const reply = await request();
        expectBareRefusal(reply, 503, "temporarily_unavailable", label);
        expect(reply.headers.get("retry-after"), label).not.toBeNull();
      }
    } finally {
      restoreLifecycle(main, missionId);
    }
    expect(derivations(main, missionId)).toBe(before);
    expect((await narrow(main, accessToken)).status).toBe(200);
    expect((await redeem(main, designation.body.access_token as string)).status).toBe(200);
  });
});

describe("the access-token exchange's selection (@spec mission-base#exchange, #2095)", () => {
  it("an access-token subject with requested_token_type omitted is a narrowing exchange; one requesting another token type is refused invalid_request", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const omitted = await narrow(main, accessToken, { omit: ["requested_token_type"] });
    expect(omitted.status, JSON.stringify(omitted.body)).toBe(200);
    expect(omitted.body.issued_token_type).toBe(ACCESS_TOKEN_TOKEN_TYPE);
    expect(omitted.body).not.toHaveProperty("refresh_token");
    const before = derivations(main, missionId);
    for (const type of ["urn:ietf:params:oauth:token-type:id_token", "urn:ietf:params:oauth:token-type:saml2"]) {
      const other = await narrow(main, accessToken, { extra: { requested_token_type: type } });
      expectBareRefusal(other, 400, "invalid_request", type);
      expect(other.body.error_description, type).toMatch(/token type this exchange does not issue/);
    }
    expect(derivations(main, missionId)).toBe(before);
  });

  it("a subject_token_type naming a type that is neither an access token nor one this AS supports is refused invalid_request, counting nothing, though the subject token is the Mission's own access token (#2095, D1386)", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const before = derivations(main, missionId);
    for (const type of ["urn:ietf:params:oauth:token-type:saml2", "urn:ietf:params:oauth:token-type:id_token"]) {
      const other = await narrow(main, accessToken, { extra: { subject_token_type: type } });
      expectBareRefusal(other, 400, "invalid_request", type);
    }
    expect(derivations(main, missionId)).toBe(before);
    expect((await narrow(main, accessToken)).status).toBe(200);
  });

  it("the designation token type as subject_token_type selects the delegated exchange, with or without requested_token_type; with an Expansion parameter too, the request is refused invalid_request, counting nothing (#2095, D1386)", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const designation = (await designate(main, accessToken)).body.access_token as string;
    const delegated = await redeem(main, designation);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(claimsOf(delegated.body.access_token as string).act).toMatchObject({ sub: SUBAGENT });
    const untyped = await redeem(main, designation, {}, ["requested_token_type"]);
    expect(untyped.status, JSON.stringify(untyped.body)).toBe(200);
    expect(claimsOf(untyped.body.access_token as string).act).toMatchObject({ sub: SUBAGENT });
    const before = derivations(main, missionId);
    const missions = main.as.kernel.allMissions().length;
    for (const [param, value] of [
      ["mission_intent", JSON.stringify({ intent: { goal: "More", target_resources: [RESOURCE] } })],
      ["creation_request_id", crypto.randomUUID()],
      ["predecessor", missionId],
      ["deferral_code", "dc_unknown"],
    ] as const) {
      const both = await redeem(main, designation, { [param]: value });
      expectBareRefusal(both, 400, "invalid_request", param);
      expect(both.body.error_description, param).toBe(`a delegated exchange cannot be combined with ${param}`);
    }
    expect(derivations(main, missionId)).toBe(before);
    expect(main.as.kernel.allMissions().length).toBe(missions);
  });

  it("an operation this deployment recognizes but does not serve is refused invalid_request before anything is read or counted", async () => {
    const { missionId, accessToken } = await baseMission(delegationOnly);
    const before = derivations(delegationOnly, missionId);
    const missions = delegationOnly.as.kernel.allMissions().length;
    const expansion = await narrow(delegationOnly, accessToken, {
      extra: {
        mission_intent: JSON.stringify({ intent: { goal: "More", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
        creation_request_id: crypto.randomUUID(),
      },
      omit: ["resource"],
    });
    expectBareRefusal(expansion, 400, "invalid_request", "expansion off");
    expect(expansion.body.error_description).toMatch(/\(expansion\) is not enabled/);
    expect(derivations(delegationOnly, missionId)).toBe(before);
    expect(delegationOnly.as.kernel.allMissions().length).toBe(missions);
    expect(delegationOnly.as.kernel.get(missionId)?.state).toBe("active");
  });

  it("a token the narrowing exchange issued is designatable: its issuance is the Mission's origin, at depth 0", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const narrowed = await narrow(main, accessToken);
    expect(narrowed.status, JSON.stringify(narrowed.body)).toBe(200);
    const narrowedToken = narrowed.body.access_token as string;
    const issuance = main.as.tokenIssuanceStore.resolve(main.issuer, claimsOf(narrowedToken).jti as string);
    expect(issuance).toMatchObject({ missionId, depth: 0, chain: [] });
    const designation = await designate(main, narrowedToken);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const delegated = await redeem(main, designation.body.access_token as string);
    expect(delegated.status, JSON.stringify(delegated.body)).toBe(200);
    expect(claimsOf(delegated.body.access_token as string).act).toMatchObject({ sub: SUBAGENT });
  });

  it("an Expansion request naming an audience is refused invalid_request, creating and counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const before = derivations(main, missionId);
    const missions = main.as.kernel.allMissions().length;
    // With requested_token_type access_token, and with it omitted.
    for (const omit of [["resource"], ["resource", "requested_token_type"]]) {
      const res = await narrow(main, accessToken, {
        extra: {
          audience: RESOURCE,
          mission_intent: JSON.stringify({ intent: { goal: "More", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
          creation_request_id: crypto.randomUUID(),
          // Complete enough that, without the audience, the Expansion would proceed to its deferral.
          completion_mode: "deferred",
        },
        omit,
      });
      expectBareRefusal(res, 400, "invalid_request", `expansion with audience, omitting ${omit.join(", ")}`);
      expect(res.body.error_description).toBe("an Expansion request names no audience");
    }
    expect(derivations(main, missionId)).toBe(before);
    expect(main.as.kernel.allMissions().length).toBe(missions);
  });

  it("an audience combined with one Expansion parameter alone, mission_intent or creation_request_id, is refused invalid_request; a resource scope value at an audience that consumes authorization_details is refused invalid_scope; each creates and counts nothing", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const before = derivations(main, missionId);
    const missions = main.as.kernel.allMissions().length;
    for (const [param, value] of [
      ["mission_intent", "{}"],
      ["creation_request_id", crypto.randomUUID()],
    ] as const) {
      const res = await narrow(main, accessToken, { extra: { audience: "ap-agent", [param]: value }, omit: ["resource"] });
      expectBareRefusal(res, 400, "invalid_request", `audience with ${param} alone`);
      expect(res.body.error_description, param).toBe("an Expansion request names no audience");
    }
    const scoped = await narrow(main, accessToken, { extra: { audience: RESOURCE, scope: "payments" }, omit: ["resource"] });
    expectBareRefusal(scoped, 400, "invalid_scope", "a resource scope value");
    expect(scoped.body.error_description).toBe(
      `requested scope value payments cannot be granted: audience ${RESOURCE} consumes authorization_details for every entry`,
    );
    expect(derivations(main, missionId)).toBe(before);
    expect(main.as.kernel.allMissions().length).toBe(missions);
  });

  it("an audience naming the requester's own client_id selects no operation: the narrowing exchange refuses it invalid_target, issuing and counting nothing; the same request naming no audience is issued, its authorization_details included", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const before = derivations(main, missionId);
    for (const omit of [["resource"], ["resource", "requested_token_type"]]) {
      const own = await narrow(main, accessToken, { extra: { audience: "ap-agent" }, omit });
      expectBareRefusal(own, 400, "invalid_target", `the requester's own client_id, omitting ${omit.join(", ")}`);
    }
    expect(derivations(main, missionId)).toBe(before);
    const issued = await narrow(main, accessToken, { details: claimsOf(accessToken).authorization_details, omit: ["resource"] });
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    expect(claimsOf(issued.body.access_token as string).aud).toBe(RESOURCE);
    expect(derivations(main, missionId)).toBe(before + 1);
  });

  it("a designation redeemed with an audience naming another target than its resource is refused invalid_target, issuing and counting nothing; with the audience equal to the resource it is redeemed", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const designation = await designate(main, accessToken);
    expect(designation.status, JSON.stringify(designation.body)).toBe(200);
    const before = derivations(main, missionId);
    for (const audience of [SUBAGENT, PLAIN]) {
      const refused = await redeem(main, designation.body.access_token as string, { audience });
      expectBareRefusal(refused, 400, "invalid_target", `audience ${audience}`);
      expect(refused.body.error_description, audience).toBe("resource and audience name different targets");
    }
    expect(derivations(main, missionId)).toBe(before);
    const redeemed = await redeem(main, designation.body.access_token as string, { audience: RESOURCE });
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(claimsOf(redeemed.body.access_token as string).aud).toBe(RESOURCE);
  });
});

/**
 * @spec continuation#transport-async, mission-base#exchange (#2095, D1378
 * ruling 1): a Token Exchange asking for a refresh token family names an
 * operation this AS recognizes and does not serve.
 */
describe("a Token Exchange requesting a refresh token family (@spec continuation#transport-async, mission-base#exchange, #2095)", () => {
  const FAMILY_REFUSED = "request_refresh_token is not supported: a token exchange issues no refresh token";

  it("request_refresh_token, with any value, is refused invalid_request with neither Mission member before the subject token is read: no access or refresh token, no grant, reservation or derivation, and a creation_request_id naming a recorded operation replays nothing", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const keys = dpop.get("ap-agent") as Keys;
    const boundGrants = () =>
      main.as.kernel.missionBoundGrants.db.prepare("SELECT grant_id FROM mission_bound_grants WHERE mission_id = ?").all(missionId).length;
    // A recorded operation under this client: a request that consulted it would replay this outcome.
    const recorded = crypto.randomUUID();
    main.as.creationIdempotency.recordFailure(
      {
        clientId: "ap-agent",
        creationRequestId: recorded,
        op: "async-delegation",
        fingerprint: "sha-256:a-recorded-operation",
        cnfJkt: await jktOf(keys),
        sourceMissionId: missionId,
      },
      { status: 403, body: { error: "access_denied", error_description: "the recorded outcome" } },
    );
    const fresh = crypto.randomUUID();
    const before = derivations(main, missionId);
    const grants = boundGrants();
    const cases: [string, string, NarrowOpts][] = [
      ["true", accessToken, { extra: { request_refresh_token: "true" } }],
      ["false", accessToken, { extra: { request_refresh_token: "false" } }],
      ["a subject token that is no token", "not-a-token", { extra: { request_refresh_token: "true" } }],
      ["with audience", accessToken, { extra: { request_refresh_token: "true", audience: "ap-agent" }, omit: ["resource"] }],
      [
        "with audience and no requested_token_type",
        accessToken,
        { extra: { request_refresh_token: "true", audience: "ap-agent" }, omit: ["resource", "requested_token_type"] },
      ],
      ["with a fresh creation_request_id", accessToken, { extra: { request_refresh_token: "true", creation_request_id: fresh } }],
      ["with a recorded creation_request_id", accessToken, { extra: { request_refresh_token: "true", creation_request_id: recorded } }],
    ];
    for (const [label, subjectToken, o] of cases) {
      const reply = await narrow(main, subjectToken, o);
      expectBareRefusal(reply, 400, "invalid_request", label);
      expect(reply.body.error_description, label).toBe(FAMILY_REFUSED);
      expect(reply.body, label).not.toHaveProperty("refresh_token");
    }
    expect(derivations(main, missionId)).toBe(before);
    expect(boundGrants()).toBe(grants);
    expect(main.as.creationIdempotency.find("ap-agent", fresh)).toBeUndefined();
    expect(main.as.creationIdempotency.find("ap-agent", recorded)?.state).toBe("failed");
  });

  it("a DPoP proof sent with request_refresh_token is checked first: an invalid one is refused invalid_dpop_proof, with neither Mission member", async () => {
    const keys = dpop.get("ap-agent") as Keys;
    const send = async (extra: Record<string, unknown>) =>
      fetch(`${main.issuer}/token`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          dpop: await proof(main, keys, { htu: `${main.issuer}/not-the-token-endpoint`, ...extra }),
        },
        body: new URLSearchParams({
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          request_refresh_token: "true",
          subject_token: "not-a-token",
          subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          resource: RESOURCE,
          client_assertion: await assertion(main, "ap-agent"),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      });
    let res = await send({});
    const nonce = res.headers.get("dpop-nonce");
    if (res.status === 400 && nonce) res = await send({ nonce });
    const body = (await res.json()) as Body;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_dpop_proof");
    expect(body).not.toHaveProperty("mission_error");
    expect(body).not.toHaveProperty("mission_refusal");
    expect(body).not.toHaveProperty("access_token");
  });
});

/** Remove `actions` of RESOURCE, or the whole resource, from the Mission's effective set (a containment event). */
const contain = (h: Harness, missionId: string, actions?: string[]) =>
  h.as.kernel.contain(missionId, {
    event: { type: "tainted_read", source: "https://siem.example/detections", observed_at: new Date().toISOString(), event_id: crypto.randomUUID() },
    remove: [actions === undefined ? { resource: RESOURCE } : { resource: RESOURCE, actions }],
  });

/** The presented token's entries that carry `action`. */
const entriesWith = (jwt: string, action: string) =>
  (claimsOf(jwt).authorization_details as Body[]).filter((e) => (e.actions as string[]).includes(action));

/** Every action the token carries, sorted. */
const actionsOf = (jwt: string) =>
  (claimsOf(jwt).authorization_details as Body[]).flatMap((e) => e.actions as string[]).sort();

/**
 * @spec mission-base#subset, mission#self-exchange rule 2 (#2095): the bound is
 * the subject token's own authority, as the Mission's current effective set
 * narrows it, so a chain of exchanges only narrows.
 */
describe("the narrowing exchange's bound is the presented token's authority (@spec mission-base#subset, mission#self-exchange rule 2, #2095)", () => {
  /** A Mission access token and a narrower token issued from it: invoice.read only. */
  async function narrower(): Promise<{ missionId: string; accessToken: string; refreshToken: string; narrowerToken: string }> {
    const { missionId, accessToken, refreshToken } = await baseMission(main);
    const reply = await narrow(main, accessToken, { details: entriesWith(accessToken, "payments:invoice.read") });
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    const narrowerToken = reply.body.access_token as string;
    expect(actionsOf(narrowerToken)).toEqual(["payments:invoice.read"]);
    return { missionId, accessToken, refreshToken, narrowerToken };
  }

  it("confines an absent request to the presented token's authority, never the Mission's", async () => {
    const { narrowerToken } = await narrower();
    const reply = await narrow(main, narrowerToken);
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    expect(actionsOf(reply.body.access_token as string)).toEqual(["payments:invoice.read"]);
    expect(reply.body.authorization_details).toEqual(claimsOf(narrowerToken).authorization_details);
  });

  it("refuses a request beyond the presented token's authority, though the Mission allows it, counting nothing", async () => {
    const { missionId, accessToken, narrowerToken } = await narrower();
    const before = derivations(main, missionId);
    const full = claimsOf(accessToken).authorization_details as Body[];
    const reply = await narrow(main, narrowerToken, { details: full });
    expectBareRefusal(reply, 400, "invalid_authorization_details", "beyond the presented token");
    expect(reply.body.error_description).toMatch(/exceed the presented token's authority/);
    expect(derivations(main, missionId)).toBe(before);
  });

  it("permits a request within the presented token's authority", async () => {
    const { narrowerToken } = await narrower();
    const requested = claimsOf(narrowerToken).authorization_details as Body[];
    const reply = await narrow(main, narrowerToken, { details: requested });
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    expect(actionsOf(reply.body.access_token as string)).toEqual(["payments:invoice.read"]);
    expect(reply.body.authorization_details).toEqual(requested);
  });

  it("issues none for another audience of the Mission: a token for one audience narrowed to another the Mission approves is refused invalid_target, counting no derivation (@spec mission#token-response, mission#error-mapping, #1503 finding 7, D733)", async () => {
    const reportsRead = { type: "mission_resource_access", resource: PLAIN, actions: ["reports:report.read"] };
    const { missionId, accessToken } = await baseMission(main, FAR_EXP, { entries: [reportsRead], targets: [PLAIN] });
    expect(new Set(main.as.kernel.get(missionId)?.authority_set.map((e) => e.resource))).toEqual(new Set([RESOURCE, PLAIN]));
    // The presented token is the payments audience's: the reports entry does not ride in it.
    expect(new Set(claimsOf(accessToken).authorization_details.map((e) => e.resource))).toEqual(new Set([RESOURCE]));
    const before = derivations(main, missionId);
    const reply = await narrow(main, accessToken, { extra: { resource: PLAIN } });
    expectBareRefusal(reply, 400, "invalid_target");
    expect(reply.body.error_description).toMatch(
      new RegExp(`audience ${PLAIN} is not an original approved audience of any entry the token would carry`),
    );
    expect(derivations(main, missionId)).toBe(before);
  });

  it("narrows an absent request by the Mission's current effective set: a partly contained authority issues the rest, a wholly contained one is refused invalid_grant with neither Mission member and no Retry-After", async () => {
    const { missionId, accessToken, refreshToken, narrowerToken } = await narrower();
    // A sibling narrowed token whose authority the containment leaves whole.
    const siblingReply = await narrow(main, accessToken, { details: entriesWith(accessToken, "payments:remittance.send") });
    expect(siblingReply.status, JSON.stringify(siblingReply.body)).toBe(200);
    const sibling = siblingReply.body.access_token as string;
    expect(actionsOf(sibling)).toEqual(["payments:remittance.send"]);
    contain(main, missionId, ["payments:invoice.read"]);
    // The Mission's effective set is not empty: remittance.send remains.
    const partly = await narrow(main, accessToken);
    expect(partly.status, JSON.stringify(partly.body)).toBe(200);
    expect(actionsOf(partly.body.access_token as string)).toEqual(["payments:remittance.send"]);

    const before = derivations(main, missionId);
    const wholly = await narrow(main, narrowerToken);
    expectBareRefusal(wholly, 400, "invalid_grant", "wholly contained");
    expect(wholly.body.error_description).toMatch(/no longer within the Mission's effective authority/);
    expect(wholly.headers.get("retry-after")).toBeNull();
    expect(derivations(main, missionId)).toBe(before);

    // After the refusal, the sibling token whose authority survives still narrows.
    const siblingAfter = await narrow(main, sibling);
    expect(siblingAfter.status, JSON.stringify(siblingAfter.body)).toBe(200);
    expect(actionsOf(siblingAfter.body.access_token as string)).toEqual(["payments:remittance.send"]);
    // And the Mission's own grant lineage refreshes, without the contained action.
    const lineage = await token(main, "ap-agent", dpop.get("ap-agent") as Keys, { grant_type: "refresh_token", refresh_token: refreshToken });
    expect(lineage.status, JSON.stringify(lineage.body)).toBe(200);
    expect(actionsOf(lineage.body.access_token as string)).toEqual(["payments:remittance.send"]);
    expect((lineage.body.authorization_details as Body[]).flatMap((e) => e.actions as string[])).not.toContain("payments:invoice.read");
  });

  it("refuses a request naming a contained capability the presented token still carries: invalid_authorization_details as exceeding the Mission authority, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(main);
    contain(main, missionId, ["payments:remittance.send"]);
    const before = derivations(main, missionId);
    const reply = await narrow(main, accessToken, { details: entriesWith(accessToken, "payments:remittance.send") });
    expectBareRefusal(reply, 400, "invalid_authorization_details", "contained capability");
    expect(reply.body.error_description).toMatch(/exceed the Mission authority/);
    expect(derivations(main, missionId)).toBe(before);
  });
});

/**
 * @spec mission-base#subset, mission#subset, mission#error-mapping (#1399,
 * #1513, D538, D625; #2095): a requested set is validated whole before any
 * state is read, and issued whole or refused, never trimmed.
 */
describe("the narrowing exchange's requested set is validated and issued whole (@spec mission-base#subset, mission#subset, mission#error-mapping, #2095)", () => {
  it("an absent authorization_details issues the presented token's full authority, which for this single-resource Mission is the Mission's active Authority Set", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const reply = await narrow(main, accessToken);
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    expect(reply.body.authorization_details).toEqual(main.as.kernel.get(missionId)?.authority_set);
    expect(claimsOf(reply.body.access_token as string).authorization_details).toEqual(reply.body.authorization_details);
  });

  it("a requested entry naming no capability_sources is issued with the bindings the Mission records for its actions, exactly and non-empty (@spec capability-binding#capability-source-binding)", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const action = "payments:invoice.read";
    const recorded = (main.as.kernel.get(missionId)?.authority_set ?? [])
      .flatMap((e) => e.capability_sources ?? [])
      .filter((b) => b.action === action);
    expect(recorded.length, "the Mission records a binding for the read action").toBeGreaterThan(0);
    const bare = entriesWith(accessToken, action).map(({ capability_sources: _bindings, ...e }) => e);
    expect(bare).toHaveLength(1);
    expect(bare[0]).not.toHaveProperty("capability_sources");
    const reply = await narrow(main, accessToken, { details: bare });
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    for (const issued of [reply.body.authorization_details as Body[], claimsOf(reply.body.access_token as string).authorization_details]) {
      expect(issued).toHaveLength(1);
      expect(issued[0]?.capability_sources).toEqual(recorded);
    }
  });

  it.each([
    ["locations", [[], [RESOURCE]], /locations must be absent/],
    ["an unsupported member", [["INV-7"], []], /invoice_ids is not a supported member/],
  ] as const)(
    "a requested entry carrying %s is refused invalid_authorization_details, with no token and no count; the same entry without it is issued",
    async (label, values, description) => {
      const { missionId, accessToken } = await baseMission(main);
      const read = entriesWith(accessToken, "payments:invoice.read");
      const member = label === "locations" ? "locations" : "invoice_ids";
      for (const value of values) {
        const before = derivations(main, missionId);
        const reply = await narrow(main, accessToken, { details: read.map((e) => ({ ...e, [member]: value })) });
        expectBareRefusal(reply, 400, "invalid_authorization_details", `${label} ${JSON.stringify(value)}`);
        expect(reply.body.error_description).toMatch(description);
        expect(derivations(main, missionId)).toBe(before);
      }
      expect((await narrow(main, accessToken, { details: read })).status).toBe(200);
    },
  );

  it("a requested entry whose delegate matcher carries an unrecognized member is refused invalid_authorization_details, with no token and no count; a well-formed matcher is issued", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const read = entriesWith(accessToken, "payments:invoice.read");
    for (const [list, description] of MATCHER_LIST_CASES) {
      const before = derivations(main, missionId);
      const reply = await narrow(main, accessToken, {
        details: read.map((e) => ({ ...e, delegation: delegationWithMatcher(MATCHER_REPRODUCTION, list) })),
      });
      expectBareRefusal(reply, 400, "invalid_authorization_details", list);
      expect(reply.body.error_description).toBe(description);
      expect(derivations(main, missionId)).toBe(before);
    }
    // Positive control: with a well-formed matcher in either list, the same request is issued.
    for (const [list] of MATCHER_LIST_CASES) {
      const wellFormed = await narrow(main, accessToken, {
        details: read.map((e) => ({ ...e, delegation: delegationWithMatcher(WELL_FORMED_MATCHER, list) })),
      });
      expect(wellFormed.status, `${list} ${JSON.stringify(wellFormed.body)}`).toBe(200);
    }
  });

  it("each vector the projection cannot issue whole is refused invalid_authorization_details, with no token and no count; the whole request is issued", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const [read] = entriesWith(accessToken, "payments:invoice.read") as [Body];
    const [remit] = entriesWith(accessToken, "payments:remittance.send") as [Body];
    const limits = remit.constraints as Body;
    const WHOLE = "requested authorization_details cannot be issued whole";
    const cases: Array<[Body, string]> = [
      // A capability_sources binding the Mission does not record for the action.
      [{ ...remit, capability_sources: [{ action: "payments:remittance.send" }] }, WHOLE],
      // A max_amount that is not a decimal: the subset check against the presented token refuses it first.
      [
        { ...remit, constraints: { ...limits, max_amount: { amount: "abc", currency: "USD" } } },
        "requested authorization_details exceed the presented token's authority",
      ],
      // An empty vendor list under the vendors-constrained grant.
      [{ ...remit, constraints: { ...limits, vendors: [] } }, WHOLE],
    ];
    for (const [poisoned, description] of cases) {
      const before = derivations(main, missionId);
      const reply = await narrow(main, accessToken, { details: [read, poisoned] });
      expectBareRefusal(reply, 400, "invalid_authorization_details", JSON.stringify(poisoned));
      expect(reply.body.error_description).toBe(description);
      expect(derivations(main, missionId)).toBe(before);
    }
    const whole = await narrow(main, accessToken, { details: [read, remit] });
    expect(whole.status, JSON.stringify(whole.body)).toBe(200);
    expect(actionsOf(whole.body.access_token as string)).toEqual(["payments:invoice.read", "payments:remittance.send"]);
  });

  it("an entry the projection drops is refused beside an overlapping entry that is issued; the recorded binding is issued", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const [read] = entriesWith(accessToken, "payments:invoice.read") as [Body];
    const recorded = ((read.capability_sources as Body[]) ?? []).find((b) => b.action === "payments:invoice.read");
    expect(recorded, "the token carries the recorded binding for the read action").toBeDefined();
    const narrower = { ...(read.constraints as Body), max_amount: { amount: "100.00", currency: "USD" } };
    const cases: Body[] = [
      // The recorded binding with another definition's digest.
      { ...read, constraints: narrower, capability_sources: [{ ...recorded, source_digest: `sha-256:${"A".repeat(43)}` }] },
      // An empty vendor list, which the kept entry's vendors cover.
      { ...read, constraints: { ...(read.constraints as Body), vendors: [] } },
    ];
    for (const poisoned of cases) {
      for (const details of [[poisoned], [read, poisoned]]) {
        const before = derivations(main, missionId);
        const reply = await narrow(main, accessToken, { details });
        expectBareRefusal(reply, 400, "invalid_authorization_details", JSON.stringify(details));
        expect(reply.body.error_description).toBe("requested authorization_details cannot be issued whole");
        expect(derivations(main, missionId)).toBe(before);
      }
    }
    const named = { ...read, constraints: narrower, capability_sources: [recorded] };
    const ok = await narrow(main, accessToken, { details: [read, named] });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    expect(ok.body.authorization_details).toHaveLength(2);
    for (const entry of ok.body.authorization_details as Body[]) expect(entry.capability_sources).toEqual([recorded]);
  });

  it("an authority source the AS cannot reach is refused 503 temporarily_unavailable with Retry-After and neither Mission member, counting nothing; the same request then succeeds", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const before = derivations(main, missionId);
    sourceOutage = "mission status source returned a rolled-back state version";
    let reply: Reply;
    try {
      reply = await narrow(main, accessToken);
    } finally {
      sourceOutage = undefined;
    }
    expectBareRefusal(reply, 503, "temporarily_unavailable", "source outage");
    expect(reply.body.error_description).toMatch(/rolled-back/);
    expect(reply.headers.get("retry-after")).not.toBeNull();
    expect(reply.headers.get("retry-after")).toBe(String(RETRY_AFTER_SECONDS));
    expect(derivations(main, missionId)).toBe(before);
    const retry = await narrow(main, accessToken);
    expect(retry.status, JSON.stringify(retry.body)).toBe(200);
    expect(retry.body).not.toHaveProperty("refresh_token");
  });
});

/**
 * @spec mission-base#exchange, mission#issuance-gating (#2095, #1179, #935):
 * a refusal at the narrowing's counted derivation carries the Mission member
 * its cause names and leaves the count as it was.
 */
describe("the narrowing exchange's counted derivation refusals (@spec mission-base#gating, mission#issuance-gating, #2095)", () => {
  it.each([
    ["the derivation limit", "derivation_cap_exhausted", undefined, "mission_refusal", "derivations_exhausted"],
    ["a revocation committed at the count", "mission_not_active", "revoke", "mission_error", "revoked"],
    ["a suspension committed at the count", "mission_not_active", "suspend", "mission_refusal", "suspended"],
    ["the Mission expiring between the early check and the count", "mission_expired", undefined, "mission_error", "expired"],
  ] as const)(
    "%s is refused invalid_request with its Mission member, no token, and no count",
    async (_label, reason, transition, member, value) => {
      const { missionId, accessToken } = await baseMission(main);
      const before = derivations(main, missionId);
      const gate = vi.spyOn(main.as.kernel, "gateDerivation").mockImplementationOnce((id: string) => {
        if (transition) main.as.kernel.transition(id, transition);
        throw new GateError(reason, `injected at the count: ${reason}`);
      });
      try {
        const reply = await narrow(main, accessToken);
        expect(gate).toHaveBeenCalled();
        expect(reply.status, JSON.stringify(reply.body)).toBe(400);
        expect(reply.body.error).toBe("invalid_request");
        expect(reply.body[member]).toBe(value);
        expect(reply.body).not.toHaveProperty(member === "mission_error" ? "mission_refusal" : "mission_error");
        expect(reply.body).not.toHaveProperty("access_token");
        expect(reply.body).not.toHaveProperty("refresh_token");
      } finally {
        gate.mockRestore();
      }
      expect(derivations(main, missionId)).toBe(before);
    },
  );
});

/**
 * @spec runtime#input-authority-dependency, mission-base#gating (#2095, D1378
 * ruling 5): at the designation's and the delegated exchange's counted
 * derivation, a dependency failure known to the AS refuses `invalid_request`
 * (a Token Exchange, RFC 8693 Section 2.2.2), and one it cannot establish
 * 503, each with neither Mission member. The kernel gate's answer is injected
 * at the count.
 */
describe("ruling 5 at the designation and the delegated exchange (@spec runtime#input-authority-dependency, mission-base#gating, #2095)", () => {
  it.each([
    ["designation", "withdrawn", 400, "invalid_request"],
    ["designation", "stale", 503, "temporarily_unavailable"],
    ["delegated exchange", "withdrawn", 400, "invalid_request"],
    ["delegated exchange", "stale", 503, "temporarily_unavailable"],
  ] as const)("the %s refuses a %s dependency %i %s with neither Mission member", async (operation, failure, status, error) => {
    const { missionId, accessToken } = await baseMission(main);
    const designation = operation === "delegated exchange" ? ((await designate(main, accessToken)).body.access_token as string) : "";
    const before = derivations(main, missionId);
    const gate = vi.spyOn(main.as.kernel, "gateDerivation").mockImplementationOnce(() => {
      throw new GateError("authority_dependency", `injected: the dependency is ${failure}`, failure);
    });
    try {
      const reply = operation === "designation" ? await designate(main, accessToken) : await redeem(main, designation);
      expect(gate).toHaveBeenCalled();
      expectBareRefusal(reply, status, error, `${operation} ${failure}`);
    } finally {
      gate.mockRestore();
    }
    expect(derivations(main, missionId)).toBe(before);
    expect(main.as.kernel.get(missionId)?.state).toBe("active");
  });
});

/** The narrowing exchange's own subject_token cases beyond the shared possession check's. */
const NARROWING_SUBJECT_TOKENS: readonly SubjectTokenCase[] = [
  ...INVALID_SUBJECT_TOKENS,
  [
    "a subject_token issued to another client",
    (token, key) => resignWith(token, key, (c) => { c.client_id = SUBAGENT; }),
    "not issued to the requesting client",
  ],
  [
    "a subject_token without readable authorization_details",
    (token, key) => resignWith(token, key, (c) => delete c.authorization_details),
    "no readable authorization_details",
  ],
];

/**
 * @spec mission-base#exchange steps 1 to 3 (#2095, RFC 8693 Section 2.2.2): an
 * unverifiable or unacceptable subject token, or one the client does not
 * hold, is refused invalid_request with no Mission member, before any Mission
 * state is read or counted.
 */
describe("invalid or unacceptable subject tokens at the narrowing exchange (@spec mission-base#exchange, RFC 8693 Section 2.2.2, #2095)", () => {
  it.each(NARROWING_SUBJECT_TOKENS)(
    "refuses %s with invalid_request, no Mission diagnostic and no count",
    async (_name, make, description) => {
      const { missionId, accessToken } = await baseMission(main);
      const before = derivations(main, missionId);
      const reply = await narrow(main, await make(accessToken, asTokenKey));
      expect(reply.status, JSON.stringify(reply.body)).toBe(400);
      expect(reply.body.error).toBe("invalid_request");
      expect(reply.body.error_description).toContain(description);
      expect(Object.keys(reply.body).sort()).toEqual([...BARE_REFUSAL_MEMBERS]);
      expect(derivations(main, missionId)).toBe(before);
    },
  );

  it("refuses a proof of possession under a key other than the subject token's: invalid_request, no token, no count; under the token's own key the same request is issued", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const before = derivations(main, missionId);
    const other = await generateKeyPair("ES256", { extractable: true });
    const reply = await narrow(main, accessToken, { keys: other });
    expectBareRefusal(reply, 400, "invalid_request", "another key");
    expect(reply.body.error_description).toMatch(/does not match the subject_token confirmation key/);
    expect(derivations(main, missionId)).toBe(before);
    expect((await narrow(main, accessToken)).status).toBe(200);
  });

  it("refuses a client presenting a token issued to another client, though it holds the token's key: invalid_request, no Mission member and no count", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const before = derivations(main, missionId);
    const reply = await narrow(main, accessToken, { client: SUBAGENT, keys: dpop.get("ap-agent") as Keys });
    expectBareRefusal(reply, 400, "invalid_request", "another client");
    expect(reply.body.error_description).toContain("not issued to the requesting client");
    expect(derivations(main, missionId)).toBe(before);
  });

  it("refuses an invalid DPoP proof invalid_dpop_proof before the subject token is read, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const before = derivations(main, missionId);
    const keys = dpop.get("ap-agent") as Keys;
    const send = async (subjectToken: string, extra: Record<string, unknown>) =>
      fetch(`${main.issuer}/token`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          dpop: await proof(main, keys, { htu: `${main.issuer}/not-the-token-endpoint`, ...extra }),
        },
        body: new URLSearchParams({
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: subjectToken,
          subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          resource: RESOURCE,
          client_assertion: await assertion(main, "ap-agent"),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      });
    // The Mission access token, and a subject token that is no token at all:
    // the proof answers first either way.
    for (const subjectToken of [accessToken, "not-a-token"]) {
      let res = await send(subjectToken, {});
      const nonce = res.headers.get("dpop-nonce");
      if (res.status === 400 && nonce) res = await send(subjectToken, { nonce });
      const body = (await res.json()) as Body;
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_dpop_proof");
      expect(body).not.toHaveProperty("mission_error");
      expect(body).not.toHaveProperty("mission_refusal");
      expect(body).not.toHaveProperty("access_token");
    }
    expect(derivations(main, missionId)).toBe(before);
  });

  it("is open only to the Mission's approved agent: a token naming a Mission whose record names another client is refused invalid_request", async () => {
    const { missionId, accessToken } = await baseMission(main);
    main.as.kernel.db.prepare("UPDATE missions SET client_id = ? WHERE id = ?").run("another-approved-agent", missionId);
    const before = derivations(main, missionId);
    const reply = await narrow(main, accessToken);
    expectBareRefusal(reply, 400, "invalid_request", "approved agent");
    expect(reply.body.error_description).toContain("approved agent");
    expect(derivations(main, missionId)).toBe(before);
  });
});

/**
 * @spec mission-base#exchange step 4, mission#issuance-gating (#2095, #1179):
 * issuance gating after possession, with the Mission member its refusal carries.
 */
describe("the narrowing exchange's lifecycle and limit refusals (@spec mission-base#gating, mission#issuance-gating, #2095)", () => {
  it.each([
    ["suspend", "mission_refusal", "suspended", /is suspended/, "suspended"],
    ["revoke", "mission_error", "revoked", /is terminated/, "terminated (revoked)"],
  ] as const)(
    "a Mission after %s is refused invalid_request with its Mission member, no token and no count; a proof under another key is refused at possession first, with no member",
    async (operation, member, value, description, state) => {
      const { missionId, accessToken } = await baseMission(main);
      main.as.kernel.transition(missionId, operation);
      const before = derivations(main, missionId);
      const reply = await narrow(main, accessToken);
      expect(reply.status, JSON.stringify(reply.body)).toBe(400);
      expect(reply.body.error).toBe("invalid_request");
      expect(reply.body[member]).toBe(value);
      // A suspended Mission continues: no mission_error. A revoked one has ended: no mission_refusal.
      expect(reply.body).not.toHaveProperty(member === "mission_error" ? "mission_refusal" : "mission_error");
      expect(reply.body.error_description).toMatch(description);
      expect(reply.body.error_description).toBe(`mission ${missionId} is ${state}`);
      expect(reply.body).not.toHaveProperty("access_token");
      expect(reply.body).not.toHaveProperty("refresh_token");
      const otherKey = await narrow(main, accessToken, { keys: await generateKeyPair("ES256", { extractable: true }) });
      expectBareRefusal(otherKey, 400, "invalid_request", `${operation}, another key`);
      expect(otherKey.body.error_description).toMatch(/does not match the subject_token confirmation key/);
      expect(derivations(main, missionId)).toBe(before);
    },
  );

  it("a Mission at its derivation limit is refused invalid_request with mission_refusal derivations_exhausted, a limit and not a lifecycle refusal, counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(main);
    const count = derivations(main, missionId) as number;
    main.as.kernel.db.prepare("UPDATE missions SET derivation_limit = ? WHERE id = ?").run(count, missionId);
    const reply = await narrow(main, accessToken);
    expect(reply.status, JSON.stringify(reply.body)).toBe(400);
    expect(reply.body.error).toBe("invalid_request");
    expect(reply.body.mission_refusal).toBe("derivations_exhausted");
    expect(reply.body).not.toHaveProperty("mission_error");
    expect(reply.body).not.toHaveProperty("access_token");
    expect(reply.body).not.toHaveProperty("refresh_token");
    expect(main.as.kernel.get(missionId)?.state).toBe("active");
    expect(derivations(main, missionId)).toBe(count);
  });

  it("a Mission whose effective set is empty, its whole resource contained, is refused invalid_grant at issuance gating with neither Mission member and no Retry-After, before the subset rule, issuing and counting nothing", async () => {
    const { missionId, accessToken } = await baseMission(main);
    contain(main, missionId);
    expect(main.as.kernel.effectiveAuthoritySet(main.as.kernel.get(missionId) as never)).toEqual([]);
    const before = derivations(main, missionId);
    // With no request, and with a request the subset rule would refuse as exceeding the Mission authority.
    for (const [label, o] of [
      ["no request", {}],
      ["a request", { details: entriesWith(accessToken, "payments:invoice.read") }],
    ] as const) {
      const check = vi.spyOn(main.as.kernel, "checkDerivation");
      try {
        const reply = await narrow(main, accessToken, o);
        expectBareRefusal(reply, 400, "invalid_grant", label);
        // The issuance gate's refusal, not the subset rule's.
        expect(reply.body.error_description, label).toBe("grant request is invalid");
        expect(reply.headers.get("retry-after"), label).toBeNull();
        const gated = check.mock.results.at(-1);
        expect(gated?.type, label).toBe("throw");
        expect((gated?.value as GateError).reason, label).toBe("authority_contained");
      } finally {
        check.mockRestore();
      }
    }
    expect(derivations(main, missionId)).toBe(before);
  });

  it("issues a token that expires no later than the Mission: on a 60 s Mission, exp is at most floor(expires_at) and in the future", async () => {
    const expiresAt = new Date(Date.now() + 60_000).toISOString();
    const { missionId, accessToken } = await baseMission(main, expiresAt);
    // The Mission's expiry moves 30 s earlier than the presented token's, so
    // the Mission, not the token, is the binding bound.
    const earlier = new Date(Date.now() + 30_000).toISOString();
    main.as.kernel.db.prepare("UPDATE missions SET expires_at = ? WHERE id = ?").run(earlier, missionId);
    expect(claimsOf(accessToken).exp as number).toBeGreaterThan(Math.floor(Date.parse(earlier) / 1000));
    const reply = await narrow(main, accessToken);
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    const exp = claimsOf(reply.body.access_token as string).exp as number;
    expect(exp).toBeLessThanOrEqual(Math.floor(Date.parse(main.as.kernel.get(missionId)?.expires_at as string) / 1000));
    expect(exp).toBeGreaterThan(Math.floor(Date.now() / 1000));
  });
});

/**
 * @spec runtime#input-authority-dependency, mission-base#gating (#2095, D1378
 * ruling 5): a dependency known to have failed refuses `invalid_request` (a
 * Token Exchange, RFC 8693 Section 2.2.2), state the AS cannot establish 503;
 * both at issuance gating, before the subset rule.
 */
describe("the narrowing exchange under a declared authority dependency (@spec runtime#input-authority-dependency, mission-base#gating, #2095)", () => {
  const SHIPPED = [{ sub: "alice" }, { sub: "bob" }, { sub: "dana" }];
  const VERIFIER = "narrowing-dependency-verifier-0123456789-0123456789-01";
  let source: unknown = SHIPPED;
  /** The resolver's own clock, apart from Date. */
  let readAtMs = Date.now();
  const resolver = new AuthorityDependencyResolver({
    issuer: `http://localhost:${PORTS.dependency}`,
    read: async () => {
      if (source instanceof Error) throw source;
      return source;
    },
    parse: (raw) => parseIdentityState(raw),
    now: () => readAtMs,
  });
  const observe = async (records: unknown) => {
    source = records;
    return resolver.refresh();
  };
  let dep: Harness;

  beforeAll(async () => {
    dep = await harness(PORTS.dependency, {
      authorityDependency: {
        declaration: AUTHORITY_DEPENDENCIES[0] as AuthorityDependencyDeclaration,
        resolver,
        evidence: new AuthorityDependencyEvidence(),
        now: () => readAtMs,
      },
    });
  });
  afterAll(() => {
    dep?.server.close();
  });

  /**
   * A user-delegated Mission on the reports resource for Alice, and its access
   * token. Bob, holding the approver role, approves it for her: its authority
   * holds `reports:report.write`, a consequential write (D37, D1498).
   */
  async function aliceMission(): Promise<{ missionId: string; accessToken: string }> {
    const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
    const pushed = await fetch(`${dep.issuer}/request`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: "ap-agent",
        response_type: "code",
        redirect_uri: REDIRECT_URI,
        resource: PLAIN,
        code_challenge: challenge,
        code_challenge_method: "S256",
        mission_intent: JSON.stringify({ intent: { goal: "Read the quarterly reports", target_resources: [PLAIN], expires_at: FAR_EXP } }),
        client_assertion: await assertion(dep, "ap-agent"),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    expect(pushed.status).toBe(201);
    const requestUri = ((await pushed.json()) as { request_uri: string }).request_uri;
    const jar = new Map<string, string>();
    const opened = await fetch(`${dep.issuer}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: requestUri })}`, { redirect: "manual" });
    storeCookies(opened, jar);
    const uid = (opened.headers.get("location") ?? "").split("/interaction/")[1] as string;
    const headers = { ...browserApprovalHeaders(sessions, uid, { sub: "bob", acr: "mfa", subject: "alice" }, cookieHeader(jar)), "content-type": "application/json" };
    const render_revision = await renderedRevision(dep.issuer, uid, headers);
    let res = await fetch(`${dep.issuer}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify({ decision: "approve", render_revision }),
    });
    expect(res.status, await res.clone().text()).toBeLessThan(400);
    storeCookies(res, jar);
    let location = res.headers.get("location") ?? "";
    while (location.startsWith(dep.issuer)) {
      res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader(jar) } });
      storeCookies(res, jar);
      location = res.headers.get("location") ?? "";
    }
    const code = new URL(location).searchParams.get("code") as string;
    const tok = await token(dep, "ap-agent", dpop.get("ap-agent") as Keys, {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: VERIFIER,
      resource: PLAIN,
    });
    expect(tok.status, JSON.stringify(tok.body)).toBe(200);
    const accessToken = tok.body.access_token as string;
    return { missionId: (decodeJwt(accessToken) as { mission: { id: string } }).mission.id, accessToken };
  }

  it("a disabled Subject is refused invalid_request with neither Mission member at issuance gating, before a request the subset rule would refuse; the Mission unchanged and nothing counted, and once enabled the same token narrows", async () => {
    readAtMs = Date.now();
    await observe(SHIPPED);
    const { missionId, accessToken } = await aliceMission();
    // A request beyond the presented token: the subset rule refuses it.
    const beyond = (claimsOf(accessToken).authorization_details as Body[]).map((e) => ({ ...e, actions: [...(e.actions as string[]), "reports:report.delete"] }));
    const toPlain = (o: NarrowOpts = {}) => narrow(dep, accessToken, { ...o, extra: { resource: PLAIN, ...o.extra } });
    const control = await toPlain({ details: beyond });
    expect(control.status, JSON.stringify(control.body)).toBe(400);
    expect(control.body.error).toBe("invalid_authorization_details");

    await observe([{ sub: "alice", status: "disabled" }, { sub: "bob" }, { sub: "dana" }]);
    const before = dep.as.kernel.get(missionId);
    for (const [label, o] of [["no request", {}], ["beyond the token", { details: beyond }]] as const) {
      expectBareRefusal(await toPlain(o), 400, "invalid_request", label);
    }
    const after = dep.as.kernel.get(missionId);
    expect([after?.state, after?.version, after?.derivation_count]).toEqual([before?.state, before?.version, before?.derivation_count]);

    await observe(SHIPPED);
    expect((await toPlain()).status).toBe(200);
  });

  it("a dependency the AS cannot establish (a stale observation through a source outage) is refused 503 temporarily_unavailable with neither Mission member, counting nothing", async () => {
    readAtMs = Date.now();
    await observe(SHIPPED);
    const { missionId, accessToken } = await aliceMission();
    const base = readAtMs;
    expect(await observe(new Error("identity source unreachable"))).toBe(false);
    readAtMs = base + 300_000;
    try {
      const before = derivations(dep, missionId);
      const reply = await narrow(dep, accessToken, { extra: { resource: PLAIN } });
      expectBareRefusal(reply, 503, "temporarily_unavailable", "stale");
      expect(reply.headers.get("retry-after")).not.toBeNull();
      expect(derivations(dep, missionId)).toBe(before);
      expect(dep.as.kernel.get(missionId)?.state).toBe("active");
    } finally {
      readAtMs = Date.now();
      await observe(SHIPPED);
    }
    expect((await narrow(dep, accessToken, { extra: { resource: PLAIN } })).status).toBe(200);
  });
});
