/**
 * @spec mission-base#gating (#2095): a refusal at the first code redemption
 * because of what the request asks for keeps the code. Authority the request
 * cannot carry, whether the containment emptied the Mission's issuable set
 * before the projection or the save-time gate finds it empty, is refused
 * with the request's own error code (`invalid_authorization_details` where
 * the request names `authorization_details`, otherwise `invalid_target`) and
 * neither Mission member. The code stays unconsumed with its original
 * expiry, the Mission is unchanged, and repeated presentations of one code
 * still yield at most one success. A stored lifecycle the AS cannot read is
 * transient: 503 `temporarily_unavailable`, the code kept and nothing counted.
 *
 * The file runs on a controlled clock (D1091).
 */
import { type Server } from "node:http";
import { CANONICAL_RESOURCE, pinnedToCurrentContract } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { buildAuthorizationServer, type BuiltAs, GateError } from "../src/index.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15534;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const VERIFIER = "first-code-request-refusal-verifier-0123456789-0123456789";
const LIST = "payments:invoice.list";
const READ = "payments:invoice.read";
const ACME = { vendors: ["acme"] };
const MISSION_ENTRY = { type: "mission_resource_access", resource: RESOURCE, actions: [LIST, READ], constraints: ACME };
const requested = (actions: string[]) =>
  JSON.stringify([pinnedToCurrentContract({ type: "mission_resource_access", resource: RESOURCE, actions, constraints: ACME })]);

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Json = Record<string, unknown>;

let as: BuiltAs;
let server: Server;
let clientKey: CryptoKey;

async function newKeys(): Promise<Keys> {
  return (await generateKeyPair("ES256", { extractable: true })) as Keys;
}

async function clientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer("ap-agent")
    .setSubject("ap-agent")
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey);
}

async function dpopProof(keys: Keys, extra: Json = {}): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

async function token(params: Record<string, string>, keys: Keys): Promise<{ status: number; body: Json; headers: Headers }> {
  const send = async (extra: Json = {}) =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(keys, extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Json, headers: res.headers };
}

/** PAR over the Mission entry and its approval: an unredeemed code and its Mission. */
async function approvedCode(): Promise<{ code: string; missionId: string }> {
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER)),
  ).toString("base64url");
  const par = await fetch(`${ISSUER}/request`, {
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
        intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: LATER_EXPIRES_AT },
      }),
      authorization_details: JSON.stringify([MISSION_ENTRY]),
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const pushed = (await par.json()) as Json;
  expect(par.status, JSON.stringify(pushed)).toBe(201);
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(
    `${ISSUER}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: String(pushed.request_uri) })}`,
    { redirect: "manual" },
  );
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const decideHeaders = { ...trustedApprovalHeaders(), "content-type": "application/json", cookie: cookie() };
  const render_revision = await renderedRevision(ISSUER, uid, decideHeaders);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  const stored = await as.provider.AuthorizationCode.find(code);
  const missionId = as.kernel.findByGrant(stored?.grantId as string)?.id;
  if (!missionId) throw new Error("the approval created no Mission");
  return { code, missionId };
}

const redeem = async (code: string, extra: Record<string, string> = {}) =>
  token(
    { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE, ...extra },
    await newKeys(),
  );

/** The stored code: whether it is consumed, and its expiry. */
async function storedCode(code: string): Promise<{ consumed: unknown; exp: unknown }> {
  const stored = await as.provider.AuthorizationCode.find(code, { ignoreExpiration: true });
  if (!stored) throw new Error("no authorization code");
  return { consumed: stored.consumed, exp: stored.exp };
}

/** The Mission facts a refusal must leave as they were. */
function missionFacts(missionId: string) {
  const record = as.kernel.get(missionId);
  return { state: record?.state, version: record?.version, derivation_count: record?.derivation_count };
}

function contain(missionId: string, remove: Array<{ resource: string; actions?: string[] }>): void {
  as.kernel.contain(missionId, {
    event: { type: "test.narrowing", source: "first-code-request-refusal.test", observed_at: new Date().toISOString(), event_id: crypto.randomUUID() },
    remove,
  });
}

function expectRequestRefusal(res: { status: number; body: Json }, error: string): void {
  expect(res.status, JSON.stringify(res.body)).toBe(400);
  expect(res.body.error).toBe(error);
  expect(res.body).not.toHaveProperty("mission_error");
  expect(res.body).not.toHaveProperty("mission_refusal");
  expect(res.body).not.toHaveProperty("access_token");
}

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  controlledClock.restore();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("a refusal at the first code redemption because of what the request asks for keeps the code (@spec mission-base#gating, #2095)", () => {
  it("a code whose Mission's authority is fully contained is refused invalid_target with neither Mission member, or invalid_authorization_details where the request names authorization_details; the code stays unconsumed with its original expiry and the Mission unchanged", async () => {
    const { code, missionId } = await approvedCode();
    contain(missionId, [{ resource: RESOURCE }]);
    const before = missionFacts(missionId);
    const { exp } = await storedCode(code);

    expectRequestRefusal(await redeem(code), "invalid_target");
    expect(await storedCode(code)).toEqual({ consumed: undefined, exp });
    expect(missionFacts(missionId)).toEqual(before);

    // Presented again, the code is still unspent: a spent one would be reuse.
    expectRequestRefusal(await redeem(code, { authorization_details: requested([READ]) }), "invalid_authorization_details");
    expect(await storedCode(code)).toEqual({ consumed: undefined, exp });
    expect(missionFacts(missionId)).toEqual(before);
    expect(before.state).toBe("active");
  });

  it("authority the save-time gate finds contained or exhausted is refused with the request's error code and neither Mission member, and the same code then redeems once the authority is there, the Mission active", async () => {
    for (const reason of ["authority_contained", "authority_exhausted"] as const) {
      const { code, missionId } = await approvedCode();
      const before = missionFacts(missionId);
      vi.spyOn(as.kernel, "gateDerivation").mockImplementationOnce((id: string) => {
        throw new GateError(reason, `mission ${id}: ${reason}`);
      });
      expectRequestRefusal(await redeem(code), "invalid_target");
      expect((await storedCode(code)).consumed, reason).toBeUndefined();
      expect(missionFacts(missionId), reason).toEqual(before);

      const redeemed = await redeem(code);
      expect(redeemed.status, `${reason}: ${JSON.stringify(redeemed.body)}`).toBe(200);
      expect(as.kernel.get(missionId)?.state).toBe("active");
    }
  });

  it("a request naming authority the containment removed, or a resource outside the Mission, is refused with its own error code, and the same code then redeems for the uncontained authority", async () => {
    const { code, missionId } = await approvedCode();
    contain(missionId, [{ resource: RESOURCE, actions: [READ] }]);
    const before = missionFacts(missionId);

    expectRequestRefusal(await redeem(code, { authorization_details: requested([READ]) }), "invalid_authorization_details");
    expectRequestRefusal(await redeem(code, { resource: "https://elsewhere.example/api" }), "invalid_target");
    expect((await storedCode(code)).consumed).toBeUndefined();
    expect(missionFacts(missionId)).toEqual(before);

    const redeemed = await redeem(code, { authorization_details: requested([LIST]) });
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(as.kernel.get(missionId)?.state).toBe("active");
  });

  it("the gate's refusal of a code whose Mission is suspended still spends the code: the Mission ends revoked, the refusal carries mission_error revoked, and the code presented again is refused invalid_grant", async () => {
    const { code, missionId } = await approvedCode();
    as.kernel.transition(missionId, "suspend");
    const refused = await redeem(code);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expect(refused.body.mission_error).toBe("revoked");
    expect(refused.body).not.toHaveProperty("mission_refusal");
    expect(as.kernel.get(missionId)?.termination?.reason).toBe("revoked");
    expect((await storedCode(code)).consumed).toBeTruthy();
    const again = await redeem(code);
    expect(again.status).toBe(400);
    expect(again.body.error).toBe("invalid_grant");
    expect(again.body).not.toHaveProperty("access_token");
  });

  it("concurrent presentations of one code yield exactly one success", async () => {
    const { code } = await approvedCode();
    const results = await Promise.all(Array.from({ length: 6 }, () => redeem(code)));
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    for (const r of results.filter((r) => r.status !== 200)) {
      expect(r.status, JSON.stringify(r.body)).toBe(400);
      expect(r.body.error).toBe("invalid_grant");
      expect(r.body).not.toHaveProperty("access_token");
    }
  });
});

describe("a stored lifecycle the AS cannot read is transient at the first code redemption (@spec mission-base#gating, mission-base#lifecycle, #2095)", () => {
  const unreadable = (missionId: string) =>
    as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", missionId);
  const readable = (missionId: string) =>
    as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(missionId);

  function expectTransient(res: { status: number; body: Json; headers: Headers }): void {
    expect(res.status, JSON.stringify(res.body)).toBe(503);
    expect(res.body.error).toBe("temporarily_unavailable");
    expect(res.headers.get("retry-after")).toMatch(/^[1-9][0-9]*$/);
    expect(res.body).not.toHaveProperty("mission_error");
    expect(res.body).not.toHaveProperty("mission_refusal");
    expect(res.body).not.toHaveProperty("access_token");
  }

  it("a code whose Mission's stored termination is malformed is refused 503 temporarily_unavailable with Retry-After and neither Mission member; the code stays unconsumed, the Mission is neither ended nor counted, and once the lifecycle reads again the same code redeems", async () => {
    const { code, missionId } = await approvedCode();
    const counted = as.kernel.get(missionId)?.derivation_count;
    const { exp } = await storedCode(code);
    unreadable(missionId);
    expectTransient(await redeem(code));
    expect(await storedCode(code)).toEqual({ consumed: undefined, exp });
    expect(as.kernel.db.prepare("SELECT termination_json FROM missions WHERE id = ?").get(missionId)).toEqual({ termination_json: "{not json" });
    expect(as.kernel.get(missionId)?.derivation_count).toBe(counted);
    readable(missionId);
    const redeemed = await redeem(code);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  });

  it("a deferred grant poll under a Mission whose stored state is one this AS never writes is refused 503 temporarily_unavailable with Retry-After and neither Mission member, counting nothing; once the lifecycle reads again the approved deferral redeems", async () => {
    const { code, missionId } = await approvedCode();
    const keys = await newKeys();
    const params = { redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE };
    const redeemed = await token({ grant_type: "authorization_code", code, ...params }, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const requested = (as.kernel.get(missionId)?.authority_set ?? [])
      .map((e) => ({ ...e, actions: e.actions.filter((a) => a === READ) }))
      .filter((e) => e.actions.length > 0);
    const opened = await token(
      { grant_type: DEFERRED_GRANT_TYPE, deferred_authorization: JSON.stringify({ mission_id: missionId, requested }) },
      keys,
    );
    expect(opened.body.error, JSON.stringify(opened.body)).toBe("authorization_pending");
    const deferralCode = opened.body.deferral_code as string;
    as.deferrals.approve(deferralCode, new Date(Date.now() + 120_000).toISOString());
    const counted = as.kernel.get(missionId)?.derivation_count;
    as.kernel.db.prepare("UPDATE missions SET state = 'quantum_supervened' WHERE id = ?").run(missionId);
    expectTransient(await token({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: deferralCode }, keys));
    readable(missionId);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(counted);
    const delivered = await token({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: deferralCode }, keys);
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
  });

  it("a lifecycle that becomes unreadable after the save-time gate is refused at release 503 temporarily_unavailable; the derivation it counted is returned and the code stays unconsumed", async () => {
    const { code, missionId } = await approvedCode();
    const counted = as.kernel.get(missionId)?.derivation_count;
    as.provider.once("access_token.issued", () => unreadable(missionId));
    expectTransient(await redeem(code));
    expect((await storedCode(code)).consumed).toBeUndefined();
    expect(as.kernel.get(missionId)?.derivation_count).toBe(counted);
    readable(missionId);
    const redeemed = await redeem(code);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  });
});
