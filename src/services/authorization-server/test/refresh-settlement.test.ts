/**
 * @spec mission-base#gating, derivation-limits#counted-operations (#2095): how
 * a rotating refresh settles. A rotation the adapter loses after the provider
 * answered 200 delivers nothing: the release fence decides on current state,
 * so a Mission that ended meanwhile is refused `invalid_grant` with its
 * `mission_error`, and otherwise the derivation the response counted is
 * returned. A replaced refresh token presented again is reuse, refused
 * `invalid_grant` with neither Mission member. The authorization code
 * exchange that first issues tokens confirms the Intent and the Subject; a
 * refresh carries neither confirmation. A presentation of the current token
 * while another request rotates it is refused as transient, and a stored
 * lifecycle the AS cannot read is refused without a reason it never
 * recorded.
 *
 * The file runs on a controlled clock (D1091).
 */
import { type Server } from "node:http";
import { intentHash, type JsonValue } from "@mission/core";
import { CANONICAL_RESOURCE, DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

/** The controlled clock every component here reads, installed before any import runs (D1091). */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PORT = 15532;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const VERIFIER = "refresh-settlement-verifier-0123456789-0123456789-0123";
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];
const INTENT = { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: LATER_EXPIRES_AT };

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

/** PAR, approval and the code exchange: an active Mission's code exchange response and its tokens. */
async function issue(): Promise<{ missionId: string; refreshToken: string; keys: Keys; exchanged: Json; code: string }> {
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
      mission_intent: JSON.stringify({ intent: INTENT }),
      authorization_details: JSON.stringify(READ),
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
  const keys = await newKeys();
  const exchanged = await token(
    { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE },
    keys,
  );
  expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
  return {
    missionId: exchanged.body.mission_id as string,
    refreshToken: exchanged.body.refresh_token as string,
    keys,
    exchanged: exchanged.body,
    code,
  };
}

const refresh = (refreshToken: string, keys: Keys) =>
  token({ grant_type: "refresh_token", refresh_token: refreshToken }, keys);

const redeemCode = (code: string, keys: Keys) =>
  token(
    { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE },
    keys,
  );

/** RFC 7009 revocation of a refresh token at the revocation endpoint the AS advertises. */
async function revokeAtAdvertisedEndpoint(refreshToken: string): Promise<number> {
  const meta = (await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json()) as Json;
  expect(meta.revocation_endpoint).toBe(`${ISSUER}/token/revocation`);
  const res = await fetch(meta.revocation_endpoint as string, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      token: refreshToken,
      token_type_hint: "refresh_token",
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  return res.status;
}

/**
 * An approval grant's refresh token rotates once 70% of its lifetime has
 * passed (oidc-provider's default rule, inlined in `rotateRefreshToken`).
 * Reading the elapsed share as 80% makes every approval refresh rotate.
 */
function pastSeventyPercent(): void {
  vi.spyOn(
    as.provider.RefreshToken.prototype as unknown as { ttlPercentagePassed(): number },
    "ttlPercentagePassed",
  ).mockReturnValue(80);
}

/**
 * Lose the next rotation: once the release fence's first check has read the
 * Mission, remove the presented refresh token, and run `alsoThen` there too.
 * The rotation adapter then finds no current token to replace.
 */
function loseRotation(presented: string, alsoThen: (missionId: string) => void = () => undefined): void {
  const observe = as.kernel.observedForRelease.bind(as.kernel);
  vi.spyOn(as.kernel, "observedForRelease").mockImplementationOnce((missionId: string) => {
    const observed = observe(missionId);
    alsoThen(missionId);
    void as.provider.RefreshToken.adapter.destroy(presented);
    return observed;
  });
}

const derivations = (missionId: string) => as.kernel.get(missionId)?.derivation_count;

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

describe("a rotation lost after the provider answered delivers nothing (@spec mission-base#gating, derivation-limits#counted-operations, #2095)", () => {
  it("a revocation committed after the fence's check and before the rotation commits is refused invalid_grant with mission_error revoked and no token member", async () => {
    const m = await issue();
    pastSeventyPercent();
    loseRotation(m.refreshToken, (missionId) => {
      as.kernel.transition(missionId, "revoke");
    });
    const res = await refresh(m.refreshToken, m.keys);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_grant");
    expect(res.body.mission_error).toBe("revoked");
    expect(res.body.mission_refusal).toBeUndefined();
    expect(res.body.access_token).toBeUndefined();
    expect(res.body.refresh_token).toBeUndefined();
    expect(as.kernel.get(m.missionId)?.termination?.reason).toBe("revoked");
  });

  it("under a Mission that continues, the refusal is invalid_grant with neither Mission member, and the derivation the response counted is returned", async () => {
    const m = await issue();
    pastSeventyPercent();
    const before = derivations(m.missionId);
    loseRotation(m.refreshToken);
    const res = await refresh(m.refreshToken, m.keys);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_grant");
    expect(res.body.mission_error).toBeUndefined();
    expect(res.body.mission_refusal).toBeUndefined();
    expect(res.body.access_token).toBeUndefined();
    expect(res.body.refresh_token).toBeUndefined();
    expect(derivations(m.missionId)).toBe(before);
    expect(as.kernel.get(m.missionId)?.state).toBe("active");
  });
});

describe("a replaced refresh token presented again is reuse (@spec mission-base#gating, mission-base#lifecycle, #2095)", () => {
  it("refuses the replaced token invalid_grant with neither mission_error nor mission_refusal, and the lineage's current token is refused after it", async () => {
    const m = await issue();
    pastSeventyPercent();
    const rotated = await refresh(m.refreshToken, m.keys);
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
    const current = rotated.body.refresh_token as string;
    expect(current).not.toBe(m.refreshToken);

    const replay = await refresh(m.refreshToken, m.keys);
    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    expect(replay.body.mission_error).toBeUndefined();
    expect(replay.body.mission_refusal).toBeUndefined();
    expect(replay.body.access_token).toBeUndefined();

    // Reuse detection revoked the lineage: its current token is refused too.
    const after = await refresh(current, m.keys);
    expect(after.status).toBe(400);
    expect(after.body.error).toBe("invalid_grant");
    expect(after.body.access_token).toBeUndefined();
  });
});

describe("the code exchange confirms the Intent and the Subject, and a refresh does not (@spec mission-intent#confirming, mission-approval-ceremony#confirming, #2095)", () => {
  it("carries mission_intent_hash over the submitted Intent and mission_subject on the code exchange, and neither on a refresh, rotating or not", async () => {
    const m = await issue();
    expect(m.exchanged.mission_intent_hash).toBe(intentHash(ISSUER, INTENT as unknown as JsonValue));
    expect(m.exchanged.mission_subject).toEqual({ iss: ISSUER, sub: "alice" });

    const kept = await refresh(m.refreshToken, m.keys);
    expect(kept.status, JSON.stringify(kept.body)).toBe(200);
    expect(kept.body).not.toHaveProperty("mission_intent_hash");
    expect(kept.body).not.toHaveProperty("mission_subject");

    pastSeventyPercent();
    const rotated = await refresh((kept.body.refresh_token as string | undefined) ?? m.refreshToken, m.keys);
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
    expect(rotated.body.refresh_token).toBeDefined();
    expect(rotated.body).not.toHaveProperty("mission_intent_hash");
    expect(rotated.body).not.toHaveProperty("mission_subject");
  });
});

describe("a refresh response carries the Mission's committed identifier and expiry, and no first-issuance member (@spec mission-base#token-response, mission-intent#confirming, mission-approval-ceremony#confirming, D1424)", () => {
  it("carries mission_id and mission_expires_at exactly as the code exchange and the record give them, on a refresh, rotating or not, under a configuration implementing the Intent and Approval Ceremony layers, and neither mission_intent_hash nor mission_subject", async () => {
    const m = await issue();
    const record = as.kernel.get(m.missionId);
    expect(record?.expires_at).toEqual(expect.any(String));
    expect(m.exchanged.mission_id).toBe(m.missionId);
    expect(m.exchanged.mission_expires_at).toBe(record?.expires_at);

    const kept = await refresh(m.refreshToken, m.keys);
    expect(kept.status, JSON.stringify(kept.body)).toBe(200);
    expect(kept.body.mission_id).toBe(m.missionId);
    expect(kept.body.mission_expires_at).toBe(record?.expires_at);
    for (const member of ["mission_intent_hash", "mission_subject"]) expect(kept.body).not.toHaveProperty(member);

    pastSeventyPercent();
    const rotated = await refresh((kept.body.refresh_token as string | undefined) ?? m.refreshToken, m.keys);
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
    expect(rotated.body.refresh_token).toBeDefined();
    expect(rotated.body.mission_id).toBe(m.missionId);
    expect(rotated.body.mission_expires_at).toBe(record?.expires_at);
    for (const member of ["mission_intent_hash", "mission_subject"]) expect(rotated.body).not.toHaveProperty(member);
    expect(as.kernel.get(m.missionId)?.expires_at).toBe(record?.expires_at);
  });
});

describe("a concurrent presentation of the current refresh token is transient (@spec mission-base#gating, #2095)", () => {
  it("while one refresh rotates the token, a second presentation of it is refused 503 temporarily_unavailable with Retry-After and neither Mission member; the rotation completes and its successor refreshes", async () => {
    const m = await issue();
    pastSeventyPercent();
    const before = derivations(m.missionId) as number;
    // Hold the winning refresh after it reserved the presented token, at its access token's save.
    let release!: () => void;
    const held = new Promise<void>((r) => {
      release = r;
    });
    let entered!: () => void;
    const saving = new Promise<void>((r) => {
      entered = r;
    });
    const proto = as.provider.AccessToken.prototype as unknown as { save(...args: unknown[]): Promise<unknown> };
    const save = proto.save;
    vi.spyOn(proto, "save").mockImplementationOnce(async function (this: unknown, ...args: unknown[]) {
      entered();
      await held;
      return save.apply(this, args);
    });
    const winner = refresh(m.refreshToken, m.keys);
    await saving;

    const loser = await refresh(m.refreshToken, m.keys);
    release();
    expect(loser.status, JSON.stringify(loser.body)).toBe(503);
    expect(loser.body.error).toBe("temporarily_unavailable");
    expect(loser.headers.get("retry-after")).toMatch(/^[1-9][0-9]*$/);
    expect(loser.body.mission_error).toBeUndefined();
    expect(loser.body.mission_refusal).toBeUndefined();
    expect(loser.body.access_token).toBeUndefined();

    const won = await winner;
    expect(won.status, JSON.stringify(won.body)).toBe(200);
    const successor = won.body.refresh_token as string;
    expect(successor).not.toBe(m.refreshToken);
    // The refused presentation counted nothing and left the Mission as it was.
    expect(derivations(m.missionId)).toBe(before + 1);
    expect(as.kernel.get(m.missionId)?.state).toBe("active");
    const next = await refresh(successor, m.keys);
    expect(next.status, JSON.stringify(next.body)).toBe(200);
  });
});

describe("a stored lifecycle the AS cannot read is transient at the token endpoint (@spec mission-base#gating, mission-base#lifecycle, #2095)", () => {
  it("a refresh under a Mission whose stored termination is malformed, or whose stored state this AS never writes, is refused 503 temporarily_unavailable with Retry-After and neither Mission member; nothing is counted, and once the lifecycle reads again the same refresh token refreshes", async () => {
    const malformed = await issue();
    const unrecognized = await issue();
    const raw = (id: string, sets: string, ...args: unknown[]) =>
      as.kernel.db.prepare(`UPDATE missions SET ${sets} WHERE id = ?`).run(...args, id);
    raw(malformed.missionId, "state = 'terminated', termination_json = ?", "{not json");
    raw(unrecognized.missionId, "state = 'quantum_supervened'");
    pastSeventyPercent();
    for (const m of [malformed, unrecognized]) {
      const before = derivations(m.missionId);
      const refused = await refresh(m.refreshToken, m.keys);
      expect(refused.status, JSON.stringify(refused.body)).toBe(503);
      expect(refused.body.error).toBe("temporarily_unavailable");
      expect(refused.headers.get("retry-after")).toMatch(/^[1-9][0-9]*$/);
      expect(refused.body).not.toHaveProperty("mission_error");
      expect(refused.body).not.toHaveProperty("mission_refusal");
      expect(refused.body.access_token).toBeUndefined();
      expect(derivations(m.missionId)).toBe(before);
      raw(m.missionId, "state = 'active', termination_json = NULL");
      const kept = await refresh(m.refreshToken, m.keys);
      expect(kept.status, JSON.stringify(kept.body)).toBe(200);
      expect(as.kernel.get(m.missionId)?.state).toBe("active");
    }
  });
});

describe("revoking the lineage ends the Mission revoked (@spec mission-base#gating, mission-base#lifecycle, #2095)", () => {
  it("a replayed authorization code is refused invalid_grant with neither mission_error nor mission_refusal, and the Mission ends revoked", async () => {
    const m = await issue();
    const replay = await redeemCode(m.code, await newKeys());
    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    expect(replay.body.mission_error).toBeUndefined();
    expect(replay.body.mission_refusal).toBeUndefined();
    expect(replay.body.access_token).toBeUndefined();
    expect(as.kernel.get(m.missionId)?.state).toBe("terminated");
    expect(as.kernel.get(m.missionId)?.termination?.reason).toBe("revoked");
  });

  it("a replaced refresh token presented again is refused invalid_grant with neither mission_error nor mission_refusal, and the Mission ends revoked", async () => {
    const m = await issue();
    pastSeventyPercent();
    const rotated = await refresh(m.refreshToken, m.keys);
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
    expect(as.kernel.get(m.missionId)?.state).toBe("active");
    const replay = await refresh(m.refreshToken, m.keys);
    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    expect(replay.body.mission_error).toBeUndefined();
    expect(replay.body.mission_refusal).toBeUndefined();
    expect(replay.body.access_token).toBeUndefined();
    expect(as.kernel.get(m.missionId)?.state).toBe("terminated");
    expect(as.kernel.get(m.missionId)?.termination?.reason).toBe("revoked");
  });

  it("a Mission another path already terminated keeps its own reason when its code is replayed or its replaced refresh token is presented again", async () => {
    // Completed through the Lifecycle endpoint; the recorded termination and
    // state version are what the replay must leave as they are.
    let nonce = 0;
    const complete = async (missionId: string) => {
      const res = await fetch(`${ISSUER}/missions/${missionId}/lifecycle`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
        body: JSON.stringify({ operation: "complete", nonce: `nonce-replay-${(nonce += 1)}` }),
      });
      expect(res.status, await res.clone().text()).toBe(200);
      const record = as.kernel.get(missionId);
      expect(record?.termination?.reason).toBe("completed");
      return { termination: record?.termination, version: record?.version };
    };

    const completedByCode = await issue();
    const codeEnded = await complete(completedByCode.missionId);
    const code = await redeemCode(completedByCode.code, await newKeys());
    expect(code.status).toBe(400);
    expect(code.body.error).toBe("invalid_grant");
    const afterCode = as.kernel.get(completedByCode.missionId);
    expect({ termination: afterCode?.termination, version: afterCode?.version }).toEqual(codeEnded);

    const completedByRefresh = await issue();
    pastSeventyPercent();
    const rotated = await refresh(completedByRefresh.refreshToken, completedByRefresh.keys);
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
    const refreshEnded = await complete(completedByRefresh.missionId);
    const replay = await refresh(completedByRefresh.refreshToken, completedByRefresh.keys);
    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    const afterRefresh = as.kernel.get(completedByRefresh.missionId);
    expect({ termination: afterRefresh?.termination, version: afterRefresh?.version }).toEqual(refreshEnded);
  });

  it("a Mission terminated while its lineage stays in place keeps its recorded termination and version when the replay then revokes the lineage", async () => {
    const ended = (missionId: string) => {
      const record = as.kernel.get(missionId);
      return { termination: record?.termination, version: record?.version };
    };
    const byCode = await issue();
    as.kernel.transition(byCode.missionId, "complete");
    const codeEnded = ended(byCode.missionId);
    const code = await redeemCode(byCode.code, await newKeys());
    expect(code.status).toBe(400);
    expect(code.body.error).toBe("invalid_grant");
    expect(ended(byCode.missionId)).toEqual(codeEnded);

    const byRefresh = await issue();
    pastSeventyPercent();
    const rotated = await refresh(byRefresh.refreshToken, byRefresh.keys);
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
    as.kernel.transition(byRefresh.missionId, "complete");
    const refreshEnded = ended(byRefresh.missionId);
    const replay = await refresh(byRefresh.refreshToken, byRefresh.keys);
    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    expect(ended(byRefresh.missionId)).toEqual(refreshEnded);
  });

  it("RFC 7009 revocation of the lineage's refresh token at the advertised revocation endpoint is accepted and ends the Mission revoked", async () => {
    const m = await issue();
    expect(await revokeAtAdvertisedEndpoint(m.refreshToken)).toBe(200);
    expect(as.kernel.get(m.missionId)?.state).toBe("terminated");
    expect(as.kernel.get(m.missionId)?.termination?.reason).toBe("revoked");
    const after = await refresh(m.refreshToken, m.keys);
    expect(after.status).toBe(400);
    expect(after.body.error).toBe("invalid_grant");
    expect(after.body.access_token).toBeUndefined();
  });
});
