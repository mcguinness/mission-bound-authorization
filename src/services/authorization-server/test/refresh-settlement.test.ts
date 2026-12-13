/**
 * @spec mission-base#gating, derivation-limits#counted-operations (#2095): how
 * a rotating refresh settles. A rotation the adapter loses after the provider
 * answered 200 delivers nothing: the release fence decides on current state,
 * so a Mission that ended meanwhile is refused `invalid_grant` with its
 * `mission_error`, and otherwise the derivation the response counted is
 * returned. A replaced refresh token presented again is reuse, refused
 * `invalid_grant` with neither Mission member. The authorization code
 * exchange that first issues tokens confirms the Intent and the Subject; a
 * refresh carries neither confirmation. Every JWT access token issued under a
 * Mission lives less than the 300 s acceptance window.
 *
 * The file runs on a controlled clock (D1091).
 */
import { type Server } from "node:http";
import { intentHash, type JsonValue } from "@mission/core";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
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

async function token(params: Record<string, string>, keys: Keys): Promise<{ status: number; body: Json }> {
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
  return { status: res.status, body: (await res.json()) as Json };
}

/** PAR, approval and the code exchange: an active Mission's code exchange response and its tokens. */
async function issue(): Promise<{ missionId: string; refreshToken: string; keys: Keys; exchanged: Json }> {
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
  };
}

const refresh = (refreshToken: string, keys: Keys) =>
  token({ grant_type: "refresh_token", refresh_token: refreshToken }, keys);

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

/** The base's acceptance window, in seconds. */
const ACCEPTANCE_WINDOW_S = 300;

describe("a Mission-bound JWT access token lives less than the acceptance window (@spec mission-base#mission-claim, mission-base#window, #2095)", () => {
  it("the code exchange's access token and a refresh's each have exp minus iat under 300 s", async () => {
    const m = await issue();
    const first = decodeJwt(m.exchanged.access_token as string) as { iat: number; exp: number; mission?: unknown };
    expect(first.mission).toBeDefined();
    expect(first.exp - first.iat).toBeGreaterThan(0);
    expect(first.exp - first.iat).toBeLessThan(ACCEPTANCE_WINDOW_S);

    const refreshed = await refresh(m.refreshToken, m.keys);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    const next = decodeJwt(refreshed.body.access_token as string) as { iat: number; exp: number; mission?: unknown };
    expect(next.mission).toBeDefined();
    expect(next.exp - next.iat).toBeLessThan(ACCEPTANCE_WINDOW_S);
  });
});
