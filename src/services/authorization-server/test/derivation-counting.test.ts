/**
 * @spec mission#issuance-gating — Derivation Limits `#counted-operations`: "A
 * derivation that fails, including one refused for exceeding the bound, MUST
 * NOT be counted" (#914 ruling 1). These tests inject a failure AFTER a
 * derivation passed the cap check, on two paths with different counting
 * mechanics:
 *
 * - the async-delegation creating exchange counts inside the transaction that
 *   commits the family: a failure before that commit rolls the count back;
 * - the provider access-token hook (`extraTokenClaims`, used by the code
 *   exchange, refresh, deferred, child redemption, dispatch and the expansion
 *   successor mint) commits the count BEFORE the token is signed and has no
 *   rollback or reservation, so a failure after the count leaves the failed
 *   derivation counted. That test documents the residual (#250); it is not
 *   evidence the clause holds.
 */
import { renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";

import { type Server } from "node:http";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { delegationHandleParams } from "./delegation-handle.helper.js";
import { commitAtNextIssue } from "./release-fence.helper.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14787;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = LATER_EXPIRES_AT;
const VERIFIER = "derivation-counting-verifier-0123456789-0123456789-0";
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];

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
  // A failure that escapes every handler is Koa's own plain-text 500.
  const raw = await res.text();
  return { status: res.status, body: raw.startsWith("{") ? (JSON.parse(raw) as Json) : { error_text: raw } };
}

/** PAR and approval: an authorization code under a new, active Mission. */
async function issueCode(intentOver: Json = {}): Promise<{ code: string; missionId: string; keys: Keys }> {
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
        intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP, ...intentOver },
      }),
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
  const stored = (await as.provider.AuthorizationCode.find(code)) as { grantId: string };
  const missionId = as.kernel.findByGrant(stored.grantId)?.id as string;
  return { code, missionId, keys: await newKeys() };
}

/** PAR, approval and the code exchange: an active Mission's access and refresh token. */
/**
 * The acting client's delegation handle for `base` (#1157, D358), the async
 * transport's subject_token, requested under the base token's own key.
 */
async function handle(base: string, keys: Keys): Promise<string> {
  const res = await token(delegationHandleParams(base, "ap-agent"), keys);
  if (res.status !== 200) throw new Error(`delegation handle refused: ${res.status} ${JSON.stringify(res.body)}`);
  return res.body.access_token as string;
}

async function issue(intentOver: Json = {}): Promise<{
  missionId: string;
  accessToken: string;
  refreshToken: string;
  keys: Keys;
}> {
  const { code, keys } = await issueCode(intentOver);
  const exchanged = await token(
    { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE },
    keys,
  );
  expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
  const accessToken = exchanged.body.access_token as string;
  const claims = JSON.parse(Buffer.from(accessToken.split(".")[1] as string, "base64url").toString()) as {
    mission: { id: string };
  };
  return { missionId: claims.mission.id, accessToken, refreshToken: exchanged.body.refresh_token as string, keys };
}

/** The Mission's derivation count. */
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
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("a derivation that fails after admission (@spec mission#issuance-gating, #914 ruling 1)", () => {
  it("async-delegation creating exchange: a failure after the cap check, inside the commit, rolls the count back", async () => {
    const m = await issue();
    expect(derivations(m.missionId)).toBe(1); // the code exchange
    // #1157: the delegation handle is requested first, its own counted derivation.
    const subject = await handle(m.accessToken, m.keys);
    expect(derivations(m.missionId)).toBe(2);
    // The exchange runs gateDerivation inside advanceReserved's transaction,
    // which also commits the family-created transition. Fail that transaction
    // after the gate has passed and counted.
    const advance = as.creationIdempotency.advanceReserved.bind(as.creationIdempotency);
    let gated = false;
    vi.spyOn(as.creationIdempotency, "advanceReserved").mockImplementation((clientId, crid, delivery, accompany) =>
      advance(clientId, crid, delivery, () => {
        accompany?.();
        gated = true;
        throw new Error("injected: the family-created write fails after the gate");
      }),
    );
    const acting = m.keys;
    const res = await token(
      {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        request_refresh_token: "true",
        subject_token: subject,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        resource: RESOURCE,
        creation_request_id: crypto.randomUUID(),
      },
      acting,
    );
    expect(gated).toBe(true); // the cap check passed and the count ran
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(m.missionId)).toBe(2); // rolled back with the transaction
  });

  it("narrowing exchange: a failure after the cap check, before the token leaves, returns the count", async () => {
    const m = await issue();
    expect(derivations(m.missionId)).toBe(1); // the code exchange
    // @spec mission-base#exchange (#2095, #935, D772): the narrowing exchange
    // counts at the gate; its token's save then fails, after the count.
    let gated = false;
    const gate = as.kernel.gateDerivation.bind(as.kernel);
    vi.spyOn(as.kernel, "gateDerivation").mockImplementation((id) => {
      const record = gate(id);
      gated = true;
      return record;
    });
    vi.spyOn(as.provider.AccessToken.prototype, "save").mockRejectedValueOnce(new Error("injected: the narrowed token's save fails"));
    const res = await token(
      {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: m.accessToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        resource: RESOURCE,
      },
      m.keys,
    );
    expect(gated).toBe(true); // the cap check passed and the count ran
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(m.missionId)).toBe(1); // returned
  });

  it("the provider access-token hook: a code exchange that fails after the count, before the token leaves, returns the count (#935, D772)", async () => {
    const pushed = await issueCode();
    const missionId = pushed.missionId;
    const before = derivations(missionId);
    // A failure after extraTokenClaims counted and the token was signed, but
    // before it is delivered: a throwing `access_token.issued` listener (the
    // same event the issuance index listens on).
    const fail = () => {
      throw new Error("injected: post-count issuance failure");
    };
    as.provider.once("access_token.issued", fail);
    const res = await token(
      {
        grant_type: "authorization_code",
        code: pushed.code,
        redirect_uri: REDIRECT_URI,
        code_verifier: VERIFIER,
        resource: RESOURCE,
      },
      pushed.keys,
    );
    as.provider.removeListener("access_token.issued", fail);
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.body.access_token).toBeUndefined();
    // No token was delivered: the request observed the failure and settled
    // the count it spent.
    expect(derivations(missionId)).toBe(before);
  });

  it("the delegation handle exchange: a save that fails after the count, before the handle leaves, returns the count (#935, D772)", async () => {
    const m = await issue();
    const before = derivations(m.missionId);
    const save = vi.spyOn(as.provider.AccessToken.prototype, "save").mockRejectedValueOnce(new Error("injected save failure"));
    let res: { status: number; body: Record<string, unknown> };
    try {
      res = await token(delegationHandleParams(m.accessToken, "ap-agent"), m.keys);
    } finally {
      save.mockRestore();
    }
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(m.missionId)).toBe(before);
    // A handle that is delivered keeps its count.
    await handle(m.accessToken, m.keys);
    expect(derivations(m.missionId)).toBe((before ?? 0) + 1);
  });

  it("a failure that escapes the request after its response was prepared (the request-path drain throws) answers 500 and returns the count (#935, D772)", async () => {
    const pushed = await issueCode();
    const before = derivations(pushed.missionId);
    // Armed once the hook has counted and the token is signed, so the throw
    // comes from this request's own drain, after the handler set its 200.
    let failed = false;
    const arm = (): void => {
      vi.spyOn(as.kernel, "drainLifecycleOutbox").mockImplementationOnce(async () => {
        failed = true;
        throw new Error("injected: the request-path drain fails before the response leaves");
      });
    };
    as.provider.once("access_token.issued", arm);
    let res: { status: number; body: Record<string, unknown> };
    try {
      res = await token(
        { grant_type: "authorization_code", code: pushed.code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE },
        pushed.keys,
      );
    } finally {
      as.provider.removeListener("access_token.issued", arm);
    }
    expect(failed).toBe(true);
    expect(res.status).toBe(500);
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(pushed.missionId)).toBe(before);
  });

  it("a token the release fence refuses keeps its count: its Mission has ended, and the fence refunds nothing (#935, D771, D772)", async () => {
    const pushed = await issueCode();
    const before = derivations(pushed.missionId);
    const committed = commitAtNextIssue(as, "revoke");
    let res: { status: number; body: Record<string, unknown> };
    try {
      res = await token(
        { grant_type: "authorization_code", code: pushed.code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE },
        pushed.keys,
      );
    } finally {
      committed.disarm();
    }
    expect(committed.missionId()).toBe(pushed.missionId);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_grant");
    expect(res.body.mission_error).toBe("revoked");
    expect(res.body.access_token).toBeUndefined();
    expect(derivations(pushed.missionId)).toBe((before ?? 0) + 1);
  });
});
