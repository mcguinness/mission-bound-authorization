/**
 * @spec mission#issuance-gating, status#legal-transitions (#914) — the
 * Exercise both orders of a refresh racing suspension over HTTP. A
 * staged successor cannot spend the current token on refusal. A
 * committed rotation preserves normal reuse detection after resume.
 *
 * The `mission_error` describes pair endpoint refusals with unit checks of the
 * shared mapper (`gateErrorToMissionError`). The supersession case is an
 * endpoint refusal: a refresh of a predecessor's own refresh token after a
 * deferred expansion activated its successor (#1065).
 */
import { FIXTURE_BROWSER_LOGIN, renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";

import { type Server } from "node:http";
import { CANONICAL_RESOURCE, DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { gateErrorToMissionError } from "../src/adapters/provider.js";
import { buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { delegationHandleParams } from "./delegation-handle.helper.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14783;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = LATER_EXPIRES_AT;
const VERIFIER = "refresh-precheck-verifier-0123456789-0123456789-01234";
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
  return { status: res.status, body: (await res.json()) as Json };
}

/** PAR, approval and the code exchange: an active Mission's access and refresh token. */
async function issue(intentOver: Json = {}): Promise<{
  missionId: string;
  accessToken: string;
  refreshToken: string;
  keys: Keys;
}> {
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
  const keys = await newKeys();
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

const refresh = (refreshToken: string, keys: Keys) =>
  token({ grant_type: "refresh_token", refresh_token: refreshToken }, keys);

/**
 * The acting client's delegation handle for `base` (#1157, D358), the async
 * transport's subject_token, requested under the base token's own key.
 */
async function handle(base: string, keys: Keys): Promise<string> {
  const res = await token(delegationHandleParams(base, "ap-agent"), keys);
  if (res.status !== 200) throw new Error(`delegation handle refused: ${res.status} ${JSON.stringify(res.body)}`);
  return res.body.access_token as string;
}

/** An async-delegation family over the Mission's own access token: its rotating refresh token. */
async function family(baseAccessToken: string, baseKeys: Keys): Promise<{ refreshToken: string; keys: Keys }> {
  // #1157: the family keeps the base token's key, through its delegation handle.
  const acting = baseKeys;
  const subject = await handle(baseAccessToken, acting);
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
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  return { refreshToken: res.body.refresh_token as string, keys: acting };
}

async function lifecycle(missionId: string, operation: "suspend" | "resume"): Promise<void> {
  const res = await fetch(`${ISSUER}/missions/${missionId}/lifecycle`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
    body: JSON.stringify({ operation, nonce: crypto.randomUUID() }),
  });
  const text = await res.text();
  expect(res.status, text).toBe(200);
  // The signed state-only Mission Status Response (@spec status#mission-lifecycle-endpoint).
  const body = (decodeJwt(text) as { mission: { state?: string } }).mission;
  expect(body.state).toBe(operation === "suspend" ? "suspended" : "active");
}

/** Run `fn`, counting the refresh tokens oidc-provider saves meanwhile. */
async function countingRefreshSaves<T>(fn: () => Promise<T>): Promise<{ result: T; saved: number }> {
  let saved = 0;
  const onSaved = () => {
    saved += 1;
  };
  as.provider.on("refresh_token.saved", onSaved);
  try {
    return { result: await fn(), saved };
  } finally {
    as.provider.removeListener("refresh_token.saved", onSaved);
  }
}

/**
 * An approval grant's refresh token rotates once 70% of its lifetime has
 * passed (oidc-provider's default rule, inlined in `rotateRefreshToken`).
 * Reading the elapsed share as 80% makes every approval refresh rotate,
 * without moving the clock the DPoP proofs and assertions are checked on.
 */
function pastSeventyPercent(): void {
  vi.spyOn(
    as.provider.RefreshToken.prototype as unknown as { ttlPercentagePassed(): number },
    "ttlPercentagePassed",
  ).mockReturnValue(80);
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
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("refresh pre-check: a refused refresh consumes nothing (@spec mission#issuance-gating, #914)", () => {
  it("rotating approval grant: a refresh refused while suspended saves no refresh token, the same token refreshes after resume, and its replay is still reuse", async () => {
    const m = await issue();
    pastSeventyPercent();
    await lifecycle(m.missionId, "suspend");
    const before = derivations(m.missionId);
    const refused = await countingRefreshSaves(() => refresh(m.refreshToken, m.keys));
    expect(refused.result.status, JSON.stringify(refused.result.body)).toBe(400);
    expect(refused.result.body.error).toBe("mission_refused");
    expect(refused.result.body.mission_refusal).toBe("suspended");
    expect(refused.saved).toBe(0);
    expect(derivations(m.missionId)).toBe(before);

    await lifecycle(m.missionId, "resume");
    const resumed = await refresh(m.refreshToken, m.keys);
    expect(resumed.status, JSON.stringify(resumed.body)).toBe(200);
    const rotated = resumed.body.refresh_token as string;
    expect(rotated).toBeTruthy();
    expect(rotated).not.toBe(m.refreshToken);

    const replay = await refresh(m.refreshToken, m.keys);
    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    expect(replay.body.mission_error).toBeUndefined();
    // Reuse detection revoked the grant: the rotated token is gone too.
    expect((await refresh(rotated, m.keys)).body.error).toBe("invalid_grant");
  });

  it("delegation-family grant: a family refresh refused while suspended saves no refresh token, the same token refreshes after resume, and its replay is still reuse", async () => {
    const m = await issue();
    const f = await family(m.accessToken, m.keys);
    await lifecycle(m.missionId, "suspend");
    const refused = await countingRefreshSaves(() => refresh(f.refreshToken, f.keys));
    expect(refused.result.status, JSON.stringify(refused.result.body)).toBe(400);
    expect(refused.result.body.error).toBe("mission_refused");
    expect(refused.result.body.mission_refusal).toBe("suspended");
    expect(refused.saved).toBe(0);

    await lifecycle(m.missionId, "resume");
    const resumed = await refresh(f.refreshToken, f.keys);
    expect(resumed.status, JSON.stringify(resumed.body)).toBe(200);
    const rotated = resumed.body.refresh_token as string;
    expect(rotated).not.toBe(f.refreshToken);

    const replay = await refresh(f.refreshToken, f.keys);
    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    expect((await refresh(rotated, f.keys)).body.error).toBe("invalid_grant");
  });

  it("approval grant with an exhausted derivation cap: refused derivations_exhausted without counting or consuming, so the same token is refused by the gate again, never as reuse", async () => {
    const m = await issue({ requested_derivation_limit: 1 });
    expect(derivations(m.missionId)).toBe(1);
    pastSeventyPercent();
    for (let attempt = 0; attempt < 2; attempt++) {
      const refused = await countingRefreshSaves(() => refresh(m.refreshToken, m.keys));
      expect(refused.result.status, JSON.stringify(refused.result.body)).toBe(400);
      expect(refused.result.body.error).toBe("mission_refused");
      // The gate's own refusal both times: had the first attempt consumed the
      // token, the second would be reuse, which carries no mission_error.
      expect(refused.result.body.mission_refusal).toBe("derivations_exhausted");
      expect(refused.saved).toBe(0);
      expect(derivations(m.missionId)).toBe(1);
    }
  });

  it("delegation-family grant over an exhausted cap: the family refresh is not refused for the Mission's cap and counts nothing", async () => {
    // The code exchange counts 1, the delegation-handle request 2 (#1157), and
    // the family's creating exchange 3.
    const m = await issue({ requested_derivation_limit: 3 });
    const f = await family(m.accessToken, m.keys);
    expect(derivations(m.missionId)).toBe(3);
    // The approval grant is out of derivations...
    const approval = await refresh(m.refreshToken, m.keys);
    expect(approval.body.mission_refusal).toBe("derivations_exhausted");
    // ...and the family's refreshes are not counted, so they continue.
    const refreshed = await refresh(f.refreshToken, f.keys);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect(derivations(m.missionId)).toBe(3);
  });

  it("suspension before the issuance gate preserves the presented refresh token", async () => {
    const m = await issue();
    pastSeventyPercent();
    const precheck = as.kernel.checkDerivation.bind(as.kernel);
    const hook = vi.spyOn(as.kernel, "checkDerivation").mockImplementationOnce((id: string) => {
      const record = precheck(id);
      as.kernel.transition(id, "suspend"); // lands after the pre-check passed
      return record;
    });
    const raced = await countingRefreshSaves(() => refresh(m.refreshToken, m.keys));
    hook.mockRestore();
    // The authoritative save-time gate still refuses: no token is issued.
    expect(raced.result.status, JSON.stringify(raced.result.body)).toBe(400);
    expect(raced.result.body.error).toBe("mission_refused");
    expect(raced.result.body.access_token).toBeUndefined();
    expect(raced.result.body.mission_refusal).toBe("suspended");
    expect(raced.result.body.refresh_token).toBeUndefined();
    // The provider emitted a save event, but the adapter only staged it.
    expect(raced.saved).toBe(1);
    expect(derivations(m.missionId)).toBe(1);
    await lifecycle(m.missionId, "resume");
    const after = await refresh(m.refreshToken, m.keys);
    expect(after.status, JSON.stringify(after.body)).toBe(200);
    expect(after.body.refresh_token).not.toBe(m.refreshToken);
    expect(derivations(m.missionId)).toBe(2);
    expect((await refresh(m.refreshToken, m.keys)).body.error).toBe("invalid_grant");
  });

  it("suspension after the issuance gate preserves the rotated successor", async () => {
    const m = await issue();
    pastSeventyPercent();
    const gate = as.kernel.gateDerivation.bind(as.kernel);
    const hook = vi.spyOn(as.kernel, "gateDerivation").mockImplementationOnce((id: string) => {
      const record = gate(id);
      as.kernel.transition(id, "suspend");
      return record;
    });
    const won = await refresh(m.refreshToken, m.keys);
    hook.mockRestore();
    expect(won.status, JSON.stringify(won.body)).toBe(200);
    expect(derivations(m.missionId)).toBe(2);
    const current = won.body.refresh_token as string;
    expect(current).toBeTruthy();
    expect(current).not.toBe(m.refreshToken);
    expect((await refresh(current, m.keys)).body.mission_refusal).toBe("suspended");
    await lifecycle(m.missionId, "resume");
    expect((await refresh(current, m.keys)).status).toBe(200);
    expect(derivations(m.missionId)).toBe(3);
  });
});

describe("mission_error for Mission Status states (@spec status#mission-lifecycle-endpoint)", () => {
  it("approval grant on a completed Mission: the refresh is refused invalid_grant with mission_error completed", async () => {
    const m = await issue();
    // The demo's /lifecycle route also destroys the OAuth grant on a terminal
    // transition, so a refresh would fail at the grant lookup before the
    // Mission gate. The raw kernel transition leaves the grant for the gate.
    const completed = as.kernel.transition(m.missionId, "complete");
    expect(completed.state).toBe("terminated");
    expect(completed.termination?.reason).toBe("completed");
    const refused = await refresh(m.refreshToken, m.keys);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expect(refused.body.mission_error).toBe("completed");
  });

  it("the value names the Mission's own state: a lineage refusal while its own state is active identifies a suspended ancestor", () => {
    const terminated = (reason: string) => ({ state: "terminated", termination: { reason } });
    expect(gateErrorToMissionError("mission_not_active", { state: "suspended" })).toBe("suspended");
    expect(gateErrorToMissionError("mission_not_active", terminated("completed"))).toBe("completed");
    expect(gateErrorToMissionError("mission_not_active", terminated("revoked"))).toBe("revoked");
    expect(gateErrorToMissionError("mission_not_active", { state: "active" })).toBe("ancestor_suspended");
    expect(gateErrorToMissionError("mission_not_active", undefined)).toBeUndefined();
  });

  it("the value is the observed termination reason, unprefixed: superseded and parent_terminated map, an unknown terminal reason survives (@spec mission#termination)", () => {
    const terminated = (reason: string) => ({ state: "terminated", termination: { reason } });
    expect(gateErrorToMissionError("mission_not_active", terminated("superseded"))).toBe("superseded");
    expect(gateErrorToMissionError("mission_not_active", terminated("parent_terminated"))).toBe("parent_terminated");
    // A recorded earlier cause wins over expiry: the observed reason is the
    // recorded one, so a revoked Mission past its expires_at still says revoked.
    expect(gateErrorToMissionError("mission_not_active", terminated("expired"))).toBe("expired");
    expect(gateErrorToMissionError("mission_expired", terminated("expired"))).toBe("expired");
    // A recorded reason this issuer does not recognize still ends work and
    // is sent as recorded. A missing reason cannot be fabricated: the
    // kernel's sentinel for an unreadable stored lifecycle is no reason, so
    // no mission_error carries it (#2095).
    expect(gateErrorToMissionError("mission_not_active", terminated("unknown"))).toBeUndefined();
    expect(gateErrorToMissionError("mission_not_active", terminated("quantum_supervened"))).toBe("quantum_supervened");
    expect(gateErrorToMissionError("mission_not_active", { state: "terminated" })).toBeUndefined();
    expect(gateErrorToMissionError("derivation_cap_exhausted", { state: "active" })).toBe("derivations_exhausted");
  });
});

/**
 * Expand `m` through the deferred token exchange (@spec expansion#deferred-window):
 * a widening request under the predecessor's own access token and key, an
 * asynchronous approval, and the resolving poll that activates the successor.
 * Returns the successor's mission_id.
 */
async function expand(m: { accessToken: string; keys: Keys }): Promise<string> {
  const widened = [{ ...READ[0], actions: ["payments:invoice.read", "payments:remittance.send"] }];
  const opened = await token(
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: m.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Read and remit Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP },
      }),
      authorization_details: JSON.stringify(widened),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    },
    m.keys,
  );
  expect(opened.status, JSON.stringify(opened.body)).toBe(400);
  expect(opened.body.error).toBe("authorization_pending");
  const deferralCode = opened.body.deferral_code as string;
  as.expansionDeferrals.approve(deferralCode, {
    approver: { iss: ISSUER, sub: "bob" },
    authentication: FIXTURE_BROWSER_LOGIN,
    approvalEventId: `apev-refresh-precheck-${crypto.randomUUID()}`,
    approvedUntil: FAR_EXP,
  });
  const poll = await token(
    { grant_type: DEFERRED_GRANT_TYPE, deferral_code: deferralCode },
    m.keys,
  );
  expect(poll.status, JSON.stringify(poll.body)).toBe(200);
  return poll.body.mission_id as string;
}

/** Run `fn`, counting each named oidc-provider model event emitted meanwhile. */
async function countingEvents<T>(
  names: string[],
  fn: () => Promise<T>,
): Promise<{ result: T; counts: Record<string, number> }> {
  const counts: Record<string, number> = Object.fromEntries(names.map((n) => [n, 0]));
  const listeners = names.map((n) => [n, () => (counts[n] = (counts[n] ?? 0) + 1)] as const);
  // oidc-provider types each event name separately; the names here are model events.
  const emitter = as.provider as unknown as NodeJS.EventEmitter;
  for (const [n, l] of listeners) emitter.on(n, l);
  try {
    return { result: await fn(), counts };
  } finally {
    for (const [n, l] of listeners) emitter.removeListener(n, l);
  }
}

describe("mission_error on a refresh after expansion (@spec expansion#superseded-state, mission#issuance-gating, #1065)", () => {
  it("a refresh of the superseded predecessor's refresh token is refused invalid_grant with mission_error superseded, issuing, saving and counting nothing", async () => {
    const m = await issue();
    const successorId = await expand(m);
    const predecessor = as.kernel.get(m.missionId);
    expect(predecessor?.state).toBe("terminated");
    expect(predecessor?.termination?.reason).toBe("superseded");
    expect(predecessor?.termination?.successor).toBe(successorId);
    const before = { predecessor: derivations(m.missionId), successor: derivations(successorId) };

    // Past 70% of its lifetime the approval refresh would rotate, so a refusal
    // after consumption would spend the token: the second attempt checks it did not.
    pastSeventyPercent();
    const events = [
      "refresh_token.saved",
      "access_token.saved",
      "access_token.issued",
      "grant.saved",
      "grant.destroyed",
    ];
    for (let attempt = 0; attempt < 2; attempt++) {
      const refused = await countingEvents(events, () => refresh(m.refreshToken, m.keys));
      expect(refused.result.status, JSON.stringify(refused.result.body)).toBe(400);
      expect(refused.result.body.error).toBe("invalid_grant");
      // The Mission gate's own refusal both times: a consumed token's replay
      // is reuse, which carries no mission_error.
      expect(refused.result.body.mission_error).toBe("superseded");
      expect(refused.result.body.access_token).toBeUndefined();
      expect(refused.result.body.refresh_token).toBeUndefined();
      expect(refused.counts).toEqual(Object.fromEntries(events.map((n) => [n, 0])));
    }
    expect(derivations(m.missionId)).toBe(before.predecessor);
    expect(derivations(successorId)).toBe(before.successor);
    expect(as.kernel.get(m.missionId)?.termination?.reason).toBe("superseded");
    expect(as.kernel.get(successorId)?.state).toBe("active");
  });
});
