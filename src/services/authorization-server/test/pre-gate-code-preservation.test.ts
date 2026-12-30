/**
 * @spec mission-base#gating (#2095): "Any other refusal before the Mission
 * issuance gate MUST preserve an otherwise usable Mission authorization code
 * and MUST leave the Mission unchanged. The exception is replay."
 *
 * oidc-provider consumes an authorization code before it checks the DPoP
 * proof against the code's `dpop_jkt`, before it detects a replayed proof,
 * and before the scope projection runs; the reference AS holds that
 * consumption until the response is decided. Each such refusal carries its
 * own error and neither Mission member, leaves the code unconsumed with its
 * original expiry and the Mission unchanged, and the correct request then
 * redeems the same code. A refusal by the gate, a refusal after the gate ran,
 * and a replayed code still spend the code.
 *
 * The minimal baseline configuration: the Mission Record configuration with
 * no optional capability, the Approver login configured and no headless
 * adjudication. The Approver's browser approval session is placed in the
 * session store, where a completed Approver login leaves it.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { TOPOLOGY } from "@mission/demo-data";
import { calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey } from "jose";
import { errors } from "oidc-provider";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { browserApprovalHeaders, renderedRevision } from "./approval-fixture.js";
import { CONTROLLED_CLOCK_MS } from "./controlled-clock.helper.js";

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Json = Record<string, unknown>;

const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
/** The plain RS audience: a `scope_only` entry of the shipped scope-projection mapping. */
const AUDIENCE = TOPOLOGY.resources.plainRs;
const VERIFIER = "pre-gate-code-preservation-verifier-0123456789-0123456789";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/** The Approver login's provider. Its metadata is read only when a login starts, and no test starts one. */
const APPROVER_IDP = "https://approver-idp.example";
/** The Intent's requested expiry, a week after the controlled instant. */
const EXPIRES_AT = new Date(CONTROLLED_CLOCK_MS + 7 * 86_400_000).toISOString().replace(".000Z", "Z");
const READ = { type: "mission_resource_access", resource: AUDIENCE, actions: ["reports:report.read"] };
const READ_WRITE = { type: "mission_resource_access", resource: AUDIENCE, actions: ["reports:report.read", "reports:report.write"] };
const SESSIONS = new ApprovalSessionStore();

let as: BuiltAs;
let server: Server;
let issuer: string;
let agentKey: CryptoKey;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  as = await buildAuthorizationServer({
    issuer,
    capabilities: new Set<ProviderCapability>(),
    approvalSessions: SESSIONS,
    approverLogin: {
      issuer: APPROVER_IDP,
      clientId: "approval-surface",
      clientSecret: "approval-surface-secret",
      idTokenSigningAlgs: ["ES256"],
      identities: [{ iss: APPROVER_IDP, sub: "idp-bob", approver: "bob" }],
      acrValues: ["mfa"],
    },
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read"] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
  });
  server.on("request", as.provider.callback());
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
  controlledClock.restore();
});

async function clientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
}

const newKeys = async (): Promise<Keys> => (await generateKeyPair("ES256", { extractable: true })) as Keys;

/** A DPoP proof for the token endpoint, signed by `keys`. */
async function dpopProof(keys: Keys): Promise<string> {
  return new SignJWT({ htu: `${issuer}/token`, htm: "POST" })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

/**
 * A Pushed Authorization Request for the reports Mission with `authority`
 * and any `extra` parameters, approved by Bob for Alice on the browser
 * approval surface: the unredeemed code and its Mission. Bob holds the
 * approver role, so he approves `reports:report.write` for her, a
 * consequential write no Subject approves for itself (D37, D1498).
 */
async function approvedCode(
  extra: Record<string, string> = {},
  authority: Json = READ,
): Promise<{ code: string; missionId: string }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const par = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: AUDIENCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      mission_expires_in: "86400",
      mission_intent: JSON.stringify({ intent: { goal: "Read the quarterly reports", target_resources: [AUDIENCE], expires_at: EXPIRES_AT } }),
      authorization_details: JSON.stringify([authority]),
      ...extra,
      client_assertion: await clientAssertion(),
      client_assertion_type: JWT_BEARER,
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
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: String(pushed.request_uri) })}`, {
    redirect: "manual",
  });
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const bob = {
    ...browserApprovalHeaders(SESSIONS, uid, { sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) - 10, subject: "alice" }, cookie()),
    "content-type": "application/json",
  };
  const render_revision = await renderedRevision(issuer, uid, bob);
  res = await fetch(`${issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: bob,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code");
  if (!code) throw new Error(`the approval issued no code: ${location}`);
  const stored = await as.provider.AuthorizationCode.find(code);
  const missionId = as.kernel.findByGrant(stored?.grantId as string)?.id;
  if (!missionId) throw new Error("the approval created no Mission");
  return { code, missionId };
}

/** Redeem `code` with the DPoP proof `dpop` (none when undefined) and any `extra` parameters. */
async function redeem(code: string, dpop: string | undefined, extra: Record<string, string> = {}): Promise<{ status: number; body: Json }> {
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...(dpop ? { dpop } : {}) },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: VERIFIER,
      resource: AUDIENCE,
      ...extra,
      client_assertion: await clientAssertion(),
      client_assertion_type: JWT_BEARER,
    }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

/** The stored code: whether it is consumed, and its expiry. */
async function storedCode(code: string): Promise<{ consumed: unknown; exp: unknown }> {
  const stored = await as.provider.AuthorizationCode.find(code, { ignoreExpiration: true });
  if (!stored) throw new Error("no authorization code");
  // oidc-provider sets `consumed` on the stored code; its types omit it.
  return { consumed: (stored as unknown as { consumed?: unknown }).consumed, exp: stored.exp };
}

/** The Mission facts a refusal before the gate must leave as they were. */
function missionFacts(missionId: string) {
  const record = as.kernel.get(missionId);
  return { state: record?.state, version: record?.version, derivation_count: record?.derivation_count };
}

function expectRefusal(res: { status: number; body: Json }, error: string): void {
  expect(res.status, JSON.stringify(res.body)).toBe(400);
  expect(res.body.error).toBe(error);
  expect(res.body).not.toHaveProperty("mission_error");
  expect(res.body).not.toHaveProperty("mission_refusal");
  expect(res.body).not.toHaveProperty("access_token");
}

/** The refusal left the code unconsumed with its expiry, and the Mission as it was. */
async function expectNothingSpent(code: string, before: { exp: unknown; facts: ReturnType<typeof missionFacts> }, missionId: string): Promise<void> {
  expect(await storedCode(code)).toEqual({ consumed: undefined, exp: before.exp });
  expect(missionFacts(missionId)).toEqual(before.facts);
  expect(before.facts.state).toBe("active");
}

/** The correct request then redeemed the same code under its Mission. */
function expectRedeemed(res: { status: number; body: Json }, missionId: string): void {
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  expect(typeof res.body.access_token).toBe("string");
  expect(res.body.mission_id).toBe(missionId);
  expect(as.kernel.get(missionId)?.state).toBe("active");
}

async function snapshot(code: string, missionId: string) {
  return { exp: (await storedCode(code)).exp, facts: missionFacts(missionId) };
}

describe("a refusal before the Mission issuance gate keeps the first authorization code (@spec mission-base#gating, #2095)", () => {
  it("a token request without a DPoP proof for a code bound to a dpop_jkt is refused invalid_grant with neither Mission member; the code stays unconsumed with its original expiry, the Mission is unchanged, and a request with a proof by the bound key then redeems the same code", async () => {
    const keys = await newKeys();
    const { code, missionId } = await approvedCode({ dpop_jkt: await calculateJwkThumbprint(await exportJWK(keys.publicKey)) });
    const before = await snapshot(code, missionId);

    expectRefusal(await redeem(code, undefined), "invalid_grant");
    await expectNothingSpent(code, before, missionId);

    expectRedeemed(await redeem(code, await dpopProof(keys)), missionId);
  });

  it("a DPoP proof by a key other than the code's dpop_jkt is refused invalid_grant with neither Mission member; the code stays unconsumed with its original expiry, the Mission is unchanged, and a proof by the bound key then redeems the same code", async () => {
    const keys = await newKeys();
    const { code, missionId } = await approvedCode({ dpop_jkt: await calculateJwkThumbprint(await exportJWK(keys.publicKey)) });
    const before = await snapshot(code, missionId);

    expectRefusal(await redeem(code, await dpopProof(await newKeys())), "invalid_grant");
    await expectNothingSpent(code, before, missionId);

    expectRedeemed(await redeem(code, await dpopProof(keys)), missionId);
  });

  it("a DPoP proof the AS already accepted is refused as a replayed proof, invalid_grant with neither Mission member; the code stays unconsumed with its original expiry, the Mission is unchanged, and a fresh proof then redeems the same code", async () => {
    const keys = await newKeys();
    const used = await dpopProof(keys);
    const first = await approvedCode();
    expectRedeemed(await redeem(first.code, used), first.missionId);
    const { code, missionId } = await approvedCode();
    const before = await snapshot(code, missionId);

    expectRefusal(await redeem(code, used), "invalid_grant");
    await expectNothingSpent(code, before, missionId);

    expectRedeemed(await redeem(code, await dpopProof(keys)), missionId);
  });

  it("a request whose authorization_details leaves a scope value the code names without authority is refused invalid_scope with neither Mission member; the code stays unconsumed with its original expiry, the Mission is unchanged, and the request without it then redeems the same code for that scope", async () => {
    const keys = await newKeys();
    const { code, missionId } = await approvedCode({ scope: "reports.read reports.write" }, READ_WRITE);
    const before = await snapshot(code, missionId);

    expectRefusal(await redeem(code, await dpopProof(keys), { authorization_details: JSON.stringify([READ]) }), "invalid_scope");
    await expectNothingSpent(code, before, missionId);

    const redeemed = await redeem(code, await dpopProof(keys));
    expectRedeemed(redeemed, missionId);
    expect(redeemed.body.scope).toBe("reports.read reports.write");
  });
});

describe("a refusal by or after the Mission issuance gate, and a replayed code, still spend the code (@spec mission-base#gating, #2095)", () => {
  it("the gate's refusal of a code whose Mission is suspended carries mission_error revoked, ends the Mission revoked and consumes the code", async () => {
    const { code, missionId } = await approvedCode();
    as.kernel.transition(missionId, "suspend");

    const refused = await redeem(code, await dpopProof(await newKeys()));
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expect(refused.body.mission_error).toBe("revoked");
    expect(refused.body).not.toHaveProperty("access_token");
    expect((await storedCode(code)).consumed).toBeTruthy();
    expect(as.kernel.get(missionId)?.termination?.reason).toBe("revoked");
  });

  it("a refusal with neither Mission member after the save-time gate ran consumes the code", async () => {
    const { code, missionId } = await approvedCode();
    const gate = vi.spyOn(as.kernel, "gateDerivation");
    // A refusal raised once the access token passed the gate and was signed.
    as.provider.once("access_token.issued", () => {
      throw new errors.InvalidGrant("refused after the Mission issuance gate");
    });

    expectRefusal(await redeem(code, await dpopProof(await newKeys())), "invalid_grant");
    expect(gate).toHaveBeenCalledWith(missionId);
    expect((await storedCode(code)).consumed).toBeTruthy();
  });

  it("a replayed code is refused invalid_grant with neither Mission member, the replay revokes the code with its lineage, and the Mission ends revoked", async () => {
    const { code, missionId } = await approvedCode();
    expectRedeemed(await redeem(code, await dpopProof(await newKeys())), missionId);

    expectRefusal(await redeem(code, await dpopProof(await newKeys())), "invalid_grant");
    expect(await as.provider.AuthorizationCode.find(code, { ignoreExpiration: true })).toBeUndefined();
    expect(as.kernel.get(missionId)?.state).toBe("terminated");
    expect(as.kernel.get(missionId)?.termination?.reason).toBe("revoked");
  });
});
