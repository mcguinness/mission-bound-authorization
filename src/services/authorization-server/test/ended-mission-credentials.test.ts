/**
 * @spec mission-base#gating (#2095): a refresh token or authorization code
 * whose Mission has ended is refused `invalid_grant` with `mission_error`
 * once its presenter passes the checks before the gate, whatever the
 * provider's own storage still holds.
 *
 * | Presentation | Response |
 * |---|---|
 * | A recognized, unreplaced refresh token after the record DELETE | `invalid_grant`, `mission_error: revoked` |
 * | A recognized, unreplaced refresh token after the Mission's expiry | `invalid_grant`, `mission_error: expired` |
 * | An otherwise valid code after the record DELETE | `invalid_grant`, `mission_error: revoked`, and the code is consumed |
 * | A replaced refresh token, or a replayed code | bare `invalid_grant` |
 * | An unknown credential, or a presenter that fails a check | no Mission member |
 * | A code whose request names a `resource` the code was not granted | `invalid_target`, no Mission member, and the code is not consumed |
 * | Under a Mission that has not ended, a replaced refresh token or a redeemed code the provider has lost | bare `invalid_grant`, as reuse: the lineage is revoked and the Mission ends `revoked` |
 * | An RFC 7009 revocation by its own client of a refresh token the provider has lost, replaced or not | 200: the lineage is revoked and the Mission ends `revoked` unless it has already ended |
 * | The same token at RFC 7009 from another confidential client, held or lost | `invalid_request`, and nothing changes |
 * | The same token at RFC 7009 from a public client, or an unknown value | 200, and nothing changes |
 *
 * Each row holds on the record DELETE that removes the provider Grant, on
 * one whose Grant removal fails, and across a restart of the AS on the same
 * kernel file. The reuse row holds once load has evicted the credential
 * from the provider's memory store, alone or with its Grant and successor,
 * once it has evicted the Grant alone, and across a restart. A refresh token is not consumed by the refusal, and an active
 * Mission's refresh and code redemption are unchanged. A retained
 * association is kept until the credential's `exp` plus the declared audit
 * retention.
 *
 * The configuration is the minimal baseline: the Mission Record endpoint,
 * no optional capability, a browser approval, no headless adjudication, on
 * a file-backed kernel. The Approver's login is the approval session the
 * trusted login records (approval-fixture.ts), not the upstream OpenID
 * Connect login. Two registered test clients add a public client, whose
 * refresh token is DPoP-bound (`jkt`), and a second confidential client.
 *
 * The file runs on a controlled clock (D1091), moved only forward.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { AUTHORITY_SOURCES, TOPOLOGY } from "@mission/demo-data";
import { calculateJwkThumbprint, decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import MemoryAdapter, { setStorage } from "oidc-provider/lib/adapters/memory_adapter.js";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { EndedMissionCredentials } from "../src/adapters/ended-mission-credentials.js";
import { type CredentialAssociationStore, credentialDigest } from "../src/kernel/credential-associations.js";
import { browserApprovalHeaders, renderedRevision } from "./approval-fixture.js";

const PORT = 15967;
const ISSUER = `http://localhost:${PORT}`;
const TOKEN_ENDPOINT = `${ISSUER}/token`;
const REDIRECT_URI = "http://localhost:9999/cb";
const AUDIENCE = TOPOLOGY.resources.plainRs;
/** A resource server the reports Mission's code is not granted. */
const UNGRANTED = TOPOLOGY.resources.payments;
const READ = [{ type: "mission_resource_access", resource: AUDIENCE, actions: ["reports:report.read"] }];
const VERIFIER = "ended-mission-credentials-verifier-0123456789-0123456789";
const WRONG_VERIFIER = "ended-mission-credentials-wrong-verifier-0123456789-01234";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const AGENT = "ap-agent";
/** A public client: oidc-provider binds its refresh token to the DPoP key (`jkt`). */
const PUBLIC = "ended-mission-public-client";
/** A second confidential client, registered for the refresh grant. */
const OTHER = "ended-mission-other-client";
const SESSIONS = new ApprovalSessionStore();
const OPERATOR = { id: "stop", secret: crypto.randomUUID() };
/** How long each Mission here lives: an hour from its Intent. */
const MISSION_LIFETIME_MS = 3_600_000;

type Client = typeof AGENT | typeof PUBLIC | typeof OTHER;
type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Json = Record<string, unknown>;
type Jar = Map<string, string>;
type Mode = "cleanup" | "failed-cleanup" | "restart" | "eviction";

const root = mkdtempSync(join(tmpdir(), "ended-mission-credentials-"));
const KERNEL_FILE = join(root, "kernel.db");

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
let otherKeys: Keys;

async function boot(): Promise<void> {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    capabilities: new Set<ProviderCapability>(),
    approvalSessions: SESSIONS,
    missionRecords: {
      clients: [{ id: AGENT, scopes: ["mission:read", "mission:end"] }],
      operators: [{ ...OPERATOR, owners: [AGENT, PUBLIC] }],
    },
    kernelStore: { file: KERNEL_FILE },
    testClients: [
      {
        client_id: PUBLIC,
        client_name: "Ended Mission public client",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: "none",
        authorization_details_types: ["mission_resource_access"],
      },
      {
        client_id: OTHER,
        client_name: "Ended Mission other client",
        grant_types: ["refresh_token"],
        response_types: [],
        redirect_uris: [],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [{ ...(await exportJWK(otherKeys.publicKey)), kid: "other-auth", alg: "ES256" }] },
      },
    ],
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), PUBLIC] } : e,
      ),
    },
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
}

async function shutdown(): Promise<void> {
  server.closeAllConnections();
  await new Promise<void>((r) => server.close(() => r()));
  as.suspensionScheduler?.stop();
  as.kernel.close();
}

/**
 * A restart: the AS and its kernel close, and the next AS opens the same
 * kernel file with empty provider memory, as a new process does
 * (oidc-provider's memory adapter is process-global).
 */
async function restart(): Promise<void> {
  await shutdown();
  setStorage(new Map());
  await boot();
}

beforeAll(async () => {
  otherKeys = (await generateKeyPair("ES256", { extractable: true })) as Keys;
  await boot();
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(async () => {
  await shutdown();
  rmSync(root, { recursive: true, force: true });
  controlledClock.restore();
});

const newKeys = async (): Promise<Keys> => (await generateKeyPair("ES256", { extractable: true })) as Keys;

/** The client's authentication: a private_key_jwt assertion, or the public client's identifier. */
async function clientAuth(client: Client): Promise<Record<string, string>> {
  if (client === PUBLIC) return { client_id: PUBLIC };
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: client === AGENT ? "ap-agent-auth" : "other-auth" })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(client === AGENT ? agentKey : otherKeys.privateKey);
  return { client_assertion: assertion, client_assertion_type: JWT_BEARER };
}

/** A token request as `client`, with a DPoP proof under `keys`, retried once with the nonce the AS supplies. A list value repeats its parameter. */
async function token(client: Client, keys: Keys, params: Record<string, string | string[]>): Promise<{ status: number; body: Json }> {
  const form = new URLSearchParams();
  for (const [name, value] of Object.entries({ ...params, ...(await clientAuth(client)) })) {
    for (const one of [value].flat()) form.append(name, one);
  }
  const send = async (extra: Json = {}) =>
    fetch(TOKEN_ENDPOINT, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu: TOKEN_ENDPOINT, htm: "POST", ...extra })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(keys.privateKey),
      },
      body: form.toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Json };
}

const keep = (jar: Jar, res: Response) => {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
};
const cookieOf = (jar: Jar) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");

/** Push the reports Intent with its authority proposal, expiring an hour from now; returns the request_uri. */
async function push(client: typeof AGENT | typeof PUBLIC): Promise<string> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const expiresAt = new Date(Date.now() + MISSION_LIFETIME_MS).toISOString().replace(/\.\d{3}Z$/, "Z");
  const res = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: AUDIENCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      mission_expires_in: String(MISSION_LIFETIME_MS / 1000),
      mission_intent: JSON.stringify({ intent: { goal: "Read the quarterly reports", target_resources: [AUDIENCE], expires_at: expiresAt } }),
      authorization_details: JSON.stringify(READ),
      ...(client === PUBLIC ? { client_id: PUBLIC } : { client_id: AGENT, ...(await clientAuth(AGENT)) }),
    }).toString(),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(201);
  return body.request_uri as string;
}

/** Follow `location` in `jar`'s user agent to the client's redirect, returning its code. */
async function walk(location: string, jar: Jar): Promise<string | null> {
  let next = location;
  for (let hops = 0; hops < 10 && next; hops += 1) {
    const absolute = new URL(next, ISSUER).toString();
    if (!absolute.startsWith(ISSUER)) return new URL(absolute).searchParams.get("code");
    const res = await fetch(absolute, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, res);
    next = res.headers.get("location") ?? "";
  }
  return null;
}

/** Bob approves the reports Mission for Alice in his browser; returns the unredeemed code and the committed Mission. */
async function approve(client: typeof AGENT | typeof PUBLIC = AGENT): Promise<{ code: string; missionId: string }> {
  const jar: Jar = new Map();
  const res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: client, request_uri: await push(client) })}`, {
    redirect: "manual",
  });
  keep(jar, res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  expect(uid, res.headers.get("location") ?? "").toBeTruthy();
  const headers = browserApprovalHeaders(SESSIONS, uid, { sub: "bob", acr: "mfa", subject: "alice" }, cookieOf(jar));
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  const decided = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(jar, decided);
  const code = await walk(decided.headers.get("location") ?? "", jar);
  expect(code).toBeTruthy();
  const missionId = as.kernel.findByApprovalEvent(`apev_${uid}`)?.id as string;
  expect(missionId).toBeTruthy();
  return { code: code as string, missionId };
}

/** Redeem `code` as `client` with `verifier`. */
function redeem(code: string, keys: Keys, client: typeof AGENT | typeof PUBLIC = AGENT, verifier = VERIFIER) {
  return token(client, keys, {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
    resource: AUDIENCE,
  });
}

/** Refresh `refreshToken` as `client` under `keys`. */
function refresh(refreshToken: string, keys: Keys, client: Client = AGENT) {
  return token(client, keys, { grant_type: "refresh_token", refresh_token: refreshToken });
}

/** An approved, redeemed Mission: its refresh token and the DPoP key its tokens are bound to. */
async function lineage(client: typeof AGENT | typeof PUBLIC = AGENT): Promise<{ missionId: string; refreshToken: string; keys: Keys }> {
  const { code, missionId } = await approve(client);
  const keys = await newKeys();
  const redeemed = await redeem(code, keys, client);
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  expect(redeemed.body.mission_id).toBe(missionId);
  const refreshToken = redeemed.body.refresh_token as string;
  expect(typeof refreshToken).toBe("string");
  return { missionId, refreshToken, keys };
}

/**
 * The operator's record DELETE. With `failed-cleanup`, the provider Grant's
 * removal fails and the Grant outlives the ending; otherwise it is removed.
 */
async function end(missionId: string, mode: Mode): Promise<void> {
  const grantId = as.kernel.get(missionId)?.grant_id as string;
  if (mode === "failed-cleanup") {
    vi.spyOn(as.provider.Grant, "find").mockRejectedValueOnce(new Error("grant storage unavailable"));
  }
  const res = await fetch(`${ISSUER}/missions/${missionId}`, {
    method: "DELETE",
    headers: { authorization: `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}` },
  });
  vi.restoreAllMocks();
  expect(res.status).toBe(204);
  expect([as.kernel.get(missionId)?.state, as.kernel.get(missionId)?.termination?.reason]).toEqual(["terminated", "revoked"]);
  if (mode === "failed-cleanup") expect(await as.provider.Grant.find(grantId)).toBeDefined();
  else expect(await as.provider.Grant.find(grantId)).toBeUndefined();
}

/** After an ending, a restart where the mode is `restart`, and a store that evicts under load where it is `eviction`. */
async function settle(mode: Mode): Promise<void> {
  if (mode === "restart") await restart();
  if (mode === "eviction") await evictUnderLoad();
}

/**
 * oidc-provider's own memory store: a QuickLRU of 1,000 entries per
 * generation, which the AS reaches only through oidc-provider.
 */
async function providerStore(): Promise<unknown> {
  const fromProvider = createRequire(createRequire(import.meta.url).resolve("oidc-provider"));
  const { default: QuickLRU } = (await import(pathToFileURL(fromProvider.resolve("quick-lru")).href)) as {
    default: new (options: { maxSize: number }) => unknown;
  };
  return new QuickLRU({ maxSize: 1000 });
}

/**
 * Load in the same process: 2,100 later writes, past QuickLRU's two
 * generations of 1,000, evict every entry written before them and not read
 * since. A sentinel written last before the load proves it: once it is gone,
 * so is each credential and Grant the test stored earlier.
 */
async function evictUnderLoad(): Promise<void> {
  const sentinel = new MemoryAdapter("EvictionSentinel");
  await sentinel.upsert("written-last", { at: Date.now() }, 3600);
  const load = new MemoryAdapter("EvictionLoad");
  for (let i = 0; i < 2_100; i++) await load.upsert(`load-${i}`, { i }, 3600);
  expect(await sentinel.find("written-last")).toBeUndefined();
}

/** Move the controlled clock past `missionId`'s `expires_at`. */
function pastExpiry(missionId: string): void {
  const expiresAt = Date.parse(as.kernel.get(missionId)?.expires_at as string);
  controlledClock.advance(expiresAt - Date.now() + 5_000);
}

/** Move the controlled clock to 75% of `refreshToken`'s life, past oidc-provider's rotation point for a confidential client. */
async function pastRotationPoint(refreshToken: string): Promise<void> {
  const stored = (await as.provider.RefreshToken.find(refreshToken)) as unknown as { iat: number; exp: number };
  const target = (stored.iat + Math.ceil((stored.exp - stored.iat) * 0.75)) * 1000;
  controlledClock.advance(target - Date.now());
}

function expectEnded(res: { status: number; body: Json }, reason: "revoked" | "expired"): void {
  expect(res.status, JSON.stringify(res.body)).toBe(400);
  expect(res.body.error).toBe("invalid_grant");
  expect(res.body.mission_error).toBe(reason);
  expect(res.body).not.toHaveProperty("mission_refusal");
  expect(res.body).not.toHaveProperty("access_token");
  expect(res.body).not.toHaveProperty("refresh_token");
}

function expectInvalidTarget(res: { status: number; body: Json }): void {
  expect(res.status, JSON.stringify(res.body)).toBe(400);
  expect(res.body.error).toBe("invalid_target");
  expect(res.body).not.toHaveProperty("mission_error");
  expect(res.body).not.toHaveProperty("mission_refusal");
  expect(res.body).not.toHaveProperty("access_token");
  expect(res.body).not.toHaveProperty("refresh_token");
}

function expectBare(res: { status: number; body: Json }): void {
  expect(res.status, JSON.stringify(res.body)).toBe(400);
  expect(res.body.error).toBe("invalid_grant");
  expect(res.body).not.toHaveProperty("mission_error");
  expect(res.body).not.toHaveProperty("mission_refusal");
  expect(res.body).not.toHaveProperty("access_token");
  expect(res.body).not.toHaveProperty("refresh_token");
}

/** Row 1: an unreplaced refresh token after the record DELETE is refused revoked, and again, since the refusal consumes nothing. */
async function refreshAfterDelete(mode: Mode): Promise<void> {
  const { missionId, refreshToken, keys } = await lineage();
  await end(missionId, mode);
  await settle(mode);
  expectEnded(await refresh(refreshToken, keys), "revoked");
  expectEnded(await refresh(refreshToken, keys), "revoked");
}

/** Row 2: an unreplaced refresh token after its Mission's expiry is refused expired. */
async function refreshAfterExpiry(mode: Mode): Promise<void> {
  const { missionId, refreshToken, keys } = await lineage();
  pastExpiry(missionId);
  if (mode === "failed-cleanup") {
    // The record DELETE of the expired Mission keeps its reason and fails to remove the Grant.
    const grantId = as.kernel.get(missionId)?.grant_id as string;
    vi.spyOn(as.provider.Grant, "find").mockRejectedValueOnce(new Error("grant storage unavailable"));
    const res = await fetch(`${ISSUER}/missions/${missionId}`, {
      method: "DELETE",
      headers: { authorization: `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}` },
    });
    vi.restoreAllMocks();
    expect(res.status).toBe(204);
    expect(await as.provider.Grant.find(grantId)).toBeDefined();
  }
  await settle(mode);
  // The token's own expiry, its Mission's, has passed: that check follows the gate.
  const exp = as.kernel.credentialAssociations.find(credentialDigest(refreshToken))?.exp as number;
  expect(exp).toBeLessThanOrEqual(Math.floor(Date.now() / 1000));
  expectEnded(await refresh(refreshToken, keys), "expired");
  expect([as.kernel.get(missionId)?.state, as.kernel.get(missionId)?.termination?.reason]).toEqual(["terminated", "expired"]);
  expectEnded(await refresh(refreshToken, keys), "expired");
}

/** Row 3: an otherwise valid code after the record DELETE is refused revoked and consumed: presented again, it is refused bare. */
async function codeAfterDelete(mode: Mode): Promise<void> {
  const { code, missionId } = await approve();
  await end(missionId, mode);
  await settle(mode);
  const keys = await newKeys();
  expectEnded(await redeem(code, keys), "revoked");
  expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(true);
  expectBare(await redeem(code, keys));
  expect([as.kernel.get(missionId)?.state, as.kernel.get(missionId)?.termination?.reason]).toEqual(["terminated", "revoked"]);
}

/** Row 3, in sequence: a wrong code_verifier is refused bare and leaves the code usable; the right one is refused revoked; a repeat, bare. */
async function codeSequence(mode: Mode): Promise<void> {
  const { code, missionId } = await approve();
  await end(missionId, mode);
  await settle(mode);
  const keys = await newKeys();
  expectBare(await redeem(code, keys, AGENT, WRONG_VERIFIER));
  expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(false);
  expectEnded(await redeem(code, keys), "revoked");
  expectBare(await redeem(code, keys));
}

/** Row 4: a refresh token rotation replaced is refused bare under the ended Mission, while its successor is refused revoked. */
async function replacedRefreshToken(mode: Mode): Promise<void> {
  const { missionId, refreshToken, keys } = await lineage();
  await pastRotationPoint(refreshToken);
  const rotated = await refresh(refreshToken, keys);
  expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
  const successor = rotated.body.refresh_token as string;
  expect(successor).toBeTruthy();
  expect(successor).not.toBe(refreshToken);
  await end(missionId, mode);
  await settle(mode);
  expectBare(await refresh(refreshToken, keys));
  expectEnded(await refresh(successor, keys), "revoked");
}

/** Row 5: another registered client presenting the ended Mission's refresh token is refused bare; its own client, revoked. */
async function refreshByOtherClient(mode: Mode): Promise<void> {
  const { missionId, refreshToken, keys } = await lineage();
  await end(missionId, mode);
  await settle(mode);
  expectBare(await refresh(refreshToken, keys, OTHER));
  expectEnded(await refresh(refreshToken, keys), "revoked");
}

/** Row 5: a DPoP-bound refresh token presented under another key is refused bare; under its own key, revoked. */
async function refreshUnderOtherKey(mode: Mode): Promise<void> {
  const { missionId, refreshToken, keys } = await lineage(PUBLIC);
  expect(as.kernel.credentialAssociations.find(credentialDigest(refreshToken))?.jkt).toBeTruthy();
  await end(missionId, mode);
  await settle(mode);
  expectBare(await refresh(refreshToken, await newKeys(), PUBLIC));
  expectEnded(await refresh(refreshToken, keys, PUBLIC), "revoked");
}

/** Row 5: a code presented with another redirect_uri is refused bare and not consumed; with its own, revoked. */
async function codeAtOtherRedirect(mode: Mode): Promise<void> {
  const { code, missionId } = await approve();
  await end(missionId, mode);
  await settle(mode);
  const keys = await newKeys();
  expectBare(
    await token(AGENT, keys, {
      grant_type: "authorization_code",
      code,
      redirect_uri: "http://localhost:9999/elsewhere",
      code_verifier: VERIFIER,
      resource: AUDIENCE,
    }),
  );
  expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(false);
  expectEnded(await redeem(code, keys), "revoked");
}

/**
 * Row 5: a code whose request names a resource it was not granted is refused
 * invalid_target with no Mission member and is not consumed; presented
 * naming no resource, it is refused revoked.
 */
async function codeAtUngrantedResource(mode: Mode): Promise<void> {
  const { code, missionId } = await approve();
  await end(missionId, mode);
  await settle(mode);
  const keys = await newKeys();
  expectInvalidTarget(
    await token(AGENT, keys, {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: VERIFIER,
      resource: UNGRANTED,
    }),
  );
  expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(false);
  expectEnded(
    await token(AGENT, keys, { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER }),
    "revoked",
  );
  expectBare(await redeem(code, keys));
}

/** Row 5: a code past its own expiry is refused bare and not consumed. */
async function codePastOwnExpiry(mode: Mode): Promise<void> {
  const { code, missionId } = await approve();
  await end(missionId, mode);
  await settle(mode);
  const exp = as.kernel.credentialAssociations.find(credentialDigest(code))?.exp as number;
  expect(exp).toBeGreaterThan(Math.floor(Date.now() / 1000));
  controlledClock.advance((exp + 1) * 1000 - Date.now());
  expectBare(await redeem(code, await newKeys()));
  expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(false);
}

type Rotated = { missionId: string; replaced: string; successor: string; keys: Keys };

/** A Mission whose refresh token rotation has replaced: the replaced token, its successor and their DPoP key. The Mission stays active. */
async function rotatedLineage(client: typeof AGENT | typeof PUBLIC = AGENT): Promise<Rotated> {
  const issued = await lineage(client);
  await pastRotationPoint(issued.refreshToken);
  return rotate(issued, client);
}

/** Refresh `issued`'s refresh token past its rotation point: rotation replaces it. */
async function rotate(
  { missionId, refreshToken, keys }: { missionId: string; refreshToken: string; keys: Keys },
  client: typeof AGENT | typeof PUBLIC,
): Promise<Rotated> {
  const rotated = await refresh(refreshToken, keys, client);
  expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
  const successor = rotated.body.refresh_token as string;
  expect(successor).toBeTruthy();
  expect(successor).not.toBe(refreshToken);
  expect(as.kernel.credentialAssociations.find(credentialDigest(refreshToken))?.spent).toBe(true);
  expect(as.kernel.get(missionId)?.state).toBe("active");
  return { missionId, replaced: refreshToken, successor, keys };
}

type Loss = "eviction" | "restart" | "partial-eviction" | "grant-eviction";

/**
 * The provider loses what decides the replaced refresh token `replaced` of
 * `missionId`: load evicts it with every entry written before it, a restart
 * loses the provider's memory, the store drops that one entry while the
 * Grant and the successor stay (`partial-eviction`), or it drops the Grant
 * alone while the replaced token stays, marked used (`grant-eviction`).
 */
async function lose(loss: Loss, replaced: string, missionId: string): Promise<void> {
  const grantId = as.kernel.get(missionId)?.grant_id as string;
  if (loss === "grant-eviction") {
    await new MemoryAdapter("Grant").destroy(grantId);
    expect(await as.provider.Grant.find(grantId)).toBeUndefined();
    expect(((await as.provider.RefreshToken.find(replaced, { ignoreExpiration: true })) as { consumed?: unknown } | undefined)?.consumed).toBeTruthy();
    return;
  }
  if (loss === "partial-eviction") await new MemoryAdapter("RefreshToken").destroy(replaced);
  else await settle(loss);
  expect(await as.provider.RefreshToken.find(replaced, { ignoreExpiration: true })).toBeUndefined();
}

/** The Mission's state, termination and version, for comparison before and after a presentation. */
function standing(missionId: string): unknown {
  const record = as.kernel.get(missionId);
  return { state: record?.state, termination: record?.termination, version: record?.version };
}

/** A refresh as `client` with no DPoP proof. */
async function refreshWithoutProof(refreshToken: string, client: typeof AGENT | typeof PUBLIC): Promise<{ status: number; body: Json }> {
  const res = await fetch(TOKEN_ENDPOINT, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken, ...(await clientAuth(client)) }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

/** A refresh as the agent whose client assertion another key signed: client authentication fails. */
async function refreshUnderForgedAssertion(refreshToken: string, keys: Keys): Promise<{ status: number; body: Json }> {
  const own = agentKey;
  agentKey = otherKeys.privateKey;
  try {
    return await refresh(refreshToken, keys);
  } finally {
    agentKey = own;
  }
}

/**
 * Reuse: under a Mission that has not ended, the replaced refresh token the
 * provider has lost is refused bare and revokes the lineage. The successor
 * can no longer continue the Mission, and an unrelated Mission still
 * refreshes.
 */
async function reuseAfterLoss(loss: Loss): Promise<void> {
  const { missionId, replaced, successor, keys } = await rotatedLineage();
  const grantId = as.kernel.get(missionId)?.grant_id as string;
  await lose(loss, replaced, missionId);
  if (loss === "partial-eviction") expect(await as.provider.Grant.find(grantId)).toBeDefined();
  if (loss === "partial-eviction" || loss === "grant-eviction") expect(await as.provider.RefreshToken.find(successor)).toBeDefined();
  const unrelated = await lineage();
  expectBare(await refresh(replaced, keys));
  expect([as.kernel.get(missionId)?.state, as.kernel.get(missionId)?.termination?.reason]).toEqual(["terminated", "revoked"]);
  // The provider's copy of the lineage is removed where it still held one.
  expect(await as.provider.Grant.find(grantId)).toBeUndefined();
  expect(await as.provider.RefreshToken.find(successor)).toBeUndefined();
  expectEnded(await refresh(successor, keys), "revoked");
  expectBare(await refresh(replaced, keys));
  expect(as.kernel.get(unrelated.missionId)?.state).toBe("active");
  const continued = await refresh(unrelated.refreshToken, unrelated.keys);
  expect(continued.status, JSON.stringify(continued.body)).toBe(200);
  expect((decodeJwt(continued.body.access_token as string).mission as { id?: string } | undefined)?.id).toBe(unrelated.missionId);
}

/**
 * A replaced refresh token the provider has lost, presented by another
 * client, under a failed client authentication, or (DPoP-bound) under
 * another key or with no proof, is refused and revokes nothing; its own
 * presenter's is then reuse.
 */
async function failedPresenterAfterLoss(loss: "eviction" | "restart"): Promise<void> {
  // Both issued at one instant, so one move of the clock passes both rotation points within both Missions' lifetimes.
  const issuedAgent = await lineage();
  const issuedBound = await lineage(PUBLIC);
  await pastRotationPoint(issuedBound.refreshToken);
  const agent = await rotate(issuedAgent, AGENT);
  const bound = await rotate(issuedBound, PUBLIC);
  expect(as.kernel.credentialAssociations.find(credentialDigest(bound.replaced))?.jkt).toBeTruthy();
  await lose(loss, agent.replaced, agent.missionId);
  expect(await as.provider.RefreshToken.find(bound.replaced, { ignoreExpiration: true })).toBeUndefined();
  const agentBefore = standing(agent.missionId);
  const boundBefore = standing(bound.missionId);

  expectBare(await refresh(agent.replaced, agent.keys, OTHER));
  const forged = await refreshUnderForgedAssertion(agent.replaced, agent.keys);
  expect(forged.status, JSON.stringify(forged.body)).toBe(401);
  expect(forged.body.error).toBe("invalid_client");
  expect(forged.body).not.toHaveProperty("mission_error");
  expect(standing(agent.missionId)).toEqual(agentBefore);

  expectBare(await refresh(bound.replaced, await newKeys(), PUBLIC));
  const unproved = await refreshWithoutProof(bound.replaced, PUBLIC);
  expect(unproved.status, JSON.stringify(unproved.body)).toBe(400);
  expect(unproved.body).not.toHaveProperty("mission_error");
  expect(unproved.body).not.toHaveProperty("access_token");
  expect(standing(bound.missionId)).toEqual(boundBefore);

  expectBare(await refresh(agent.replaced, agent.keys));
  expect([as.kernel.get(agent.missionId)?.state, as.kernel.get(agent.missionId)?.termination?.reason]).toEqual(["terminated", "revoked"]);
  expectBare(await refresh(bound.replaced, bound.keys, PUBLIC));
  expect([as.kernel.get(bound.missionId)?.state, as.kernel.get(bound.missionId)?.termination?.reason]).toEqual(["terminated", "revoked"]);
}

/**
 * Reuse once load has evicted the replaced refresh token alone, when the
 * provider's removal of the Grant then fails: the kernel's end is recorded
 * before that removal, so the Mission still ends revoked, and the successor
 * the provider still holds is refused mission_error revoked.
 */
async function reuseWhenRemovalFails(): Promise<void> {
  const { missionId, replaced, successor, keys } = await rotatedLineage();
  await lose("partial-eviction", replaced, missionId);
  vi.spyOn(as.provider.Grant.adapter, "destroy").mockRejectedValueOnce(new Error("grant storage unavailable"));
  expectBare(await refresh(replaced, keys));
  vi.restoreAllMocks();
  expect([as.kernel.get(missionId)?.state, as.kernel.get(missionId)?.termination?.reason]).toEqual(["terminated", "revoked"]);
  expectEnded(await refresh(successor, keys), "revoked");
}

const REVOCATION_ENDPOINT = `${ISSUER}/token/revocation`;
const ACCEPTED = { status: 200, body: "" };
/** A revocation the AS could not record: 503 with Retry-After, never as done (RFC 7009 Section 2.2.1, D1482). */
const UNRECORDED = {
  status: 503,
  body: JSON.stringify({ error: "temporarily_unavailable", error_description: "the revocation could not be recorded; retry it" }),
  retryAfter: "5",
};
/** The provider's refusal of a confidential client presenting another client's refresh token (D1478 K3). */
const NOT_OWNER = {
  status: 400,
  body: JSON.stringify({ error: "invalid_request", error_description: "client is not authorized to revoke the presented token" }),
};

/** The refresh-token type URI (RFC 8693 Section 3), as revocation metadata lists it. */
const REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";

/** An RFC 7009 revocation of `value` as `client` at the revocation endpoint the AS advertises. */
async function revoke7009(
  value: string,
  client: Client = AGENT,
  hint = "refresh_token",
): Promise<{ status: number; body: string; retryAfter?: string }> {
  const res = await fetch(REVOCATION_ENDPOINT, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ token: value, token_type_hint: hint, ...(await clientAuth(client)) }).toString(),
  });
  const retryAfter = res.headers.get("retry-after");
  return { status: res.status, body: await res.text(), ...(retryAfter !== null ? { retryAfter } : {}) };
}

/** The Mission's state and termination reason. */
const ending = (missionId: string) => [as.kernel.get(missionId)?.state, as.kernel.get(missionId)?.termination?.reason];

/**
 * R5-T2 (D1466, D1470): an unreplaced refresh token of an active Mission the
 * provider has lost, by load (with every entry written before it, or alone
 * while its Grant stays) or by a restart. Its association is retained; an
 * unknown value, an authorization code, and the token from another client
 * change nothing, another confidential client refused `invalid_request` and a
 * public client answered 200 (D1478 K3); its own client's revocation
 * revokes the lineage, removes the Grant the provider still held, and ends
 * that Mission alone.
 */
async function revocationAfterLoss(loss: "eviction" | "restart" | "partial-eviction"): Promise<void> {
  const target = await lineage();
  const sibling = await lineage();
  const owned = await lineage(PUBLIC);
  const pending = await approve();
  const grantId = as.kernel.get(target.missionId)?.grant_id as string;
  if (loss === "partial-eviction") {
    await new MemoryAdapter("RefreshToken").destroy(target.refreshToken);
    expect(await as.provider.Grant.find(grantId)).toBeDefined();
  } else {
    await settle(loss);
  }
  expect(await as.provider.RefreshToken.find(target.refreshToken, { ignoreExpiration: true })).toBeUndefined();
  expect(as.kernel.credentialAssociations.find(credentialDigest(target.refreshToken))).toMatchObject({
    kind: "refresh_token",
    clientId: AGENT,
    spent: false,
  });
  const missions = [target, sibling, owned, pending].map((m) => m.missionId);
  const standings = () => missions.map(standing);
  const before = standings();
  expect(await revoke7009("not-a-token-this-authorization-server-issued")).toEqual(ACCEPTED);
  expect(await revoke7009(pending.code)).toEqual(ACCEPTED);
  expect(await revoke7009(target.refreshToken, OTHER)).toEqual(NOT_OWNER);
  expect(await revoke7009(target.refreshToken, PUBLIC)).toEqual(ACCEPTED);
  expect(standings()).toEqual(before);
  expect(await revoke7009(target.refreshToken)).toEqual(ACCEPTED);
  expect(ending(target.missionId)).toEqual(["terminated", "revoked"]);
  expect(await as.provider.Grant.find(grantId)).toBeUndefined();
  expectEnded(await refresh(target.refreshToken, target.keys), "revoked");
  expect(standings().slice(1)).toEqual(before.slice(1));
  if (loss !== "partial-eviction") {
    expect(await revoke7009(owned.refreshToken, PUBLIC)).toEqual(ACCEPTED);
    expect(ending(owned.missionId)).toEqual(["terminated", "revoked"]);
    expect(standing(sibling.missionId)).toEqual(before[1]);
  }
}

/**
 * A replaced refresh token at RFC 7009, as the provider revokes it while it
 * holds the token (`held`, the control) and once it has lost the token, its
 * Grant, or both: the lineage is revoked, the Mission ends revoked, and the
 * provider's Grant and successor are removed where it still held them.
 */
async function replacedRevocation(loss: Loss | "held"): Promise<void> {
  const { missionId, replaced, successor, keys } = await rotatedLineage();
  const grantId = as.kernel.get(missionId)?.grant_id as string;
  if (loss !== "held") await lose(loss, replaced, missionId);
  if (loss === "held" || loss === "partial-eviction") expect(await as.provider.Grant.find(grantId)).toBeDefined();
  if (loss !== "eviction" && loss !== "restart") expect(await as.provider.RefreshToken.find(successor)).toBeDefined();
  expect(await revoke7009(replaced)).toEqual(ACCEPTED);
  expect(ending(missionId)).toEqual(["terminated", "revoked"]);
  expect(await as.provider.Grant.find(grantId)).toBeUndefined();
  expect(await as.provider.RefreshToken.find(successor)).toBeUndefined();
  expectEnded(await refresh(successor, keys), "revoked");
}

/**
 * A lost refresh token of a Mission that has already ended, completed or
 * expired, revoked at RFC 7009 by its own client: 200, and the Mission keeps
 * its recorded termination and version, or its expiry.
 */
async function endedRevocationAfterLoss(loss: "eviction" | "restart"): Promise<void> {
  const completed = await lineage();
  const expiring = await lineage();
  as.kernel.transition(completed.missionId, "complete");
  const kept = standing(completed.missionId);
  pastExpiry(expiring.missionId);
  await settle(loss);
  expect(await revoke7009(completed.refreshToken)).toEqual(ACCEPTED);
  expect(standing(completed.missionId)).toEqual(kept);
  expect(await revoke7009(expiring.refreshToken)).toEqual(ACCEPTED);
  expectEnded(await refresh(expiring.refreshToken, expiring.keys), "expired");
}

/**
 * A revocation the kernel cannot record is answered 503 with Retry-After,
 * never as done, and ends nothing (RFC 7009 Section 2.2.1, D1482). Whether
 * the provider held the token, which it destroys before the AS records
 * anything, or had already lost it, the association is retained, so the
 * client's retry ends the Mission revoked, as that client's; an unknown
 * value is still answered 200.
 */
async function unrecordedRevocation(loss: "held" | "eviction" | "restart"): Promise<void> {
  const target = await lineage();
  if (loss !== "held") await settle(loss);
  const version = as.kernel.get(target.missionId)?.version as number;
  vi.spyOn(as.kernel, "requestLineageRevocation").mockImplementationOnce(() => {
    throw new Error("kernel store unavailable");
  });
  const refused = await revoke7009(target.refreshToken);
  vi.restoreAllMocks();
  expect(refused).toEqual(UNRECORDED);
  expect(ending(target.missionId)).toEqual(["active", undefined]);
  expect(as.kernel.transitionAttributions(target.missionId)).toEqual([]);
  expect(await as.provider.RefreshToken.find(target.refreshToken, { ignoreExpiration: true })).toBeUndefined();
  expect(as.kernel.credentialAssociations.find(credentialDigest(target.refreshToken))).toMatchObject({ clientId: AGENT, kind: "refresh_token" });
  expect(await revoke7009(target.refreshToken)).toEqual(ACCEPTED);
  expect(ending(target.missionId)).toEqual(["terminated", "revoked"]);
  expect(as.kernel.transitionAttributions(target.missionId)).toEqual([
    { version: version + 1, operation: "token-revocation", cause: "request", actingParty: { id: AGENT, kind: "client" }, committedAt: expect.any(String) },
  ]);
  expect(await revoke7009("not-a-token-this-authorization-server-issued")).toEqual(ACCEPTED);
}

/**
 * D1482: on the fallback, an association the AS cannot read is a revocation it
 * cannot record: answered 503 with Retry-After, ending nothing, and the retry
 * ends the lineage.
 */
async function unreadableAssociation(): Promise<void> {
  const target = await lineage();
  await settle("eviction");
  const digest = credentialDigest(target.refreshToken);
  const store = as.kernel.credentialAssociations;
  const find = store.find.bind(store);
  let reads = 0;
  vi.spyOn(store, "find").mockImplementation((d: string) => {
    if (d === digest && reads++ === 0) throw new Error("kernel store unavailable");
    return find(d);
  });
  const refused = await revoke7009(target.refreshToken);
  vi.restoreAllMocks();
  expect(reads).toBe(1);
  expect(refused).toEqual(UNRECORDED);
  expect(ending(target.missionId)).toEqual(["active", undefined]);
  expect(as.kernel.transitionAttributions(target.missionId)).toEqual([]);
  expect(await revoke7009(target.refreshToken)).toEqual(ACCEPTED);
  expect(ending(target.missionId)).toEqual(["terminated", "revoked"]);
}

/** A Mission completed before the provider lost its replaced refresh token keeps its recorded termination and version when that token is presented again. */
async function endedReuseAfterLoss(loss: Loss): Promise<void> {
  const { missionId, replaced, keys } = await rotatedLineage();
  as.kernel.transition(missionId, "complete");
  const ended = standing(missionId);
  expect(as.kernel.get(missionId)?.termination?.reason).toBe("completed");
  await lose(loss, replaced, missionId);
  expectBare(await refresh(replaced, keys));
  expect(standing(missionId)).toEqual(ended);
}

/**
 * A redeemed code the provider has lost, presented again under a Mission
 * that has not ended: a wrong code_verifier is refused bare and revokes
 * nothing; with its own, the code is refused bare as reuse, the Mission ends
 * revoked, and the refresh token it issued is refused mission_error revoked.
 */
async function codeReuseAfterLoss(loss: "eviction" | "restart" | "grant-eviction" | "code-eviction"): Promise<void> {
  const { code, missionId } = await approve();
  const keys = await newKeys();
  const redeemed = await redeem(code, keys);
  expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  const refreshToken = redeemed.body.refresh_token as string;
  expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(true);
  const grantId = as.kernel.get(missionId)?.grant_id as string;
  if (loss === "code-eviction") {
    await new MemoryAdapter("AuthorizationCode").destroy(code);
    expect(await as.provider.AuthorizationCode.find(code, { ignoreExpiration: true })).toBeUndefined();
    expect(await as.provider.Grant.find(grantId)).toBeDefined();
    expect(await as.provider.RefreshToken.find(refreshToken)).toBeDefined();
  } else if (loss === "grant-eviction") {
    await new MemoryAdapter("Grant").destroy(grantId);
    expect(await as.provider.Grant.find(grantId)).toBeUndefined();
    expect(((await as.provider.AuthorizationCode.find(code, { ignoreExpiration: true })) as { consumed?: unknown } | undefined)?.consumed).toBeTruthy();
  } else {
    await settle(loss);
    expect(await as.provider.AuthorizationCode.find(code, { ignoreExpiration: true })).toBeUndefined();
  }
  const before = standing(missionId);
  expectBare(await redeem(code, keys, AGENT, WRONG_VERIFIER));
  expect(standing(missionId)).toEqual(before);
  expectBare(await redeem(code, keys));
  expect([as.kernel.get(missionId)?.state, as.kernel.get(missionId)?.termination?.reason]).toEqual(["terminated", "revoked"]);
  if (loss === "code-eviction") {
    expect(await as.provider.Grant.find(grantId)).toBeUndefined();
    expect(await as.provider.RefreshToken.find(refreshToken)).toBeUndefined();
  }
  expectEnded(await refresh(refreshToken, keys), "revoked");
}

describe("a refresh token or code whose Mission has ended is refused with mission_error once its presenter passes the checks before the gate (@spec mission-base#gating, #2095)", () => {
  it("a recognized, unreplaced refresh token after the record DELETE is refused invalid_grant with mission_error revoked, and presented again is refused the same way (@spec mission-base#gating, #2095)", async () => {
    await refreshAfterDelete("cleanup");
  });

  it("a recognized, unreplaced refresh token after its Mission's expiry is refused invalid_grant with mission_error expired, though the token's own expiry has passed with its Mission's (@spec mission-base#gating, #2095)", async () => {
    await refreshAfterExpiry("cleanup");
  });

  it("an otherwise valid code after the record DELETE is refused invalid_grant with mission_error revoked and is consumed: presented again it is refused bare (@spec mission-base#gating, #2095)", async () => {
    await codeAfterDelete("cleanup");
  });

  it("after the record DELETE a code with a wrong code_verifier is refused bare and stays usable; with the right one it is refused mission_error revoked; a repeat is refused bare (@spec mission-base#gating, #2095)", async () => {
    await codeSequence("cleanup");
  });

  it("a replaced refresh token under the ended Mission is refused bare invalid_grant, while its successor is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await replacedRefreshToken("cleanup");
  });
});

describe("a presentation that is not recognized or whose presenter fails a check carries no Mission member (@spec mission-base#gating, #2095)", () => {
  it("an unknown refresh token is refused bare invalid_grant (@spec mission-base#gating, #2095)", async () => {
    expectBare(await refresh("an-unknown-refresh-token-0123456789abcdef", await newKeys()));
  });

  it("another registered client presenting the ended Mission's refresh token is refused bare invalid_grant, and the token's own client is then refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    const { missionId, refreshToken, keys } = await lineage();
    await end(missionId, "cleanup");
    expectBare(await refresh(refreshToken, keys, OTHER));
    expectEnded(await refresh(refreshToken, keys), "revoked");
  });

  it("a DPoP-bound refresh token of the ended Mission presented under another DPoP key is refused bare invalid_grant, and under its own key mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    const { missionId, refreshToken, keys } = await lineage(PUBLIC);
    expect(as.kernel.credentialAssociations.find(credentialDigest(refreshToken))?.jkt).toBeTruthy();
    await end(missionId, "cleanup");
    expectBare(await refresh(refreshToken, await newKeys(), PUBLIC));
    expectEnded(await refresh(refreshToken, keys, PUBLIC), "revoked");
  });
});

describe("a code of an ended Mission that is not otherwise valid carries no Mission member and is not consumed (@spec mission-base#gating, #2095)", () => {
  it("after the record DELETE a code presented with another redirect_uri is refused bare invalid_grant and stays usable; with its own it is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    const { code, missionId } = await approve();
    await end(missionId, "cleanup");
    const keys = await newKeys();
    expectBare(
      await token(AGENT, keys, {
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://localhost:9999/elsewhere",
        code_verifier: VERIFIER,
        resource: AUDIENCE,
      }),
    );
    expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(false);
    expectEnded(await redeem(code, keys), "revoked");
  });

  it("after the record DELETE a code whose request names a resource it was not granted is refused invalid_target with no Mission member and stays usable; naming no resource it is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await codeAtUngrantedResource("cleanup");
  });

  it("after the record DELETE a code whose request names its granted resource and another is refused invalid_target with no Mission member and stays usable; naming its granted resource alone it is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    const { code, missionId } = await approve();
    await end(missionId, "cleanup");
    const keys = await newKeys();
    expectInvalidTarget(
      await token(AGENT, keys, {
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: VERIFIER,
        resource: [AUDIENCE, UNGRANTED],
      }),
    );
    expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(false);
    expectEnded(await redeem(code, keys), "revoked");
  });

  it("after the record DELETE a code past its own expiry is refused bare invalid_grant and is not consumed (@spec mission-base#gating, #2095)", async () => {
    const { code, missionId } = await approve();
    await end(missionId, "cleanup");
    const exp = as.kernel.credentialAssociations.find(credentialDigest(code))?.exp as number;
    expect(exp).toBeGreaterThan(Math.floor(Date.now() / 1000));
    controlledClock.advance((exp + 1) * 1000 - Date.now());
    expectBare(await redeem(code, await newKeys()));
    expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(false);
  });
});

describe("a public client's refresh token is sender-constrained or rotated on each use (@spec mission-base#token-response, #2095)", () => {
  /** A token request with no DPoP proof, the public client identified by client_id alone. */
  async function plain(params: Record<string, string>): Promise<{ status: number; body: Json }> {
    const res = await fetch(TOKEN_ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ ...params, client_id: PUBLIC }).toString(),
    });
    return { status: res.status, body: (await res.json()) as Json };
  }

  it("without DPoP each refresh replaces the public client's refresh token, and the replaced one is refused; with DPoP the refresh token is bound to the proof's key and refused without it (@spec mission-base#token-response, #2095)", async () => {
    // No proof of possession: the refresh token rotates on every use.
    const first = await approve(PUBLIC);
    const redeemed = await plain({ grant_type: "authorization_code", code: first.code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: AUDIENCE });
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    let current = redeemed.body.refresh_token as string;
    expect(typeof current).toBe("string");
    const presented = [current];
    for (let use = 0; use < 2; use++) {
      const refreshed = await plain({ grant_type: "refresh_token", refresh_token: current });
      expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
      const next = refreshed.body.refresh_token as string;
      expect(typeof next, "the refresh issued no replacement").toBe("string");
      expect(presented, "the refresh returned a refresh token already used").not.toContain(next);
      presented.push(next);
      current = next;
    }
    const replayed = await plain({ grant_type: "refresh_token", refresh_token: presented[0] as string });
    expect(replayed.status).toBe(400);
    expect(replayed.body.error).toBe("invalid_grant");
    expect(replayed.body).not.toHaveProperty("access_token");

    // With DPoP: the refresh token is sender-constrained to the proof's key.
    const second = await approve(PUBLIC);
    const keys = await newKeys();
    const bound = await redeem(second.code, keys, PUBLIC);
    expect(bound.status, JSON.stringify(bound.body)).toBe(200);
    const boundToken = bound.body.refresh_token as string;
    expect(as.kernel.credentialAssociations.find(credentialDigest(boundToken))?.jkt).toBeTruthy();
    const unproved = await plain({ grant_type: "refresh_token", refresh_token: boundToken });
    expect(unproved.status).toBe(400);
    expect(unproved.body).not.toHaveProperty("access_token");
    expect((await refresh(boundToken, keys, PUBLIC)).status).toBe(200);
  });
});

describe("an active Mission's refresh and code redemption are unchanged (@spec mission-base#gating, #2095)", () => {
  it("control: an active Mission's code redeems for a Mission-bound access token and refresh token (@spec mission-base#gating, #2095)", async () => {
    const { code, missionId } = await approve();
    const redeemed = await redeem(code, await newKeys());
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body.mission_id).toBe(missionId);
    expect(typeof redeemed.body.access_token).toBe("string");
    expect(typeof redeemed.body.refresh_token).toBe("string");
  });

  it("control: an active Mission's refresh token refreshes, and the Mission stays active (@spec mission-base#gating, #2095)", async () => {
    const { missionId, refreshToken, keys } = await lineage();
    const refreshed = await refresh(refreshToken, keys);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect((decodeJwt(refreshed.body.access_token as string).mission as { id?: string } | undefined)?.id).toBe(missionId);
    expect(as.kernel.get(missionId)?.state).toBe("active");
  });
});

describe("when the gate ends a Mission at its code's redemption, the code's spent bit commits with the termination (@spec mission-base#gating, #2095)", () => {
  it("a suspended Mission's code is refused mission_error revoked, its retained association spent with the termination; presented again it is refused bare (@spec mission-base#gating, #2095)", async () => {
    const { code, missionId } = await approve();
    as.kernel.transition(missionId, "suspend");
    const keys = await newKeys();
    expectEnded(await redeem(code, keys), "revoked");
    expect(as.kernel.get(missionId)?.termination?.reason).toBe("revoked");
    expect(as.kernel.credentialAssociations.find(credentialDigest(code))?.spent).toBe(true);
    expectBare(await redeem(code, keys));
  });

  it("when the spent bit cannot be written the termination rolls back with it: the Mission stays suspended and nothing is issued (@spec mission-base#gating, #2095)", async () => {
    const { code, missionId } = await approve();
    as.kernel.transition(missionId, "suspend");
    vi.spyOn(as.kernel.credentialAssociations, "markSpent").mockImplementationOnce(() => {
      throw new Error("injected association write failure");
    });
    const refused = await redeem(code, await newKeys());
    expect(refused.status, JSON.stringify(refused.body)).not.toBe(200);
    expect(refused.body).not.toHaveProperty("access_token");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(as.kernel.get(missionId)?.state).toBe("suspended");
  });
});

describe("a retained association is kept until its credential's exp plus the declared audit retention (@spec mission-base#gating, #2095)", () => {
  it("a prune inside the horizon keeps the association and the ended refresh token is still refused mission_error revoked; a prune past it deletes the association and the token is then refused bare (@spec mission-base#gating, #2095)", async () => {
    const { missionId, refreshToken, keys } = await lineage();
    await end(missionId, "cleanup");
    const digest = credentialDigest(refreshToken);
    const exp = as.kernel.credentialAssociations.find(digest)?.exp as number;
    // The refresh token lives to its Mission's expiry.
    expect(exp).toBeGreaterThan(Math.floor(Date.now() / 1000));
    expect(exp).toBeLessThanOrEqual(Math.floor(Date.parse(as.kernel.get(missionId)?.expires_at as string) / 1000));
    const horizonMs = (exp + as.kernel.tombstones.horizons().audit_retention_seconds) * 1000;
    as.kernel.credentialAssociations.prune(new Date(horizonMs - 1_000));
    expect(as.kernel.credentialAssociations.find(digest)).toBeDefined();
    expectEnded(await refresh(refreshToken, keys), "revoked");
    expect(as.kernel.credentialAssociations.prune(new Date(horizonMs + 1_000))).toBeGreaterThanOrEqual(1);
    expect(as.kernel.credentialAssociations.find(digest)).toBeUndefined();
    expectBare(await refresh(refreshToken, keys));
  });

  it("each retained association is keyed by its credential's SHA-256 digest, and no stored row holds the code or the refresh token as presented (@spec mission-base#disclosure, #2095)", async () => {
    const { code, missionId } = await approve(AGENT);
    const keys = await newKeys();
    const redeemed = await redeem(code, keys, AGENT);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const refreshToken = redeemed.body.refresh_token as string;
    const grantId = as.kernel.get(missionId)?.grant_id as string;
    const rows = as.kernel.db.prepare("SELECT * FROM mission_credential_associations WHERE grant_id = ?").all(grantId) as Array<Record<string, unknown>>;
    expect(rows.map((row) => row.digest).sort()).toEqual([credentialDigest(code), credentialDigest(refreshToken)].sort());
    const stored = JSON.stringify(rows);
    expect(stored).not.toContain(code);
    expect(stored).not.toContain(refreshToken);
  });
});

describe("the same rows when the record DELETE fails to remove the provider Grant (@spec mission-base#gating, mission-base#management, #2095)", () => {
  it("failed Grant cleanup: a recognized, unreplaced refresh token after the record DELETE is refused mission_error revoked, twice (@spec mission-base#gating, #2095)", async () => {
    await refreshAfterDelete("failed-cleanup");
  });

  it("failed Grant cleanup: a refresh token after its Mission's expiry and a DELETE that fails to remove the Grant is refused mission_error expired (@spec mission-base#gating, #2095)", async () => {
    await refreshAfterExpiry("failed-cleanup");
  });

  it("failed Grant cleanup: an otherwise valid code after the record DELETE is refused mission_error revoked and consumed, then refused bare (@spec mission-base#gating, #2095)", async () => {
    await codeAfterDelete("failed-cleanup");
  });

  it("failed Grant cleanup: a wrong code_verifier is refused bare and leaves the code usable, the right one is refused mission_error revoked, a repeat bare (@spec mission-base#gating, #2095)", async () => {
    await codeSequence("failed-cleanup");
  });

  it("failed Grant cleanup: a replaced refresh token is refused bare, while its successor is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await replacedRefreshToken("failed-cleanup");
  });

  it("failed Grant cleanup: another registered client presenting the ended Mission's refresh token is refused bare, and its own client mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await refreshByOtherClient("failed-cleanup");
  });

  it("failed Grant cleanup: a DPoP-bound refresh token presented under another DPoP key is refused bare, and under its own key mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await refreshUnderOtherKey("failed-cleanup");
  });

  it("failed Grant cleanup: a code presented with another redirect_uri is refused bare and stays usable; with its own it is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await codeAtOtherRedirect("failed-cleanup");
  });

  it("failed Grant cleanup: a code whose request names a resource it was not granted is refused invalid_target with no Mission member and stays usable; naming no resource it is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await codeAtUngrantedResource("failed-cleanup");
  });

  it("failed Grant cleanup: a code past its own expiry is refused bare and is not consumed (@spec mission-base#gating, #2095)", async () => {
    await codePastOwnExpiry("failed-cleanup");
  });
});

describe("the same rows once load in the same process has evicted the credential and its Grant from the provider's memory store (@spec mission-base#gating, #2095)", () => {
  beforeAll(async () => {
    // The store oidc-provider runs with, whatever an earlier test installed.
    setStorage(await providerStore());
  });

  it("eviction: a recognized, unreplaced refresh token after the record DELETE is refused mission_error revoked, twice (@spec mission-base#gating, #2095)", async () => {
    await refreshAfterDelete("eviction");
  });

  it("eviction: a refresh token after its Mission's expiry is refused mission_error expired (@spec mission-base#gating, #2095)", async () => {
    await refreshAfterExpiry("eviction");
  });

  it("eviction: an otherwise valid code after the record DELETE is refused mission_error revoked and consumed, then refused bare (@spec mission-base#gating, #2095)", async () => {
    await codeAfterDelete("eviction");
  });

  it("eviction: a replaced refresh token is refused bare, while its successor is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await replacedRefreshToken("eviction");
  });
});

describe("the same rows across a restart on the same kernel file, the provider's memory lost (@spec mission-base#gating, #2095)", () => {
  it("restart: a recognized, unreplaced refresh token after the record DELETE is refused mission_error revoked, twice (@spec mission-base#gating, #2095)", async () => {
    await refreshAfterDelete("restart");
  });

  it("restart: an otherwise valid code after the record DELETE is refused mission_error revoked and consumed, then refused bare (@spec mission-base#gating, #2095)", async () => {
    await codeAfterDelete("restart");
  });

  it("restart: a wrong code_verifier is refused bare and leaves the code usable, the right one is refused mission_error revoked, a repeat bare (@spec mission-base#gating, #2095)", async () => {
    await codeSequence("restart");
  });

  it("restart: a replaced refresh token is refused bare, while its successor is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await replacedRefreshToken("restart");
  });

  it("restart: another registered client presenting the ended Mission's refresh token is refused bare, and its own client mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await refreshByOtherClient("restart");
  });

  it("restart: a DPoP-bound refresh token presented under another DPoP key is refused bare, and under its own key mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await refreshUnderOtherKey("restart");
  });

  it("restart: a code presented with another redirect_uri is refused bare and stays usable; with its own it is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await codeAtOtherRedirect("restart");
  });

  it("restart: a code whose request names a resource it was not granted is refused invalid_target with no Mission member and stays usable; naming no resource it is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await codeAtUngrantedResource("restart");
  });

  it("restart: a code past its own expiry is refused bare and is not consumed (@spec mission-base#gating, #2095)", async () => {
    await codePastOwnExpiry("restart");
  });

  it("restart: a refresh token after its Mission's expiry is refused mission_error expired (@spec mission-base#gating, #2095)", async () => {
    await refreshAfterExpiry("restart");
  });
});

describe("under a Mission that has not ended, a replaced refresh token or redeemed code that load evicted from the provider's memory store is reuse, decided from the retained association (@spec mission-base#gating, #2095)", () => {
  beforeAll(async () => {
    setStorage(await providerStore());
  });

  it("eviction: a replaced refresh token presented again is refused bare invalid_grant, its lineage revoked and its Mission ended revoked; its successor is then refused mission_error revoked, the replaced token again bare, and an unrelated Mission still refreshes (@spec mission-base#gating, #2095)", async () => {
    await reuseAfterLoss("eviction");
  });

  it("eviction of the replaced token alone: with the Grant and the successor still held, the replaced token is refused bare, the Mission ends revoked, the provider's Grant and successor are removed, and the successor is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await reuseAfterLoss("partial-eviction");
  });

  it("eviction of the replaced token alone, the provider's removal of the Grant failing: the replaced token is refused bare and the Mission still ends revoked; the successor the provider still holds is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await reuseWhenRemovalFails();
  });

  it("eviction of the Grant alone: with the replaced token still held and marked used, it is refused bare, the Mission ends revoked, the successor the provider held is removed and refused mission_error revoked, and an unrelated Mission still refreshes (@spec mission-base#gating, #2095)", async () => {
    await reuseAfterLoss("grant-eviction");
  });

  it("eviction: a replaced refresh token presented by another client, under a failed client authentication, or (DPoP-bound) under another key or with no proof is refused and leaves its Mission as it was; presented by its own client and key it is reuse (@spec mission-base#gating, #2095)", async () => {
    await failedPresenterAfterLoss("eviction");
  });

  it("eviction: the replaced refresh token of a Mission already completed is refused bare, and the Mission keeps its recorded termination and version (@spec mission-base#gating, #2095)", async () => {
    await endedReuseAfterLoss("eviction");
  });

  it("eviction: a redeemed code presented with a wrong code_verifier is refused bare and revokes nothing; with its own it is refused bare as reuse, the Mission ends revoked, and the refresh token it issued is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await codeReuseAfterLoss("eviction");
  });

  it("eviction of the Grant alone: a redeemed code still held and marked consumed, presented with a wrong code_verifier, is refused bare and revokes nothing; with its own it is refused bare as reuse, the Mission ends revoked, and the refresh token it issued is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await codeReuseAfterLoss("grant-eviction");
  });

  it("eviction of the code alone: a redeemed code the provider no longer holds while its Grant and refresh token stay, presented with a wrong code_verifier, is refused bare and revokes nothing; with its own it is refused bare as reuse, the Mission ends revoked, the provider's Grant and refresh token are removed, and the refresh token is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await codeReuseAfterLoss("code-eviction");
  });
});

describe("under a Mission that has not ended, a replaced refresh token or redeemed code a restart lost from the provider's memory is reuse, decided from the retained association (@spec mission-base#gating, #2095)", () => {
  it("restart: a replaced refresh token presented again is refused bare invalid_grant, its lineage revoked and its Mission ended revoked; its successor is then refused mission_error revoked, the replaced token again bare, and an unrelated Mission still refreshes (@spec mission-base#gating, #2095)", async () => {
    await reuseAfterLoss("restart");
  });

  it("restart: a replaced refresh token presented by another client, under a failed client authentication, or (DPoP-bound) under another key or with no proof is refused and leaves its Mission as it was; presented by its own client and key it is reuse (@spec mission-base#gating, #2095)", async () => {
    await failedPresenterAfterLoss("restart");
  });

  it("restart: the replaced refresh token of a Mission already completed is refused bare, and the Mission keeps its recorded termination and version (@spec mission-base#gating, #2095)", async () => {
    await endedReuseAfterLoss("restart");
  });

  it("restart: a redeemed code presented with a wrong code_verifier is refused bare and revokes nothing; with its own it is refused bare as reuse, the Mission ends revoked, and the refresh token it issued is refused mission_error revoked (@spec mission-base#gating, #2095)", async () => {
    await codeReuseAfterLoss("restart");
  });
});

describe("an RFC 7009 revocation of a refresh token that load evicted from the provider's memory store ends its lineage through the retained association (@spec mission-base#lifecycle, #2095, R5-T2)", () => {
  beforeAll(async () => {
    setStorage(await providerStore());
  });

  it("the advertised revocation endpoint is the one these cases use", async () => {
    const meta = (await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json()) as Json;
    expect(meta.revocation_endpoint).toBe(REVOCATION_ENDPOINT);
  });

  it("eviction: an active Mission's evicted refresh token keeps its association; an unknown value, a code and the token from another client change nothing; its own client's revocation ends that Mission revoked alone, and the public client's its own", async () => {
    await revocationAfterLoss("eviction");
  });

  it("eviction of the token alone: its own client's revocation ends the Mission revoked and removes the Grant the provider still held", async () => {
    await revocationAfterLoss("partial-eviction");
  });

  it("control: a replaced refresh token the provider holds, revoked by its own client, ends the Mission revoked and removes the Grant and successor", async () => {
    await replacedRevocation("held");
  });

  it("eviction: a replaced refresh token, revoked by its own client, ends the Mission revoked", async () => {
    await replacedRevocation("eviction");
  });

  it("eviction of the replaced token alone: its revocation ends the Mission revoked and removes the Grant and successor the provider still held", async () => {
    await replacedRevocation("partial-eviction");
  });

  it("eviction of the Grant alone: the replaced token the provider still holds, revoked, ends the Mission revoked and removes the successor", async () => {
    await replacedRevocation("grant-eviction");
  });

  it("eviction: a completed Mission's token revoked keeps the Mission's termination and version, and an expired Mission's stays expired", async () => {
    await endedRevocationAfterLoss("eviction");
  });

  it("eviction: a revocation the kernel cannot record is answered 503 with Retry-After and ends nothing; the retry ends the Mission revoked, as the client's", async () => {
    await unrecordedRevocation("eviction");
  });
});

describe("another client presenting a recognized refresh token at RFC 7009 gets the same answer whether the provider holds the token, load evicted it, or a restart lost it (@spec mission-base#lifecycle, #2095, D1478 K3)", () => {
  beforeAll(async () => {
    setStorage(await providerStore());
  });

  it("held, evicted and restarted alike: another confidential client is refused invalid_request, a public client and an unknown value are answered 200, and nothing changes; its own client's revocation then ends the Mission revoked", async () => {
    const target = await lineage();
    const before = standing(target.missionId);
    for (const phase of ["held", "eviction", "restart"] as const) {
      if (phase === "held") {
        expect(await as.provider.RefreshToken.find(target.refreshToken), phase).toBeDefined();
      } else {
        await settle(phase);
        expect(await as.provider.RefreshToken.find(target.refreshToken, { ignoreExpiration: true }), phase).toBeUndefined();
      }
      expect(await revoke7009(target.refreshToken, OTHER), phase).toEqual(NOT_OWNER);
      expect(await revoke7009(target.refreshToken, PUBLIC), phase).toEqual(ACCEPTED);
      expect(await revoke7009("not-a-token-this-authorization-server-issued", OTHER), phase).toEqual(ACCEPTED);
      expect(standing(target.missionId), phase).toEqual(before);
      expect(as.kernel.credentialAssociations.find(credentialDigest(target.refreshToken)), phase).toMatchObject({ clientId: AGENT, spent: false });
    }
    expect(await revoke7009(target.refreshToken)).toEqual(ACCEPTED);
    expect(ending(target.missionId)).toEqual(["terminated", "revoked"]);
  });
});

describe("the revocation endpoint advertises the token types it accepts (@spec mission-base#lifecycle, #2095, D1478 K7)", () => {
  it("discovery lists the refresh-token type URI alone, no access-token type and no deferral code where deferral is not served; its own client's revocation hinted with that URI ends the Mission revoked", async () => {
    const meta = (await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    expect(meta.revocation_endpoint).toBe(REVOCATION_ENDPOINT);
    expect(meta).not.toHaveProperty("deferred_token_response_supported");
    expect(meta.revocation_endpoint_token_type_values_supported).toEqual([REFRESH_TOKEN_TYPE]);
    const target = await lineage();
    expect(await revoke7009(target.refreshToken, AGENT, REFRESH_TOKEN_TYPE)).toEqual(ACCEPTED);
    expect(ending(target.missionId)).toEqual(["terminated", "revoked"]);
    expectEnded(await refresh(target.refreshToken, target.keys), "revoked");
  });
});

describe("an RFC 7009 revocation of a refresh token a restart lost from the provider's memory ends its lineage through the retained association (@spec mission-base#lifecycle, #2095, R5-T2)", () => {
  it("restart: an active Mission's lost refresh token keeps its association; an unknown value, a code and the token from another client change nothing; its own client's revocation ends that Mission revoked alone, and the public client's its own", async () => {
    await revocationAfterLoss("restart");
  });

  it("restart: a replaced refresh token, revoked by its own client, ends the Mission revoked", async () => {
    await replacedRevocation("restart");
  });

  it("restart: a completed Mission's token revoked keeps the Mission's termination and version, and an expired Mission's stays expired", async () => {
    await endedRevocationAfterLoss("restart");
  });

  it("restart: a revocation the kernel cannot record is answered 503 with Retry-After and ends nothing; the retry ends the Mission revoked, as the client's", async () => {
    await unrecordedRevocation("restart");
  });
});

describe("an RFC 7009 revocation the AS cannot record is answered 503 with Retry-After, never as done, and the client's retry ends its lineage (@spec mission-base#lifecycle, #2095, D1482)", () => {
  beforeAll(async () => {
    setStorage(await providerStore());
  });

  it("held: a revocation the kernel cannot record after the provider destroyed the token is answered 503 with Retry-After and ends nothing; the retry, the token gone, ends the Mission revoked through the retained association, as the client's", async () => {
    await unrecordedRevocation("held");
  });

  it("eviction: a revocation whose retained association the AS cannot read is answered 503 with Retry-After and ends nothing; the retry ends the Mission revoked", async () => {
    await unreadableAssociation();
  });
});

describe("a restart or a lost response alone ends no Mission; an unspent refresh token does not survive a restart (@spec mission-base#gating, mission-base#lifecycle, #2095, D1475)", () => {
  it("restart: an active Mission keeps its state and version across a restart; its refresh token not yet replaced, which the restarted provider no longer holds, is refused bare invalid_grant twice and ends nothing; its own client's RFC 7009 revocation then ends it revoked", async () => {
    const issued = await lineage();
    const before = standing(issued.missionId);
    expect(before).toMatchObject({ state: "active" });
    await restart();
    expect(standing(issued.missionId)).toEqual(before);
    expect(await as.provider.RefreshToken.find(issued.refreshToken, { ignoreExpiration: true })).toBeUndefined();
    expect(as.kernel.credentialAssociations.find(credentialDigest(issued.refreshToken))).toMatchObject({ kind: "refresh_token", spent: false });
    expectBare(await refresh(issued.refreshToken, issued.keys));
    expectBare(await refresh(issued.refreshToken, issued.keys));
    expect(standing(issued.missionId)).toEqual(before);
    expect(await revoke7009(issued.refreshToken)).toEqual(ACCEPTED);
    expect(ending(issued.missionId)).toEqual(["terminated", "revoked"]);
  });

  it("a rotation whose response the client never receives ends nothing: the Mission stays active until the consumed refresh token is presented again, which is reuse and ends it revoked", async () => {
    const issued = await lineage();
    await pastRotationPoint(issued.refreshToken);
    const before = standing(issued.missionId);
    expect(before).toMatchObject({ state: "active" });
    const lost = await refresh(issued.refreshToken, issued.keys);
    expect(lost.status, JSON.stringify(lost.body)).toBe(200);
    expect(as.kernel.credentialAssociations.find(credentialDigest(issued.refreshToken))?.spent).toBe(true);
    expect(standing(issued.missionId)).toEqual(before);
    expectBare(await refresh(issued.refreshToken, issued.keys));
    expect(ending(issued.missionId)).toEqual(["terminated", "revoked"]);
  });
});

describe("an attested client's RFC 7009 revocation of a refresh token the provider no longer holds is checked against the attestation key its association retains, as the provider checks a held token (@spec mission-base#lifecycle, #2095, R5-T2)", () => {
  const encode = (part: unknown) => Buffer.from(JSON.stringify(part)).toString("base64url");
  const attestation = (jwk: unknown) => `${encode({ alg: "ES256", typ: "oauth-client-attestation+jwt" })}.${encode({ cnf: { jwk } })}.signature`;

  it("presented with the attestation key the association retains, the lineage is revoked; with another key, nothing is revoked (@spec mission-base#lifecycle, #2095, R5-T2)", async () => {
    const bound = await exportJWK((await generateKeyPair("ES256", { extractable: true })).publicKey);
    const other = await exportJWK((await generateKeyPair("ES256", { extractable: true })).publicKey);
    const value = "a-refresh-token-the-provider-no-longer-holds";
    const held = { kind: "refresh_token", grantId: "grant-attested", clientId: "attested-client", attestationJkt: await calculateJwkThumbprint(bound) };
    const store = { find: (digest: string) => (digest === credentialDigest(value) ? held : undefined) } as unknown as CredentialAssociationStore;
    const revoked: string[] = [];
    const fallback = new EndedMissionCredentials({ store, missionBound: () => true }).revocation(async (grantId) => {
      revoked.push(grantId);
    });
    const revoke = (jwk: unknown) =>
      fallback(
        {
          status: 200,
          oidc: {
            route: "revocation",
            entities: {},
            params: { token: value, token_type_hint: "refresh_token" },
            client: { clientId: "attested-client", clientAuthMethod: "attest_jwt_client_auth" },
          },
          get: (header: string) => (header.toLowerCase() === "oauth-client-attestation" ? attestation(jwk) : ""),
        } as never,
        async () => {},
      );
    await revoke(other);
    expect(revoked).toEqual([]);
    await revoke(bound);
    expect(revoked).toEqual(["grant-attested"]);
  });
});

describe("the source of each lineage revocation is recorded with the commit that ends its Mission (@spec mission-base#lifecycle, #2095, D1480 KF1)", () => {
  const recorded = (missionId: string) => as.kernel.transitionAttributions(missionId);
  const report = (id: string, kind: "client" | "token-holder", version: number) => ({
    version,
    operation: "token-revocation",
    cause: "request",
    actingParty: { id, kind },
    committedAt: expect.any(String),
  });
  const reuse = (version: number) => ({ version, operation: "revoke", cause: "reuse", committedAt: expect.any(String) });
  const versionOf = (missionId: string) => as.kernel.get(missionId)?.version as number;
  /** Fail the next attribution insert once; the returned probe says whether it fired. */
  const failNextAttribution = (): (() => boolean) => {
    const db = as.kernel.db;
    const prepare = db.prepare.bind(db);
    let failed = false;
    vi.spyOn(db, "prepare").mockImplementation(((sql: string) => {
      if (!failed && sql.includes("INSERT INTO mission_transition_attributions")) {
        failed = true;
        throw new Error("SQLITE_IOERR: disk I/O error");
      }
      return prepare(sql);
    }) as typeof db.prepare);
    return () => failed;
  };
  /**
   * The ending as committed carries no attribution (D1480: internal): the
   * termination, as read and as stored, holds exactly its reason, time and
   * version, and the one terminal lifecycle event exactly the members every
   * terminal commit has. The attribution lives in its own table alone.
   */
  const expectUnattributedEnding = (missionId: string, version: number, label = ""): void => {
    const termination = as.kernel.get(missionId)?.termination;
    expect(termination, label).toEqual({ reason: "revoked", terminated_at: expect.any(String), version });
    const stored = as.kernel.db.prepare("SELECT termination_json FROM missions WHERE id = ?").get(missionId) as { termination_json: string };
    expect(JSON.parse(stored.termination_json), label).toEqual(termination);
    const terminal = (
      as.kernel.db.prepare("SELECT commit_json FROM lifecycle_events WHERE mission_id = ? ORDER BY seq").all(missionId) as Array<{
        commit_json: string;
      }>
    )
      .map((e) => JSON.parse(e.commit_json) as Record<string, unknown>)
      .filter((e) => e.state === "terminated");
    expect(terminal.map((e) => Object.keys(e).sort()), label).toEqual([
      ["client_id", "committed_at", "created_at", "event_id", "expires_at", "id", "issuer", "prior_state", "state", "termination", "version"],
    ]);
    expect(terminal[0]?.termination, label).toEqual(termination);
  };

  it("an authenticated client's RFC 7009 revocation records the client: while the provider holds the token, after load evicts it and after a restart", async () => {
    for (const loss of ["held", "eviction", "restart"] as const) {
      // The store oidc-provider runs with, whatever an earlier restart installed.
      if (loss === "eviction") setStorage(await providerStore());
      const issued = await lineage();
      const version = versionOf(issued.missionId);
      if (loss !== "held") await settle(loss);
      expect(await revoke7009(issued.refreshToken)).toEqual(ACCEPTED);
      expect(ending(issued.missionId), loss).toEqual(["terminated", "revoked"]);
      expect(recorded(issued.missionId), loss).toEqual([report(AGENT, "client", version + 1)]);
      expectUnattributedEnding(issued.missionId, version + 1, loss);
    }
  });

  it("a public client's RFC 7009 revocation records its token holder by client identifier, with no authentication claimed: held, evicted and after a restart; neither the termination nor its committed event carries it", async () => {
    for (const loss of ["held", "eviction", "restart"] as const) {
      if (loss === "eviction") setStorage(await providerStore());
      const issued = await lineage(PUBLIC);
      const version = versionOf(issued.missionId);
      if (loss !== "held") await settle(loss);
      expect(await revoke7009(issued.refreshToken, PUBLIC)).toEqual(ACCEPTED);
      expect(ending(issued.missionId), loss).toEqual(["terminated", "revoked"]);
      expect(recorded(issued.missionId), loss).toEqual([report(PUBLIC, "token-holder", version + 1)]);
      expectUnattributedEnding(issued.missionId, version + 1, loss);
    }
  });

  it("credential reuse records the AS's detection with no party: a replaced refresh token the provider holds or has lost, and a code presented again", async () => {
    const held = await rotatedLineage();
    let version = versionOf(held.missionId);
    await refresh(held.replaced, held.keys);
    expect(ending(held.missionId)).toEqual(["terminated", "revoked"]);
    expect(recorded(held.missionId)).toEqual([reuse(version + 1)]);
    expectUnattributedEnding(held.missionId, version + 1);

    const lost = await rotatedLineage();
    version = versionOf(lost.missionId);
    await lose("restart", lost.replaced, lost.missionId);
    expectBare(await refresh(lost.replaced, lost.keys));
    expect(ending(lost.missionId)).toEqual(["terminated", "revoked"]);
    expect(recorded(lost.missionId)).toEqual([reuse(version + 1)]);
    expectUnattributedEnding(lost.missionId, version + 1);

    const { code, missionId } = await approve();
    const keys = await newKeys();
    expect((await redeem(code, keys)).status).toBe(200);
    version = versionOf(missionId);
    await redeem(code, keys);
    expect(ending(missionId)).toEqual(["terminated", "revoked"]);
    expect(recorded(missionId)).toEqual([reuse(version + 1)]);
    expectUnattributedEnding(missionId, version + 1);
  });

  it("a revocation whose commit fails is observed revoked at once, never active, and commits at a later read after a restart with the source and time it staged", async () => {
    const issued = await lineage();
    const version = versionOf(issued.missionId);
    const fired = failNextAttribution();
    expect(await revoke7009(issued.refreshToken)).toEqual(ACCEPTED);
    vi.restoreAllMocks();
    expect(fired()).toBe(true);
    expect(as.kernel.get(issued.missionId)).toMatchObject({ state: "active", version });
    const observed = as.kernel.observedRecord(issued.missionId);
    expect(observed).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    const requestedAt = observed?.termination?.terminated_at as string;
    expect(recorded(issued.missionId)).toEqual([]);
    controlledClock.advance(60_000);
    await restart();
    as.kernel.materializeExpiry(issued.missionId);
    expect(as.kernel.get(issued.missionId)).toMatchObject({
      state: "terminated",
      version: version + 1,
      termination: { reason: "revoked", terminated_at: requestedAt },
    });
    expectUnattributedEnding(issued.missionId, version + 1);
    const [attribution] = recorded(issued.missionId);
    expect(recorded(issued.missionId)).toEqual([report(AGENT, "client", version + 1)]);
    expect(Date.parse(attribution?.committedAt as string)).toBeGreaterThanOrEqual(Date.parse(requestedAt) + 60_000);
  });

  it("the first staged source stands: reuse whose commit fails, then the client's RFC 7009 report, commits as reuse", async () => {
    const rotated = await rotatedLineage();
    const version = versionOf(rotated.missionId);
    // Every attribution insert fails while the reuse is detected, so its
    // revocation stays staged and uncommitted until the report arrives.
    const db = as.kernel.db;
    const prepare = db.prepare.bind(db);
    let failures = 0;
    vi.spyOn(db, "prepare").mockImplementation(((sql: string) => {
      if (sql.includes("INSERT INTO mission_transition_attributions")) {
        failures += 1;
        throw new Error("SQLITE_IOERR: disk I/O error");
      }
      return prepare(sql);
    }) as typeof db.prepare);
    await refresh(rotated.replaced, rotated.keys);
    vi.restoreAllMocks();
    expect(failures).toBeGreaterThan(0);
    expect(as.kernel.get(rotated.missionId)?.state).toBe("active");
    const reusedAt = as.kernel.observedRecord(rotated.missionId)?.termination?.terminated_at;
    expect(reusedAt).toEqual(expect.any(String));
    controlledClock.advance(1_000);
    expect(await revoke7009(rotated.successor)).toEqual(ACCEPTED);
    expect(ending(rotated.missionId)).toEqual(["terminated", "revoked"]);
    // The reuse's own instant, never the later report's.
    expect(as.kernel.get(rotated.missionId)?.termination?.terminated_at).toBe(reusedAt);
    expect(recorded(rotated.missionId)).toEqual([reuse(version + 1)]);
  });

  it("a repeated ending keeps the original cause, time and attribution: a second RFC 7009 revocation, reuse after it, and the record DELETE; and RFC 7009 after reuse", async () => {
    const reported = await rotatedLineage();
    expect(await revoke7009(reported.successor)).toEqual(ACCEPTED);
    const first = standing(reported.missionId);
    const attributed = recorded(reported.missionId);
    expect(attributed).toEqual([report(AGENT, "client", versionOf(reported.missionId))]);
    controlledClock.advance(30_000);
    expect(await revoke7009(reported.successor)).toEqual(ACCEPTED);
    await refresh(reported.replaced, reported.keys);
    const deleted = await fetch(`${ISSUER}/missions/${reported.missionId}`, {
      method: "DELETE",
      headers: { authorization: `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}` },
    });
    expect(deleted.status).toBe(204);
    expect(standing(reported.missionId)).toEqual(first);
    expect(recorded(reported.missionId)).toEqual(attributed);

    const reused = await rotatedLineage();
    await refresh(reused.replaced, reused.keys);
    const kept = standing(reused.missionId);
    const reuseRecorded = recorded(reused.missionId);
    expect(reuseRecorded).toEqual([reuse(versionOf(reused.missionId))]);
    controlledClock.advance(30_000);
    expect(await revoke7009(reused.successor)).toEqual(ACCEPTED);
    expect(standing(reused.missionId)).toEqual(kept);
    expect(recorded(reused.missionId)).toEqual(reuseRecorded);
  });

  it("a due suspension schedule commits before a later report: a due revoke keeps its deadline and the schedule's attribution, and after a due resume the report ends the Mission as the client's", async () => {
    const schedule = (on_expiry: "revoke" | "resume") => ({
      suspend_until: new Date(Date.now() + 30_000).toISOString(),
      on_expiry,
      committing_party: "svc:ops",
    });
    const revoking = await lineage();
    const revokeAt = schedule("revoke");
    as.kernel.transition(revoking.missionId, "suspend", { schedule: revokeAt });
    const suspended = versionOf(revoking.missionId);
    const resuming = await lineage();
    as.kernel.transition(resuming.missionId, "suspend", { schedule: schedule("resume") });
    const held = versionOf(resuming.missionId);
    // Both deadlines pass, and nothing applies either schedule before the reports.
    controlledClock.advance(60_000);
    expect(as.kernel.get(revoking.missionId)).toMatchObject({ state: "suspended", version: suspended });
    expect(as.kernel.get(resuming.missionId)).toMatchObject({ state: "suspended", version: held });
    expect(await revoke7009(revoking.refreshToken)).toEqual(ACCEPTED);
    expect(as.kernel.get(revoking.missionId)?.termination).toEqual({ reason: "revoked", terminated_at: revokeAt.suspend_until, version: suspended + 1 });
    expect(recorded(revoking.missionId)).toEqual([
      { version: suspended + 1, operation: "revoke", cause: "schedule", authorizedBy: "svc:ops", committedAt: expect.any(String) },
    ]);
    const reportedFrom = Date.now();
    expect(await revoke7009(resuming.refreshToken)).toEqual(ACCEPTED);
    const reportedBy = Date.now();
    expect(ending(resuming.missionId)).toEqual(["terminated", "revoked"]);
    const reportedAt = Date.parse(as.kernel.get(resuming.missionId)?.termination?.terminated_at as string);
    expect(reportedAt).toBeGreaterThanOrEqual(reportedFrom);
    expect(reportedAt).toBeLessThanOrEqual(reportedBy);
    expect(recorded(resuming.missionId)).toEqual([
      { version: held + 1, operation: "resume", cause: "schedule", authorizedBy: "svc:ops", committedAt: expect.any(String) },
      report(AGENT, "client", held + 2),
    ]);
  });

  it("a report on a Mission whose due revocation schedule cannot be written is not answered as done; the retry commits the schedule's revocation at its deadline, as the schedule's", async () => {
    const issued = await lineage();
    const until = new Date(Date.now() + 30_000).toISOString();
    as.kernel.transition(issued.missionId, "suspend", { schedule: { suspend_until: until, on_expiry: "revoke", committing_party: "svc:ops" } });
    const suspended = versionOf(issued.missionId);
    controlledClock.advance(60_000);
    const fired = failNextAttribution();
    const refused = await revoke7009(issued.refreshToken);
    vi.restoreAllMocks();
    expect(fired()).toBe(true);
    expect(refused).toEqual(UNRECORDED);
    const grantId = as.kernel.get(issued.missionId)?.grant_id as string;
    const staged = () => as.kernel.db.prepare("SELECT COUNT(*) AS n FROM lineage_revocations WHERE grant_id = ?").get(grantId);
    expect(staged()).toEqual({ n: 0 });
    expect(as.kernel.get(issued.missionId)).toMatchObject({ state: "suspended", version: suspended });
    expect(await revoke7009(issued.refreshToken)).toEqual(ACCEPTED);
    expect(as.kernel.get(issued.missionId)?.termination).toEqual({ reason: "revoked", terminated_at: until, version: suspended + 1 });
    expect(staged()).toEqual({ n: 0 });
    expect(recorded(issued.missionId)).toEqual([
      { version: suspended + 1, operation: "revoke", cause: "schedule", authorizedBy: "svc:ops", committedAt: expect.any(String) },
    ]);
  });

  it("expiry records no attribution, its deadline being the record; a revocation reported at or after expires_at records none and leaves the Mission expired", async () => {
    const expiring = await lineage();
    pastExpiry(expiring.missionId);
    as.kernel.materializeExpiry(expiring.missionId);
    expect(ending(expiring.missionId)).toEqual(["terminated", "expired"]);
    expect(recorded(expiring.missionId)).toEqual([]);

    const late = await lineage();
    pastExpiry(late.missionId);
    expect(await revoke7009(late.refreshToken)).toEqual(ACCEPTED);
    expect(ending(late.missionId)).toEqual(["terminated", "expired"]);
    expect(recorded(late.missionId)).toEqual([]);
  });
});
