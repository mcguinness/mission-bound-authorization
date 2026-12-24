/**
 * @spec mission-base#requesting, mission-base#token-response,
 * mission-base#mission-claim, mission-base#lifecycle, mission-base#exchange,
 * mission-base#metadata (#2095, D1415): the base-only configuration of the
 * reference authorization server (`missionLayers: "base-only"`) over HTTP.
 *
 * A client using only the base sends ordinary OAuth parameters with
 * `mission_expires_in` and `authorization_details`. The server runs the whole
 * Mission lifecycle from them: PAR, approval, code redemption with
 * `mission_id`, `mission_expires_at` and `authorization_details`, the
 * `mission` claim, introspection, the record read, refresh or the `none`
 * form, a Token Exchange narrowing where the exchange grant is enabled, and
 * ending at the Mission Record endpoint and by RFC 7009. No request,
 * response, claim, introspection response or record carries a member of a
 * layer: no Mission Intent, no `mission_subject` confirmation, no
 * commitment, no derivation record, no Binding Profile. The configuration
 * ignores `mission_intent`, refuses a request without
 * `authorization_details`, and advertises `mission_supported` and no layer
 * member.
 *
 * The configuration that accepts both (`intent-optional`) creates an
 * Intent-bound Mission exactly as before and a base-only one beside it, and
 * a base-only request there still takes its own approval in a user agent
 * that holds an earlier approval's session and grant (#1259). The default
 * configuration (`intent-required`) stays exactly as strict: its intake
 * refuses a request without a Mission Intent, and its record funnel commits
 * no Mission without one.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { intentHash } from "@mission/core";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE, INTROSPECTION_PRINCIPALS, TOPOLOGY } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import {
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  MISSION_LIFECYCLE_SCOPE,
  MISSION_STATUS_SCOPE,
  type MissionLayers,
} from "../src/index.js";
import { browserApprovalHeaders, floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { recordReadBody } from "../src/adapters/mission-record.js";
import { type LifecycleTestClient, lifecycleRequest, newLifecycleClient } from "./lifecycle-endpoint.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const CLIENT = "ap-agent";
const NONE_CLIENT = "base-none";
/** A client registered to present Intent Submission Evidence of one type. */
const EVIDENCE_CLIENT = "base-evidence-bound";
/** A client registered Mission-governed. */
const GOVERNED_CLIENT = "base-governed";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const PLAIN = TOPOLOGY.resources.plainRs;
const LIFETIME_S = 3600;
const SESSIONS = new ApprovalSessionStore();
const VERIFIER = "base-only-verifier-0123456789-0123456789-0123456789-01";
const OPERATOR = { id: "stop", secret: crypto.randomUUID() };
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const RS_PAYMENTS = INTROSPECTION_PRINCIPALS.find((p) => p.principal_id === "rs-payments") as {
  principal_id: string;
  secret: string;
  disclose: string[];
};
/** The issuance-only capability set: the capabilities the base's advertisement is verified beside. */
const ISSUANCE_ONLY = ["introspection", "revocation-propagation", "derivation-limits"] as const;
/** Two actions on the payments resource, so an exchange can narrow to one. */
const READ = {
  type: "mission_resource_access",
  resource: RESOURCE,
  actions: ["payments:invoice.list", "payments:invoice.read"],
  constraints: { vendors: ["acme"] },
};

/**
 * The members a layer defines, on any request, response, claim,
 * introspection response or record: Mission Intent's, the Approval
 * Ceremony's, Commitments' and Derivation's.
 */
const LAYER_MEMBERS = [
  "mission_intent",
  "mission_intent_hash",
  "intent",
  "intent_hash",
  "mission_subject",
  "approver",
  "subject",
  "approver_authentication",
  "authority_source",
  "approval_basis",
  "authority_hash",
  "approval_event_id",
  "proposed_authority",
  "proposal_hash",
] as const;

/** No member any layer defines, at any depth of `value`. */
function expectNoLayerMember(value: unknown, label: string, path = ""): void {
  if (Array.isArray(value)) {
    value.forEach((v, i) => expectNoLayerMember(v, label, `${path}[${i}]`));
    return;
  }
  if (value === null || typeof value !== "object") return;
  for (const [key, member] of Object.entries(value)) {
    expect(LAYER_MEMBERS as readonly string[], `${label}: ${path}.${key}`).not.toContain(key);
    expectNoLayerMember(member, label, `${path}.${key}`);
  }
}

type Json = Record<string, unknown>;
type Jar = Map<string, string>;
type DpopKeys = { privateKey: CryptoKey; jwk: JWK };

/** One assembly under test and the requests its clients make. */
interface Harness {
  as: BuiltAs;
  server: Server;
  issuer: string;
  keys: Map<string, CryptoKey>;
}

const servers: Server[] = [];

/** A confidential test client registered with the shared test key, its grant types and any further metadata. */
const registration = async (id: string, grantTypes: string[], extra: Record<string, unknown> = {}) => ({
  client_id: id,
  client_name: id,
  grant_types: grantTypes,
  response_types: ["code"],
  redirect_uris: [REDIRECT_URI],
  token_endpoint_auth_method: "private_key_jwt",
  token_endpoint_auth_signing_alg: "ES256",
  authorization_details_types: ["mission_resource_access"],
  jwks: { keys: [{ ...(await exportJWK(noneClientKeys.publicKey)), kid: `${id}-auth`, alg: "ES256", use: "sig" }] },
  ...extra,
});

async function assembly(options: {
  layers?: MissionLayers;
  capabilities?: readonly string[];
  noneClient?: boolean;
  /** The evidence-bound and governed clients, each issued refresh tokens. */
  registeredClients?: boolean;
  allowHeadless?: boolean;
  /** Further registrations, and further assembly options. */
  extraClients?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
}): Promise<Harness> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  servers.push(server);
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const as = await buildAuthorizationServer({
    issuer,
    capabilities: new Set(options.capabilities ?? ISSUANCE_ONLY) as never,
    ...(options.layers ? { missionLayers: options.layers } : {}),
    missionRecords: {
      clients: [
        { id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] },
        ...(options.noneClient ? [{ id: NONE_CLIENT, scopes: ["mission:read", "mission:end"] as ("mission:read" | "mission:end")[], exclusiveControl: true }] : []),
      ],
      operators: [{ ...OPERATOR, owners: [CLIENT, ...(options.noneClient ? [NONE_CLIENT] : [])] }],
    },
    testClients: [
      // Issued no refresh tokens: a Mission of this client is `none`.
      ...(options.noneClient ? [await registration(NONE_CLIENT, ["authorization_code", "client_credentials"])] : []),
      ...(options.registeredClients
        ? [
            await registration(EVIDENCE_CLIENT, ["authorization_code", "refresh_token"], { required_intent_evidence_types: ["x-required-evidence"] }),
            await registration(GOVERNED_CLIENT, ["authorization_code", "refresh_token"], { mission_governed: true }),
          ]
        : []),
      ...(options.extraClients ?? []),
    ],
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), NONE_CLIENT, EVIDENCE_CLIENT, GOVERNED_CLIENT] } : e,
      ),
    },
    ...(options.allowHeadless ? { allowHeadlessAdjudication: true } : {}),
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    ...(options.extra ?? {}),
  } as never);
  server.on("request", as.provider.callback());
  const keys = new Map<string, CryptoKey>([
    [CLIENT, (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey],
    [NONE_CLIENT, noneClientKeys.privateKey],
    [EVIDENCE_CLIENT, noneClientKeys.privateKey],
    [GOVERNED_CLIENT, noneClientKeys.privateKey],
  ]);
  return { as, server, issuer, keys };
}

/** The client's authentication: a private_key_jwt assertion. */
async function clientAuth(h: Harness, client: string): Promise<{ params: Record<string, string>; headers: Record<string, string> }> {
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client}-auth` })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(h.issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(h.keys.get(client) as CryptoKey);
  return { params: { client_assertion: assertion, client_assertion_type: JWT_BEARER }, headers: {} };
}

/** The request parameters a client using only the base sends: ordinary OAuth, `mission_expires_in` and `authorization_details`. */
async function baseRequest(client = CLIENT, extra: Record<string, string> = {}): Promise<Record<string, string>> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  return {
    client_id: client,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: RESOURCE,
    code_challenge: challenge,
    code_challenge_method: "S256",
    mission_expires_in: String(LIFETIME_S),
    authorization_details: JSON.stringify([READ]),
    ...extra,
  };
}

/** PAR as `client`: its status and body. */
async function push(h: Harness, request: Record<string, string>, client = CLIENT): Promise<{ status: number; body: Json }> {
  const auth = await clientAuth(h, client);
  const res = await fetch(`${h.issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...auth.headers },
    body: new URLSearchParams({ ...request, ...auth.params }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

const cookieOf = (jar: Jar) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
function keep(jar: Jar, res: Response): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}

/** The authorization endpoint in `jar`'s user agent: the interaction it opens, or the code or error it returns. */
async function authorize(h: Harness, requestUri: string, jar: Jar, client = CLIENT): Promise<{ uid?: string; code?: string; error?: string }> {
  const res = await fetch(`${h.issuer}/auth?${new URLSearchParams({ client_id: client, request_uri: requestUri })}`, {
    redirect: "manual",
    headers: { cookie: cookieOf(jar) },
  });
  keep(jar, res);
  const location = res.headers.get("location") ?? "";
  if (location.includes("/interaction/")) return { uid: location.split("/interaction/")[1] as string };
  const q = new URL(location).searchParams;
  return { ...(q.get("code") ? { code: q.get("code") as string } : {}), ...(q.get("error") ? { error: q.get("error") as string } : {}) };
}

/**
 * The Approver decides `uid` on the page rendered to them, and the user
 * agent follows the resume to the client's redirect: the code, and the page
 * the Approver reviewed.
 */
async function approve(h: Harness, uid: string, jar: Jar, headers: Record<string, string>): Promise<{ code: string; page: string }> {
  const decideHeaders = { ...headers, "content-type": "application/json" };
  const { "content-type": _type, ...rendering } = decideHeaders;
  const page = await (await fetch(`${h.issuer}/interaction/${uid}`, { headers: rendering })).text();
  const render_revision = await renderedRevision(h.issuer, uid, decideHeaders);
  let res = await fetch(`${h.issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(jar, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(h.issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  return { code, page };
}

/** PAR, the authorization endpoint and Bob's approval for Alice: the Mission's code, its record and the page. */
async function approvedMission(
  h: Harness,
  client = CLIENT,
  extra: Record<string, string> = {},
): Promise<{ code: string; missionId: string; page: string; request: Record<string, string> }> {
  const request = await baseRequest(client, extra);
  const pushed = await push(h, request, client);
  expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
  const jar: Jar = new Map();
  const opened = await authorize(h, pushed.body.request_uri as string, jar, client);
  expect(opened.uid, JSON.stringify(opened)).toBeTruthy();
  const uid = opened.uid as string;
  const { code, page } = await approve(h, uid, jar, floorApprovalHeaders(SESSIONS, uid, cookieOf(jar)));
  const created = h.as.kernel.allMissions().filter((m) => m.approval_event_id === `apev_${uid}`);
  expect(created).toHaveLength(1);
  return { code, missionId: created[0]?.id as string, page, request };
}

const newKeys = async (): Promise<DpopKeys> => {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
};

/** A token request as `client` with a DPoP proof under `k` (one nonce retry). */
async function token(h: Harness, params: Record<string, string>, k: DpopKeys, client = CLIENT): Promise<{ status: number; body: Json }> {
  const htu = `${h.issuer}/token`;
  const send = async (nonce?: string) => {
    const proof = await new SignJWT({ htu, htm: "POST", ...(nonce ? { nonce } : {}) })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: k.jwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(k.privateKey);
    const auth = await clientAuth(h, client);
    return fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: proof, ...auth.headers },
      body: new URLSearchParams({ ...params, ...auth.params }).toString(),
    });
  };
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Json };
}

const redeem = (h: Harness, code: string, k: DpopKeys, client = CLIENT) =>
  token(h, { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE }, k, client);

/** A client credentials token for the Mission Record endpoint. */
async function recordToken(h: Harness, scope: "mission:read" | "mission:end", client = CLIENT): Promise<string> {
  const auth = await clientAuth(h, client);
  const res = await fetch(`${h.issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...auth.headers },
    body: new URLSearchParams({ grant_type: "client_credentials", resource: `${h.issuer}/missions`, scope, ...auth.params }).toString(),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return `Bearer ${String(body.access_token)}`;
}

async function readRecord(h: Harness, id: string, client = CLIENT): Promise<Json> {
  const res = await fetch(`${h.issuer}/missions/${encodeURIComponent(id)}`, { headers: { authorization: await recordToken(h, "mission:read", client) } });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return body;
}

async function introspect(h: Harness, accessToken: string): Promise<Json> {
  const res = await fetch(`${h.issuer}/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from(`${RS_PAYMENTS.principal_id}:${RS_PAYMENTS.secret}`).toString("base64")}`,
    },
    body: new URLSearchParams({ token: accessToken }).toString(),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return body;
}

async function metadata(h: Harness): Promise<Json> {
  const res = await fetch(`${h.issuer}/.well-known/oauth-authorization-server`);
  expect(res.status).toBe(200);
  return (await res.json()) as Json;
}

/** The stored row's Intent columns, read past the kernel's hydration. */
const storedIntent = (h: Harness, id: string) =>
  h.as.kernel.db.prepare("SELECT intent_json, intent_hash FROM missions WHERE id = ?").get(id) as { intent_json: unknown; intent_hash: unknown };

let noneClientKeys: { privateKey: CryptoKey; publicKey: CryptoKey };
/** A lifecycle client granted the read, the lifecycle operations and the `provenance` disclosure privilege. */
let auditor: LifecycleTestClient;
let lifecycle: Harness;
let base: Harness;
let none: Harness;
let exchange: Harness;
let optional: Harness;
let required: Harness;

beforeAll(async () => {
  noneClientKeys = (await generateKeyPair("ES256", { extractable: true })) as { privateKey: CryptoKey; publicKey: CryptoKey };
  base = await assembly({ layers: "base-only", registeredClients: true });
  none = await assembly({ layers: "base-only", noneClient: true });
  // The Token Exchange grant is registered where an exchange profile is on;
  // `delegation` turns it on and adds no creation path.
  exchange = await assembly({ layers: "base-only", capabilities: [...ISSUANCE_ONLY, "delegation"] });
  optional = await assembly({ layers: "intent-optional", capabilities: [...ISSUANCE_ONLY, "oidc"], registeredClients: true });
  required = await assembly({});
  auditor = await newLifecycleClient("base-only-auditor");
  lifecycle = await assembly({
    layers: "base-only",
    // The Lifecycle endpoint, and the record endpoint's signed read.
    capabilities: [...ISSUANCE_ONLY, "lifecycle-extended", "status"],
    extraClients: [auditor.metadata],
    extra: {
      lifecycleClientGrants: { [auditor.clientId]: { grants: [MISSION_STATUS_SCOPE, MISSION_LIFECYCLE_SCOPE], disclose: ["provenance"] } },
    },
  });
}, 60_000);

afterAll(() => {
  for (const s of servers) {
    s.closeAllConnections();
    s.close();
  }
  controlledClock.restore();
});

describe("the base-only configuration over HTTP (@spec mission-base#requesting, #2095, D1415)", { timeout: 30_000 }, () => {
  it("runs a Mission from a pushed request of ordinary OAuth parameters, mission_expires_in and authorization_details through approval, code redemption, the mission claim, introspection, the record read and refresh, and no request, response, claim, introspection response or record carries a member of a layer (@spec mission-base#requesting, mission-base#token-response, mission-base#mission-claim, #2095, D1415)", async () => {
    const { code, missionId, page, request } = await approvedMission(base);
    // The request: ordinary OAuth parameters, the lifetime and the authority.
    expect(Object.keys(request).sort()).toEqual(
      ["authorization_details", "client_id", "code_challenge", "code_challenge_method", "mission_expires_in", "redirect_uri", "resource", "response_type"].sort(),
    );
    // The approval page shows no Intent section, since none was submitted.
    expect(page).toContain("Derived authority (what approval grants)");
    expect(page).not.toContain("intent-client-text");
    expect(page).not.toContain("intent-target-resources");

    // The record: no Intent member, NULL in the store, nothing synthesized.
    const record = base.as.kernel.get(missionId) as unknown as Json;
    expect(record).not.toHaveProperty("intent");
    expect(record).not.toHaveProperty("intent_hash");
    expect(storedIntent(base, missionId)).toEqual({ intent_json: null, intent_hash: null });
    // The requested lifetime bounds the expiry.
    expect(Date.parse(record.expires_at as string)).toBeLessThanOrEqual(Date.parse(record.created_at as string) + LIFETIME_S * 1000);
    expect(Date.parse(record.expires_at as string)).toBeGreaterThan(Date.parse(record.created_at as string));

    // The code redemption: the base's members, a refresh token, no layer member.
    const k = await newKeys();
    const first = await redeem(base, code, k);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(first.body.mission_id).toBe(missionId);
    expect(first.body.mission_expires_at).toBe(record.expires_at);
    expect(first.body.authorization_details).toEqual(record.authority_set);
    expect(typeof first.body.refresh_token).toBe("string");
    expectNoLayerMember(first.body, "code token response");

    // The mission claim: the Mission's id and issuer, and the granted authority.
    const claims = decodeJwt(String(first.body.access_token)) as Json;
    expect(claims.mission).toEqual({ id: missionId, issuer: base.issuer });
    expect(claims.authorization_details).toEqual(record.authority_set);
    expect(Number(claims.exp) * 1000).toBeLessThanOrEqual(Date.parse(record.expires_at as string));
    expectNoLayerMember(claims, "access token claims");

    // Introspection, by a caller holding every disclosure privilege.
    expect(RS_PAYMENTS.disclose).toContain("provenance");
    const introspected = await introspect(base, String(first.body.access_token));
    expect(introspected.active).toBe(true);
    expect(introspected.mission).toMatchObject({ id: missionId, issuer: base.issuer, state: "active" });
    expectNoLayerMember(introspected, "introspection response");

    // The record read by the Mission's client.
    const served = await readRecord(base, missionId);
    expect(served).toMatchObject({ id: missionId, issuer: base.issuer, state: "active", expires_at: record.expires_at });
    expectNoLayerMember(served, "record read");

    // Refresh, the `refresh` form's renewal.
    const refreshed = await token(base, { grant_type: "refresh_token", refresh_token: String(first.body.refresh_token), resource: RESOURCE }, k);
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect((decodeJwt(String(refreshed.body.access_token)) as Json).mission).toEqual({ id: missionId, issuer: base.issuer });
    expectNoLayerMember(refreshed.body, "refresh token response");
    expectNoLayerMember(decodeJwt(String(refreshed.body.access_token)), "refreshed access token claims");
  });

  it("ends one base-only refresh Mission through the Mission Record endpoint's DELETE and another through an RFC 7009 revocation of its refresh token, and refuses each one's refresh afterwards (@spec mission-base#lifecycle, mission-base#management, #2095, D1415)", async () => {
    const k = await newKeys();
    const deleted = await approvedMission(base);
    const revoked = await approvedMission(base);
    const deletedTokens = await redeem(base, deleted.code, k);
    const revokedTokens = await redeem(base, revoked.code, k);
    expect(deletedTokens.status).toBe(200);
    expect(revokedTokens.status).toBe(200);

    const end = await fetch(`${base.issuer}/missions/${encodeURIComponent(deleted.missionId)}`, {
      method: "DELETE",
      headers: { authorization: `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}` },
    });
    expect(end.status).toBe(204);
    expect(await readRecord(base, deleted.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });

    const auth = await clientAuth(base, CLIENT);
    const revocation = await fetch(`${base.issuer}/token/revocation`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: String(revokedTokens.body.refresh_token), token_type_hint: "refresh_token", ...auth.params }).toString(),
    });
    expect(revocation.status).toBe(200);
    expect(await readRecord(base, revoked.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });

    for (const tokens of [deletedTokens, revokedTokens]) {
      const again = await token(base, { grant_type: "refresh_token", refresh_token: String(tokens.body.refresh_token), resource: RESOURCE }, k);
      expect(again.status).toBe(400);
      expect(again.body).not.toHaveProperty("access_token");
    }
  });

  it("gives a base-only Mission of a client issued no refresh tokens the none form: no refresh token and no layer member in its first response, and the client ends it at the Mission Record endpoint (@spec mission-base#lineage, mission-base#lifecycle, #2095, D1415)", async () => {
    const { code, missionId } = await approvedMission(none, NONE_CLIENT);
    expect(none.as.kernel.renewalOf(missionId)?.form).toBe("none");
    expect(none.as.kernel.get(missionId)).not.toHaveProperty("intent");
    const first = await redeem(none, code, await newKeys(), NONE_CLIENT);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(first.body.mission_id).toBe(missionId);
    expect(first.body).not.toHaveProperty("refresh_token");
    expectNoLayerMember(first.body, "none token response");
    const end = await fetch(`${none.issuer}/missions/${encodeURIComponent(missionId)}`, {
      method: "DELETE",
      headers: { authorization: await recordToken(none, "mission:end", NONE_CLIENT) },
    });
    expect(end.status).toBe(204);
    expect(none.as.kernel.get(missionId)?.state).toBe("terminated");
  });

  it("narrows a base-only Mission's access token by Token Exchange where the exchange grant is enabled: one access token for the same Mission, no broader and expiring no later, with no refresh token and no layer member (@spec mission-base#exchange, #2095, D1415)", async () => {
    const { code, missionId } = await approvedMission(exchange);
    const k = await newKeys();
    const first = await redeem(exchange, code, k);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const subject = decodeJwt(String(first.body.access_token)) as Json;
    // The presented token's own entry, with one of its two actions.
    const carried = (subject.authorization_details as Json[])[0] as Json;
    const narrowed = { ...carried, actions: ["payments:invoice.read"] };
    const reply = await token(
      exchange,
      {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: String(first.body.access_token),
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        resource: RESOURCE,
        authorization_details: JSON.stringify([narrowed]),
      },
      k,
    );
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    expect(reply.body).not.toHaveProperty("refresh_token");
    expectNoLayerMember(reply.body, "exchange token response");
    const claims = decodeJwt(String(reply.body.access_token)) as Json;
    expect(claims.mission).toEqual({ id: missionId, issuer: exchange.issuer });
    // One entry, with only the requested action (and only its capability source).
    const issued = claims.authorization_details as Json[];
    expect(issued).toHaveLength(1);
    expect(issued[0]).toMatchObject({ type: READ.type, resource: RESOURCE, actions: ["payments:invoice.read"], constraints: READ.constraints });
    expect(JSON.stringify(issued)).not.toContain("payments:invoice.list");
    expect(Number(claims.exp)).toBeLessThanOrEqual(Number(subject.exp));
    expectNoLayerMember(claims, "exchanged access token claims");
  });

  it("ignores mission_intent as a parameter it does not implement: the Mission records no Intent, nothing is synthesized from the one sent, and the first token response carries no mission_intent_hash (@spec mission-base#requesting, intent#confirming, #2095, D1415)", async () => {
    const sent = { intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FIXTURE_EXPIRES_AT } };
    const { code, missionId } = await approvedMission(base, CLIENT, { mission_intent: JSON.stringify(sent) });
    expect(base.as.kernel.get(missionId)).not.toHaveProperty("intent");
    expect(storedIntent(base, missionId)).toEqual({ intent_json: null, intent_hash: null });
    const first = await redeem(base, code, await newKeys());
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(first.body.mission_id).toBe(missionId);
    expectNoLayerMember(first.body, "token response to a request that sent mission_intent");
  });

  it("ignores a mission_intent claim in a signed Request Object as it ignores the form's, even one that is not a Submission envelope: the push is accepted and the Mission records no Intent (@spec mission-base#requesting, #2095, D1415)", async () => {
    const { client_id: _client, mission_expires_in: _lifetime, authorization_details: _details, ...form } = await baseRequest();
    const signed = await new SignJWT({
      client_id: CLIENT,
      ...form,
      mission_expires_in: LIFETIME_S,
      authorization_details: [READ],
      // Neither an envelope nor I-JSON-checked: ignored, never refused.
      mission_intent: { intent: { goal: 5 }, unknown_member: true },
    })
      .setProtectedHeader({ alg: "ES256", kid: `${CLIENT}-auth` })
      .setIssuer(CLIENT)
      .setAudience(base.issuer)
      .setIssuedAt()
      .setExpirationTime("1m")
      .setJti(crypto.randomUUID())
      .sign(base.keys.get(CLIENT) as CryptoKey);
    const pushed = await push(base, { client_id: CLIENT, request: signed });
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
    const jar: Jar = new Map();
    const opened = await authorize(base, pushed.body.request_uri as string, jar);
    expect(opened.uid, JSON.stringify(opened)).toBeTruthy();
    const uid = opened.uid as string;
    await approve(base, uid, jar, floorApprovalHeaders(SESSIONS, uid, cookieOf(jar)));
    const created = base.as.kernel.allMissions().filter((m) => m.approval_event_id === `apev_${uid}`);
    expect(created).toHaveLength(1);
    expect(created[0]).not.toHaveProperty("intent");
  });

  it("refuses invalid_request a Mission request without authorization_details, since it implements no derivation specification, and one whose mission_expires_in is not a positive integer (@spec mission-base#requesting, #2095, D1415)", async () => {
    const missions = base.as.kernel.allMissions().length;
    const { authorization_details: _details, ...withoutDetails } = await baseRequest();
    const refused = await push(base, { ...withoutDetails, scope: "reports.read", resource: PLAIN });
    expect(refused.status).toBe(400);
    expect(refused.body.error).toBe("invalid_request");
    for (const lifetime of ["0", "-1", "1.5", "soon"]) {
      const bad = await push(base, await baseRequest(CLIENT, { mission_expires_in: lifetime }));
      expect(bad.status, lifetime).toBe(400);
      expect(bad.body.error, lifetime).toBe("invalid_request");
    }
    expect(base.as.kernel.allMissions()).toHaveLength(missions);
  });

  it("records and persists no Commitments anchor for a base-only Mission: no intent_hash, proposal_hash or authority_hash, and an approval basis that names neither the approval event nor the authority anchor (@spec commitments#conformance, mission-base#record, #2095, D1415)", async () => {
    const { missionId } = await approvedMission(base);
    const record = base.as.kernel.get(missionId) as unknown as Json;
    for (const member of ["intent_hash", "proposal_hash", "authority_hash"]) expect(record, member).not.toHaveProperty(member);
    expect(record.approval_basis).toEqual({ type: "direct", consent_principal: { iss: base.issuer, sub: "bob" }, activation_actor: { iss: base.issuer, sub: "bob" } });
    const row = base.as.kernel.db
      .prepare("SELECT intent_hash, proposal_hash, authority_hash, approval_basis_json FROM missions WHERE id = ?")
      .get(missionId) as Json;
    expect(row).toMatchObject({ intent_hash: null, proposal_hash: null, authority_hash: null });
    expect(JSON.parse(String(row.approval_basis_json))).toEqual(record.approval_basis);
  });

  it("discloses no authority_hash on a Lifecycle confirmation to a client granted the provenance privilege, which discloses only layer members (@spec mission-base#disclosure, #2095, D1415)", async () => {
    const created = lifecycle.as.kernel.approve({
      proposedAuthority: [READ as never],
      subject: { iss: lifecycle.issuer, sub: "alice" },
      approver: { iss: lifecycle.issuer, sub: "bob" },
      clientId: CLIENT,
      approvalEventId: `apev_${crypto.randomUUID()}`,
      requestedLifetimeS: LIFETIME_S,
    });
    const answer = await lifecycleRequest(lifecycle.issuer, auditor, {
      mission_id: created.id,
      operation: "suspend",
      nonce: `nonce-base-only-${crypto.randomUUID()}`,
    });
    expect(answer.status, answer.text).toBe(200);
    const mission = decodeJwt(answer.text).mission as Json;
    expect(mission).toMatchObject({ id: created.id, state: "suspended" });
    expectNoLayerMember(decodeJwt(answer.text), "lifecycle confirmation");
  });

  it("carries no Commitments or proposal member on the record endpoint's signed read, while the record keeps its internal approval transaction identifier and proposal (@spec mission-base#disclosure, commitments#disclosure, #2095, D1417)", async () => {
    const created = lifecycle.as.kernel.approve({
      proposedAuthority: [READ as never],
      subject: { iss: lifecycle.issuer, sub: "alice" },
      approver: { iss: lifecycle.issuer, sub: "bob" },
      clientId: CLIENT,
      approvalEventId: `apev_${crypto.randomUUID()}`,
      requestedLifetimeS: LIFETIME_S,
    });
    // Internal state the projection never carries.
    expect(typeof created.approval_event_id).toBe("string");
    expect(created.proposed_authority).toEqual([READ]);
    const nonce = `nonce-base-only-${crypto.randomUUID()}`;
    const res = await fetch(`${lifecycle.issuer}/missions/${encodeURIComponent(created.id)}`, {
      headers: {
        authorization: await recordToken(lifecycle, "mission:read"),
        accept: "application/mission-status-response+jwt",
        "mission-nonce": nonce,
      },
    });
    const text = await res.text();
    expect(res.status, text).toBe(200);
    const signed = decodeJwt(text);
    expect(signed.mission).toMatchObject({ id: created.id, state: "active" });
    expectNoLayerMember(signed, "signed record read");
  });

  it("projects the record read's approval_event_id only where Commitments is implemented, even to a reader the deployment authorizes for it (@spec mission-base#disclosure, commitments#disclosure, #2095, D1417)", () => {
    const record = lifecycle.as.kernel.approve({
      proposedAuthority: [READ as never],
      subject: { iss: lifecycle.issuer, sub: "alice" },
      approver: { iss: lifecycle.issuer, sub: "bob" },
      clientId: CLIENT,
      approvalEventId: `apev_${crypto.randomUUID()}`,
      requestedLifetimeS: LIFETIME_S,
    });
    const reader = { approvedAuthority: true, approvalEvent: true };
    const base = recordReadBody(record, lifecycle.issuer, reader, { commitments: false });
    expect(base).toEqual({ id: record.id, issuer: lifecycle.issuer, state: "active", expires_at: record.expires_at, authority_set: record.authority_set });
    expectNoLayerMember(base, "base-only record read");
    expect(recordReadBody(record, lifecycle.issuer, reader, { commitments: true }).approval_event_id).toBe(record.approval_event_id);
    expect(recordReadBody(record, lifecycle.issuer, { approvedAuthority: true }, { commitments: true })).not.toHaveProperty("approval_event_id");
  });

  it("advertises mission_supported and the Mission Record endpoint, and no member of any layer or profile (@spec mission-base#metadata, #2095, D1415)", async () => {
    const meta = await metadata(base);
    expect(meta.mission_supported).toBe(true);
    expect(meta.mission_record_endpoint).toBe(`${base.issuer}/missions`);
    for (const member of [
      "mission_intent_supported",
      "mission_approval_ceremony_supported",
      "mission_commitments_supported",
      "mission_derivation_supported",
      "mission_binding_profile_supported",
    ]) {
      expect(meta, member).not.toHaveProperty(member);
    }
  });
});

describe("the configuration that accepts a request with or without a Mission Intent (@spec mission-base#requesting, intent#record, #2095, D1415)", { timeout: 30_000 }, () => {
  /** Alice approves her own Mission in the browser, leaving the user agent her session and the approval's grant. */
  const selfApprove = async (h: Harness, request: Record<string, string>, jar: Jar) => {
    const pushed = await push(h, request);
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
    const opened = await authorize(h, pushed.body.request_uri as string, jar);
    expect(opened.uid, JSON.stringify(opened)).toBeTruthy();
    const uid = opened.uid as string;
    return approve(h, uid, jar, browserApprovalHeaders(SESSIONS, uid, { sub: "alice", acr: "mfa" }, cookieOf(jar)));
  };
  /** A request for the reports resource by `scope` and `resource` alone, with no `authorization_details`. */
  const reportsRequest = async (extra: Record<string, string> = {}) => {
    const { authorization_details: _details, ...request } = await baseRequest(CLIENT, { resource: PLAIN, scope: "openid reports.read", ...extra });
    return request;
  };

  it("creates an Intent-bound Mission exactly as before, confirmed by mission_intent_hash, and a base-only Mission beside it that records and confirms no Intent (@spec intent#record, intent#confirming, mission-base#token-response, #2095, D1415)", async () => {
    const intent = { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FIXTURE_EXPIRES_AT };
    const bound = await approvedMission(optional, CLIENT, { mission_intent: JSON.stringify({ intent }) });
    expect(optional.as.kernel.get(bound.missionId)?.intent).toEqual(intent);
    const boundTokens = await redeem(optional, bound.code, await newKeys());
    expect(boundTokens.status, JSON.stringify(boundTokens.body)).toBe(200);
    expect(boundTokens.body.mission_intent_hash).toBe(intentHash(optional.issuer, intent as never));
    expect(boundTokens.body.mission_subject).toEqual({ iss: optional.issuer, sub: "alice" });

    const plain = await approvedMission(optional);
    expect(optional.as.kernel.get(plain.missionId)).not.toHaveProperty("intent");
    expect(storedIntent(optional, plain.missionId)).toEqual({ intent_json: null, intent_hash: null });
    const plainTokens = await redeem(optional, plain.code, await newKeys());
    expect(plainTokens.status, JSON.stringify(plainTokens.body)).toBe(200);
    expect(plainTokens.body.mission_id).toBe(plain.missionId);
    expect(plainTokens.body).not.toHaveProperty("mission_intent_hash");
    // The Approval Ceremony is implemented here, so its confirmation is carried.
    expect(plainTokens.body.mission_subject).toEqual({ iss: optional.issuer, sub: "alice" });
  });

  it("refuses invalid_request a base-only request from a client registered to present Intent Submission Evidence, which only a Submission envelope carries, and accepts it from a client registered with none (@spec intent#submission-evidence, mission-base#requesting, #2095, D1415)", async () => {
    const refused = await push(optional, await baseRequest(EVIDENCE_CLIENT), EVIDENCE_CLIENT);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_request");
    expect(String(refused.body.error_description)).toContain("Intent Submission Evidence");
    const accepted = await push(optional, await baseRequest(CLIENT), CLIENT);
    expect(accepted.status, JSON.stringify(accepted.body)).toBe(201);
  });

  it("refuses invalid_request a Mission-governed client's request without mission_intent, carrying authorization_details with mission_expires_in or without it, or a base-only request keyed on scope and resource alone, and accepts its request that carries a Submission envelope; the base-only configuration, which cannot bind the Intent, refuses it even with one (@spec mission#mission-governed, mission#downgrade-by-omission, mission-base#requesting, #2095, D1415)", async () => {
    const submission = { mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FIXTURE_EXPIRES_AT } }) };
    const { mission_expires_in: _lifetime, ...ordinary } = await baseRequest(GOVERNED_CLIENT);
    for (const request of [await baseRequest(GOVERNED_CLIENT), ordinary]) {
      const refused = await push(optional, request, GOVERNED_CLIENT);
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body).toMatchObject({ error: "invalid_request" });
      expect(String(refused.body.error_description)).toContain("client is Mission-governed");
    }
    // Nor a base-only request keyed on scope and resource alone, with no
    // authorization_details for the type's own check to refuse.
    const { authorization_details: _details, ...scoped } = await baseRequest(GOVERNED_CLIENT, { resource: PLAIN, scope: "reports.read" });
    const unproposed = await push(optional, scoped, GOVERNED_CLIENT);
    expect(unproposed.status, JSON.stringify(unproposed.body)).toBe(400);
    expect(unproposed.body).toMatchObject({ error: "invalid_request" });
    expect(String(unproposed.body.error_description)).toContain("client is Mission-governed");
    const accepted = await push(optional, await baseRequest(GOVERNED_CLIENT, submission), GOVERNED_CLIENT);
    expect(accepted.status, JSON.stringify(accepted.body)).toBe(201);
    for (const request of [await baseRequest(GOVERNED_CLIENT), await baseRequest(GOVERNED_CLIENT, submission)]) {
      const refused = await push(base, request, GOVERNED_CLIENT);
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(String(refused.body.error_description)).toContain("client is Mission-governed");
    }
  });

  it("a second base-only request, in a user agent holding the first one's session and grant, opens its own approval interaction: no code and no Mission until it is approved, and consent_required under prompt=none (@spec mission#grant-binding-resolution, mission-base#requesting, #2095, D1415)", async () => {
    const jar: Jar = new Map();
    const first = await selfApprove(optional, await reportsRequest(), jar);
    expect(first.code).toBeTruthy();
    const missions = optional.as.kernel.allMissions().length;
    const second = await push(optional, await reportsRequest());
    expect(second.status, JSON.stringify(second.body)).toBe(201);
    const opened = await authorize(optional, second.body.request_uri as string, jar);
    expect(opened.code, JSON.stringify(opened)).toBeUndefined();
    expect(opened.uid, JSON.stringify(opened)).toBeTruthy();
    const silent = await push(optional, await reportsRequest({ prompt: "none" }));
    expect(silent.status, JSON.stringify(silent.body)).toBe(201);
    const refused = await authorize(optional, silent.body.request_uri as string, jar);
    expect(refused).toEqual({ error: "consent_required" });
    expect(optional.as.kernel.allMissions()).toHaveLength(missions);
  });
});

describe("the default configuration stays as strict (@spec mission-base#requesting, binding-profile#conformance, #2095, D1415)", { timeout: 30_000 }, () => {
  it("refuses invalid_request a pushed request with mission_expires_in and authorization_details and no mission_intent, creating no Mission (@spec mission-base#requesting, binding-profile#conformance, #2095, D1415)", async () => {
    const missions = required.as.kernel.allMissions().length;
    const refused = await push(required, await baseRequest());
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body).toMatchObject({ error: "invalid_request", error_description: "mission_expires_in requires a positive integer and a Mission Intent" });
    expect(required.as.kernel.allMissions()).toHaveLength(missions);
  });

  it("its record funnel commits no Mission without a Mission Intent, whatever path built it: an approval with no Intent is refused and nothing is stored (@spec intent#record, binding-profile#conformance, #2095, D1415)", () => {
    const missions = required.as.kernel.allMissions().length;
    expect(() =>
      required.as.kernel.approve({
        proposedAuthority: [READ as never],
        subject: { iss: required.issuer, sub: "alice" },
        approver: { iss: required.issuer, sub: "alice" },
        clientId: CLIENT,
        approvalEventId: `apev_${crypto.randomUUID()}`,
        requestedLifetimeS: LIFETIME_S,
      }),
    ).toThrow(/records no Mission Intent, which this deployment requires for every Mission/);
    expect(required.as.kernel.allMissions()).toHaveLength(missions);
  });

  it("advertises Mission Intent, the Approval Ceremony, Commitments and the Binding Profile, and not mission_supported (@spec mission-base#metadata, binding-profile#conformance, #2095, D1415)", async () => {
    const meta = await metadata(required);
    expect(meta).not.toHaveProperty("mission_supported");
    for (const member of ["mission_intent_supported", "mission_approval_ceremony_supported", "mission_commitments_supported", "mission_binding_profile_supported"]) {
      expect(meta[member], member).toBe(true);
    }
  });
});
