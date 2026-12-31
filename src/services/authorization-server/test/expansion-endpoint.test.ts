/**
 * @spec draft-mcguinness-oauth-mission-expansion (#expansion, #deferred-window),
 * containment#restoration
 *
 * Mission EXPANSION wired onto the real OAuth surface as an RFC 8693 token
 * exchange (before this, expansion had NO wire path). The requester presents the
 * predecessor's Mission-bound ACCESS token as `subject_token`
 * (`subject_token_type` = access_token) at /token under grant_type=token-exchange
 * with requested_token_type=access_token, authenticating with private_key_jwt and
 * proving possession with a DPoP proof over that token's OWN confirmation key. The
 * predecessor is resolved FROM `subject_token`. Expansion ALWAYS widens and
 * ALWAYS requires a fresh approval:
 *   - a NON-WIDENING request (a pure subset of the predecessor's effective set)
 *     is REFUSED (invalid_request + mission_denial_reason nothing_to_expand):
 *     ordinary token derivation already serves it, and an expansion response
 *     must never ambiguously be a non-successor (#486);
 *   - DEFERRED via the DTR substrate when the request WIDENS (fresh async
 *     approval): authorization_pending + deferral_code, poll, then a successor.
 * Deferred-window checks proven here (@spec #deferred-window):
 *   (a) the predecessor STATE is re-verified AT completion: a predecessor revoked
 *       during the window fails; containment that ADVANCED during the window
 *       fails; a predecessor ALREADY contained at request time still completes
 *       (the check is a containment-version DELTA, not a presence test);
 *   (b) the poll completes with only deferral_code + DPoP and NO subject_token:
 *       the short-lived subject_token's expiry MUST NOT gate completion.
 * Possession negatives: a refresh token as subject_token and a wrong-key DPoP
 * proof are both refused (#448).
 */

import { FIXTURE_BROWSER_LOGIN, floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { ApprovalFloorRefusedError, ApprovalSessionStore } from "../src/index.js";
const FLOOR_SESSIONS = new ApprovalSessionStore();


import { type Server } from "node:http";
import { intentHash, type JsonValue } from "@mission/core";
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, CANONICAL_RESOURCE, contractsRequiring, currentContractRef } from "@mission/demo-data";
import {
  calculateJwkThumbprint,
  compactVerify,
  createRemoteJWKSet,
  decodeJwt,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  jwtVerify,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  asTokenSigningKeyPair,
  BARE_REFUSAL_MEMBERS,
  INVALID_ACTOR_TOKENS,
  INVALID_SUBJECT_TOKENS,
  MTLS_CNF,
  resignWithCnf,
  tokenRequestOnce,
} from "./subject-possession.helper.js";
import { commitAtNextIssue, commitDuringDrain, expectFenceRefusal } from "./release-fence.helper.js";
import { CHILD_JWT_BEARER_GRANT_TYPE } from "../src/adapters/child-grant.js";
import type { MissionRecord } from "../src/kernel/types.js";
import {
  ACCESS_TOKEN_TOKEN_TYPE,
  JWT_TOKEN_TYPE,
  REFRESH_TOKEN_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
} from "../src/adapters/continuation-grant.js";
import {
  ALL_PROVIDER_CAPABILITIES,
  buildAuthorizationServer,
  type BuiltAs,
  createChildMission,
  DEFERRED_GRANT_TYPE,
  GateError,
  registerIntentSubmissionEvidenceType,
  unregisterIntentSubmissionEvidenceType,
  validateMissionIntent,
} from "../src/index.js";
import { actorClients } from "./actor-profiles.helper.js";
import instance from "oidc-provider/lib/helpers/weak_cache.js";

const PORT = 14485;
/** Rebound while a describe runs on the record-policy assembly ({@link onRecordPolicyAssembly}). */
let ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = "2027-01-01T00:00:00Z";

type DpopKeys = { privateKey: CryptoKey; publicKey: CryptoKey };

let as: BuiltAs;
let asServer: Server;
let clientKey: CryptoKey;
let dpopKeys: DpopKeys;
let remoteJwks: ReturnType<typeof createRemoteJWKSet>;
let apev = 0;
/**
 * @spec child-delegation#carryover-commit — a TEST-ONLY child actor registered
 * for the token-exchange and JWT-bearer grants, so a carryover REPLACEMENT's
 * own child actor can authenticate at /token, retrieve its committed result
 * and redeem its child-bound grant.
 * `config/clients.json` is untouched (the builder's `testClients` seam adds,
 * never redefines).
 */
const CARRY_ACTOR = "test-carryover-child";
/** A TEST-ONLY public client (`none`) that owns a Mission and expands it (D1480 KF3). */
const PUBLIC_AGENT = "test-public-agent";
type MissionClient = "ap-agent" | typeof PUBLIC_AGENT;
/** The client's authentication at the token and PAR endpoints: its assertion, or a public client's identifier. */
const clientAuthFor = async (client: MissionClient): Promise<Record<string, string>> =>
  client === PUBLIC_AGENT
    ? { client_id: PUBLIC_AGENT }
    : { client_assertion: await clientAssertion(), client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" };
let carryActorKey: CryptoKey;
let carryDpop: DpopKeys;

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

async function dpopProof(htu: string, htm: string, extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htu, htm, ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpopKeys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(dpopKeys.privateKey);
}

/** A DPoP proof with exactly the given claims beside htu, htm and jti: no `iat` unless `claims` sets one. */
async function rawProof(claims: Record<string, unknown>, keys: DpopKeys = dpopKeys): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .sign(keys.privateKey);
}

/**
 * POST /token with ap-agent private_key_jwt + DPoP (dpopKeys), with the
 * dpop-nonce retry. `makeProof` replaces the default fresh proof (the
 * freshness cases).
 */
async function tokenRequest(
  params: Record<string, string>,
  makeProof?: (extra: Record<string, unknown>) => Promise<string>,
  client: MissionClient = "ap-agent",
): Promise<Response> {
  const htu = `${ISSUER}/token`;
  const proof = makeProof ?? ((extra: Record<string, unknown>) => dpopProof(htu, "POST", extra));
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(extra) },
      body: new URLSearchParams({ ...params, ...(await clientAuthFor(client)) }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

/** POST /token token-exchange with a DPoP proof signed by an ARBITRARY key (nonce retry). */
async function tokenRequestWithDpop(dpop: DpopKeys, params: Record<string, string>): Promise<Response> {
  const htu = `${ISSUER}/token`;
  const proof = async (extra: Record<string, unknown>): Promise<string> =>
    new SignJWT({ htu, htm: "POST", ...extra })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpop.publicKey) })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(dpop.privateKey);
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

function cookieHeader(jar: Map<string, string>): string {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
}
function storeCookies(res: Response, jar: Map<string, string>): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}

const authority = (actions: string[]) => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions,
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

// @spec mission#submission-via-par — the wire value is the Submission envelope.
const intentJson = (goal: string, _actions: string[], expiresAt: string = FAR_EXP): string =>
  JSON.stringify({ intent: { goal, target_resources: [RESOURCE], expires_at: expiresAt } });

/**
 * Full PAR -> interactive approval -> code -> token dance yielding an ACTIVE
 * predecessor Mission and its DPoP-bound (dpopKeys) Mission ACCESS token. The
 * approved actions parametrize whether a later expansion widens or is refused
 * as non-widening.
 */
async function issuePredecessor(
  actions: string[],
  client: MissionClient = "ap-agent",
): Promise<{ missionId: string; accessToken: string; refreshToken: string }> {
  const { code, verifier } = await approvedCode(actions, client);
  const tok = await tokenRequest(
    {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
      resource: RESOURCE,
    },
    undefined,
    client,
  );
  const body = (await tok.json()) as { access_token: string; refresh_token: string };
  expect(tok.status, JSON.stringify(body)).toBe(200);
  const claims = decodeJwt(body.access_token) as { mission: { id: string } };
  return { missionId: claims.mission.id, accessToken: body.access_token, refreshToken: body.refresh_token };
}

/** The PAR and interactive approval of `issuePredecessor`, stopping at the Mission authorization code. */
async function approvedCode(actions: string[], client: MissionClient = "ap-agent"): Promise<{ code: string; verifier: string }> {
  const jar = new Map<string, string>();
  const verifier = "expansion-endpoint-verifier-0123456789-0123456789";
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
  ).toString("base64url");
  const par = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: client,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: intentJson("Pay Acme invoices", actions),
      ...recordPolicyLifetime,
      authorization_details: JSON.stringify(authority(actions)),
      ...(await clientAuthFor(client)),
    }).toString(),
  });
  expect(par.status, await par.clone().text()).toBe(201);
  const { request_uri } = (await par.json()) as { request_uri: string };

  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: client, request_uri })}`, {
    redirect: "manual",
  });
  storeCookies(res, jar);
  let location = res.headers.get("location") as string;
  const uid = location.split("/interaction/")[1] as string;

  const decideHeaders = { ...floorApprovalHeaders(FLOOR_SESSIONS, uid, cookieHeader(jar)), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, decideHeaders);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  storeCookies(res, jar);
  location = res.headers.get("location") as string;
  while (location?.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader(jar) } });
    storeCookies(res, jar);
    location = res.headers.get("location") as string;
  }
  return { code: new URL(location).searchParams.get("code") as string, verifier };
}

/** A refresh of a Mission's grant lineage as ap-agent, under dpopKeys. */
async function refreshLineage(refreshToken: string): Promise<Response> {
  return tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken });
}

/** The AS's stored record of a refresh token it issued. */
async function storedRefreshToken(
  refreshToken: string,
): Promise<{ grantId?: string; clientId?: string; jkt?: string } | undefined> {
  return (await as.provider.RefreshToken.find(refreshToken)) as never;
}

/** Open an expansion exchange (requested_token_type=access_token). */
async function expandViaExchange(
  subjectToken: string,
  goal: string,
  actions: string[],
  creationRequestId?: string,
  /** The widening submission's requested ceiling; FAR_EXP unless overridden. */
  expiresAt?: string,
  client: MissionClient = "ap-agent",
): Promise<Response> {
  return tokenRequest(
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: subjectToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: intentJson(goal, actions, expiresAt),
      authorization_details: JSON.stringify(authority(actions)),
      // @spec expansion#submission — REQUIRED on every initiation.
      creation_request_id: creationRequestId ?? crypto.randomUUID(),
      completion_mode: "deferred",
    },
    undefined,
    client,
  );
}

/**
 * Poll a deferred expansion on the deferred token response's deferred grant:
 * deferral_code + DPoP only, NO subject_token (check (b)).
 */
async function pollExpansion(
  deferralCode: string,
  makeProof?: (extra: Record<string, unknown>) => Promise<string>,
  client: MissionClient = "ap-agent",
): Promise<Response> {
  return tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: deferralCode }, makeProof, client);
}

function approveDeferral(deferralCode: string): void {
  as.expansionDeferrals.approve(deferralCode, {
    approver: { iss: ISSUER, sub: "bob" },
    authentication: FIXTURE_BROWSER_LOGIN,
    approvalEventId: `apev-exp-${apev++}`,
    approvedUntil: FAR_EXP,
  });
}

const containEvent = (id: string) => ({
  type: "tainted_read" as const,
  source: "https://siem.example/detections",
  observed_at: "2026-07-02T00:00:00Z",
  event_id: id,
});

/** The injected AS token signing key: the possession cases re-sign a real token's claims (#1210). */
let asSigningKey: CryptoKey;

type AssemblyOptions = Parameters<typeof buildAuthorizationServer>[0];
/** This file's assembly at `issuer`, with `over` replacing its members; set by the first `beforeAll`, which generates its keys. */
let assemblyOptions: (issuer: string, over?: Partial<AssemblyOptions>) => AssemblyOptions;

const RECORD_POLICY_PORT = 14304;
/** The Mission lifetime a request carries on the record-policy assembly, which requires it; empty elsewhere. */
let recordPolicyLifetime: Record<string, string> = {};

/**
 * @spec expansion#completion-modes, mission-base#lifecycle (D1460): run the
 * enclosing describe on a second assembly, under the Mission Record policy
 * with token-revocation off, so the only RFC 7009 endpoint is the one the
 * policy serves; Deferred Approval stays off, so the only cancellation it
 * reaches is Expansion's. Rebinds the module's assembly, issuer, client key
 * and key set for the describe and restores them after.
 */
function onRecordPolicyAssembly(): void {
  let saved: { as: BuiltAs; issuer: string; clientKey: CryptoKey; remoteJwks: ReturnType<typeof createRemoteJWKSet> } | undefined;
  let listening: Server | undefined;
  beforeAll(async () => {
    saved = { as, issuer: ISSUER, clientKey, remoteJwks };
    ISSUER = `http://localhost:${RECORD_POLICY_PORT}`;
    recordPolicyLifetime = { mission_expires_in: "86400" };
    as = await buildAuthorizationServer(
      assemblyOptions(ISSUER, {
        capabilities: new Set(ALL_PROVIDER_CAPABILITIES.filter((c) => c !== "token-revocation")),
        missionRecords: {
          clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
          operators: [{ id: "expansion-record-operator", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
        },
      }),
    );
    listening = as.provider.listen(RECORD_POLICY_PORT);
    clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
    remoteJwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));
    expect(as.capabilities?.has("token-revocation")).toBe(false);
    expect(as.servedCapabilities.has("token-revocation")).toBe(true);
  });
  afterAll(() => {
    listening?.close();
    recordPolicyLifetime = {};
    if (saved) {
      as = saved.as;
      ISSUER = saved.issuer;
      clientKey = saved.clientKey;
      remoteJwks = saved.remoteJwks;
    }
  });
}

const NONCE_PORT = 14486;

/**
 * @spec RFC 9449 Section 8 (D1470): run the enclosing describe on a second
 * assembly that requires a DPoP nonce at the token endpoint, the TEST-ONLY
 * `testDpopNonces` seam. Rebinds the module's assembly, issuer, client key and
 * key set for the describe and restores them after; `tokenRequest` answers
 * each challenge with the nonce it supplies.
 */
function onNonceAssembly(): void {
  let saved: { as: BuiltAs; issuer: string; clientKey: CryptoKey; remoteJwks: ReturnType<typeof createRemoteJWKSet> } | undefined;
  let listening: Server | undefined;
  beforeAll(async () => {
    saved = { as, issuer: ISSUER, clientKey, remoteJwks };
    ISSUER = `http://localhost:${NONCE_PORT}`;
    as = await buildAuthorizationServer(assemblyOptions(ISSUER, { testDpopNonces: true }));
    listening = as.provider.listen(NONCE_PORT);
    clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
    remoteJwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));
  });
  afterAll(() => {
    listening?.close();
    if (saved) {
      as = saved.as;
      ISSUER = saved.issuer;
      clientKey = saved.clientKey;
      remoteJwks = saved.remoteJwks;
    }
  });
}

/**
 * The controlled clock every component here reads, installed before any
 * import runs, so module-level timestamps (the approval fixture's login) are
 * taken on it too (#249, D1091; review of #1959).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

beforeAll(async () => {
  const carryActorKeys = await generateKeyPair("ES256", { extractable: true });
  carryActorKey = carryActorKeys.privateKey;
  const carryActorJwk = {
    ...(await exportJWK(carryActorKeys.publicKey)),
    kid: `${CARRY_ACTOR}-auth`,
    alg: "ES256",
    use: "sig",
  };
  const asSigning = await asTokenSigningKeyPair();
  asSigningKey = asSigning.privateKey;
  const testTokenSigningJwk = (await exportJWK(asSigning.privateKey)) as JWK;
  assemblyOptions = (issuer, over = {}) => ({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: FLOOR_SESSIONS,
    testTokenSigningJwk,
    testClients: [
      {
        client_id: CARRY_ACTOR,
        client_name: "Carryover replacement child actor (token-exchange capable)",
        // Issued refresh tokens, so its Child Missions and their carryover
        // replacements receive the refresh form (D1411).
        grant_types: [TOKEN_EXCHANGE_GRANT_TYPE, DEFERRED_GRANT_TYPE, CHILD_JWT_BEARER_GRANT_TYPE, "refresh_token"],
        response_types: [],
        redirect_uris: [],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [carryActorJwk] },
        authorization_details_types: ["mission_resource_access"],
      },
      // The shipped profile's child actor, registered as a client issued
      // refresh tokens (D1411).
      ...actorClients("subagent-extractor"),
      {
        client_id: PUBLIC_AGENT,
        client_name: "Public Mission client (D1480 KF3)",
        grant_types: ["authorization_code", "refresh_token", TOKEN_EXCHANGE_GRANT_TYPE, DEFERRED_GRANT_TYPE],
        response_types: ["code"],
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: "none",
        authorization_details_types: ["mission_resource_access"],
      },
    ],
    // The public client is a client of Alice's delegated source, as ap-agent is.
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), PUBLIC_AGENT] } : e,
      ),
    },
    // The AS ASSERTS this actor's type, exactly as config does for the shipped one.
    actorProfiles: { [CARRY_ACTOR]: "ai_agent" },
    ...over,
  });
  as = await buildAuthorizationServer(assemblyOptions(ISSUER));
  asServer = as.provider.listen(PORT);
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  dpopKeys = await generateKeyPair("ES256", { extractable: true });
  carryDpop = await generateKeyPair("ES256", { extractable: true });
  remoteJwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));
});

afterAll(() => {
  asServer?.close();
  controlledClock.restore();
});

describe("expansion wire: a predecessor that is not active (@spec expansion#predecessor-active, mission#issuance-gating, #1154)", () => {
  for (const [transition, status] of [
    ["revoke", "predecessor_state_changed"],
    ["suspend", "predecessor_not_active"],
  ] as const) {
    it(`a ${transition === "revoke" ? "revoked" : "suspended"} predecessor refuses the expansion exchange with invalid_request and ${status}, creating no successor and counting no derivation`, async () => {
      const pred = await issuePredecessor(["payments:invoice.read"]);
      as.kernel.transition(pred.missionId, transition);
      const missionCountBefore = as.kernel.allMissions().length;
      const derivationCountBefore = as.kernel.get(pred.missionId)?.derivation_count;
      const res = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
        "payments:invoice.read",
        "payments:remittance.send",
      ]);
      const body = (await res.json()) as {
        error?: string;
        mission_expansion_status?: string;
        access_token?: string;
        deferral_code?: string;
      };
      expect(res.status, JSON.stringify(body)).toBe(400);
      // A Token Exchange refuses a Mission that is not active with
      // invalid_request (RFC 8693 Section 2.2.2); a predecessor cross-check
      // mismatch keeps invalid_grant.
      expect(body.error).toBe("invalid_request");
      // @spec expansion#predecessor-active (#1177): with a reconciliation
      // status, a terminal-exit code for a terminal predecessor and
      // predecessor_not_active for a suspended one.
      expect(body.mission_expansion_status).toBe(status);
      expect(body.access_token).toBeUndefined();
      expect(body.deferral_code).toBeUndefined();
      expect(as.kernel.allMissions().length).toBe(missionCountBefore);
      expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(derivationCountBefore);
      expect(as.kernel.get(pred.missionId)?.termination?.successor).toBeUndefined();
    });
  }

  it("a predecessor another expansion superseded refuses a further expansion of it with invalid_request, superseded_by_concurrent_expansion and mission_error superseded, creating no successor and counting no derivation", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const wide = ["payments:invoice.read", "payments:remittance.send"];
    const opened = (await (await expandViaExchange(pred.accessToken, "Widen to add remittance", wide)).json()) as {
      deferral_code?: string;
    };
    approveDeferral(opened.deferral_code as string);
    const completed = await pollExpansion(opened.deferral_code as string);
    expect(completed.status, JSON.stringify(await completed.clone().json())).toBe(200);
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
    const missionCountBefore = as.kernel.allMissions().length;
    const derivationCountBefore = as.kernel.get(pred.missionId)?.derivation_count;

    const res = await expandViaExchange(pred.accessToken, "Widen again from the old predecessor", wide);
    const body = (await res.json()) as {
      error?: string;
      mission_expansion_status?: string;
      deferral_code?: string;
      mission_error?: string;
      mission_refusal?: string;
    };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    // An ended predecessor's refusal carries mission_error with its reason.
    expect(body.mission_error).toBe("superseded");
    expect(body.mission_refusal).toBeUndefined();
    // The attribution rule: the predecessor's termination names a concurrent
    // expansion's successor, so the specific code answers.
    expect(body.mission_expansion_status).toBe("superseded_by_concurrent_expansion");
    expect(body.deferral_code).toBeUndefined();
    expect(as.kernel.allMissions().length).toBe(missionCountBefore);
    expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(derivationCountBefore);
  });

  for (const [transition, state, missionError, member] of [
    ["revoke", "terminated", "revoked", "mission_error"],
    ["suspend", "suspended", "suspended", "mission_refusal"],
  ] as const) {
    it(`a ${missionError} predecessor's refusal carries ${member} ${missionError}; a proof under another key carries none (@spec mission#issuance-gating, #1179)`, async () => {
      const pred = await issuePredecessor(["payments:invoice.read"]);
      as.kernel.transition(pred.missionId, transition);
      const actions = ["payments:invoice.read", "payments:remittance.send"];
      const res = await expandViaExchange(pred.accessToken, "Widen to add remittance", actions);
      const body = (await res.json()) as { error?: string; error_description?: string; mission_error?: string; mission_refusal?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toBe(`predecessor mission is ${state}`);
      expect(body.mission_error).toBe(missionError === "suspended" ? undefined : missionError);
      expect(body.mission_refusal).toBe(missionError === "suspended" ? missionError : undefined);

      // Possession fails before the lifecycle check: no Mission state is disclosed.
      const wrongKey = await tokenRequestWithDpop(carryDpop, {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: pred.accessToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        login_hint: "alice",
        mission_intent: intentJson("Widen to add remittance", actions),
        authorization_details: JSON.stringify(authority(actions)),
        creation_request_id: crypto.randomUUID(),
        completion_mode: "deferred",
      });
      const wrongBody = (await wrongKey.json()) as { error?: string; error_description?: string; mission_error?: string; mission_refusal?: string };
      expect(wrongKey.status, JSON.stringify(wrongBody)).toBe(400);
      expect(wrongBody.error_description).toContain("does not match the subject_token confirmation key");
      expect(wrongBody.mission_error).toBeUndefined();
    });
  }
});

/** Run `request` with Date fixed at `atMs` (D1091). */
async function atInstant<T>(atMs: number, request: () => Promise<T>): Promise<T> {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(atMs);
  try {
    return await request();
  } finally {
    vi.useRealTimers();
  }
}

describe("expansion wire: a predecessor whose stored lifecycle cannot be read (@spec mission-base#gating, expansion#predecessor-active, #2095, D1378)", () => {
  it("is refused 503 temporarily_unavailable with neither Mission member and no reconciliation status, creating no successor and counting nothing; once readable, the same exchange with the same creation_request_id opens a deferral", async () => {
    // The approval fixture's session runs on the real clock; the exchanges
    // run at a fixed instant, one second after the predecessor's token.
    const pred = await issuePredecessor(["payments:invoice.read"]);
    await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
      const missionCountBefore = as.kernel.allMissions().length;
      const derivationCountBefore = as.kernel.get(pred.missionId)?.derivation_count;
      const wide = ["payments:invoice.read", "payments:remittance.send"];
      const crid = crypto.randomUUID();
      as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", pred.missionId);
      try {
        const res = await expandViaExchange(pred.accessToken, "Widen to add remittance", wide, crid);
        const body = (await res.json()) as Record<string, unknown>;
        expect(res.status, JSON.stringify(body)).toBe(503);
        expect(body.error).toBe("temporarily_unavailable");
        expect(res.headers.get("retry-after")).not.toBeNull();
        for (const member of ["mission_error", "mission_refusal", "mission_expansion_status", "access_token", "deferral_code"]) {
          expect(body, member).not.toHaveProperty(member);
        }
      } finally {
        as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(pred.missionId);
      }
      expect(as.kernel.allMissions().length).toBe(missionCountBefore);
      expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(derivationCountBefore);
      const again = await expandViaExchange(pred.accessToken, "Widen to add remittance", wide, crid);
      const againBody = (await again.json()) as { error?: string; deferral_code?: string };
      expect(again.status, JSON.stringify(againBody)).toBe(400);
      expect(againBody.error).toBe("authorization_pending");
      expect(typeof againBody.deferral_code).toBe("string");
    });
  });
});

describe("a deferred expansion's completing poll under a declared authority dependency (@spec runtime#input-authority-dependency, mission-base#gating, expansion#completion-modes, #2095, D1378)", () => {
  it.each([
    ["withdrawn", 400, "invalid_grant"],
    ["stale", 503, "temporarily_unavailable"],
  ] as const)(
    "a %s dependency refuses the completing poll %i %s with neither Mission member before the successor is created: the predecessor stays active and unsuperseded, the deferral stays approved, and the next poll completes it",
    async (failure, status, error) => {
      const pred = await issuePredecessor(["payments:invoice.read"]);
      await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
        const wide = ["payments:invoice.read", "payments:remittance.send"];
        const opened = (await (await expandViaExchange(pred.accessToken, "Widen to add remittance", wide)).json()) as { deferral_code?: string };
        const code = opened.deferral_code as string;
        approveDeferral(code);
        const before = as.kernel.allMissions().length;
        const version = as.kernel.get(pred.missionId)?.version;
        // The Subject's dependency fails for every Mission it governs: the
        // predecessor and the successor that would inherit its Subject,
        // client and authority source.
        const refuse = (id: string): never => {
          throw new GateError("authority_dependency", `mission ${id}: injected: the dependency is ${failure}`, failure);
        };
        const active = vi.spyOn(as.kernel, "gateActive").mockImplementation(refuse);
        const derivation = vi.spyOn(as.kernel, "gateDerivation").mockImplementation(refuse);
        let res: Response;
        try {
          res = await pollExpansion(code);
        } finally {
          active.mockRestore();
          derivation.mockRestore();
        }
        const body = (await res.json()) as Record<string, unknown>;
        expect(res.status, JSON.stringify(body)).toBe(status);
        expect(body.error).toBe(error);
        expect(res.headers.get("retry-after") !== null).toBe(status === 503);
        for (const member of ["mission_error", "mission_refusal", "mission_expansion_status", "access_token", "mission_id"]) {
          expect(body, member).not.toHaveProperty(member);
        }
        expect(as.kernel.allMissions().length).toBe(before);
        expect(as.kernel.get(pred.missionId)?.state).toBe("active");
        expect(as.kernel.get(pred.missionId)?.termination).toBeUndefined();
        expect(as.kernel.get(pred.missionId)?.version).toBe(version);
        expect(as.expansionDeferrals.pendingActivation(code)).toBeDefined();

        const completed = await pollExpansion(code);
        const completedBody = (await completed.json()) as { mission_id?: string };
        expect(completed.status, JSON.stringify(completedBody)).toBe(200);
        expect(as.kernel.get(completedBody.mission_id as string)?.predecessor).toBe(pred.missionId);
        expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
      });
    },
  );
});

describe("expansion wire: NON-WIDENING request is REFUSED (@spec expansion#verification-order)", () => {
  it("a pure subset request refuses (invalid_request + nothing_to_expand): predecessor stays active, nothing created or reserved, no derivation consumed", async () => {
    const pred = await issuePredecessor(["payments:invoice.read", "payments:remittance.send"]);
    const before = as.kernel.get(pred.missionId);
    expect(before?.state).toBe("active");
    const derivationCountBefore = before?.derivation_count as number;
    const missionCountBefore = as.kernel.allMissions().length;

    // Expansion ALWAYS widens: a request whose derived authority is a subset of
    // the predecessor's own effective set has NOTHING to expand (ordinary token
    // derivation already serves it), and an expansion response must never
    // ambiguously be a non-successor (#486). No synchronous completion exists.
    const crid = crypto.randomUUID();
    const res = await expandViaExchange(pred.accessToken, "Read invoices only", ["payments:invoice.read"], crid);
    const body = (await res.json()) as {
      error?: string;
      mission_denial_reason?: string;
      access_token?: string;
      deferral_code?: string;
    };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.mission_denial_reason).toBe("nothing_to_expand");
    // The refusal issues NOTHING: no token, no deferral continuation.
    expect(body.access_token).toBeUndefined();
    expect(body.deferral_code).toBeUndefined();

    // Nothing was CREATED (no successor Mission record)...
    expect(as.kernel.allMissions().length).toBe(missionCountBefore);
    // ...and nothing was RESERVED: the refusal is stateless — no idempotency
    // operation is recorded under the initiation's creation_request_id.
    expect(as.creationIdempotency.find("ap-agent", crid)).toBeUndefined();

    // The predecessor is untouched: still active, and NO derivation was consumed
    // (derivation_count unchanged — the refusal is not a confined derivation).
    const after = as.kernel.get(pred.missionId);
    expect(after?.state).toBe("active");
    expect(after?.derivation_count).toBe(derivationCountBefore);
  });
});

describe("expansion wire: a subject token whose grant no longer exists (@spec mission-base#gating, #2095, D1383 P0)", () => {
  it("expands nothing while the predecessor is active: refused invalid_request with neither Mission member, creating, reserving and counting nothing", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    await as.provider.Grant.adapter.destroy(as.kernel.get(pred.missionId)?.grant_id as string);
    const before = as.kernel.get(pred.missionId)?.derivation_count;
    const missions = as.kernel.allMissions().length;
    const crid = crypto.randomUUID();
    const res = await expandViaExchange(pred.accessToken, "Pay Acme invoices (its grant lost)", ["payments:invoice.read", "payments:remittance.send"], crid);
    const body = (await res.json()) as Record<string, unknown>;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toBe("the presented token's grant is no longer valid");
    expect(body).not.toHaveProperty("mission_error");
    expect(body).not.toHaveProperty("mission_denial_reason");
    expect(body).not.toHaveProperty("deferral_code");
    expect(as.kernel.allMissions().length).toBe(missions);
    expect(as.creationIdempotency.find("ap-agent", crid)).toBeUndefined();
    expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(before);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
  });
});

describe("expansion wire: Submission envelope (@spec mission#submission-via-par, issue #506)", () => {
  it("refuses the retired bare-Intent mission_intent shape (the exchange carries the Submission envelope)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const res = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      // The pre-envelope bare shape, byte-for-byte what intentJson used to emit.
      login_hint: "alice",
      mission_intent: JSON.stringify({ goal: "Widen", target_resources: [RESOURCE], expires_at: FAR_EXP }),
      authorization_details: JSON.stringify(authority(["payments:invoice.read", "payments:remittance.send"])),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("bare Mission Intent shape");
  });
});

describe("expansion: verified facts persist across the deferred window (@spec mission#intent-submission-evidence, issue #506)", () => {
  const EXP_TYPE = "urn:test:intent-evidence:exp-stub";
  let failVerification = false;
  beforeAll(() => {
    registerIntentSubmissionEvidenceType(EXP_TYPE, {
      validate(entry) {
        if (typeof entry.assertion !== "string") throw new Error("assertion required");
      },
      async verify({ intentHash }) {
        if (failVerification) throw new Error("artifact expired during the window");
        return { admitted: true, bound_intent_hash: intentHash };
      },
    });
  });
  afterAll(() => unregisterIntentSubmissionEvidenceType(EXP_TYPE));

  it("facts verified at INITIATION land on the successor at redemption; the window does not re-verify freshness", async () => {
    failVerification = false;
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const entry = { type: EXP_TYPE, assertion: "widening-artifact" };
    const opened = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Widen with provenance", target_resources: [RESOURCE], expires_at: FAR_EXP },
        evidence: [entry],
      }),
      authorization_details: JSON.stringify(
        authority(["payments:invoice.read", "payments:remittance.send"]),
      ),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");

    // The artifact "expires" DURING the deferred window: redemption must NOT
    // re-verify freshness (verification ran once, at initiation; the facts
    // were persisted with the deferral).
    failVerification = true;
    approveDeferral(ob.deferral_code as string);
    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as { access_token?: string; error?: string };
    failVerification = false;
    expect(poll.status, JSON.stringify(pb)).toBe(200);

    // The successor record carries the INITIATION-verified facts.
    const successorId = (decodeJwt(pb.access_token as string) as { mission: { id: string } })
      .mission.id;
    const successor = as.kernel.get(successorId);
    const facts = successor?.submission_evidence;
    expect(facts).toHaveLength(1);
    expect(facts?.[0]?.type).toBe(EXP_TYPE);
    // The provisional hash the verifier was bound to at initiation IS the
    // successor's recorded intent_hash commitment.
    expect(facts?.[0]?.facts).toEqual({
      admitted: true,
      bound_intent_hash: successor?.intent_hash,
    });
  });

  it("a FAILING artifact at INITIATION refuses the widening exchange (stage 2 runs before the deferral opens)", async () => {
    failVerification = true;
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const res = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Widen with stale provenance", target_resources: [RESOURCE], expires_at: FAR_EXP },
        evidence: [{ type: EXP_TYPE, assertion: "stale" }],
      }),
      authorization_details: JSON.stringify(
        authority(["payments:invoice.read", "payments:remittance.send"]),
      ),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    failVerification = false;
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_mission_intent_evidence");
    expect(body.error_description).toContain("artifact expired during the window");
  });
});

describe("expansion wire: DEFERRED widening via the DTR substrate (@spec expansion#deferred-window)", () => {
  it("a widening request defers (authorization_pending + deferral_code); after async approval a poll (no subject_token) mints the successor and supersedes the predecessor", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const predGrant = as.kernel.get(pred.missionId)?.grant_id as string;
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string; interval?: number; expires_in?: number };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");
    expect(ob.deferral_code).toBeTruthy();
    expect(ob.interval).toBeGreaterThan(0);
    expect(ob.expires_in).toBeGreaterThan(0);

    // The Approver acts asynchronously (headless adjudication).
    approveDeferral(ob.deferral_code as string);

    // @spec #deferred-window check (b): the poll carries ONLY deferral_code + DPoP,
    // NO subject_token; the short-lived subject_token's expiry does not gate this.
    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as {
      access_token?: string;
      token_type?: string;
      authorization_details?: Array<{ actions: string[] }>;
      mission_id?: string;
      mission_expires_at?: string;
      error?: string;
    };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    expect(pb.token_type).toBe("DPoP");
    // The successor's widened set includes the newly-approved capability.
    expect(pb.authorization_details?.some((e) => e.actions.includes("payments:remittance.send"))).toBe(true);

    const { payload } = await jwtVerify(pb.access_token as string, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    const mission = payload.mission as { id?: string; predecessor?: string };
    const successorId = mission.id as string;
    // A NEW successor Mission whose RECORD is lineage-linked to the predecessor,
    // and whose ISSUED access-token `mission` claim carries the same lineage: the
    // claim's own id is the successor, and its `predecessor` member is the
    // predecessor's mission_id (@spec expansion#predecessor-member) — so a resource
    // server sees lineage on the wire WITHOUT introspecting.
    expect(successorId).not.toBe(pred.missionId);
    expect(mission.predecessor).toBe(pred.missionId);
    expect(as.kernel.get(successorId)?.predecessor).toBe(pred.missionId);
    // The predecessor is superseded on the successor's first redemption.
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
    // D1480 KF3 (reference audit policy): the supersession records the client
    // whose poll activated the successor apart from the Approver accountable
    // for the approval decision, with the commit that ended the predecessor.
    const superseded = as.kernel.get(pred.missionId) as MissionRecord;
    expect(as.kernel.transitionAttributions(pred.missionId)).toEqual([
      {
        version: superseded.version,
        operation: "supersede",
        cause: "request",
        actingParty: { id: "ap-agent", kind: "client" },
        authorizedBy: JSON.stringify({ iss: ISSUER, sub: "bob" }),
        committedAt: expect.any(String),
      },
    ]);
    expect(superseded.termination?.version).toBe(superseded.version);
    expect(as.kernel.transitionAttributions(successorId)).toEqual([]);
    // @spec mission#grant-binding, expansion#successor-expiry (issue #647) —
    // the resolving poll IS the creation-completing body, so it carries the
    // successor's identifier and its committed effective expiry, verbatim.
    expect(pb.mission_id).toBe(successorId);
    expect(pb.mission_expires_at).toBe(as.kernel.get(successorId)?.expires_at);

    // @spec mission#grant-binding-related (#1590): the successor's grant is its own, distinct
    // from the predecessor's, and each still resolves to its own Mission.
    const successorGrant = as.kernel.get(successorId)?.grant_id as string;
    expect(predGrant).toBeTruthy();
    expect(successorGrant).toBeTruthy();
    expect(successorGrant).not.toBe(predGrant);
    expect(as.kernel.get(pred.missionId)?.grant_id).toBe(predGrant);
    expect(as.kernel.findByGrant(predGrant)?.id).toBe(pred.missionId);
    expect(as.kernel.findByGrant(successorGrant)?.id).toBe(successorId);
    expect(as.kernel.missionBoundGrants.resolve(successorGrant)?.missionId).toBe(successorId);
    // @spec expansion#completion-modes, mission-base#token-response (#2095, owner ruling D1379):
    // the resolving poll starts the successor's own grant lineage, so it carries the lineage's
    // first refresh token, stored under the successor's grant (never the predecessor's) and bound
    // to the poll's DPoP key; a refresh with it issues under the successor.
    const refreshToken = (pb as { refresh_token?: string }).refresh_token as string;
    expect(typeof refreshToken).toBe("string");
    const stored = await storedRefreshToken(refreshToken);
    expect(stored?.grantId).toBe(successorGrant);
    // The lineage's provider Grant lives until the successor's expires_at.
    const successorEnd = Math.ceil(Date.parse(as.kernel.get(successorId)?.expires_at as string) / 1000);
    expect(((await as.provider.Grant.find(successorGrant)) as { exp?: number } | undefined)?.exp).toBe(successorEnd);
    expect(stored?.clientId).toBe("ap-agent");
    expect(stored?.jkt).toBe(await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey)));
    const refreshed = await refreshLineage(refreshToken);
    const rb = (await refreshed.json()) as { access_token?: string };
    expect(refreshed.status, JSON.stringify(rb)).toBe(200);
    const { payload: refreshedPayload } = await jwtVerify(rb.access_token as string, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect(refreshedPayload.mission).toMatchObject({ id: successorId, predecessor: pred.missionId });
  });

  it("a successor approved for two audiences completes with a token carrying only the entries approved for its audience: the other audience's entry does not ride (@spec mission#token-response, #1503 finding 7, D733)", async () => {
    const LEDGER = "http://localhost:4406/mcp";
    const ledger = { type: "mission_resource_access", resource: LEDGER, actions: ["ledger:vendor.read"], constraints: { vendors: ["acme"] } };
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({ intent: { goal: "Widen to the ledger", target_resources: [RESOURCE, LEDGER], expires_at: FAR_EXP } }),
      authorization_details: JSON.stringify([...authority(["payments:invoice.read"]), ledger]),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");
    approveDeferral(ob.deferral_code as string);
    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as { access_token?: string; mission_id?: string; authorization_details?: Array<{ resource: string }> };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    const successor = as.kernel.get(pb.mission_id as string);
    expect(new Set(successor?.authority_set.map((e) => e.resource))).toEqual(new Set([RESOURCE, LEDGER]));
    const claims = decodeJwt(pb.access_token as string);
    const carried = claims.authorization_details as Array<{ resource: string }>;
    expect(carried.length).toBeGreaterThan(0);
    expect(carried.every((e) => e.resource === claims.aud)).toBe(true);
    expect(carried.length).toBeLessThan(successor?.authority_set.length ?? 0);
    expect(pb.authorization_details?.map((e) => e.resource)).toEqual(carried.map((e) => e.resource));
  });

  it("@spec expansion#successor-expiry: the successor is never later than the predecessor absent a recorded extension", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const predRecord = as.kernel.get(pred.missionId);
    // The widening submission asks for a ceiling well BEYOND the predecessor's
    // own expiry. Expansion adds authority; it is not a lifetime-extension
    // mechanism, so the predecessor's expiry binds and the successor cannot
    // outlive the Mission it replaces.
    const opened = await expandViaExchange(
      pred.accessToken,
      "Widen and ask for a longer horizon",
      ["payments:invoice.read", "payments:remittance.send"],
      undefined,
      "2030-01-01T00:00:00Z",
    );
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");
    approveDeferral(ob.deferral_code as string);
    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as { mission_id?: string; mission_expires_at?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    const successor = as.kernel.get(pb.mission_id as string);
    expect(successor?.predecessor).toBe(pred.missionId);
    expect(successor?.expires_at).toBe(predRecord?.expires_at);
    expect(Date.parse(successor!.expires_at)).toBeLessThan(Date.parse("2030-01-01T00:00:00Z"));
    // The completing body reports exactly that committed value.
    expect(pb.mission_expires_at).toBe(successor?.expires_at);
  });

  it("a successor ending inside the token lifetime gets an access token that expires no later than it (@spec mission#mission-bound-tokens)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await expandViaExchange(
      pred.accessToken,
      "Widen for one minute",
      ["payments:invoice.read", "payments:remittance.send"],
      undefined,
      new Date(Date.now() + 60_000).toISOString(), // inside the 300 s lifetime
    );
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    approveDeferral(ob.deferral_code as string);
    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as { access_token?: string; mission_id?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    const successorExp = Math.floor(Date.parse(as.kernel.get(pb.mission_id as string)?.expires_at as string) / 1000);
    const at = decodeJwt(pb.access_token as string) as { iat: number; exp: number };
    expect(at.exp).toBeLessThanOrEqual(successorExp);
    expect(at.exp - at.iat).toBeLessThan(300);
  });

  it("@spec mission#approval-event: a ceiling that passes while the approval pends creates NO Mission (access_denied)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    // The Approver adjudicates with an approval whose horizon has ALREADY
    // passed, the deferred-window stand-in for a requested ceiling passing while
    // the approval pends: the effective expiry the successor would commit is not
    // later than its creation instant, so the creation transaction refuses.
    as.expansionDeferrals.approve(ob.deferral_code as string, {
      approver: { iss: ISSUER, sub: "bob" },
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId: `apev-exp-past-${apev++}`,
      approvedUntil: "2020-01-01T00:00:00Z",
    });
    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as { error?: string; access_token?: string; mission_expansion_status?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(400);
    expect(pb.error).toBe("access_denied");
    expect(pb.access_token).toBeUndefined();
    // @spec expansion#successor-expiry (#1177): an expiry refusal is not a
    // reconciliation failure and carries no reconciliation status.
    expect(pb.mission_expansion_status).toBeUndefined();
    // No successor exists, and the predecessor was never superseded: completion
    // created no Mission at all rather than committing a dead one.
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
  });

  it("check (a): a predecessor REVOKED during the deferred window fails completion (access_denied) — a deferred approval MUST NOT bypass termination", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");
    approveDeferral(ob.deferral_code as string);

    // The predecessor is terminated DURING the window (after approval, before poll).
    as.kernel.transition(pred.missionId, "revoke");

    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as { error?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(400);
    expect(pb.error).toBe("access_denied");

    // Atomicity rollback proof (@spec expansion#superseded-state + the
    // effective-active rule): the denied completion left NO trace of
    // activation. The predecessor keeps its terminal state, was never
    // superseded, and gained no successor link.
    const predRecord = as.kernel.get(pred.missionId);
    expect(predRecord?.termination?.reason).toBe("revoked");
    expect(predRecord?.termination).not.toHaveProperty("successor");
  });

  for (const [transition, status] of [
    ["revoke", "predecessor_state_changed"],
    ["suspend", "predecessor_not_active"],
  ] as const) {
    it(`a predecessor ${transition === "revoke" ? "revoked" : "suspended"} during the window refuses completion with access_denied and ${status} on every poll, and a same-fingerprint retry returns the deferral, creating nothing (@spec expansion#reconciliation, #creation-reservation, #1177)`, async () => {
      const pred = await issuePredecessor(["payments:invoice.read"]);
      const wide = ["payments:invoice.read", "payments:remittance.send"];
      const creationRequestId = crypto.randomUUID();
      const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", wide, creationRequestId);
      const ob = (await opened.json()) as { error?: string; deferral_code?: string };
      expect(ob.error, JSON.stringify(ob)).toBe("authorization_pending");
      approveDeferral(ob.deferral_code as string);
      as.kernel.transition(pred.missionId, transition);
      const missionCountBefore = as.kernel.allMissions().length;

      type Refusal = { error?: string; mission_expansion_status?: string; access_token?: string; deferral_code?: string };
      const expectRefused = async (res: Response): Promise<void> => {
        const body = (await res.json()) as Refusal;
        expect(res.status, JSON.stringify(body)).toBe(400);
        expect(body.error).toBe("access_denied");
        expect(body.mission_expansion_status).toBe(status);
        expect(body.access_token).toBeUndefined();
      };
      await expectRefused(await pollExpansion(ob.deferral_code as string));
      // The refusal is recorded: a later poll repeats it with the same status.
      await expectRefused(await pollExpansion(ob.deferral_code as string));

      // A retry of the same operation returns its deferral, whose next poll
      // answers as the deferred token response defines.
      const retried = await expandViaExchange(pred.accessToken, "Widen to add remittance", wide, creationRequestId);
      const rb = (await retried.json()) as Refusal;
      expect(retried.status, JSON.stringify(rb)).toBe(400);
      expect(rb.error).toBe("authorization_pending");
      expect(rb.deferral_code).toBe(ob.deferral_code);
      await expectRefused(await pollExpansion(rb.deferral_code as string));
      expect(as.kernel.allMissions().length).toBe(missionCountBefore);
    });
  }

  it("a concurrent expansion that activated first refuses the other completion with access_denied and superseded_by_concurrent_expansion (@spec expansion#reconciliation, #1177)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const wide = ["payments:invoice.read", "payments:remittance.send"];
    const first = (await (await expandViaExchange(pred.accessToken, "Widen to add remittance", wide)).json()) as {
      deferral_code?: string;
    };
    const second = (await (await expandViaExchange(pred.accessToken, "Widen for the remittance run", wide)).json()) as {
      error?: string;
      deferral_code?: string;
    };
    expect(second.error, JSON.stringify(second)).toBe("authorization_pending");
    approveDeferral(first.deferral_code as string);
    approveDeferral(second.deferral_code as string);

    const won = await pollExpansion(first.deferral_code as string);
    const wb = (await won.json()) as { mission_id?: string };
    expect(won.status, JSON.stringify(wb)).toBe(200);
    const missionCountBefore = as.kernel.allMissions().length;

    const lost = await pollExpansion(second.deferral_code as string);
    const lb = (await lost.json()) as { error?: string; mission_expansion_status?: string; access_token?: string };
    expect(lost.status, JSON.stringify(lb)).toBe(400);
    expect(lb.error).toBe("access_denied");
    expect(lb.mission_expansion_status).toBe("superseded_by_concurrent_expansion");
    expect(lb.access_token).toBeUndefined();
    expect(as.kernel.allMissions().length).toBe(missionCountBefore);
    expect(as.kernel.get(pred.missionId)?.termination?.successor).toBe(wb.mission_id);
  });

  it("an Approver's denial answers the poll with access_denied and no reconciliation status, and a same-fingerprint retry returns the deferral, creating nothing (@spec expansion#reconciliation, #creation-reservation, #1177)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const wide = ["payments:invoice.read", "payments:remittance.send"];
    const creationRequestId = crypto.randomUUID();
    const opened = (await (
      await expandViaExchange(pred.accessToken, "Widen to add remittance", wide, creationRequestId)
    ).json()) as { deferral_code?: string };
    as.expansionDeferrals.deny(opened.deferral_code as string);
    const missionCountBefore = as.kernel.allMissions().length;
    const expectDenied = async (res: Response): Promise<void> => {
      const body = (await res.json()) as { error?: string; mission_expansion_status?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("access_denied");
      expect(body.mission_expansion_status).toBeUndefined();
    };
    await expectDenied(await pollExpansion(opened.deferral_code as string));

    const retried = await expandViaExchange(pred.accessToken, "Widen to add remittance", wide, creationRequestId);
    const rb = (await retried.json()) as { error?: string; deferral_code?: string };
    expect(retried.status, JSON.stringify(rb)).toBe(400);
    expect(rb.error).toBe("authorization_pending");
    expect(rb.deferral_code).toBe(opened.deferral_code);
    await expectDenied(await pollExpansion(rb.deferral_code as string));
    expect(as.kernel.allMissions().length).toBe(missionCountBefore);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
  });

  it("a public client's activating poll is recorded as the token holder, by its client identifier with no authentication claimed, apart from the Approver; neither the supersession nor its committed event carries it (D1480 KF3)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"], PUBLIC_AGENT);
    const opened = await expandViaExchange(
      pred.accessToken,
      "Widen to add remittance (public client)",
      ["payments:invoice.read", "payments:remittance.send"],
      undefined,
      undefined,
      PUBLIC_AGENT,
    );
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");
    approveDeferral(ob.deferral_code as string);
    const poll = await pollExpansion(ob.deferral_code as string, undefined, PUBLIC_AGENT);
    expect(poll.status, await poll.clone().text()).toBe(200);
    const superseded = as.kernel.get(pred.missionId) as MissionRecord;
    expect(superseded.termination?.reason).toBe("superseded");
    expect(as.kernel.transitionAttributions(pred.missionId)).toEqual([
      {
        version: superseded.version,
        operation: "supersede",
        cause: "request",
        actingParty: { id: PUBLIC_AGENT, kind: "token-holder" },
        authorizedBy: JSON.stringify({ iss: ISSUER, sub: "bob" }),
        committedAt: expect.any(String),
      },
    ]);
    // The attribution stays internal: the supersession and its committed
    // event carry exactly the members every supersession has.
    expect(superseded.termination).toEqual({
      reason: "superseded",
      successor: expect.any(String),
      terminated_at: expect.any(String),
      version: superseded.version,
    });
    const terminal = (
      as.kernel.db.prepare("SELECT commit_json FROM lifecycle_events WHERE mission_id = ? ORDER BY seq").all(pred.missionId) as Array<{
        commit_json: string;
      }>
    )
      .map((e) => JSON.parse(e.commit_json) as Record<string, unknown>)
      .filter((e) => e.state === "terminated");
    expect(terminal.map((e) => Object.keys(e).sort())).toEqual([
      ["client_id", "committed_at", "created_at", "event_id", "expires_at", "id", "issuer", "prior_state", "state", "termination", "version"],
    ]);
    expect(terminal[0]?.termination).toEqual(superseded.termination);
    const stored = as.kernel.db.prepare("SELECT termination_json FROM missions WHERE id = ?").get(pred.missionId) as { termination_json: string };
    expect(JSON.parse(stored.termination_json)).toEqual(superseded.termination);
  });

  it("a deferral-retirement fault rolls back successor, supersession and outbox as one transaction", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await expandViaExchange(pred.accessToken, "Atomic deferral", ["payments:invoice.read", "payments:remittance.send"]);
    const body = await opened.json() as { deferral_code: string };
    approveDeferral(body.deferral_code);
    const before = as.kernel.get(pred.missionId);
    const eventCount = (missionId: string): number =>
      (as.kernel.db
        .prepare("SELECT count(*) AS n FROM lifecycle_events WHERE mission_id = ?")
        .get(missionId) as { n: number }).n;
    const eventsBefore = eventCount(pred.missionId);
    as.kernel.db.exec("CREATE TEMP TRIGGER test_refuse_retirement BEFORE UPDATE OF redeemed ON expansion_deferrals WHEN NEW.redeemed = 1 BEGIN SELECT RAISE(ABORT, 'retirement fault'); END");
    try {
      expect((await pollExpansion(body.deferral_code)).status).not.toBe(200);
      expect(as.kernel.get(pred.missionId)).toEqual(before);
      expect(as.kernel.db.prepare("SELECT count(*) AS n FROM missions WHERE predecessor = ?").get(pred.missionId)).toEqual({ n: 0 });
      // @spec control-plane#fanout — the rolled-back transaction left NO
      // durable event behind: neither the successor's activation nor the
      // predecessor's supersession, and nothing pending publication.
      expect(eventCount(pred.missionId)).toBe(eventsBefore);
      expect(as.kernel.outbox.pendingEventCount()).toBe(0);
      expect(as.kernel.db.prepare("SELECT redeemed, completion_released FROM expansion_deferrals WHERE deferral_code = ?").get(body.deferral_code)).toEqual({ redeemed: 0, completion_released: 0 });
      // ... and no attribution of the supersession that rolled back (D1480 KF3).
      expect(as.kernel.transitionAttributions(pred.missionId)).toEqual([]);
    } finally { as.kernel.db.exec("DROP TRIGGER test_refuse_retirement"); }
    expect((await pollExpansion(body.deferral_code)).status).toBe(200);
    expect(as.kernel.transitionAttributions(pred.missionId)).toMatchObject([
      { version: (before as MissionRecord).version + 1, operation: "supersede", actingParty: { id: "ap-agent", kind: "client" } },
    ]);
  });

  it("a supersession whose attribution cannot be recorded commits nothing: no successor, no supersession, the deferral unredeemed; the retry commits both once (D1480 KF3)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await expandViaExchange(pred.accessToken, "Attributed supersession", ["payments:invoice.read", "payments:remittance.send"]);
    const body = await opened.json() as { deferral_code: string };
    approveDeferral(body.deferral_code);
    const before = as.kernel.get(pred.missionId) as MissionRecord;
    as.kernel.db.exec("CREATE TEMP TRIGGER test_refuse_supersede_attribution BEFORE INSERT ON mission_transition_attributions WHEN NEW.operation = 'supersede' BEGIN SELECT RAISE(ABORT, 'attribution fault'); END");
    let fired = false;
    try {
      const refused = await pollExpansion(body.deferral_code);
      // The store refuses inside the activation transaction: a server error,
      // which the retry below shows was the injected fault.
      expect({ status: refused.status, body: await refused.json() }).toEqual({
        status: 500,
        body: { error: "server_error", error_description: expect.any(String) },
      });
      fired = true;
      expect(as.kernel.get(pred.missionId)).toEqual(before);
      expect(as.kernel.db.prepare("SELECT count(*) AS n FROM missions WHERE predecessor = ?").get(pred.missionId)).toEqual({ n: 0 });
      expect(as.kernel.db.prepare("SELECT redeemed FROM expansion_deferrals WHERE deferral_code = ?").get(body.deferral_code)).toEqual({ redeemed: 0 });
      expect(as.kernel.transitionAttributions(pred.missionId)).toEqual([]);
    } finally { as.kernel.db.exec("DROP TRIGGER test_refuse_supersede_attribution"); }
    expect(fired).toBe(true);
    expect((await pollExpansion(body.deferral_code)).status).toBe(200);
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
    expect(as.kernel.transitionAttributions(pred.missionId)).toEqual([
      {
        version: before.version + 1,
        operation: "supersede",
        cause: "request",
        actingParty: { id: "ap-agent", kind: "client" },
        authorizedBy: JSON.stringify({ iss: ISSUER, sub: "bob" }),
        committedAt: expect.any(String),
      },
    ]);
  });

  it("round 4 (#639 review): a committed activation is recovered on re-poll, never converted to access_denied", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    approveDeferral(ob.deferral_code as string);
    const first = await pollExpansion(ob.deferral_code as string);
    const fb = (await first.json()) as { access_token?: string };
    expect(first.status, JSON.stringify(fb)).toBe(200);
    const successorId = (decodeJwt(fb.access_token as string) as { mission: { id: string } }).mission.id;
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");

    // Simulate the crash window: the activation transaction committed but
    // the completion was not released, and the durable finalization job was
    // never drained. The retired marker is now atomic with activation.
    as.expansionDeferrals.db
      .prepare("UPDATE expansion_deferrals SET completion_released = 0 WHERE deferral_code = ?")
      .run(ob.deferral_code as string);
    as.kernel.db.prepare("UPDATE lifecycle_events SET published = 0").run();

    const second = await pollExpansion(ob.deferral_code as string);
    const sb = (await second.json()) as { access_token?: string; error?: string };
    // Committed, therefore recovered: the SAME successor, never access_denied.
    expect(second.status, JSON.stringify(sb)).toBe(200);
    const recoveredId = (decodeJwt(sb.access_token as string) as { mission: { id: string } }).mission.id;
    expect(recoveredId).toBe(successorId);
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
    // The recovery commits no second supersession, so records no second attribution (D1480 KF3).
    expect(as.kernel.transitionAttributions(pred.missionId)).toHaveLength(1);
    // The replayed outbox events all published (idempotent drain).
    expect(as.kernel.outbox.pendingEventCount()).toBe(0);
  });

  it("round 5 (#640 review): a crash BEFORE the drain (failpoint after commit) recovers with the persisted event identity", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    approveDeferral(ob.deferral_code as string);

    // FAILPOINT: publication throws immediately after the activation
    // transaction commits, before any event is marked published. This is the
    // crash window the durable outbox exists to close.
    const kernelAny = as.kernel as unknown as {
      opts: { onLifecycleCommit?: (c: { id: string; event_id?: string; committed_at: string }) => void };
    };
    const realHook = kernelAny.opts.onLifecycleCommit;
    kernelAny.opts.onLifecycleCommit = () => {
      throw new Error("failpoint: crash before publication");
    };
    let firstStatus = 0;
    try {
      const first = await pollExpansion(ob.deferral_code as string);
      firstStatus = first.status;
    } finally {
      kernelAny.opts.onLifecycleCommit = realHook;
    }
    expect(firstStatus).not.toBe(200);

    // The crash window: the activation transaction committed (predecessor
    // superseded), the deferral is retired IN THAT SAME commit, and the durable
    // events are pending with their immutable payloads persisted. The
    // completion has not yet been released to the token adapter, so recovery
    // can return it.
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
    expect(as.kernel.db.prepare("SELECT redeemed, completion_released FROM expansion_deferrals WHERE deferral_code = ?").get(ob.deferral_code)).toEqual({ redeemed: 1, completion_released: 0 });
    expect(as.kernel.outbox.pendingEventCount()).toBeGreaterThan(0);
    const successorId = (as.kernel.db
      .prepare("SELECT id FROM missions WHERE predecessor = ?")
      .get(pred.missionId) as { id: string }).id;
    const pending = as.kernel.db
      .prepare("SELECT commit_json FROM lifecycle_events WHERE published = 0 AND mission_id = ?")
      .get(successorId) as { commit_json: string } | undefined;
    expect(pending).toBeDefined();
    const persisted = JSON.parse((pending as { commit_json: string }).commit_json) as {
      id: string;
      event_id?: string;
      committed_at: string;
    };
    expect(persisted.event_id).toBeTruthy();

    // Recovery on the next poll, with the lifecycle hook recorded: the
    // SAME successor is returned, and the replay delivers the PERSISTED
    // event (same event_id, same committed_at), not a newly asserted one.
    const recorded: Array<{ id: string; event_id?: string; committed_at: string }> = [];
    const origHook = kernelAny.opts.onLifecycleCommit;
    kernelAny.opts.onLifecycleCommit = (commitEvt) => {
      recorded.push(commitEvt);
      origHook?.(commitEvt);
    };
    try {
      const second = await pollExpansion(ob.deferral_code as string);
      const sb = (await second.json()) as { access_token?: string; error?: string };
      expect(second.status, JSON.stringify(sb)).toBe(200);
      const recoveredId = (decodeJwt(sb.access_token as string) as { mission: { id: string } })
        .mission.id;
      expect(recoveredId).toBe(persisted.id);
    } finally {
      kernelAny.opts.onLifecycleCommit = origHook;
    }
    const replayed = recorded.find((commitEvt) => commitEvt.id === persisted.id);
    expect(replayed?.event_id).toBe(persisted.event_id);
    expect(replayed?.committed_at).toBe(persisted.committed_at);
    expect(as.kernel.outbox.pendingEventCount()).toBe(0);
  });

  it("cascade under replay (#641): a child-bearing predecessor's crash-window replay re-cascades nothing", async () => {
    // #743 — `authority()` binds a `max_amount`, so every action here must be
    // amount-bearing; `payments:vendor.read` is not, and PAR intake refuses
    // that entry. Nothing below asserts on the second action.
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const { child } = createChildMission(as.kernel, {
      parentId: pred.missionId,
      intent: { goal: "Classify invoices", target_resources: [RESOURCE], expires_at: FAR_EXP },
      proposedAuthority: authority(["payments:invoice.read"]),
      childActor: { sub: "subagent-extractor", sub_profile: "ai_agent" },
    });
    expect(as.kernel.get(child.id)?.state).toBe("active");

    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    approveDeferral(ob.deferral_code as string);
    const first = await pollExpansion(ob.deferral_code as string);
    const fb = (await first.json()) as { access_token?: string };
    expect(first.status, JSON.stringify(fb)).toBe(200);

    // The finalization drain cascaded the child once, in generation order.
    const cascaded = as.kernel.get(child.id);
    expect(cascaded?.termination?.reason).toBe("parent_terminated");
    const versionAfterFirst = cascaded?.version;

    // The child's `parent_terminated` transition is itself a durable event,
    // committed in the SAME transaction as the supersession that cascaded it.
    const childEvents = as.kernel.db
      .prepare("SELECT event_id, commit_json FROM lifecycle_events WHERE mission_id = ? ORDER BY seq")
      .all(child.id) as Array<{ event_id: string; commit_json: string }>;
    const cascadedEvent = childEvents.find(
      (row) =>
        (JSON.parse(row.commit_json) as { termination?: { reason: string } }).termination?.reason ===
        "parent_terminated",
    );
    expect(cascadedEvent).toBeDefined();

    // Crash window: completion was not released and no event was published.
    as.expansionDeferrals.db
      .prepare("UPDATE expansion_deferrals SET completion_released = 0 WHERE deferral_code = ?")
      .run(ob.deferral_code as string);
    as.kernel.db.prepare("UPDATE lifecycle_events SET published = 0").run();

    const recorded: Array<{ id: string; event_id?: string; state?: string; termination?: { reason: string } }> = [];
    const kernelAny = as.kernel as unknown as {
      opts: {
        onLifecycleCommit?: (c: {
          id: string;
          event_id?: string;
          state?: string;
          termination?: { reason: string };
        }) => void;
      };
    };
    const origHook = kernelAny.opts.onLifecycleCommit;
    kernelAny.opts.onLifecycleCommit = (c) => {
      recorded.push(c);
      origHook?.(c);
    };
    try {
      const second = await pollExpansion(ob.deferral_code as string);
      const sb = (await second.json()) as { access_token?: string };
      expect(second.status, JSON.stringify(sb)).toBe(200);
    } finally {
      kernelAny.opts.onLifecycleCommit = origHook;
    }

    // Idempotent under replay: no state moved (the child keeps its terminal
    // state and version, and no NEW event row exists for it), and the
    // descendant's committed transition is REDELIVERED rather than lost, with
    // the identity it was committed under.
    const after = as.kernel.get(child.id);
    expect(after?.termination?.reason).toBe("parent_terminated");
    expect(after?.version).toBe(versionAfterFirst);
    const childEventsAfter = as.kernel.db
      .prepare("SELECT event_id FROM lifecycle_events WHERE mission_id = ?")
      .all(child.id) as Array<{ event_id: string }>;
    expect(childEventsAfter.map((r) => r.event_id).sort()).toEqual(
      childEvents.map((r) => r.event_id).sort(),
    );
    const replayedChild = recorded.filter(
      (c) => c.id === child.id && c.termination?.reason === "parent_terminated",
    );
    expect(replayedChild).toHaveLength(1);
    expect(replayedChild[0]?.event_id).toBe(cascadedEvent?.event_id);
    expect(as.kernel.outbox.pendingEventCount()).toBe(0);
  });

  it("check 3: containment during the window that the successor's authority overlaps refuses completion with access_denied and authority_restricted_since_approval on every poll; a new expansion then restores it (@spec expansion#reconciliation, #1177)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const wide = ["payments:invoice.read", "payments:remittance.send"];
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", wide);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    approveDeferral(ob.deferral_code as string);

    // Containment after adjudication removes authority the successor carries.
    as.kernel.contain(pred.missionId, {
      event: containEvent(`taint-exp-window-${crypto.randomUUID()}`),
      remove: [{ resource: RESOURCE, actions: ["payments:invoice.read"] }],
    });
    const missionCountBefore = as.kernel.allMissions().length;

    for (let i = 0; i < 2; i++) {
      const poll = await pollExpansion(ob.deferral_code as string);
      const pb = (await poll.json()) as { error?: string; mission_expansion_status?: string; access_token?: string };
      expect(poll.status, JSON.stringify(pb)).toBe(400);
      expect(pb.error).toBe("access_denied");
      expect(pb.mission_expansion_status).toBe("authority_restricted_since_approval");
      expect(pb.access_token).toBeUndefined();
    }
    // The refused completion rolled back: no successor, and the predecessor
    // stays active under its containment.
    expect(as.kernel.allMissions().length).toBe(missionCountBefore);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    expect(as.kernel.get(pred.missionId)?.termination).toBeUndefined();
    expect(as.kernel.get(pred.missionId)?.containment?.containment_version).toBe(1);

    // The contained authority returns only through a new expansion,
    // adjudicated against the current restriction.
    const again = await expandViaExchange(pred.accessToken, "Restore invoice reads and add remittance", wide);
    const ab = (await again.json()) as { error?: string; deferral_code?: string };
    expect(ab.error, JSON.stringify(ab)).toBe("authorization_pending");
    approveDeferral(ab.deferral_code as string);
    const restored = await pollExpansion(ab.deferral_code as string);
    const rb = (await restored.json()) as { mission_id?: string };
    expect(restored.status, JSON.stringify(rb)).toBe(200);
    expect(as.kernel.get(rb.mission_id as string)?.authority_set.some((e) => e.actions.includes("payments:invoice.read"))).toBe(true);
  });

  it("check 3: containment during the window of authority the successor does not carry leaves completion untouched (@spec expansion#reconciliation, #1177)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    // The successor carries remittance.send only, not the predecessor's invoice.read.
    const opened = await expandViaExchange(pred.accessToken, "Switch to remittance", ["payments:remittance.send"]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(ob.error, JSON.stringify(ob)).toBe("authorization_pending");
    approveDeferral(ob.deferral_code as string);
    as.kernel.contain(pred.missionId, {
      event: containEvent(`taint-exp-other-${crypto.randomUUID()}`),
      remove: [{ resource: RESOURCE, actions: ["payments:invoice.read"] }],
    });
    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as { mission_id?: string; mission_expansion_status?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    expect(pb.mission_expansion_status).toBeUndefined();
    const successor = as.kernel.get(pb.mission_id as string);
    expect(successor?.authority_set.flatMap((e) => e.actions)).toEqual(["payments:remittance.send"]);
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
  });

  it("check 3: a containment event during the window that names only authority already contained before the request restricts nothing new, so the restoring completion succeeds (@spec expansion#reconciliation, containment#restoration, #1177)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read", "payments:remittance.send"]);
    as.kernel.contain(pred.missionId, {
      event: containEvent(`taint-exp-before-${crypto.randomUUID()}`),
      remove: [{ resource: RESOURCE, actions: ["payments:remittance.send"] }],
    });
    // The approval restores remittance.send, disclosed at consent, and widens.
    const opened = await expandViaExchange(pred.accessToken, "Restore remittance and add refunds", [
      "payments:invoice.read",
      "payments:remittance.send",
      "payments:refund.issue",
    ]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(ob.error, JSON.stringify(ob)).toBe("authorization_pending");
    approveDeferral(ob.deferral_code as string);
    // A later event names remittance.send again: the version advances, but no
    // action of the successor came under restriction after adjudication.
    as.kernel.contain(pred.missionId, {
      event: containEvent(`taint-exp-repeat-${crypto.randomUUID()}`),
      remove: [{ resource: RESOURCE, actions: ["payments:remittance.send"] }],
    });
    expect(as.kernel.get(pred.missionId)?.containment?.containment_version).toBe(2);
    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as { mission_id?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    expect(as.kernel.get(pb.mission_id as string)?.authority_set.some((e) => e.actions.includes("payments:remittance.send"))).toBe(true);
  });

  it("check 3 is about restriction since adjudication, not presence: a predecessor ALREADY contained at request time still completes (containment#restoration)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read", "payments:remittance.send"]);
    // Contain remittance.send BEFORE the widening request: effective becomes {invoice.read}.
    as.kernel.contain(pred.missionId, {
      event: containEvent("taint-exp-pre"),
      remove: [{ resource: RESOURCE, actions: ["payments:remittance.send"] }],
    });

    // Restoring remittance.send is now a WIDEN relative to the contained effective set.
    const opened = await expandViaExchange(pred.accessToken, "Restore remittance after review", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");
    approveDeferral(ob.deferral_code as string);

    // No further containment during the window -> version unchanged -> completes.
    const poll = await pollExpansion(ob.deferral_code as string);
    const pb = (await poll.json()) as { access_token?: string; error?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    expect(pb.access_token).toBeTruthy();
  });
});

describe("expansion wire: possession (@spec expansion, #448)", () => {
  it("a refresh token as subject_token is rejected (#448: a reusable bearer refresh credential MUST NOT carry possession)", async () => {
    const res = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: "not-an-access-token",
      subject_token_type: REFRESH_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: intentJson("Widen", ["payments:invoice.read"]),
      authorization_details: JSON.stringify(authority(["payments:invoice.read"])),
    });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("refresh token");
  });

  it("possession: an exchange DPoP proof from a key other than the subject_token cnf is refused (invalid_request)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read", "payments:remittance.send"]);
    const wrongDpop = await generateKeyPair("ES256", { extractable: true });
    const res = await tokenRequestWithDpop(wrongDpop, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      // Otherwise valid (step 1's creation_request_id), so possession is what fails.
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
      login_hint: "alice",
      mission_intent: intentJson("Read invoices only", ["payments:invoice.read"]),
      authorization_details: JSON.stringify(authority(["payments:invoice.read"])),
    });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("confirmation key");
  });
});

/** A private_key_jwt assertion for an arbitrary registered client. */
const assertionFor = async (clientId: string, kid: string, k: CryptoKey): Promise<string> =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(k);

/** POST /token as an arbitrary client with its OWN DPoP key (nonce retry). */
const requestAs = async (
  clientId: string,
  kid: string,
  k: CryptoKey,
  dpop: DpopKeys,
  params: Record<string, string>,
  makeProof?: (extra: Record<string, unknown>) => Promise<string>,
): Promise<Response> => {
  const htu = `${ISSUER}/token`;
  const fresh = async (extra: Record<string, unknown>): Promise<string> =>
    new SignJWT({ htu, htm: "POST", ...extra })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpop.publicKey) })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(dpop.privateKey);
  const proof = makeProof ?? fresh;
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await assertionFor(clientId, kid, k),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
};

describe("expansion acting-agent authorization (@spec expansion#verification-order step 4, #1326)", () => {
  const widen = ["payments:invoice.read", "payments:remittance.send"];
  const initiation = (accessToken: string, goal: string, creationRequestId: string) => ({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    login_hint: "alice",
    mission_intent: intentJson(goal, widen),
    authorization_details: JSON.stringify(authority(widen)),
    creation_request_id: creationRequestId,
    completion_mode: "deferred",
  });
  type Refusal = { error?: string; error_description?: string; deferral_code?: string; mission_error?: string; mission_refusal?: string; access_token?: string };

  it("an unrelated client holding the predecessor's token and key is refused invalid_request at initiation, opening no deferral or reservation and leaving the predecessor active; the predecessor's own client's request defers", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const missionsBefore = as.kernel.allMissions().length;
    const countBefore = as.kernel.get(pred.missionId)?.derivation_count;
    const crid = crypto.randomUUID();
    const res = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, dpopKeys, initiation(pred.accessToken, "Unrelated client widening", crid));
    const body = (await res.json()) as Refusal;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not authorized to request expansion");
    expect(body.deferral_code).toBeUndefined();
    expect(body.mission_error).toBeUndefined();
    expect(as.creationIdempotency.find(CARRY_ACTOR, crid)).toBeUndefined();
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(countBefore);
    expect(as.kernel.allMissions().length).toBe(missionsBefore);

    const own = await tokenRequest(initiation(pred.accessToken, "Unrelated client widening", crypto.randomUUID()));
    const ownBody = (await own.json()) as Refusal;
    expect(own.status, JSON.stringify(ownBody)).toBe(400);
    expect(ownBody.error).toBe("authorization_pending");
    expect(typeof ownBody.deferral_code).toBe("string");
  });

  it("an unrelated client holding the predecessor's token and key is refused at step 4 before the predecessor's lifecycle is read: a stored lifecycle that cannot be read gives it invalid_request with neither Mission member, never the 503, while the predecessor's own client is answered 503 (@spec expansion#verification-order step 4, mission-base#gating, #2095, D1378)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
      const crid = crypto.randomUUID();
      as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", pred.missionId);
      try {
        const res = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, dpopKeys, initiation(pred.accessToken, "Unrelated client widening", crid));
        const body = (await res.json()) as Refusal;
        expect(res.status, JSON.stringify(body)).toBe(400);
        expect(body.error).toBe("invalid_request");
        expect(body.error_description).toContain("not authorized to request expansion");
        expect(body.mission_error).toBeUndefined();
        expect(body.mission_refusal).toBeUndefined();
        expect(as.creationIdempotency.find(CARRY_ACTOR, crid)).toBeUndefined();
        const own = await tokenRequest(initiation(pred.accessToken, "Own client widening", crypto.randomUUID()));
        const ownBody = (await own.json()) as Refusal;
        expect(own.status, JSON.stringify(ownBody)).toBe(503);
        expect(ownBody.error).toBe("temporarily_unavailable");
      } finally {
        as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(pred.missionId);
      }
    });
  });

  it("a retained deferral another client opened is refused invalid_grant at the poll before redeem, creating no successor and leaving the predecessor active; the predecessor's own deferral still completes on a poll that carries no subject_token", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    // Seeded as a deferral an unrelated client opened before the initiation
    // check existed: deferrals persist, and the poll runs no initiation check.
    const seeded = as.expansionDeferrals.open({
      predecessorId: pred.missionId,
      intent: validateMissionIntent(
        JSON.stringify({ goal: "Retained unrelated widening", target_resources: [RESOURCE], expires_at: FAR_EXP }),
      ),
      proposedAuthority: authority(widen) as never,
      clientId: CARRY_ACTOR,
      jkt: await calculateJwkThumbprint(await exportJWK(carryDpop.publicKey)),
      creationRequestId: crypto.randomUUID(),
    });
    approveDeferral(seeded.deferral_code);
    const missionsBefore = as.kernel.allMissions().length;
    const pollAs = async (dpop: DpopKeys, code: string) => {
      const res = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, dpop, {
        grant_type: DEFERRED_GRANT_TYPE,
        deferral_code: code,
      });
      return { status: res.status, ...((await res.json()) as Refusal) };
    };
    const body = await pollAs(carryDpop, seeded.deferral_code);
    expect(body.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
    // DTR -00 Section 5.6 (#1357): answered exactly as an unknown code, and
    // before the key check, so a poll under another key gets the same answer
    // rather than invalid_dpop_proof.
    const unknown = await pollAs(carryDpop, `xdfr_${"A".repeat(24)}`);
    expect(body).toEqual(unknown);
    expect(await pollAs(dpopKeys, seeded.deferral_code)).toEqual(unknown);
    // The predecessor's own client did not open this deferral either: under
    // its own key, which is not the deferral's, it gets its unknown-code
    // answer, never invalid_dpop_proof (DTR -00 Section 5.5.1 step 2 first).
    const asJson = async (res: Response) => ({ status: res.status, ...((await res.json()) as Refusal) });
    expect(await asJson(await pollExpansion(seeded.deferral_code))).toEqual(
      await asJson(await pollExpansion(`xdfr_${"B".repeat(24)}`)),
    );
    // A missing or invalid proof is refused alike for every code, before the
    // code is looked up (#1357 review): the recorded client (CARRY_ACTOR) and
    // the predecessor's client (ap-agent) each get the same answer for this
    // deferral as for an unknown code.
    const bare = async (asClient: string, code: string, proof: string | null) => {
      const assertion =
        asClient === CARRY_ACTOR
          ? await assertionFor(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey)
          : await clientAssertion();
      const res = await tokenRequestOnce(ISSUER, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code }, assertion, proof);
      return { status: res.status, ...((await res.json()) as Refusal) };
    };
    const unknownCode = `xdfr_${"C".repeat(24)}`;
    const invalidProof = () => dpopProof(`${ISSUER}/elsewhere`, "POST");
    for (const asClient of [CARRY_ACTOR, "ap-agent"]) {
      const missing = await bare(asClient, seeded.deferral_code, null);
      expect(missing.error, JSON.stringify(missing)).toBe("invalid_dpop_proof");
      expect(missing).toEqual(await bare(asClient, unknownCode, null));
      const invalid = await bare(asClient, seeded.deferral_code, await invalidProof());
      expect(invalid.error, JSON.stringify(invalid)).toBe("invalid_dpop_proof");
      expect(invalid).toEqual(await bare(asClient, unknownCode, await invalidProof()));
    }
    // Refused before redeem: a late mint refusal would also be invalid_grant,
    // after the successor existed and the predecessor was superseded.
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    expect(as.kernel.get(pred.missionId)?.termination).toBeUndefined();
    expect(as.kernel.allMissions().length).toBe(missionsBefore);
    expect(body.access_token).toBeUndefined();

    const opened = await expandViaExchange(pred.accessToken, "Own client widening", widen);
    const openedBody = (await opened.json()) as Refusal;
    expect(openedBody.error, JSON.stringify(openedBody)).toBe("authorization_pending");
    approveDeferral(openedBody.deferral_code as string);
    const done = await pollExpansion(openedBody.deferral_code as string);
    expect(done.status, JSON.stringify(await done.clone().json())).toBe(200);
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
  });
});

describe("carryover completion and result retrieval (@spec child-delegation#carryover-commit)", () => {
  /** A predecessor with one Child Mission held by the token-exchange-capable actor. */
  const predecessorWithChild = async (): Promise<{
    missionId: string;
    accessToken: string;
    childId: string;
  }> => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const child = createChildMission(as.kernel, {
      parentId: pred.missionId,
      intent: validateMissionIntent(
        JSON.stringify({
          goal: "Extract Acme invoices",
          target_resources: [RESOURCE],
          expires_at: FAR_EXP,
        }),
      ),
      proposedAuthority: authority(["payments:invoice.read"]) as never,
      childActor: { sub: CARRY_ACTOR, sub_profile: "ai_agent" },
    }).child;
    return { ...pred, childId: child.id };
  };

  it("the expansion approval page shows the Carryover Manifest it commits, and the decision on it carries exactly the child shown (@spec child-delegation#carryover-manifest, expansion#completion-modes, #1558)", async () => {
    const pred = await predecessorWithChild();
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const code = ((await opened.json()) as { deferral_code: string }).deferral_code;
    const headers = floorApprovalHeaders(FLOOR_SESSIONS, code, "");
    const page = await fetch(`${ISSUER}/expansions/deferrals/${code}`, { headers: { cookie: headers.cookie as string } });
    const html = await page.text();
    expect(page.status, html).toBe(200);
    expect(html).toContain('<p class="carryover-exclusion-policy" data-mode="all_or_nothing">');
    expect(html).toContain(`<li class="carryover-entry" data-child-id="${pred.childId}" data-outcome="carry">`);
    const unescape = (s: string) =>
      s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
    const shown = JSON.parse(unescape((html.match(/<pre class="carryover-replacement">([\s\S]*?)<\/pre>/) as RegExpMatchArray)[1] as string)) as {
      replacement_id: string;
      actor: { sub: string };
      parent: { mission_id: string };
    };
    expect(shown.actor.sub).toBe(CARRY_ACTOR);
    const decision = await fetch(`${ISSUER}/expansions/deferrals/${code}/decide`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ decision: "approve", render_revision: page.headers.get("x-approval-render-revision") }),
    });
    expect(decision.status, await decision.clone().text()).toBe(200);
    const done = await pollExpansion(code);
    const result = (await done.json()) as { mission_id: string; carryover_replacements: Array<{ mission_id: string; related_to: string }> };
    expect(done.status, JSON.stringify(result)).toBe(200);
    expect(result.carryover_replacements).toEqual([expect.objectContaining({ mission_id: shown.replacement_id, related_to: pred.childId })]);
    expect(shown.parent.mission_id).toBe(result.mission_id);
  });

  it("completes a widening expansion by carrying the child and returns the authenticated batch map on the completion response", async () => {
    const pred = await predecessorWithChild();
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const openedBody = (await opened.json()) as { deferral_code?: string; error?: string };
    expect(opened.status, JSON.stringify(openedBody)).toBe(400);
    expect(openedBody.error).toBe("authorization_pending");
    approveDeferral(openedBody.deferral_code as string);
    const done = await pollExpansion(openedBody.deferral_code as string);
    const body = (await done.json()) as {
      mission_id?: string;
      carryover_manifest_hash?: string;
      carryover_evidence?: string;
      carryover_replacements?: Array<{ mission_id: string; related_to?: string; client_id: string }>;
    };
    expect(done.status, JSON.stringify(body)).toBe(200);
    // The AUTHENTICATED result rides the completion response: the committed
    // manifest commitment and the retained, signed batch map.
    expect(body.carryover_manifest_hash).toMatch(/^sha-256:/);
    // The signature really verifies against the issuer's PUBLISHED key set,
    // over the real /jwks document: this is a signed result, not a payload.
    const verified = await compactVerify(body.carryover_evidence as string, remoteJwks);
    const decoded = JSON.parse(Buffer.from(verified.payload).toString("utf8")) as {
      manifest_hash: string;
      map: Array<{ old_child: { mission_id: string }; outcome: string; replacement_id?: string }>;
    };
    expect(decoded.manifest_hash).toBe(body.carryover_manifest_hash);
    const row = decoded.map.find((r) => r.old_child.mission_id === pred.childId);
    expect(row?.outcome).toBe("carried");
    expect(body.carryover_replacements).toHaveLength(1);
    const replacement = body.carryover_replacements?.[0];
    expect(replacement?.mission_id).toBe(row?.replacement_id);
    expect(replacement?.related_to).toBe(pred.childId);
    expect(replacement?.client_id).toBe(CARRY_ACTOR);
    // The old child is carried, terminal, and its correlation is committed.
    const oldChild = as.kernel.get(pred.childId);
    expect(oldChild?.termination?.reason).toBe("parent_terminated");
    expect(oldChild?.termination?.carried_to).toBe(replacement?.mission_id);
    // The replacement is a child of the SUCCESSOR with a direct basis.
    const newChild = as.kernel.get(replacement?.mission_id as string);
    expect(newChild?.parent?.id).toBe(body.mission_id);
    expect(newChild?.approval_basis.type).toBe("direct");
  });

  // @spec resource-access#resource-contract, child-delegation#carryover-manifest
  // (#249, #1845, D875): an Expansion is a new approval, so where configuration
  // requires a reference for the successor's actions the successor carries an
  // assembled one. The manifest commits that same construction, so completion's
  // unchanged mismatch check (the created successor's authority_hash equals the
  // manifest's successor_authority_hash) passes and the child is carried.
  it("completes a carryover under a configuration requiring a reference for the successor's actions: the manifest commits the assembled successor the approval creates (#1845)", async () => {
    const requiring = vi.spyOn(as.kernel, "resourceContracts").mockReturnValue(
      contractsRequiring([
        "payments:payment.schedule",
        "payments:payment.schedule.cancel",
        "payments:payment.execute",
        "payments:payment.reverse",
        "payments:remittance.send",
      ]),
    );
    try {
      const pred = await predecessorWithChild();
      const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
        "payments:invoice.read",
        "payments:remittance.send",
      ]);
      const openedBody = (await opened.json()) as { deferral_code?: string; error?: string };
      expect(opened.status, JSON.stringify(openedBody)).toBe(400);
      approveDeferral(openedBody.deferral_code as string);
      const done = await pollExpansion(openedBody.deferral_code as string);
      const body = (await done.json()) as {
        mission_id?: string;
        carryover_replacements?: Array<{ mission_id: string; related_to?: string }>;
      };
      expect(done.status, JSON.stringify(body)).toBe(200);
      const successor = as.kernel.get(body.mission_id as string);
      const remit = successor?.authority_set.find((e) => e.actions.includes("payments:remittance.send"));
      expect(remit?.resource_contract).toBeDefined();
      expect(body.carryover_replacements).toEqual([expect.objectContaining({ related_to: pred.childId })]);
      expect(as.kernel.get(pred.childId)?.termination?.carried_to).toBe(body.carryover_replacements?.[0]?.mission_id);
    } finally {
      requiring.mockRestore();
    }
  });

  /** Widen `pred` to add remittance, approve the deferral, and complete it: the completion response. */
  async function carryThroughExpansion(pred: { accessToken: string }) {
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", ["payments:invoice.read", "payments:remittance.send"]);
    const openedBody = (await opened.json()) as { deferral_code?: string; error?: string };
    expect(opened.status, JSON.stringify(openedBody)).toBe(400);
    approveDeferral(openedBody.deferral_code as string);
    const done = await pollExpansion(openedBody.deferral_code as string);
    const body = (await done.json()) as {
      mission_id?: string;
      carryover_evidence?: string;
      carryover_replacements?: Array<{ mission_id: string; related_to?: string }>;
    };
    expect(done.status, JSON.stringify(body)).toBe(200);
    return body;
  }
  const referencesOf = (id: string) =>
    (as.kernel.get(id)?.authority_set ?? []).filter((e) => e.resource === RESOURCE).map((e) => e.resource_contract);

  // @spec resource-access#resource-contract (#249, D1104): carryover is
  // preservation-only (D875): a carried child's replacement carries the old
  // child's reference exactly.
  it("carries a child pinned to the contract into a replacement that carries the old child's reference exactly", async () => {
    const pred = await predecessorWithChild();
    const old = referencesOf(pred.childId);
    expect(old).toEqual([currentContractRef({ resource: RESOURCE, actions: ["payments:invoice.read"] })]);
    const body = await carryThroughExpansion(pred);
    expect(body.carryover_replacements).toEqual([expect.objectContaining({ related_to: pred.childId })]);
    expect(referencesOf(body.carryover_replacements?.[0]?.mission_id as string)).toEqual(old);
  });

  // @spec resource-access#resource-contract, child-delegation#carryover-manifest
  // (#249, D875, D1104): a child approved before the payments resource required
  // a reference carries none and never gains one, while the Expansion's
  // successor, a new approval, carries the current reference. The unpinned
  // replacement is then not a subset of the successor, so the child is
  // cascaded, not carried: it is terminated, and no replacement is created.
  // This witnesses the behavior as it stands under D875's preservation-only
  // rule; whether such a child should instead be carried is the owner's ruling.
  it("cascades, never pinning it, a child approved before the cutover when its parent's Expansion is approved against the contract: no replacement, an excluded not_strict_subset row, and the old child terminated", async () => {
    const before = vi.spyOn(as.kernel, "resourceContracts").mockReturnValue(contractsRequiring([]));
    let pred: Awaited<ReturnType<typeof predecessorWithChild>>;
    try {
      pred = await predecessorWithChild();
    } finally {
      before.mockRestore();
    }
    expect(referencesOf(pred.childId)).toEqual([undefined]);
    const body = await carryThroughExpansion(pred);
    const successorRemit = as.kernel.get(body.mission_id as string)?.authority_set.find((e) => e.actions.includes("payments:remittance.send"));
    expect(successorRemit?.resource_contract).toBeDefined();
    expect(body.carryover_replacements ?? []).toEqual([]);
    const verified = await compactVerify(body.carryover_evidence as string, remoteJwks);
    const decoded = JSON.parse(Buffer.from(verified.payload).toString("utf8")) as {
      map: Array<{ old_child: { mission_id: string }; outcome: string; reason?: string; replacement_id?: string }>;
    };
    const row = decoded.map.find((r) => r.old_child.mission_id === pred.childId);
    expect(row).toMatchObject({ outcome: "excluded", reason: "not_strict_subset" });
    expect(row?.replacement_id).toBeUndefined();
    const oldChild = as.kernel.get(pred.childId);
    expect(oldChild?.termination?.reason).toBe("parent_terminated");
    expect(oldChild?.termination?.carried_to).toBeUndefined();
    expect(referencesOf(pred.childId)).toEqual([undefined]);
  });

  // @spec RFC 9449 Section 4.3 (#1173): the retriever's proof is complete and fresh.
  it("retrieval refuses a proof with no iat, a non-numeric iat, or an iat outside the acceptance window; one inside the window is accepted once and its replay refused", async () => {
    const nowS = (): number => Math.floor(Date.now() / 1000);
    const outside = [
      { label: "no iat", claims: {}, description: "DPoP proof has no iat" },
      { label: "a non-numeric iat", claims: { iat: "now" }, description: "invalid DPoP proof" },
      { label: "a boolean iat", claims: { iat: true }, description: "invalid DPoP proof" },
      { label: "a day old", claims: { iat: nowS() - 86_400 }, description: "outside the acceptance window" },
      { label: "past the window", claims: { iat: nowS() - 260 }, description: "outside the acceptance window" },
      { label: "an hour ahead", claims: { iat: nowS() + 3_600 }, description: "outside the acceptance window" },
    ];
    const pred = await predecessorWithChild();
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance for the proof cases", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const openedBody = (await opened.json()) as { deferral_code: string };
    approveDeferral(openedBody.deferral_code);
    const done = await pollExpansion(openedBody.deferral_code);
    const completion = (await done.json()) as { carryover_replacements: Array<{ mission_id: string }> };
    expect(done.status, JSON.stringify(completion)).toBe(200);
    // Retrieval is idempotent, so one replacement serves every case.
    const params = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      carryover_replacement: completion.carryover_replacements[0]?.mission_id as string,
    };
    const retrieve = (makeProof: (extra: Record<string, unknown>) => Promise<string>) =>
      requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, params, makeProof);
    for (const { label, claims, description } of outside) {
      const res = await retrieve((extra) => rawProof({ ...claims, ...extra }, carryDpop));
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, label).toBe(400);
      expect(body.error, label).toBe("invalid_dpop_proof");
      expect(body.error_description, label).toContain(description);
      expect(body.access_token, label).toBeUndefined();
    }
    for (const offset of [-230, 50]) {
      let sent = "";
      const ok = await retrieve(async (extra) => {
        sent = await rawProof({ iat: nowS() + offset, ...extra }, carryDpop);
        return sent;
      });
      expect(ok.status, `iat ${offset}: ${JSON.stringify(await ok.clone().json())}`).toBe(200);
      const replay = await retrieve(async () => sent);
      const replayBody = (await replay.json()) as { error?: string; error_description?: string };
      expect(replay.status, `iat ${offset}, replayed`).toBe(400);
      expect(replayBody.error, `iat ${offset}, replayed`).toBe("invalid_dpop_proof");
      expect(replayBody.error_description, `iat ${offset}, replayed`).toContain("replayed");
    }
  });

  it("the replacement retrieval confirms the replacement's own Intent and Subject (@spec mission-intent#confirming, mission-approval-ceremony#confirming, #2095)", async () => {
    const pred = await predecessorWithChild();
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance for the confirmation witness", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const openedBody = (await opened.json()) as { deferral_code: string };
    approveDeferral(openedBody.deferral_code);
    const done = await pollExpansion(openedBody.deferral_code);
    const completion = (await done.json()) as { carryover_replacements: Array<{ mission_id: string }> };
    expect(done.status, JSON.stringify(completion)).toBe(200);
    const replacementId = completion.carryover_replacements[0]?.mission_id as string;
    const replacement = as.kernel.get(replacementId);
    const retrieved = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      carryover_replacement: replacementId,
    });
    const body = (await retrieved.json()) as Record<string, unknown>;
    expect(retrieved.status, JSON.stringify(body)).toBe(200);
    expect(body.mission_id).toBe(replacementId);
    expect(body.mission_intent_hash).toBe(intentHash(ISSUER, replacement?.intent as unknown as JsonValue));
    expect(body.mission_subject).toEqual({ iss: ISSUER, sub: replacement?.subject.sub });
  });

  it("the replacement's JWT-bearer redemptions of its child-bound grant confirm the replacement's own Intent and Subject, never its parent's, the second as the first (@spec mission-intent#confirming, mission-approval-ceremony#confirming, child-delegation#child-client-identity, #2095, D1378, D1383 D)", async () => {
    const pred = await predecessorWithChild();
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance for the redemption confirmation witness", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const openedBody = (await opened.json()) as { deferral_code: string };
    approveDeferral(openedBody.deferral_code);
    const done = await pollExpansion(openedBody.deferral_code);
    const completion = (await done.json()) as { carryover_replacements: Array<{ mission_id: string }> };
    expect(done.status, JSON.stringify(completion)).toBe(200);
    const replacementId = completion.carryover_replacements[0]?.mission_id as string;
    const replacement = as.kernel.get(replacementId);
    const retrieved = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      carryover_replacement: replacementId,
    });
    const retrievedBody = (await retrieved.json()) as { access_token?: string };
    expect(retrieved.status, JSON.stringify(retrievedBody)).toBe(200);
    const childGrant = retrievedBody.access_token as string;
    const redeem = async (): Promise<Record<string, unknown>> => {
      const res = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, {
        grant_type: CHILD_JWT_BEARER_GRANT_TYPE,
        assertion: childGrant,
      });
      const body = (await res.json()) as Record<string, unknown>;
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect((decodeJwt(body.access_token as string) as { mission: { id: string } }).mission.id).toBe(replacementId);
      return body;
    };

    const first = await redeem();
    expect(first.mission_intent_hash).toBe(intentHash(ISSUER, replacement?.intent as unknown as JsonValue));
    expect(first.mission_subject).toEqual({ iss: ISSUER, sub: replacement?.subject.sub });
    const parentIntent = as.kernel.get(replacement?.parent?.id as string)?.intent;
    expect(parentIntent).toBeDefined();
    expect(first.mission_intent_hash).not.toBe(intentHash(ISSUER, parentIntent as unknown as JsonValue));

    const second = await redeem();
    expect(second.mission_intent_hash).toBe(first.mission_intent_hash);
    expect(second.mission_subject).toEqual(first.mission_subject);
  });

  it("retrieves the committed replacement result idempotently for its own child actor, and refuses another authenticated client invalid_request with neither Mission member (@spec child-delegation#carryover-commit, #2095, D1417)", async () => {
    const pred = await predecessorWithChild();
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance again", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const openedBody = (await opened.json()) as { deferral_code: string };
    approveDeferral(openedBody.deferral_code);
    const done = await pollExpansion(openedBody.deferral_code);
    const completion = (await done.json()) as {
      mission_id: string;
      carryover_replacements: Array<{ mission_id: string }>;
    };
    expect(done.status, JSON.stringify(completion)).toBe(200);
    const replacementId = completion.carryover_replacements[0]?.mission_id as string;

    // The child actor authenticates AS ITSELF and retrieves the committed
    // result through the child-creation completion surface.
    const first = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      carryover_replacement: replacementId,
    });
    const firstBody = (await first.json()) as {
      mission_id?: string;
      mission_expires_at?: string;
      access_token?: string;
      related_to?: string;
      carryover_manifest_hash?: string;
      carryover_evidence?: string;
    };
    expect(first.status, JSON.stringify(firstBody)).toBe(200);
    expect(firstBody.mission_id).toBe(replacementId);
    // @spec mission#mission-response-parameters (#1719, D845): the retrieval
    // delivers the replacement's credential to its child actor, with both members.
    const replacementExpiry = as.kernel.get(replacementId)?.expires_at;
    expect(typeof replacementExpiry).toBe("string");
    expect(firstBody.mission_expires_at).toBe(replacementExpiry);
    expect(firstBody.related_to).toBe(pred.childId);
    expect(firstBody.carryover_evidence).toBeDefined();
    // The returned grant names the replacement's own actor as its redeemer.
    const grant = decodeJwt(firstBody.access_token as string) as { client_id: string; mission: { id: string } };
    expect(grant.client_id).toBe(CARRY_ACTOR);
    expect(grant.mission.id).toBe(replacementId);

    // IDEMPOTENT: a repeat retrieval creates no duplicate replacement and
    // repeats no approval.
    const childrenBefore = as.kernel.findChildren(completion.mission_id).length;
    const second = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      carryover_replacement: replacementId,
    });
    const secondBody = (await second.json()) as { mission_id?: string };
    expect(second.status, JSON.stringify(secondBody)).toBe(200);
    expect(secondBody.mission_id).toBe(replacementId);
    expect(as.kernel.findChildren(completion.mission_id).length).toBe(childrenBefore);

    // UNAUTHORIZED: a different authenticated client, holding a valid
    // assertion and a valid DPoP proof, is refused. The deterministic approval
    // event identifier is not retrieval authorization.
    const other = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      carryover_replacement: replacementId,
    });
    const otherBody = (await other.json()) as { error?: string; error_description?: string };
    expect(other.status, JSON.stringify(otherBody)).toBe(400);
    // D1417 call 4, superseding D1383: a Token Exchange refusal.
    expect(otherBody.error).toBe("invalid_request");
    expect(otherBody.error_description).toContain("child actor");
    expect(otherBody).not.toHaveProperty("mission_error");
    expect(otherBody).not.toHaveProperty("mission_refusal");

    // The OLD child's identifier is not a retrievable replacement: a terminated
    // record is never treated as a credential or a result of its replacement.
    const oldLookup = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      carryover_replacement: pred.childId,
    });
    const oldBody = (await oldLookup.json()) as { error?: string };
    expect(oldLookup.status, JSON.stringify(oldBody)).toBe(400);
    expect(oldBody.error).toBe("invalid_request");
  });

  it("a replacement whose stored lifecycle cannot be read is refused to its own child actor 503 temporarily_unavailable with neither Mission member and no grant, while another authenticated client is refused invalid_request with no Mission member, never the 503; once readable, the child actor retrieves it (@spec mission-base#gating, child-delegation#carryover-commit, #2095, D1378, D1417)", async () => {
    const pred = await predecessorWithChild();
    // The approval fixture's session runs on the real clock; the expansion
    // and the retrievals run at a fixed instant, one second after the
    // predecessor's token.
    await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
      const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance again", [
        "payments:invoice.read",
        "payments:remittance.send",
      ]);
      const openedBody = (await opened.json()) as { deferral_code: string };
      approveDeferral(openedBody.deferral_code);
      const done = await pollExpansion(openedBody.deferral_code);
      const completion = (await done.json()) as { carryover_replacements: Array<{ mission_id: string }> };
      expect(done.status, JSON.stringify(completion)).toBe(200);
      const replacementId = completion.carryover_replacements[0]?.mission_id as string;
      const retrieval = {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        requested_token_type: JWT_TOKEN_TYPE,
        carryover_replacement: replacementId,
      };
      as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", replacementId);
      try {
        const own = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, retrieval);
        const ownBody = (await own.json()) as Record<string, unknown>;
        expect(own.status, JSON.stringify(ownBody)).toBe(503);
        expect(ownBody.error).toBe("temporarily_unavailable");
        expect(own.headers.get("retry-after")).not.toBeNull();
        for (const member of ["mission_error", "mission_refusal", "access_token", "mission_id"]) {
          expect(ownBody, member).not.toHaveProperty(member);
        }
        const other = await tokenRequest(retrieval);
        const otherBody = (await other.json()) as { error?: string; error_description?: string };
        expect(other.status, JSON.stringify(otherBody)).toBe(400);
        expect(otherBody.error).toBe("invalid_request");
        expect(otherBody.error_description).toContain("child actor");
        expect(otherBody).not.toHaveProperty("mission_error");
      } finally {
        as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(replacementId);
      }
      const again = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, retrieval);
      const againBody = (await again.json()) as { mission_id?: string };
      expect(again.status, JSON.stringify(againBody)).toBe(200);
      expect(againBody.mission_id).toBe(replacementId);
    });
  });

  it("retrieval of a replacement that is no longer active is refused invalid_request with its mission_error, minting nothing; another authenticated client gets none (@spec mission#issuance-gating, #1179)", async () => {
    const pred = await predecessorWithChild();
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance, then end the replacement", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const openedBody = (await opened.json()) as { deferral_code: string };
    approveDeferral(openedBody.deferral_code);
    const done = await pollExpansion(openedBody.deferral_code);
    const completion = (await done.json()) as { carryover_replacements: Array<{ mission_id: string }> };
    expect(done.status, JSON.stringify(completion)).toBe(200);
    const params = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      carryover_replacement: completion.carryover_replacements[0]?.mission_id as string,
    };
    type Refusal = { error?: string; error_description?: string; mission_error?: string; mission_refusal?: string; access_token?: string };
    for (const [transition, state, missionError] of [
      ["suspend", "suspended", "suspended"],
      ["revoke", "terminated", "revoked"],
    ] as const) {
      as.kernel.transition(params.carryover_replacement, transition);
      const res = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, params);
      const body = (await res.json()) as Refusal;
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toBe(`replacement mission is ${state}`);
      expect(body.mission_error).toBe(missionError === "suspended" ? undefined : missionError);
      expect(body.mission_refusal).toBe(missionError === "suspended" ? missionError : undefined);
      expect(body.access_token).toBeUndefined();

      // Another authenticated client is refused as unauthorized before the
      // lifecycle check: invalid_request (D1417 call 4, superseding D1383).
      const other = await tokenRequest(params);
      const otherBody = (await other.json()) as Refusal;
      expect(other.status, JSON.stringify(otherBody)).toBe(400);
      expect(otherBody.error).toBe("invalid_request");
      expect(otherBody.mission_error).toBeUndefined();
    }
  });

  it("an unrelated client holding the predecessor's token and key gets no predecessor state or mission_error on the expansion refusal; the predecessor's own client does (@spec expansion#verification-order, mission#issuance-gating, #1179)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    expect(as.kernel.get(pred.missionId)?.client_id).toBe("ap-agent");
    as.kernel.transition(pred.missionId, "revoke");
    const actions = ["payments:invoice.read", "payments:remittance.send"];
    const params = (goal: string) => ({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: intentJson(goal, actions),
      authorization_details: JSON.stringify(authority(actions)),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    type Refusal = { error?: string; error_description?: string; mission_error?: string; mission_refusal?: string; access_token?: string };

    // Possession of the token's key does not make the presenter the predecessor's acting agent.
    const unrelated = await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, dpopKeys, params("Unrelated client expansion"));
    const unrelatedBody = (await unrelated.json()) as Refusal;
    expect(unrelated.status, JSON.stringify(unrelatedBody)).toBe(400);
    expect(unrelatedBody.mission_error).toBeUndefined();
    expect(unrelatedBody.error_description).not.toContain("terminated");
    expect(unrelatedBody.access_token).toBeUndefined();

    const own = await tokenRequest(params("Own client expansion"));
    const ownBody = (await own.json()) as Refusal;
    expect(own.status, JSON.stringify(ownBody)).toBe(400);
    expect(ownBody.mission_error).toBe("revoked");
  });
});

describe("DPoP proof freshness on the deferred expansion poll (@spec RFC 9449 Section 4.3, #1173)", () => {
  /** An approved widening deferral, ready for its poll. */
  async function approvedExpansion(): Promise<string> {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await expandViaExchange(pred.accessToken, "Widen to add remittance", [
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    approveDeferral(ob.deferral_code as string);
    return ob.deferral_code as string;
  }

  it("refuses a proof with no iat, a non-numeric iat, or an iat outside the acceptance window; one inside the window is accepted once and its replay refused", async () => {
    const nowS = (): number => Math.floor(Date.now() / 1000);
    const outside = [
      { label: "no iat", claims: {}, description: "DPoP proof has no iat" },
      { label: "a non-numeric iat", claims: { iat: "now" }, description: "invalid DPoP proof" },
      { label: "a boolean iat", claims: { iat: true }, description: "invalid DPoP proof" },
      { label: "a day old", claims: { iat: nowS() - 86_400 }, description: "outside the acceptance window" },
      { label: "past the window", claims: { iat: nowS() - 260 }, description: "outside the acceptance window" },
      { label: "an hour ahead", claims: { iat: nowS() + 3_600 }, description: "outside the acceptance window" },
    ];
    // The proof is checked before the deferral is redeemed, so one deferral
    // serves every refused case.
    const code = await approvedExpansion();
    for (const { label, claims, description } of outside) {
      const res = await pollExpansion(code, (extra) => rawProof({ ...claims, ...extra }));
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, label).toBe(400);
      expect(body.error, label).toBe("invalid_dpop_proof");
      expect(body.error_description, label).toContain(description);
      expect(body.access_token, label).toBeUndefined();
    }
    for (const [index, offset] of [-230, 50].entries()) {
      let sent = "";
      const ok = await pollExpansion(index === 0 ? code : await approvedExpansion(), async (extra) => {
        sent = await rawProof({ iat: nowS() + offset, ...extra });
        return sent;
      });
      expect(ok.status, `iat ${offset}: ${JSON.stringify(await ok.clone().json())}`).toBe(200);
      // A second approved deferral, so only the replayed proof can refuse it.
      const replay = await pollExpansion(await approvedExpansion(), async () => sent);
      const replayBody = (await replay.json()) as { error?: string; error_description?: string };
      expect(replay.status, `iat ${offset}, replayed`).toBe(400);
      expect(replayBody.error, `iat ${offset}, replayed`).toBe("invalid_dpop_proof");
      expect(replayBody.error_description, `iat ${offset}, replayed`).toContain("replayed");
    }
  });
});

describe("subject-token possession at the expansion exchange (@spec expansion#request-binding, #verification-order, #1210)", () => {
  const WIDE = ["payments:invoice.read", "payments:remittance.send"];
  const expandParams = (subjectToken: string, extra: Record<string, string> = {}): Record<string, string> => ({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    login_hint: "alice",
    mission_intent: intentJson("Widen to add remittance", WIDE),
    authorization_details: JSON.stringify(authority(WIDE)),
    creation_request_id: crypto.randomUUID(),
    completion_mode: "deferred",
    ...extra,
  });
  const send = async (params: Record<string, string>, proof: string | null): Promise<Response> =>
    tokenRequestOnce(ISSUER, params, await clientAssertion(), proof);
  const freshProof = (): Promise<string> => dpopProof(`${ISSUER}/token`, "POST");
  const refusal = async (res: Response) => ({
    status: res.status,
    ...((await res.json()) as { error?: string; error_description?: string; deferral_code?: string }),
  });

  it("refuses a subject_token that is not sender-constrained with invalid_request, leaving the predecessor and its count untouched", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const count = as.kernel.get(pred.missionId)?.derivation_count;
    const res = await refusal(await send(expandParams(await resignWithCnf(pred.accessToken, asSigningKey, undefined)), await freshProof()));
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("not sender-constrained");
    expect(res.deferral_code).toBeUndefined();
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(count);
  });

  it("refuses an mTLS-bound subject_token as a sender constraint it cannot verify, never as unconstrained", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const res = await refusal(await send(expandParams(await resignWithCnf(pred.accessToken, asSigningKey, MTLS_CNF)), await freshProof()));
    expect(res.status, JSON.stringify(res)).toBe(400);
    // RFC 8693 Section 2.2.2 (#1178): an unacceptable subject_token.
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("sender constraint");
    expect(res.error_description).not.toContain("not sender-constrained");
  });

  it("refuses a replayed DPoP proof presented with fresh client authentication", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const proof = await freshProof();
    // The widening defers: possession was verified and the proof admitted.
    const first = await refusal(await send(expandParams(pred.accessToken), proof));
    expect(first.error, JSON.stringify(first)).toBe("authorization_pending");
    // A new operation and a new client assertion: only the proof repeats.
    const res = await refusal(await send(expandParams(pred.accessToken), proof));
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_dpop_proof");
    expect(res.error_description).toContain("replayed");
  });

  it("refuses a request missing both creation_request_id and its DPoP proof at step 1 (invalid_request), before possession", async () => {
    const { creation_request_id: _omitted, ...params } = expandParams((await issuePredecessor(["payments:invoice.read"])).accessToken);
    const res = await refusal(await send(params, null));
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("creation_request_id");
  });

  it("refuses an exchange carrying both predecessor and child_actor with invalid_request", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const res = await refusal(
      await send(
        expandParams(pred.accessToken, {
          predecessor: pred.missionId,
          child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
        }),
        await freshProof(),
      ),
    );
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("child_actor");
    expect(res.deferral_code).toBeUndefined();
  });

  it("refuses an expansion exchange carrying child_actor without a predecessor cross-check with invalid_request, creating nothing (@spec expansion#submission, #1177)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const params = expandParams(pred.accessToken, {
      child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
    });
    const missionCountBefore = as.kernel.allMissions().length;
    const res = await refusal(await send(params, await freshProof()));
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("child_actor");
    expect(res.deferral_code).toBeUndefined();
    expect(as.creationIdempotency.find("ap-agent", params.creation_request_id as string)).toBeUndefined();
    expect(as.kernel.allMissions().length).toBe(missionCountBefore);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
  });
});

describe("the creation fingerprint's actor member (@spec expansion#creation-fingerprint, #1177)", () => {
  const WIDE = ["payments:invoice.read", "payments:remittance.send"];
  /** A valid actor_token naming ap-agent, sender-constrained to the presenter key. */
  const actorToken = async (): Promise<string> =>
    new SignJWT({ cnf: { jkt: await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey)) } })
      .setProtectedHeader({ alg: "ES256" })
      .setIssuer("ap-agent")
      .setSubject("ap-agent")
      .setIssuedAt()
      .setExpirationTime("2m")
      .sign(dpopKeys.privateKey);
  const exchange = async (subjectToken: string, creationRequestId: string, withActorToken: boolean) => {
    const res = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: subjectToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: intentJson("Widen to add remittance", WIDE),
      authorization_details: JSON.stringify(authority(WIDE)),
      creation_request_id: creationRequestId,
      completion_mode: "deferred",
      ...(withActorToken ? { actor_token: await actorToken(), actor_token_type: JWT_TOKEN_TYPE } : {}),
    });
    return { status: res.status, ...((await res.json()) as { error?: string; error_description?: string; deferral_code?: string }) };
  };

  for (const opensWithActorToken of [false, true]) {
    it(`an operation opened ${opensWithActorToken ? "with" : "without"} an actor_token recovers on a retry that matches it, and a retry ${opensWithActorToken ? "without" : "adding"} one is a different request (invalid_request)`, async () => {
      const pred = await issuePredecessor(["payments:invoice.read"]);
      const creationRequestId = crypto.randomUUID();
      const opened = await exchange(pred.accessToken, creationRequestId, opensWithActorToken);
      expect(opened.error, JSON.stringify(opened)).toBe("authorization_pending");

      const same = await exchange(pred.accessToken, creationRequestId, opensWithActorToken);
      expect(same.error, JSON.stringify(same)).toBe("authorization_pending");
      expect(same.deferral_code).toBe(opened.deferral_code);

      // `actor` is the actor_token's iss and sub, absent where client
      // authentication alone identifies the acting agent: the two requests
      // differ in a fingerprint member.
      const other = await exchange(pred.accessToken, creationRequestId, !opensWithActorToken);
      expect(other.status, JSON.stringify(other)).toBe(400);
      expect(other.error).toBe("invalid_request");
      expect(other.error_description).toContain("already used for a different creation request");
      expect(other.deferral_code).toBeUndefined();
    });
  }
});

describe("invalid or unacceptable subject and actor tokens at the expansion exchange (@spec expansion#verification-order, RFC 8693 Section 2.2.2, #1178)", () => {
  const WIDE = ["payments:invoice.read", "payments:remittance.send"];

  /**
   * Send one widening expansion exchange as ap-agent under `proof` (a fresh
   * proof of the predecessor token's key unless given) and report the
   * response with what the exchange left behind: the predecessor's state and
   * count, and any reservation of the operation's creation_request_id.
   */
  async function attempt(
    pred: { missionId: string },
    subjectToken: string,
    extra: Record<string, string> = {},
    proof?: string,
  ) {
    const count = as.kernel.get(pred.missionId)?.derivation_count;
    const creationRequestId = crypto.randomUUID();
    const res = await tokenRequestOnce(
      ISSUER,
      {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: subjectToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        mission_intent: intentJson("Widen to add remittance", WIDE),
        authorization_details: JSON.stringify(authority(WIDE)),
        creation_request_id: creationRequestId,
        completion_mode: "deferred",
        ...extra,
      },
      await clientAssertion(),
      proof ?? (await dpopProof(`${ISSUER}/token`, "POST")),
    );
    const body = (await res.json()) as Record<string, unknown>;
    return {
      status: res.status,
      body,
      untouched:
        as.kernel.get(pred.missionId)?.state === "active" && as.kernel.get(pred.missionId)?.derivation_count === count,
      reserved: as.creationIdempotency.find("ap-agent", creationRequestId) !== undefined,
    };
  }

  /** The refusal is invalid_request, carries no diagnostic, and defers, reserves and counts nothing. */
  function expectRefused(r: Awaited<ReturnType<typeof attempt>>, description: string): void {
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe("invalid_request");
    expect(r.body.error_description).toContain(description);
    expect(Object.keys(r.body).sort()).toEqual([...BARE_REFUSAL_MEMBERS]);
    expect(r.untouched).toBe(true);
    expect(r.reserved).toBe(false);
  }

  it.each(INVALID_SUBJECT_TOKENS)(
    "refuses %s with invalid_request, no Mission diagnostic, and no deferral, reservation or count",
    async (_name, make, description) => {
      const pred = await issuePredecessor(["payments:invoice.read"]);
      expectRefused(await attempt(pred, await make(pred.accessToken, asSigningKey)), description);
    },
  );

  it.each(INVALID_ACTOR_TOKENS)(
    "refuses %s with invalid_request, no Mission diagnostic, and no deferral, reservation or count",
    async (_name, make, description) => {
      const pred = await issuePredecessor(["payments:invoice.read"]);
      expectRefused(
        await attempt(pred, pred.accessToken, { actor_token: await make(dpopKeys), actor_token_type: JWT_TOKEN_TYPE }),
        description,
      );
    },
  );

  it("keeps invalid_dpop_proof for a proof that fails its own checks, distinct from a valid proof under another key", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    // Signed by the token's own key, but for another endpoint: the proof is invalid.
    const r = await attempt(pred, pred.accessToken, {}, await dpopProof(`${ISSUER}/elsewhere`, "POST"));
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe("invalid_dpop_proof");
    expect(r.body.mission_error).toBeUndefined();
    expect(r.untouched).toBe(true);
    expect(r.reserved).toBe(false);
  });
});

describe("an expansion approval meets the approval-authentication floor (@spec mission#approval-authentication, #826, D425)", () => {
  const maxAge = APPROVAL_FLOOR.floors[0]?.max_authentication_age_seconds as number;
  const approval = (extra: Record<string, unknown> = {}) => ({
    approver: { iss: ISSUER, sub: "bob" },
    approvalEventId: `apev-exp-floor-${apev++}`,
    approvedUntil: FAR_EXP,
    ...extra,
  });
  const successorsOf = (id: string) => as.kernel.allMissions().filter((m) => m.predecessor === id);
  async function openWidening(actions: string[]): Promise<{ predecessorId: string; code: string }> {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = await expandViaExchange(pred.accessToken, "Widen the Acme invoice work", actions);
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(ob.error, JSON.stringify(ob)).toBe("authorization_pending");
    return { predecessorId: pred.missionId, code: ob.deferral_code as string };
  }

  it("refuses a high-risk expansion approval that carries no achieved authentication: nothing is recorded, the deferral stays pending, and no successor exists", async () => {
    const { predecessorId, code } = await openWidening(["payments:invoice.read", "payments:remittance.send"]);
    expect(() => as.expansionDeferrals.approve(code, approval())).toThrow(ApprovalFloorRefusedError);
    const poll = await pollExpansion(code);
    const pb = (await poll.json()) as { error?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(400);
    expect(pb.error).toBe("authorization_pending");
    expect(successorsOf(predecessorId)).toHaveLength(0);
    expect(as.kernel.get(predecessorId)?.state).toBe("active");
  });

  it("refuses a high-risk expansion approval whose recorded login the floor does not accept, a weaker acr or one older than the age bound, then completes from one it accepts", async () => {
    const { predecessorId, code } = await openWidening(["payments:invoice.read", "payments:remittance.send"]);
    expect(() =>
      as.expansionDeferrals.approve(code, approval({ authentication: { ...FIXTURE_BROWSER_LOGIN, acr: "password" } })),
    ).toThrow(/high-risk-authority floor/);
    const stale = Math.floor(as.kernel.nowDate().getTime() / 1000) - maxAge - 5;
    expect(() =>
      as.expansionDeferrals.approve(code, approval({ authentication: { ...FIXTURE_BROWSER_LOGIN, auth_time: stale } })),
    ).toThrow(/older than the high-risk-authority floor allows/);
    expect(successorsOf(predecessorId)).toHaveLength(0);
    as.expansionDeferrals.approve(code, approval({ authentication: FIXTURE_BROWSER_LOGIN }));
    const poll = await pollExpansion(code);
    const pb = (await poll.json()) as { error?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    expect(successorsOf(predecessorId)).toHaveLength(1);
  });

  it("admits a low-risk widening with no achieved authentication: the floor does not apply", async () => {
    // payment.schedule is a consequential write, below the floor.
    const { predecessorId, code } = await openWidening(["payments:invoice.read", "payments:payment.schedule"]);
    as.expansionDeferrals.approve(code, approval());
    const poll = await pollExpansion(code);
    const pb = (await poll.json()) as { error?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    expect(successorsOf(predecessorId)).toHaveLength(1);
  });
});

for (const recordPolicy of [false, true]) {
describe(
  `the deferred token response substrate for expansion${
    recordPolicy
      ? " under the Mission Record policy with token-revocation off, whose revocation endpoint is the cancellation (@spec expansion#completion-modes, #creation-revalidation, mission-base#lifecycle, DTR -00, #1177, D1460)"
      : " (@spec expansion#completion-modes, #creation-revalidation, DTR -00, #1177)"
  }`,
  () => {
  if (recordPolicy) onRecordPolicyAssembly();
  const WIDE = ["payments:invoice.read", "payments:remittance.send"];
  const DEFERRAL_CODE_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:deferral-code";
  type Body = {
    error?: string;
    error_description?: string;
    deferral_code?: string;
    access_token?: string;
    refresh_token?: string;
    mission_id?: string;
    mission_error?: string;
  };
  const read = async (res: Response) => ({ status: res.status, ...((await res.json()) as Body) });

  /** A widening expansion exchange as ap-agent, with or without the opt-in, or with another completion_mode. */
  const initiate = async (subjectToken: string, creationRequestId: string, completionMode?: string) =>
    read(
      await tokenRequest({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: subjectToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        login_hint: "alice",
        mission_intent: intentJson("Widen to add remittance", WIDE),
        authorization_details: JSON.stringify(authority(WIDE)),
        creation_request_id: creationRequestId,
        ...(completionMode !== undefined ? { completion_mode: completionMode } : {}),
      }),
    );

  /** DTR -00 Section 7: cancel a deferral at the RFC 7009 revocation endpoint, as ap-agent unless another assertion is given. */
  const revokeDeferral = async (code: string, assertion?: string): Promise<Response> =>
    fetch(`${ISSUER}/token/revocation`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: code,
        token_type_hint: DEFERRAL_CODE_TOKEN_TYPE,
        client_assertion: assertion ?? (await clientAssertion()),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });

  /** A pending deferral opened with the opt-in. */
  const openDeferral = async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const creationRequestId = crypto.randomUUID();
    const opened = await initiate(pred.accessToken, creationRequestId, "deferred");
    expect(opened.error, JSON.stringify(opened)).toBe("authorization_pending");
    return { pred, creationRequestId, code: opened.deferral_code as string };
  };

  for (const completionMode of [undefined, "push"]) {
    it(`refuses a widening exchange ${completionMode === undefined ? "without completion_mode" : "whose completion_mode does not include deferred"} with invalid_request, opening no deferral and recording no operation`, async () => {
      const pred = await issuePredecessor(["payments:invoice.read"]);
      const missionCountBefore = as.kernel.allMissions().length;
      const derivationCountBefore = as.kernel.get(pred.missionId)?.derivation_count;
      const creationRequestId = crypto.randomUUID();
      const res = await initiate(pred.accessToken, creationRequestId, completionMode);
      expect(res.status, JSON.stringify(res)).toBe(400);
      expect(res.error).toBe("invalid_request");
      expect(res.error_description).toContain("completion_mode");
      expect(res.deferral_code).toBeUndefined();
      expect(as.creationIdempotency.find("ap-agent", creationRequestId)).toBeUndefined();
      expect(as.kernel.allMissions().length).toBe(missionCountBefore);
      expect(as.kernel.get(pred.missionId)?.state).toBe("active");
      expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(derivationCountBefore);
    });
  }

  it("refuses a retry of a pending deferred operation without the opt-in with invalid_request and no deferral; a retry that opts in returns the same deferral", async () => {
    const { pred, creationRequestId, code } = await openDeferral();
    const bare = await initiate(pred.accessToken, creationRequestId);
    expect(bare.status, JSON.stringify(bare)).toBe(400);
    expect(bare.error).toBe("invalid_request");
    expect(bare.error_description).toContain("completion_mode");
    expect(bare.deferral_code).toBeUndefined();
    const optedIn = await initiate(pred.accessToken, creationRequestId, "deferred");
    expect(optedIn.error, JSON.stringify(optedIn)).toBe("authorization_pending");
    expect(optedIn.deferral_code).toBe(code);
  });

  it("the completion confirms the widening Intent and the successor's Subject, never the predecessor's, and the opted-in recovery of the completed operation carries the same members (@spec mission-intent#confirming, mission-approval-ceremony#confirming, #2095)", async () => {
    const { pred, creationRequestId, code } = await openDeferral();
    approveDeferral(code);
    const completed = (await read(await pollExpansion(code))) as Record<string, unknown>;
    expect(completed.status, JSON.stringify(completed)).toBe(200);
    const successor = as.kernel.get(completed.mission_id as string);
    const widening = { goal: "Widen to add remittance", target_resources: [RESOURCE], expires_at: FAR_EXP };
    expect(completed.mission_intent_hash).toBe(intentHash(ISSUER, widening as unknown as JsonValue));
    expect(completed.mission_intent_hash).not.toBe(intentHash(ISSUER, as.kernel.get(pred.missionId)?.intent as unknown as JsonValue));
    expect(completed.mission_subject).toEqual({ iss: ISSUER, sub: successor?.subject.sub });

    const recovered = (await initiate(pred.accessToken, creationRequestId, "deferred")) as Record<string, unknown>;
    expect(recovered.status, JSON.stringify(recovered)).toBe(200);
    expect(recovered.access_token).toBe(completed.access_token);
    expect(recovered.mission_intent_hash).toBe(completed.mission_intent_hash);
    expect(recovered.mission_subject).toEqual(completed.mission_subject);
  });

  it("refuses a retry of a completed deferred operation without the opt-in with invalid_request; a retry that opts in recovers the delivered token", async () => {
    const { pred, creationRequestId, code } = await openDeferral();
    approveDeferral(code);
    const completed = await read(await pollExpansion(code));
    expect(completed.status, JSON.stringify(completed)).toBe(200);
    const bare = await initiate(pred.accessToken, creationRequestId);
    expect(bare.status, JSON.stringify(bare)).toBe(400);
    expect(bare.error).toBe("invalid_request");
    expect(bare.access_token).toBeUndefined();
    const optedIn = await initiate(pred.accessToken, creationRequestId, "deferred");
    expect(optedIn.status, JSON.stringify(optedIn)).toBe(200);
    expect(optedIn.access_token).toBe(completed.access_token);
  });

  it("a retry of the completed operation whose successor's grant no longer exists delivers nothing while the successor is active: refused invalid_request with neither Mission member, counting nothing (@spec expansion#creation-recovery, #2095, D1383 P0, D1415)", async () => {
    const { pred, creationRequestId, code } = await openDeferral();
    await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
      approveDeferral(code);
      const completed = await read(await pollExpansion(code));
      expect(completed.status, JSON.stringify(completed)).toBe(200);
      const successorId = completed.mission_id as string;
      await as.provider.Grant.adapter.destroy(as.kernel.get(successorId)?.grant_id as string);
      const count = as.kernel.get(successorId)?.derivation_count;
      const refused = await initiate(pred.accessToken, creationRequestId, "deferred");
      expect(refused.status, JSON.stringify(refused)).toBe(400);
      expect(refused.error).toBe("invalid_request");
      expect(refused.error_description).toBe("the successor mission's grant is no longer valid");
      expect(refused).not.toHaveProperty("mission_error");
      expect(refused).not.toHaveProperty("access_token");
      expect(as.kernel.get(successorId)?.derivation_count).toBe(count);
      expect(as.kernel.currentRecord(successorId)?.state).toBe("active");
    });
  });

  it("keeps the delivered audience and its entries across recovery, replacement and containment", async () => {
    const { pred, code, creationRequestId } = await openDeferral();
    await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
      approveDeferral(code);
      const first = await read(await pollExpansion(code));
      expect(first.status).toBe(200);
      const id = first.mission_id as string;
      const a = as.kernel.get(id)!;
      const count = () => as.kernel.get(id)?.derivation_count;
      const recover = () => initiate(pred.accessToken, creationRequestId, "deferred");
      const payload = decodeJwt(first.access_token as string);
      expect(payload.aud).toBe(RESOURCE);
      // Seed an independent second approved resource in the fixture. The
      // original access token is audience A only. Recovery must stay there.
      const other = "https://other.example/ledger";
      const b = { ...a.authority_set[0], resource: other };
      const set = (otherFirst: boolean) => {
        const refs = a.approved_audiences ?? a.authority_set.map(() => [RESOURCE]);
        as.kernel.db.prepare("UPDATE missions SET authority_set_json = ?, authority_hash = NULL, approved_audiences_json = ? WHERE id = ?").run(
          JSON.stringify(otherFirst ? [b, ...a.authority_set] : [...a.authority_set, b]),
          JSON.stringify(otherFirst ? [[other], ...refs] : [...refs, [other]]), id,
        );
      };
      for (const otherFirst of [false, true]) {
        set(otherFirst);
        const retry = await recover();
        expect(retry).toMatchObject({ status: 200, access_token: first.access_token, authorization_details: payload.authorization_details });
        expect(count()).toBe(a.derivation_count);
      }
      const remove = (action: string) => as.kernel.contain(id, {
        event: containEvent(crypto.randomUUID()), remove: [{ resource: RESOURCE, actions: [action] }],
      });
      remove("payments:remittance.send");
      const narrowed = await recover();
      expect(narrowed.status, JSON.stringify(narrowed)).toBe(200);
      const replacement = decodeJwt(narrowed.access_token as string);
      expect(replacement.aud).toBe(RESOURCE);
      expect(narrowed).toMatchObject({ authorization_details: replacement.authorization_details });
      expect(JSON.stringify(replacement.authorization_details)).not.toContain("remittance.send");
      expect((await recover()).access_token).toBe(narrowed.access_token);
      expect(count()).toBe(a.derivation_count + 1);
      remove("payments:invoice.read");
      expect(await recover()).toMatchObject({ status: 400, error: "invalid_target" });
      expect(count()).toBe(a.derivation_count + 1);
    });
  });

  it("a recovered delivery of the completed operation carries a fresh refresh token of the successor's lineage and stores none with the delivery: the stored access token is returned counting nothing, a fresh one once it has expired counts one, and each refresh token refreshes the successor (@spec expansion#creation-recovery, #2095, D1379, N-Q11)", async () => {
    const { pred, creationRequestId, code } = await openDeferral();
    // The approval fixture's session runs on the real clock; the completion
    // and its recovery run at a fixed instant, one second after the
    // predecessor's token.
    await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
      approveDeferral(code);
      const completed = await read(await pollExpansion(code));
      expect(completed.status, JSON.stringify(completed)).toBe(200);
      const successorId = completed.mission_id as string;
      const successorGrant = as.kernel.get(successorId)?.grant_id as string;
      const missions = as.kernel.allMissions().length;
      const count = () => as.kernel.get(successorId)?.derivation_count as number;
      const delivered = count();
      const retained = () => JSON.stringify(as.creationIdempotency.find("ap-agent", creationRequestId));

      // The delivered access token is still valid: the retry returns it with
      // a refresh token no earlier response delivered, counting nothing.
      const replayed = await initiate(pred.accessToken, creationRequestId, "deferred");
      expect(replayed.status, JSON.stringify(replayed)).toBe(200);
      expect(replayed.access_token).toBe(completed.access_token);
      expect(typeof replayed.refresh_token).toBe("string");
      expect(replayed.refresh_token).not.toBe(completed.refresh_token);
      expect((await storedRefreshToken(replayed.refresh_token as string))?.grantId).toBe(successorGrant);
      expect(count()).toBe(delivered);

      // The delivered access token has expired: the retry mints a fresh one
      // for the same successor, ordinary issuance counting one; its refresh
      // token is fresh again and counts nothing.
      as.creationIdempotency.recordDelivery("ap-agent", creationRequestId, {
        mode: "deferred",
        access_token: completed.access_token as string,
        exp: 0,
      });
      const reminted = await initiate(pred.accessToken, creationRequestId, "deferred");
      expect(reminted.status, JSON.stringify(reminted)).toBe(200);
      expect(reminted.access_token).not.toBe(completed.access_token);
      expect((decodeJwt(reminted.access_token as string) as { mission: { id: string } }).mission.id).toBe(successorId);
      expect(typeof reminted.refresh_token).toBe("string");
      expect(new Set([completed.refresh_token, replayed.refresh_token, reminted.refresh_token]).size).toBe(3);
      expect((await storedRefreshToken(reminted.refresh_token as string))?.grantId).toBe(successorGrant);
      expect(count()).toBe(delivered + 1);
      expect(as.kernel.allMissions().length).toBe(missions);

      // The retained operation holds no refresh token, so none is replayed.
      for (const rt of [completed.refresh_token, replayed.refresh_token, reminted.refresh_token]) {
        expect(retained()).not.toContain(rt as string);
      }
      for (const rt of [replayed.refresh_token, reminted.refresh_token]) {
        const refreshed = await read(await refreshLineage(rt as string));
        expect(refreshed.status, JSON.stringify(refreshed)).toBe(200);
        expect((decodeJwt(refreshed.access_token as string) as { mission: { id: string } }).mission.id).toBe(successorId);
      }
    });
  });

  it("once the completing poll supersedes the predecessor, a refresh of the predecessor's lineage is refused invalid_grant with mission_error superseded, issuing and counting nothing, while the successor's own lineage refreshes under the successor (@spec expansion#completion-modes, expansion#superseded-state, #2095, D1379, N-Q12)", async () => {
    const { pred, code } = await openDeferral();
    await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
      approveDeferral(code);
      const completed = await read(await pollExpansion(code));
      expect(completed.status, JSON.stringify(completed)).toBe(200);
      const successorId = completed.mission_id as string;
      expect(as.kernel.get(pred.missionId)?.termination).toMatchObject({ reason: "superseded", successor: successorId });
      const predecessorCount = as.kernel.get(pred.missionId)?.derivation_count;
      const successorCount = as.kernel.get(successorId)?.derivation_count as number;

      const refused = await read(await refreshLineage(pred.refreshToken));
      expect(refused.status, JSON.stringify(refused)).toBe(400);
      expect(refused.error).toBe("invalid_grant");
      expect(refused.mission_error).toBe("superseded");
      expect(refused.access_token).toBeUndefined();
      expect(refused.refresh_token).toBeUndefined();
      expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(predecessorCount);

      const refreshed = await read(await refreshLineage(completed.refresh_token as string));
      expect(refreshed.status, JSON.stringify(refreshed)).toBe(200);
      expect(decodeJwt(refreshed.access_token as string).mission).toMatchObject({ id: successorId, predecessor: pred.missionId });
      expect(as.kernel.get(successorId)?.derivation_count).toBe(successorCount + 1);
    });
  });

  it("the recovery of a completed operation whose successor's stored lifecycle cannot be read is refused 503 temporarily_unavailable to the successor's own client with neither Mission member and no token; a successor recorded under another client is refused invalid_request before its lifecycle is read, never the 503; once restored, the recovery delivers (@spec mission-base#gating, expansion#creation-recovery, #2095, D1378, D1415)", async () => {
    const { pred, creationRequestId, code } = await openDeferral();
    await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
      approveDeferral(code);
      const completed = await read(await pollExpansion(code));
      expect(completed.status, JSON.stringify(completed)).toBe(200);
      const successorId = completed.mission_id as string;
      const corrupt = as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?");
      try {
        corrupt.run("{not json", successorId);
        const own = await initiate(pred.accessToken, creationRequestId, "deferred");
        expect(own.status, JSON.stringify(own)).toBe(503);
        expect(own.error).toBe("temporarily_unavailable");
        for (const member of ["mission_error", "mission_refusal", "access_token", "refresh_token"]) {
          expect(own, member).not.toHaveProperty(member);
        }
        as.kernel.db.prepare("UPDATE missions SET client_id = ? WHERE id = ?").run(CARRY_ACTOR, successorId);
        const other = await initiate(pred.accessToken, creationRequestId, "deferred");
        expect(other.status, JSON.stringify(other)).toBe(400);
        expect(other.error).toBe("invalid_request");
        expect(other.error_description).toBe("acting client is not the mission client");
        for (const member of ["mission_error", "mission_refusal", "access_token", "refresh_token"]) {
          expect(other, member).not.toHaveProperty(member);
        }
      } finally {
        as.kernel.db
          .prepare("UPDATE missions SET state = 'active', termination_json = NULL, client_id = 'ap-agent' WHERE id = ?")
          .run(successorId);
      }
      const recovered = await initiate(pred.accessToken, creationRequestId, "deferred");
      expect(recovered.status, JSON.stringify(recovered)).toBe(200);
      expect(recovered.access_token).toBe(completed.access_token);
    });
  });

  it("refuses a token exchange carrying a deferral_code with invalid_request naming the deferred grant, and completes the deferral on the deferred grant", async () => {
    const { pred, code } = await openDeferral();
    approveDeferral(code);
    const viaExchange = await read(
      await tokenRequest({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        deferral_code: code,
      }),
    );
    expect(viaExchange.status, JSON.stringify(viaExchange)).toBe(400);
    expect(viaExchange.error).toBe("invalid_request");
    expect(viaExchange.error_description).toContain(DEFERRED_GRANT_TYPE);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    const polled = await read(await pollExpansion(code));
    expect(polled.status, JSON.stringify(polled)).toBe(200);
    expect(as.kernel.get(pred.missionId)?.termination?.successor).toBe(polled.mission_id);
  });

  it("answers a poll under another key with invalid_dpop_proof and a poll by another client as an unknown code, leaving the deferral redeemable", async () => {
    const { pred, code } = await openDeferral();
    approveDeferral(code);
    const otherKey = await read(await tokenRequestWithDpop(carryDpop, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code }));
    expect(otherKey.status, JSON.stringify(otherKey)).toBe(400);
    expect(otherKey.error).toBe("invalid_dpop_proof");
    const otherClient = await read(
      await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, dpopKeys, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code }),
    );
    expect(otherClient.status, JSON.stringify(otherClient)).toBe(400);
    expect(otherClient.error).toBe("invalid_grant");
    // Answered exactly as an unknown code is, so the refusal discloses nothing.
    const unknown = await read(
      await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, dpopKeys, {
        grant_type: DEFERRED_GRANT_TYPE,
        deferral_code: `xdfr_${"A".repeat(24)}`,
      }),
    );
    expect(otherClient).toEqual(unknown);
    // The client check precedes the key check (#1357): another client under
    // another key still gets the unknown code's answer.
    const otherClientOtherKey = await read(
      await requestAs(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey, carryDpop, {
        grant_type: DEFERRED_GRANT_TYPE,
        deferral_code: code,
      }),
    );
    expect(otherClientOtherKey).toEqual(unknown);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    const polled = await read(await pollExpansion(code));
    expect(polled.status, JSON.stringify(polled)).toBe(200);
  });

  it("refuses to assemble a deferred expansion without the revocation endpoint its cancellation needs", async () => {
    await expect(
      buildAuthorizationServer({
        issuer: "http://localhost:14489",
        capabilities: new Set(ALL_PROVIDER_CAPABILITIES.filter((c) => c !== "token-revocation")),
      }),
    ).rejects.toThrow(/^the expansion capability's deferred completion needs the RFC 7009 revocation endpoint, served by token-revocation/);
  });

  it("assembles a deferred expansion under the Mission Record policy with token-revocation off, which serves the revocation endpoint its cancellation needs (@spec mission-base#lifecycle, D1460)", async () => {
    const built = buildAuthorizationServer({
      issuer: "http://localhost:14306",
      capabilities: new Set(ALL_PROVIDER_CAPABILITIES.filter((c) => c !== "token-revocation")),
      missionRecords: {
        clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
        operators: [{ id: "expansion-assembly-operator", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
      },
    });
    await expect(built).resolves.toBeDefined();
    const assembled = await built;
    expect(assembled.capabilities?.has("token-revocation")).toBe(false);
    expect(assembled.servedCapabilities.has("token-revocation")).toBe(true);
    expect(assembled.expansionDeferrals).toBeDefined();
  });

  it("advertises the deferred token response and the deferral-code revocation token type", async () => {
    const meta = (await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    expect(meta.deferred_token_response_supported).toBe(true);
    expect(meta.grant_types_supported).toContain(DEFERRED_GRANT_TYPE);
    expect(meta.revocation_endpoint_token_type_values_supported).toContain(DEFERRAL_CODE_TOKEN_TYPE);
  });

  for (const approved of [false, true]) {
    it(`cancels a ${approved ? "approved" : "pending"} deferral at the revocation endpoint: its next poll answers access_denied and no successor exists`, async () => {
      const { pred, code } = await openDeferral();
      if (approved) approveDeferral(code);
      const missionCountBefore = as.kernel.allMissions().length;
      const revoked = await revokeDeferral(code);
      expect(revoked.status).toBe(200);
      const polled = await read(await pollExpansion(code));
      expect(polled.status, JSON.stringify(polled)).toBe(400);
      expect(polled.error).toBe("access_denied");
      expect(polled.access_token).toBeUndefined();
      expect(as.kernel.allMissions().length).toBe(missionCountBefore);
      expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    });
  }

  it("releases nothing for a cancelled operation: a same-fingerprint retry returns the same deferral, whose poll answers access_denied, and a new operation on the predecessor opens its own deferral (@spec expansion#creation-reservation, D1460)", async () => {
    const { pred, creationRequestId, code } = await openDeferral();
    expect((await revokeDeferral(code)).status).toBe(200);
    const missionCountBefore = as.kernel.allMissions().length;
    const retried = await initiate(pred.accessToken, creationRequestId, "deferred");
    expect(retried.error, JSON.stringify(retried)).toBe("authorization_pending");
    expect(retried.deferral_code).toBe(code);
    const polled = await read(await pollExpansion(code));
    expect(polled.error, JSON.stringify(polled)).toBe("access_denied");
    expect(polled.access_token).toBeUndefined();
    const fresh = await initiate(pred.accessToken, crypto.randomUUID(), "deferred");
    expect(fresh.error, JSON.stringify(fresh)).toBe("authorization_pending");
    expect(fresh.deferral_code).not.toBe(code);
    expect(as.kernel.allMissions().length).toBe(missionCountBefore);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
  });

  it("serializes a cancellation with the release: a revocation that lands while the released completion's token is minted changes nothing, and the poll delivers the successor (@spec expansion#completion-modes, deferred-approval#state-machine, D1460)", async () => {
    const { pred, code } = await openDeferral();
    approveDeferral(code);
    // The completing poll activates the successor and releases it before
    // the mint; the revocation completes inside that mint's AccessToken#save.
    const save = as.provider.AccessToken.prototype.save as (...a: unknown[]) => Promise<unknown>;
    let revoked: number | undefined;
    const tokens = as.provider.AccessToken.prototype as unknown as { save: (...a: unknown[]) => Promise<unknown> };
    const held = vi.spyOn(tokens, "save").mockImplementationOnce(async function (this: unknown, ...args: unknown[]) {
      revoked = (await revokeDeferral(code)).status;
      return save.apply(this, args);
    });
    let completed: Awaited<ReturnType<typeof read>>;
    try {
      completed = await read(await pollExpansion(code));
    } finally {
      held.mockRestore();
    }
    expect(revoked).toBe(200);
    expect(completed.status, JSON.stringify(completed)).toBe(200);
    expect(typeof completed.access_token).toBe("string");
    expect(as.kernel.get(completed.mission_id as string)?.state).toBe("active");
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
    const again = await read(await pollExpansion(code));
    expect(again.error, JSON.stringify(again)).toBe("invalid_grant");
  });

  it("leaves a deferral unchanged when another client revokes its code, and answers 200", async () => {
    const { code } = await openDeferral();
    const revoked = await revokeDeferral(code, await assertionFor(CARRY_ACTOR, `${CARRY_ACTOR}-auth`, carryActorKey));
    expect(revoked.status).toBe(200);
    const polled = await read(await pollExpansion(code));
    expect(polled.status, JSON.stringify(polled)).toBe(400);
    expect(polled.error).toBe("authorization_pending");
  });

  it("leaves a completed deferral and its successor unchanged when the code is revoked after delivery", async () => {
    const { code } = await openDeferral();
    approveDeferral(code);
    const completed = await read(await pollExpansion(code));
    expect(completed.status, JSON.stringify(completed)).toBe(200);
    const revoked = await revokeDeferral(code);
    expect(revoked.status).toBe(200);
    expect(as.kernel.get(completed.mission_id as string)?.state).toBe("active");
    const again = await read(await pollExpansion(code));
    expect(again.status, JSON.stringify(again)).toBe(400);
    expect(again.error).toBe("invalid_grant");
  });

  it("treats a completion committed but never delivered as redeemed and then cancelled: the poll after the revocation answers access_denied, not the token", async () => {
    const { pred, code } = await openDeferral();
    approveDeferral(code);
    // FAILPOINT, as in round 5: publication throws right after the activation
    // transaction commits, before the completion is released.
    const kernelAny = as.kernel as unknown as {
      opts: { onLifecycleCommit?: (c: { id: string; event_id?: string; committed_at: string }) => void };
    };
    const realHook = kernelAny.opts.onLifecycleCommit;
    kernelAny.opts.onLifecycleCommit = () => {
      throw new Error("failpoint: crash before publication");
    };
    try {
      const first = await pollExpansion(code);
      expect(first.status).not.toBe(200);
    } finally {
      kernelAny.opts.onLifecycleCommit = realHook;
    }
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
    try {
      const revoked = await revokeDeferral(code);
      expect(revoked.status).toBe(200);
      const polled = await read(await pollExpansion(code));
      expect(polled.status, JSON.stringify(polled)).toBe(400);
      expect(polled.error).toBe("access_denied");
      expect(polled.access_token).toBeUndefined();
    } finally {
      // Drain the crash window's pending events so later tests start clean.
      as.kernel.publishPendingCommits();
    }
  });

  it("a cancellation that reaches an approved deferral at its completion's redemption compare-and-set wins: the poll answers access_denied, no successor is created, and the existing Mission stays active (@spec deferred-approval#approved-pending, D1460)", async () => {
    const { pred, code } = await openDeferral();
    approveDeferral(code);
    const store = as.expansionDeferrals;
    const clientId = (as.kernel.db.prepare("SELECT client_id FROM expansion_deferrals WHERE deferral_code = ?").get(code) as { client_id: string })
      .client_id;
    const redeem = store.redeem.bind(store);
    let cancelled: boolean | undefined;
    const raced = vi.spyOn(store, "redeem").mockImplementationOnce((deferralCode, activation) => {
      cancelled = store.cancel(deferralCode, clientId);
      return redeem(deferralCode, activation);
    });
    const missionCountBefore = as.kernel.allMissions().length;
    let polled: Awaited<ReturnType<typeof read>>;
    try {
      polled = await read(await pollExpansion(code));
    } finally {
      raced.mockRestore();
    }
    expect(cancelled).toBe(true);
    expect(polled.status, JSON.stringify(polled)).toBe(400);
    expect(polled.error).toBe("access_denied");
    expect(polled.access_token).toBeUndefined();
    expect(as.kernel.allMissions().length).toBe(missionCountBefore);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
  });

  it("a cancellation after a completion committed but before its release leaves the existing Mission's supersession and the successor standing: the successor stays reachable through the same-fingerprint retry, so it is not otherwise unreachable and is not ended (@spec deferred-approval#approved-pending, expansion#creation-recovery, D1460)", async () => {
    const { pred, creationRequestId, code } = await openDeferral();
    approveDeferral(code);
    const kernelAny = as.kernel as unknown as {
      opts: { onLifecycleCommit?: ((c: { id: string; event_id?: string; committed_at: string }) => void) | undefined };
    };
    const realHook = kernelAny.opts.onLifecycleCommit;
    kernelAny.opts.onLifecycleCommit = () => {
      throw new Error("failpoint: crash before publication");
    };
    try {
      expect((await pollExpansion(code)).status).not.toBe(200);
    } finally {
      kernelAny.opts.onLifecycleCommit = realHook;
    }
    try {
      const approvalEventId = (as.kernel.db.prepare("SELECT approval_event_id FROM expansion_deferrals WHERE deferral_code = ?").get(code) as {
        approval_event_id: string;
      }).approval_event_id;
      const successor = as.kernel.successorByApprovalEvent(pred.missionId, approvalEventId);
      expect(successor?.state).toBe("active");
      expect((await revokeDeferral(code)).status).toBe(200);
      expect((await read(await pollExpansion(code))).error).toBe("access_denied");
      expect(as.kernel.get(successor?.id as string)?.state).toBe("active");
      expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
      const retried = await initiate(pred.accessToken, creationRequestId, "deferred");
      expect(retried.status, JSON.stringify(retried)).toBe(200);
      expect(retried.mission_id).toBe(successor?.id);
      expect(typeof retried.access_token).toBe("string");
    } finally {
      as.kernel.publishPendingCommits();
    }
  });
  },
);
}

describe("the per-predecessor, per-client expansion rate limit (@spec expansion#policy-probing, #1177)", () => {
  it("refuses an authorized client's expansion requests for one predecessor beyond the bound with 429 temporarily_unavailable and Retry-After, whatever each would answer; another predecessor is unaffected", async () => {
    const { max } = as.expansionRateLimiter;
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const wide = ["payments:invoice.read", "payments:remittance.send"];
    // A refusal counts: a non-widening request answers nothing_to_expand.
    const narrow = await expandViaExchange(pred.accessToken, "Read invoices only", ["payments:invoice.read"]);
    expect(((await narrow.json()) as { mission_denial_reason?: string }).mission_denial_reason).toBe("nothing_to_expand");
    // So do the request that opens the deferral and every retry that recovers it.
    const creationRequestId = crypto.randomUUID();
    for (let i = 1; i < max; i++) {
      const res = await expandViaExchange(pred.accessToken, "Widen to add remittance", wide, creationRequestId);
      const body = (await res.json()) as { error?: string };
      expect(body.error, `request ${i + 1}: ${JSON.stringify(body)}`).toBe("authorization_pending");
    }
    const beyond = await expandViaExchange(pred.accessToken, "Widen to add remittance", wide, creationRequestId);
    const bb = (await beyond.json()) as { error?: string; deferral_code?: string };
    expect(beyond.status, JSON.stringify(bb)).toBe(429);
    expect(bb.error).toBe("temporarily_unavailable");
    expect(bb.deferral_code).toBeUndefined();
    // The wait is the limiter's own: until the first counted request leaves
    // the window, not the provider's default for a transient refusal.
    const retryAfter = Number(beyond.headers.get("retry-after"));
    expect(retryAfter).toBeGreaterThan(as.expansionRateLimiter.windowSeconds - 60);
    expect(retryAfter).toBeLessThanOrEqual(as.expansionRateLimiter.windowSeconds);
    expect(beyond.headers.get("cache-control")).toBe("no-store");

    const other = await issuePredecessor(["payments:invoice.read"]);
    const fresh = await expandViaExchange(other.accessToken, "Widen to add remittance", wide);
    expect(((await fresh.json()) as { error?: string }).error).toBe("authorization_pending");
  });
});

describe("the release fence on the expansion deferral's deferred grant and its recovery (@spec mission#issuance-gating, #250)", () => {
  const WIDE = ["payments:invoice.read", "payments:remittance.send"];
  const GOAL = "Widen to add remittance";
  const read = async (res: Response) => ({ status: res.status, body: (await res.json()) as Record<string, unknown> });

  /** A widening expansion of a fresh predecessor, deferred and approved. */
  async function approvedExpansion() {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const creationRequestId = crypto.randomUUID();
    const opened = await read(await expandViaExchange(pred.accessToken, GOAL, WIDE, creationRequestId));
    expect(opened.body.error, JSON.stringify(opened.body)).toBe("authorization_pending");
    const code = opened.body.deferral_code as string;
    approveDeferral(code);
    return { pred, creationRequestId, code };
  }

  it("expansion deferral: a poll whose successor is revoked after the save-time gate and the signature is refused invalid_grant with mission_error revoked and no token member", async () => {
    const { pred, creationRequestId, code } = await approvedExpansion();
    // The poll creates the successor, then mints; this commits from inside
    // that mint's AccessToken#save(), after its gate.
    const committed = commitAtNextIssue(as, "revoke");
    let res: Awaited<ReturnType<typeof read>>;
    try {
      res = await read(await pollExpansion(code));
    } finally {
      committed.disarm();
    }
    const successorId = committed.missionId() as string;
    expect(successorId).toBeDefined();
    expect(successorId).not.toBe(pred.missionId);
    expect(as.kernel.get(successorId)?.predecessor).toBe(pred.missionId);
    expect(as.kernel.get(successorId)?.termination?.reason).toBe("revoked");
    // The activation committed, so the predecessor stays superseded.
    expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
    expectFenceRefusal(res, "access_denied");

    // Neither a later poll nor a recovering retry releases a token.
    const again = await read(await pollExpansion(code));
    expect(again.status).toBe(400);
    expect(again.body).not.toHaveProperty("access_token");
    const retry = await read(await expandViaExchange(pred.accessToken, GOAL, WIDE, creationRequestId));
    expect(retry.status).toBe(400);
    expect(retry.body.error).toBe("invalid_request");
    expect(retry.body.mission_error).toBe("revoked");
    expect(retry.body).not.toHaveProperty("access_token");
  });

  it("expansion recovery: a retry of a completed expansion whose successor was revoked before the retry is refused invalid_request with mission_error revoked and no token member", async () => {
    const { pred, creationRequestId, code } = await approvedExpansion();
    const delivered = await read(await pollExpansion(code));
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    const successorId = delivered.body.mission_id as string;
    as.kernel.transition(successorId, "revoke");
    // recoverExpansion's own successor-state check refuses this retry before
    // any 200 exists, so the release fence is not what refuses it.
    const res = await read(await expandViaExchange(pred.accessToken, GOAL, WIDE, creationRequestId));
    expect(as.kernel.get(successorId)?.termination?.reason).toBe("revoked");
    expectFenceRefusal(res, "invalid_request");
  });

  it("expansion recovery: the stored successor token served again to a retry is refused invalid_request with mission_error revoked and no token member when the successor is revoked while the request-path drain runs", async () => {
    const { pred, creationRequestId, code } = await approvedExpansion();
    const delivered = await read(await pollExpansion(code));
    expect(delivered.status, JSON.stringify(delivered.body)).toBe(200);
    const successorId = delivered.body.mission_id as string;
    // The stored token is served with no save(), so the commit rides the drain.
    const committed = commitDuringDrain(as, "revoke", () => successorId);
    let res: Awaited<ReturnType<typeof read>>;
    try {
      res = await read(await expandViaExchange(pred.accessToken, GOAL, WIDE, creationRequestId));
    } finally {
      committed.disarm();
    }
    expect(committed.missionId()).toBe(successorId);
    expect(as.kernel.get(successorId)?.termination?.reason).toBe("revoked");
    expectFenceRefusal(res, "invalid_request");
  });
});

describe("an Expansion's approval event identifier is allocated at the decision and persisted, never computed from the deferral code its client holds (@spec commitments#disclosure, mission#approval-event, expansion#completion-modes, D1478)", () => {
  const WIDE = ["payments:invoice.read", "payments:remittance.send"];

  /** Bob's approval of `code` on its decision surface, under `revision`. */
  const postDecision = async (code: string, headers: Record<string, string>, revision: string | null) => {
    const decision = await fetch(`${ISSUER}/expansions/deferrals/${code}/decide`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ decision: "approve", render_revision: revision }),
    });
    return { status: decision.status, body: (await decision.json()) as { approval_event_id?: string; state?: string; error?: string } };
  };

  /** Render the deferral's approval page as Bob and approve it: the decision and a retry of the same decision. */
  const decideThroughPage = async (code: string) => {
    const headers = floorApprovalHeaders(FLOOR_SESSIONS, code, "");
    const page = await fetch(`${ISSUER}/expansions/deferrals/${code}`, { headers: { cookie: headers.cookie as string } });
    expect(page.status, await page.clone().text()).toBe(200);
    const revision = page.headers.get("x-approval-render-revision");
    return { ...(await postDecision(code, headers, revision)), retry: () => postDecision(code, headers, revision) };
  };

  /** Complete `code`'s first poll under a failpoint after the activation commits and before its release: a crash window. */
  const pollIntoCrashWindow = async (code: string) => {
    const kernelAny = as.kernel as unknown as {
      opts: { onLifecycleCommit?: ((c: { id: string; event_id?: string; committed_at: string }) => void) | undefined };
    };
    const realHook = kernelAny.opts.onLifecycleCommit;
    kernelAny.opts.onLifecycleCommit = () => {
      throw new Error("failpoint: crash before publication");
    };
    try {
      expect((await pollExpansion(code)).status).not.toBe(200);
    } finally {
      kernelAny.opts.onLifecycleCommit = realHook;
    }
    expect(as.kernel.db.prepare("SELECT redeemed, completion_released FROM expansion_deferrals WHERE deferral_code = ?").get(code)).toEqual({
      redeemed: 1,
      completion_released: 0,
    });
  };

  it("the decision answers an approval_event_id that neither is nor contains the deferral code, and the successor carries exactly it", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const code = ((await (await expandViaExchange(pred.accessToken, "Widen to add remittance", WIDE)).json()) as { deferral_code: string })
      .deferral_code;
    const decided = await decideThroughPage(code);
    expect(decided.status, JSON.stringify(decided.body)).toBe(200);
    const approvalEventId = decided.body.approval_event_id as string;
    expect(approvalEventId.startsWith("apev_"), approvalEventId).toBe(true);
    expect(approvalEventId).not.toBe(`apev_${code}`);
    expect(approvalEventId).not.toContain(code);
    expect(approvalEventId).not.toContain(code.slice("xdfr_".length));
    const done = await pollExpansion(code);
    const body = (await done.json()) as { mission_id?: string };
    expect(done.status, JSON.stringify(body)).toBe(200);
    expect(as.kernel.get(body.mission_id as string)?.approval_event_id).toBe(approvalEventId);
    expect(as.kernel.findByApprovalEvent(approvalEventId)?.id).toBe(body.mission_id);
  });

  it("two Expansion decisions answer two distinct approval_event_id values, neither containing its own deferral code or the other's", async () => {
    const decide = async (goal: string) => {
      const pred = await issuePredecessor(["payments:invoice.read"]);
      const code = ((await (await expandViaExchange(pred.accessToken, goal, WIDE)).json()) as { deferral_code: string }).deferral_code;
      const decided = await decideThroughPage(code);
      expect(decided.status, JSON.stringify(decided.body)).toBe(200);
      return { code, approvalEventId: decided.body.approval_event_id as string };
    };
    const first = await decide("Widen to add remittance, first");
    const second = await decide("Widen to add remittance, second");
    expect(first.code).not.toBe(second.code);
    expect(first.approvalEventId).not.toBe(second.approvalEventId);
    for (const id of [first.approvalEventId, second.approvalEventId]) {
      expect(id.startsWith("apev_"), id).toBe(true);
      for (const code of [first.code, second.code]) {
        expect(id).not.toContain(code);
        expect(id).not.toContain(code.slice("xdfr_".length));
      }
    }
  });

  it("a recovered completion and a retried initiation return the successor under the identifier the decision answered; a retried decision is refused and changes nothing", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const creationRequestId = crypto.randomUUID();
    const goal = "Widen to add remittance, recovered";
    const code = ((await (await expandViaExchange(pred.accessToken, goal, WIDE, creationRequestId)).json()) as { deferral_code: string })
      .deferral_code;
    const decided = await decideThroughPage(code);
    expect(decided.status, JSON.stringify(decided.body)).toBe(200);
    const approvalEventId = decided.body.approval_event_id as string;
    const again = await decided.retry();
    expect(again.status, JSON.stringify(again.body)).not.toBe(200);
    expect(again.body.approval_event_id).toBeUndefined();
    await pollIntoCrashWindow(code);
    const successor = as.kernel.successorByApprovalEvent(pred.missionId, approvalEventId);
    expect(successor).toBeDefined();
    const recovered = await pollExpansion(code);
    const recoveredBody = (await recovered.json()) as { mission_id?: string };
    expect(recovered.status, JSON.stringify(recoveredBody)).toBe(200);
    expect(recoveredBody.mission_id).toBe(successor?.id);
    expect(as.kernel.get(recoveredBody.mission_id as string)?.approval_event_id).toBe(approvalEventId);
    const retried = await expandViaExchange(pred.accessToken, goal, WIDE, creationRequestId);
    const retriedBody = (await retried.json()) as { mission_id?: string };
    expect(retried.status, JSON.stringify(retriedBody)).toBe(200);
    expect(retriedBody.mission_id).toBe(successor?.id);
    expect(as.kernel.get(retriedBody.mission_id as string)?.approval_event_id).toBe(approvalEventId);
    expect(as.expansionDeferrals.retainedCommittedExpansions().find((r) => r.deferralCode === code)?.approvalEventId).toBe(approvalEventId);
  });

  it("control: a deferral approved under the stored old form, apev_ and its code, completes, recovers and is found under that form, which nothing rewrites", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const code = ((await (await expandViaExchange(pred.accessToken, "Widen to add remittance, old form", WIDE)).json()) as { deferral_code: string })
      .deferral_code;
    const legacy = `apev_${code}`;
    as.expansionDeferrals.approve(code, {
      approver: { iss: ISSUER, sub: "bob" },
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId: legacy,
      approvedUntil: FAR_EXP,
    });
    await pollIntoCrashWindow(code);
    const recovered = await pollExpansion(code);
    const body = (await recovered.json()) as { mission_id?: string };
    expect(recovered.status, JSON.stringify(body)).toBe(200);
    expect(as.kernel.get(body.mission_id as string)?.approval_event_id).toBe(legacy);
    expect(as.kernel.findByApprovalEvent(legacy)?.id).toBe(body.mission_id);
    expect(as.kernel.successorByApprovalEvent(pred.missionId, legacy)?.id).toBe(body.mission_id);
    expect(as.expansionDeferrals.retainedCommittedExpansions().find((r) => r.deferralCode === code)?.approvalEventId).toBe(legacy);
  });
});

/** The AROP deferrals the deployment has opened. */
const aropDeferrals = (): number => (as.deferrals.db.prepare("SELECT COUNT(*) AS n FROM deferrals").get() as { n: number }).n;

/** An AROP deferred grant initiation for the whole of `missionId`'s Authority Set. */
const aropInitiation = (missionId: string): Record<string, string> => ({
  grant_type: DEFERRED_GRANT_TYPE,
  deferred_authorization: JSON.stringify({ mission_id: missionId, requested: as.kernel.get(missionId)?.authority_set }),
});

describe("an AROP deferred grant request without a DPoP proof is refused invalid_dpop_proof, taking nothing (@spec RFC 9449 Section 4.3, DTR -00 Section 10.1, D1419 (5), D1478)", () => {
  it("an initiation without a proof is refused invalid_dpop_proof with neither Mission member, opening no deferral; the same initiation with a proof then defers", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const before = aropDeferrals();
    const refused = await tokenRequestOnce(ISSUER, aropInitiation(pred.missionId), await clientAssertion(), null);
    const body = (await refused.json()) as Record<string, unknown>;
    expect(refused.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_dpop_proof");
    expect(Object.keys(body).sort()).toEqual([...BARE_REFUSAL_MEMBERS]);
    expect(aropDeferrals()).toBe(before);
    const deferred = await tokenRequest(aropInitiation(pred.missionId));
    const deferredBody = (await deferred.json()) as { error?: string; deferral_code?: string };
    expect(deferred.status, JSON.stringify(deferredBody)).toBe(400);
    expect(deferredBody.error).toBe("authorization_pending");
    expect(typeof deferredBody.deferral_code).toBe("string");
    expect(aropDeferrals()).toBe(before + 1);
  });

  it("a poll without a proof is refused invalid_dpop_proof with neither Mission member, leaving the approved deferral unredeemed and counting no derivation; the same poll under the opening key then delivers", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const opened = (await (await tokenRequest(aropInitiation(pred.missionId))).json()) as { deferral_code: string };
    const code = opened.deferral_code;
    as.deferrals.approve(code, FAR_EXP);
    const redeemed = () =>
      (as.deferrals.db.prepare("SELECT redeemed FROM deferrals WHERE deferral_code = ?").get(code) as { redeemed: number }).redeemed;
    const count = as.kernel.get(pred.missionId)?.derivation_count;
    const refused = await tokenRequestOnce(ISSUER, { grant_type: DEFERRED_GRANT_TYPE, deferral_code: code }, await clientAssertion(), null);
    const body = (await refused.json()) as Record<string, unknown>;
    expect(refused.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_dpop_proof");
    expect(Object.keys(body).sort()).toEqual([...BARE_REFUSAL_MEMBERS]);
    expect(redeemed()).toBe(0);
    expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(count);
    const delivered = await tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
    const deliveredBody = (await delivered.json()) as { access_token?: string };
    expect(delivered.status, JSON.stringify(deliveredBody)).toBe(200);
    expect(typeof deliveredBody.access_token).toBe("string");
    expect(redeemed()).toBe(1);
  });
});

describe("a DPoP nonce challenge at the token endpoint takes nothing, and the retry with its nonce succeeds (@spec RFC 9449 Section 8, mission-base#gating, mission#error-mapping, child-delegation#request-processing, expansion#verification-order, D1470)", () => {
  onNonceAssembly();
  const sendProof = async (params: Record<string, string>, proof: string): Promise<Response> =>
    tokenRequestOnce(ISSUER, params, await clientAssertion(), proof);
  const send = async (params: Record<string, string>, extra: Record<string, unknown>): Promise<Response> =>
    sendProof(params, await dpopProof(`${ISSUER}/token`, "POST", extra));
  const nowS = (): number => Math.floor(Date.now() / 1000);
  /**
   * A proof with no nonce, one with no nonce and an iat ten minutes old, and
   * one with a nonce that is not current: each is answered HTTP 400
   * use_dpop_nonce, with no Mission member, and a DPoP-Nonce header naming a
   * nonce the AS accepts. Returns the last nonce supplied.
   */
  const expectChallenges = async (params: Record<string, string>): Promise<string> => {
    let supplied = "";
    for (const [label, proof] of [
      ["no nonce", () => dpopProof(`${ISSUER}/token`, "POST")],
      ["no nonce and an iat outside the acceptance window", () => rawProof({ iat: nowS() - 600 })],
      ["a nonce that is not current", () => dpopProof(`${ISSUER}/token`, "POST", { nonce: "not-a-current-nonce" })],
    ] as const) {
      const res = await sendProof(params, await proof());
      const body = (await res.json()) as Record<string, unknown>;
      expect(res.status, `${label}: ${JSON.stringify(body)}`).toBe(400);
      expect(body.error, label).toBe("use_dpop_nonce");
      expect(Object.keys(body).sort(), label).toEqual([...BARE_REFUSAL_MEMBERS]);
      const nonce = res.headers.get("dpop-nonce");
      expect(nonce, label).toBeTruthy();
      expect(instance(as.provider).DPoPNonces?.checkChallenge(nonce as string), label).toBe(true);
      supplied = nonce as string;
    }
    return supplied;
  };

  it("a Mission authorization code is left unconsumed by every challenge, and the retry with the supplied nonce redeems it, once", async () => {
    const { code, verifier } = await approvedCode(["payments:invoice.read"]);
    const params = { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: verifier, resource: RESOURCE };
    const nonce = await expectChallenges(params);
    const stored = (await as.provider.AuthorizationCode.find(code, { ignoreExpiration: true })) as { consumed?: unknown } | undefined;
    expect(stored).toBeDefined();
    expect(stored?.consumed).toBeFalsy();
    const ok = await send(params, { nonce });
    const body = (await ok.json()) as { access_token?: string; error?: string };
    expect(ok.status, JSON.stringify(body)).toBe(200);
    const missionId = (decodeJwt(body.access_token as string) as { mission: { id: string } }).mission.id;
    expect(as.kernel.get(missionId)?.state).toBe("active");
    const again = await send(params, { nonce });
    expect(again.status).toBe(400);
    expect(((await again.json()) as { error?: string }).error).toBe("invalid_grant");
  });

  it("a refresh is neither rotated nor revoked by any challenge, and the retry with the supplied nonce refreshes", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const params = { grant_type: "refresh_token", refresh_token: pred.refreshToken };
    const nonce = await expectChallenges(params);
    const stored = (await as.provider.RefreshToken.find(pred.refreshToken)) as { consumed?: unknown } | undefined;
    expect(stored).toBeDefined();
    expect(stored?.consumed).toBeFalsy();
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    const ok = await send(params, { nonce });
    const body = (await ok.json()) as { access_token?: string };
    expect(ok.status, JSON.stringify(body)).toBe(200);
    expect(body.access_token).toBeTruthy();
  });

  it("a same-Mission Token Exchange is challenged with use_dpop_nonce, not invalid_dpop_proof, and the retry with the supplied nonce is issued", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const params = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
    };
    const nonce = await expectChallenges(params);
    const ok = await send(params, { nonce });
    const body = (await ok.json()) as { access_token?: string };
    expect(ok.status, JSON.stringify(body)).toBe(200);
    expect((decodeJwt(body.access_token as string) as { mission: { id: string } }).mission.id).toBe(pred.missionId);
  });

  it("a child-creation exchange is challenged with use_dpop_nonce, not invalid_dpop_proof, creating no child, and the retry with the supplied nonce creates one", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const params = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      creation_request_id: crypto.randomUUID(),
      login_hint: "alice",
      mission_intent: JSON.stringify({ intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
      authorization_details: JSON.stringify(authority(["payments:invoice.read"])),
      child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
    };
    const missions = as.kernel.allMissions().length;
    const nonce = await expectChallenges(params);
    expect(as.kernel.allMissions().length).toBe(missions);
    const ok = await send(params, { nonce });
    const body = (await ok.json()) as { mission_id?: string };
    expect(ok.status, JSON.stringify(body)).toBe(200);
    expect(as.kernel.get(body.mission_id as string)?.parent?.id).toBe(pred.missionId);
  });

  it("an expansion exchange is challenged with use_dpop_nonce, not invalid_dpop_proof, opening no deferral and counting no derivation, and the retry with the supplied nonce defers", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const WIDE = ["payments:invoice.read", "payments:remittance.send"];
    const params = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: intentJson("Widen to add remittance", WIDE),
      authorization_details: JSON.stringify(authority(WIDE)),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    };
    const count = as.kernel.get(pred.missionId)?.derivation_count;
    const missions = as.kernel.allMissions().length;
    const nonce = await expectChallenges(params);
    expect(as.kernel.get(pred.missionId)?.derivation_count).toBe(count);
    expect(as.kernel.allMissions().length).toBe(missions);
    const ok = await send(params, { nonce });
    const body = (await ok.json()) as { error?: string; deferral_code?: string };
    expect(ok.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("authorization_pending");
    expect(body.deferral_code).toBeTruthy();
  });
  it("a challenge admits no jti: the retry with the supplied nonce may carry the challenged proof's jti, and is issued", async () => {
    // The nonce check precedes jti admission (D1472), so a challenged proof
    // takes no replay-cache slot and does not spend its jti.
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const params = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: pred.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
    };
    const jti = crypto.randomUUID();
    const challenged = await sendProof(params, await rawProof({ iat: nowS(), jti }));
    expect(challenged.status).toBe(400);
    expect(((await challenged.json()) as { error?: string }).error).toBe("use_dpop_nonce");
    const nonce = challenged.headers.get("dpop-nonce") as string;
    const ok = await sendProof(params, await rawProof({ iat: nowS(), jti, nonce }));
    const body = (await ok.json()) as { access_token?: string };
    expect(ok.status, JSON.stringify(body)).toBe(200);
  });

  it("an AROP deferred grant initiation without a proof is refused invalid_dpop_proof with no DPoP-Nonce challenge, as the exchange leg answers one, opening no deferral; with a proof it is challenged, and the retry with the supplied nonce defers (D1419 (5), D1478)", async () => {
    const pred = await issuePredecessor(["payments:invoice.read"]);
    const params = aropInitiation(pred.missionId);
    const before = aropDeferrals();
    const exchangeLeg = await tokenRequestOnce(
      ISSUER,
      {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: pred.accessToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        resource: RESOURCE,
      },
      await clientAssertion(),
      null,
    );
    const customGrant = await tokenRequestOnce(ISSUER, params, await clientAssertion(), null);
    for (const [label, res] of [["the exchange leg", exchangeLeg], ["the AROP deferred grant", customGrant]] as const) {
      const body = (await res.json()) as Record<string, unknown>;
      expect(res.status, `${label}: ${JSON.stringify(body)}`).toBe(400);
      expect(body, label).toEqual({ error: "invalid_dpop_proof", error_description: "DPoP proof JWT required" });
      expect(res.headers.get("dpop-nonce"), label).toBeNull();
    }
    expect(aropDeferrals()).toBe(before);
    const nonce = await expectChallenges(params);
    expect(aropDeferrals()).toBe(before);
    const deferred = await send(params, { nonce });
    const deferredBody = (await deferred.json()) as { error?: string; deferral_code?: string };
    expect(deferred.status, JSON.stringify(deferredBody)).toBe(400);
    expect(deferredBody.error).toBe("authorization_pending");
    expect(aropDeferrals()).toBe(before + 1);
  });
});
