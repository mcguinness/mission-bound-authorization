/**
 * @spec async-delegation — the async-delegation continuation transport on the real
 * /token endpoint.
 *
 * An acting client presents a base mission ACCESS token (RFC 8693 subject_token,
 * subject_token_type = access_token) with request_refresh_token=true and receives an
 * initial DPoP-bound access token AND a rotated, sender-constrained refresh token,
 * both bound to a NEW per-delegation Grant tracked in the DelegationFamilyStore.
 * Refresh redemption is ordinary native grant_type=refresh_token.
 *
 * Guardrails proven here:
 *   1. per-delegation grant isolation — an async-family RT reuse wipe leaves the
 *      Mission's code-flow refresh token and child-creation working;
 *   2. single count — derivation_count rises by exactly 1 across issuance + N
 *      refreshes; an ordinary code-flow refresh still increments;
 *   3. refreshed access tokens stay audienced to the target;
 *   4. addResourceScope(target) present (else refresh filters the scope empty);
 *   5. the refresh token is sender-constrained (a fresh DPoP proof per refresh; a
 *      wrong key fails jkt verification);
 *   6. request_refresh_token survives token-endpoint param stripping (a successful
 *      async issuance IS the survival proof: absent the flag the ICA path would run);
 *   7. mandatory rotation — a consumed-RT retry trips reuse detection, killing THIS
 *      family only;
 *   plus absolute-lifetime clamping and family revocation on terminal lifecycle paths.
 */

import { FIXTURE_BROWSER_LOGIN, floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { ApprovalSessionStore } from "../src/index.js";
const FLOOR_SESSIONS = new ApprovalSessionStore();


import { type Server } from "node:http";
import { type AuthorityEntry, canonicalize, type JsonValue } from "@mission/core";
import { CANONICAL_RESOURCE, pinnedToCurrentContract, TOPOLOGY } from "@mission/demo-data";
import {
  calculateJwkThumbprint,
  createRemoteJWKSet,
  decodeJwt,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  jwtVerify,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it, onTestFinished, vi } from "vitest";
import { CHILD_JWT_BEARER_GRANT_TYPE } from "../src/adapters/child-grant.js";
import { TOKEN_EXCHANGE_GRANT_TYPE, ACCESS_TOKEN_TOKEN_TYPE, JWT_TOKEN_TYPE, presentedTokenAuthority } from "../src/adapters/continuation-grant.js";
import {
  buildAuthorizationServer,
  type BuiltAs,
  revokeChildrenCreatedByAnotherClient,
  revokeSuccessorsExpandedByAnotherClient,
  SourceUnavailableError,
} from "../src/index.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { GateError } from "../src/kernel/kernel.js";
import {
  BARE_REFUSAL_MEMBERS,
  forge,
  INVALID_SUBJECT_TOKENS,
  MTLS_CNF,
  resignWith,
  resignWithCnf,
  type SubjectTokenCase,
  UNHELD_KEY_CNF,
} from "./subject-possession.helper.js";
import {
  delegationWithMatcher,
  MATCHER_LIST_CASES,
  MATCHER_REPRODUCTION,
  type MatcherList,
  WELL_FORMED_MATCHER,
} from "./malformed-matcher.helper.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14480;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE; // served by ISSUER (intra-domain target)
const FAR_EXP = FIXTURE_EXPIRES_AT;
/**
 * @spec async-delegation (#651): the TEST-ONLY child actor client, with the
 * jwt-bearer, token-exchange and refresh_token grant types, so a Child Mission
 * naming it as `child_actor` can mint and refresh a child-rooted family through
 * /token. Registered through the AS builder's `testClients` seam;
 * config/clients.json is untouched.
 */
const EXCHANGER_CLIENT_ID = "test-child-exchanger";
/**
 * The TEST-ONLY jwt-bearer-only child actor (#1158, D361): a registration
 * without the token-exchange grant, which redeems its child grant but cannot
 * open a delegation family. The shipped `subagent-invoice-extractor` carries
 * token exchange (it continues a dispatched instance it was handed), so the
 * grant-registration refusal is pinned on this distinct client.
 */
const BEARER_ONLY_CLIENT_ID = "test-child-jwt-bearer-only";

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };

let as: BuiltAs;
let asTokenKey: CryptoKey; // the test-held AS token key (testTokenSigningJwk)
let asServer: Server;
let clientKey: CryptoKey; // ap-agent private_key_jwt key (kid ap-agent-auth)
let childClientKey: CryptoKey; // child actor private_key_jwt key
let exchangerClientKey: CryptoKey; // TEST-ONLY child actor private_key_jwt key (#651)
let bearerOnlyClientKey: CryptoKey; // TEST-ONLY jwt-bearer-only child actor key (#1158)
let codeDpop: Keys; // DPoP key for the base-mission code flow
let actingDpop: Keys; // DPoP key for the async exchange + refreshes (the code-flow key, #1157)
let otherDpop: Keys; // a key bound to nothing (the wrong-key cases)
let actingJkt: string;
let remoteJwks: ReturnType<typeof createRemoteJWKSet>;

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** The Mission's full Authority Set (two actions, so a strict subset exists). */
const fullAuthority = () => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read", "payments:remittance.send"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

/** A strict subset of the full authority (narrowed by action). */
/**
 * @spec resource-access#resource-contract (#249, D865): `entries` as a client
 * restates them from its Mission: each with the reference of the Mission
 * entry covering it, where that entry carries one.
 */
function restatedFrom<E extends { resource: unknown; actions: string[] }>(missionId: string, entries: E[]): E[] {
  const granted = as.kernel.get(missionId)?.authority_set ?? [];
  return entries.map((e) => {
    const ref = granted.find((g) => g.resource === e.resource && e.actions.every((a) => g.actions.includes(a)))?.resource_contract;
    return ref === undefined ? e : { ...e, resource_contract: ref };
  });
}

/**
 * @spec resource-access#resource-contract (#249 C.3b, D989): requested
 * `details` as a client restates them from its grant. A fresh approval
 * records the current reference in every entry on the payments resource, so
 * each requested entry carries it too; anything other than an entry is sent
 * as given.
 */
function pinnedRequest(details: unknown): unknown {
  if (!Array.isArray(details)) return details;
  return details.map((e: unknown) =>
    typeof e === "object" && e !== null && Array.isArray((e as { actions?: unknown }).actions)
      ? pinnedToCurrentContract(e as { resource: unknown; actions: string[] })
      : e,
  );
}

const confinedAuthority = () => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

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

async function childClientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "subagent-invoice-extractor-auth" })
    .setIssuer("subagent-invoice-extractor")
    .setSubject("subagent-invoice-extractor")
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(childClientKey);
}

async function exchangerClientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${EXCHANGER_CLIENT_ID}-auth` })
    .setIssuer(EXCHANGER_CLIENT_ID)
    .setSubject(EXCHANGER_CLIENT_ID)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(exchangerClientKey);
}

async function bearerOnlyClientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${BEARER_ONLY_CLIENT_ID}-auth` })
    .setIssuer(BEARER_ONLY_CLIENT_ID)
    .setSubject(BEARER_ONLY_CLIENT_ID)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(bearerOnlyClientKey);
}

/** The private_key_jwt assertion of the client a flow authenticates AS. */
function assertionFor(actingAs: ActingClient | undefined): Promise<string> {
  if (actingAs === "child") return childClientAssertion();
  if (actingAs === "exchanger") return exchangerClientAssertion();
  if (actingAs === "bearerOnly") return bearerOnlyClientAssertion();
  return clientAssertion();
}

async function dpopProof(keys: Keys, extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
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

/** POST /token with ap-agent private_key_jwt + a code-flow DPoP proof (nonce retry). */
async function codeTokenRequest(params: Record<string, string>): Promise<Response> {
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(codeDpop, extra) },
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

/**
 * Full PAR -> approval -> token code flow yielding an ACTIVE Mission, a base mission
 * ACCESS token (DPoP-bound to codeDpop), and the Mission's code-flow refresh token.
 */
async function issueBaseMission(
  expiresAt: string = FAR_EXP,
  authority: unknown = fullAuthority(),
  targets: string[] = [RESOURCE],
): Promise<{
  missionId: string;
  baseAccessToken: string;
  missionRefreshToken: string;
  /** The code exchange response's `authorization_details`. */
  issuedDetails: unknown;
}> {
  const jar = new Map<string, string>();
  const verifier = "async-delegation-verifier-0123456789-0123456789-0123";
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
  ).toString("base64url");
  // @spec mission#submission-via-par — the wire value is the Submission envelope.
  const intent = JSON.stringify({
    intent: {
      goal: "Pay Acme invoices and send remittance",
      target_resources: targets,
      expires_at: expiresAt,
    },
  });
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
      mission_intent: intent,
      authorization_details: JSON.stringify(authority),
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const { request_uri } = (await par.json()) as { request_uri: string };

  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri })}`, {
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
  const code = new URL(location).searchParams.get("code") as string;

  const tok = await codeTokenRequest({
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
    resource: RESOURCE,
  });
  const body = (await tok.json()) as { access_token: string; refresh_token: string; authorization_details?: unknown };
  expect(tok.status, JSON.stringify(body)).toBe(200);
  const claims = decodeJwt(body.access_token) as { mission: { id: string } };
  return {
    missionId: claims.mission.id,
    baseAccessToken: body.access_token,
    missionRefreshToken: body.refresh_token,
    issuedDetails: body.authorization_details,
  };
}

/**
 * Which registered client a /token request authenticates as. Default (absent) is
 * the acting client `ap-agent`. @spec #651 — the async-delegation exchange
 * requires the `subject_token`'s client_id to equal the authenticated client
 * (continuation-grant.ts), so a family rooted at a Child Mission's own access
 * token is opened by that Mission's OWN child actor: `child` is the shipped one,
 * `exchanger` the test-only one, `bearerOnly` the test-only jwt-bearer-only one
 * (so the exchange is refused).
 */
type ActingClient = "child" | "exchanger" | "bearerOnly";

interface ExchangeOpts {
  authorizationDetails?: unknown;
  resource?: string;
  /** @spec continuation#transport-async — REQUIRED; `null` omits it (the missing-param test). */
  creationRequestId?: string | null;
  /** Authenticate as a child actor client instead of `ap-agent` (@see ActingClient). */
  actingAs?: ActingClient;
  /**
   * Present `baseAccessToken` itself as the subject_token. By default the
   * helper first exchanges it for the acting client's delegation handle
   * (#1157, D358), which the transport requires; a refusal test presenting a
   * resource-audienced token sets this.
   */
  rawSubject?: boolean;
  /** The key the async exchange's DPoP proof is signed under (default: `actingDpop`). */
  keys?: Keys;
  /** Extra request parameters (the conflict cases). */
  extraParams?: Record<string, string>;
}

/** The client_id each {@link ActingClient} authenticates as. */
function clientIdFor(actingAs: ActingClient | undefined): string {
  if (actingAs === "child") return "subagent-invoice-extractor";
  if (actingAs === "exchanger") return EXCHANGER_CLIENT_ID;
  if (actingAs === "bearerOnly") return BEARER_ONLY_CLIENT_ID;
  return "ap-agent";
}

/**
 * POST /token: the delegation-handle request (#1157, D358). An RFC 8693
 * exchange whose `audience` is the acting client's own client_id; the DPoP
 * proof is over the presented token's own key, which the handle keeps.
 */
async function delegationHandleRequest(
  subjectToken: string,
  actingAs?: ActingClient,
  keys: Keys = actingDpop,
  extraParams: Record<string, string> = {},
): Promise<Response> {
  const params: Record<string, string> = {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    audience: clientIdFor(actingAs),
    ...extraParams,
  };
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(keys, extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await assertionFor(actingAs),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

/** The acting client's delegation handle for `subjectToken`; throws on a refusal. */
async function delegationHandle(subjectToken: string, actingAs?: ActingClient): Promise<string> {
  const res = await delegationHandleRequest(subjectToken, actingAs);
  const body = (await res.json()) as { access_token?: string };
  if (res.status !== 200 || typeof body.access_token !== "string") {
    throw new Error(`delegation handle request refused: ${res.status} ${JSON.stringify(body)}`);
  }
  return body.access_token;
}

/** POST /token: token-exchange + request_refresh_token=true (the async transport). */
async function asyncDelegate(baseAccessToken: string, opts: ExchangeOpts = {}): Promise<Response> {
  const subjectToken = opts.rawSubject ? baseAccessToken : await delegationHandle(baseAccessToken, opts.actingAs);
  const params: Record<string, string> = {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    request_refresh_token: "true",
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    resource: opts.resource ?? RESOURCE,
    ...opts.extraParams,
  };
  if (opts.creationRequestId !== null) {
    params.creation_request_id = opts.creationRequestId ?? crypto.randomUUID();
  }
  if (opts.authorizationDetails !== undefined) {
    params.authorization_details = JSON.stringify(pinnedRequest(opts.authorizationDetails));
  }
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(opts.keys ?? actingDpop, extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await assertionFor(opts.actingAs),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

/**
 * POST /token: the narrowing exchange (@spec mission-base#exchange, #2095,
 * D1378): one access token for the same Mission, bounded by the presented
 * token's authority, DPoP-bound to the proof key (default `actingDpop`).
 */
async function narrowRequest(
  subjectToken: string,
  opts: Pick<ExchangeOpts, "authorizationDetails" | "resource" | "actingAs" | "keys" | "extraParams"> = {},
): Promise<Response> {
  const params: Record<string, string> = {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    resource: opts.resource ?? RESOURCE,
    ...opts.extraParams,
  };
  if (opts.authorizationDetails !== undefined) {
    params.authorization_details = JSON.stringify(pinnedRequest(opts.authorizationDetails));
  }
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(opts.keys ?? actingDpop, extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await assertionFor(opts.actingAs),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

/** The narrowing exchange's access token for `subjectToken`; a refusal or a refresh token fails the test. */
async function narrowed(
  subjectToken: string,
  opts: Pick<ExchangeOpts, "authorizationDetails" | "resource" | "actingAs" | "keys"> = {},
): Promise<string> {
  const res = await narrowRequest(subjectToken, opts);
  const body = (await res.json()) as { access_token?: string; refresh_token?: string };
  expect(res.status, JSON.stringify(body)).toBe(200);
  expect(body.refresh_token).toBeUndefined();
  return body.access_token as string;
}

/**
 * Make every refresh token in the running test rotate on its next use, as one
 * past 70% of its lifetime does (a confidential DPoP client's lineage refresh
 * token rotates only then). Restored when the test finishes.
 */
function forceLineageRotation(): void {
  const aged = vi
    .spyOn(as.provider.RefreshToken.prototype as unknown as { ttlPercentagePassed(): number }, "ttlPercentagePassed")
    .mockReturnValue(80);
  onTestFinished(() => aged.mockRestore());
}

/** POST /token grant_type=jwt-bearer: the child actor redeems its child-bound
 *  assertion AS ITSELF for its own DPoP-bound Mission access token. */
async function childRedeem(
  assertion: string,
  actingAs: ActingClient = "child",
  keys: Keys = actingDpop,
): Promise<Response> {
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(keys, extra) },
      body: new URLSearchParams({
        grant_type: CHILD_JWT_BEARER_GRANT_TYPE,
        assertion,
        client_assertion: await assertionFor(actingAs),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

/**
 * Native grant_type=refresh_token with a FRESH DPoP proof (default key =
 * actingDpop). The per-delegation Grant is owned by the client that opened the
 * family, so a child-rooted family (#651) refreshes as that child actor.
 */
async function refreshFamily(
  refreshToken: string,
  keys: Keys = actingDpop,
  actingAs?: ActingClient,
): Promise<Response> {
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(keys, extra) },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_assertion: await assertionFor(actingAs),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

/**
 * Create a Child Mission via the RFC 8693 token exchange (request side of #448's
 * possession fix). subject_token is the parent Mission's code-flow ACCESS token
 * (bound to `codeDpop`); possession is proven by a DPoP proof over that SAME key
 * (codeTokenRequest signs with codeDpop). The parent is resolved FROM subject_token;
 * `parent` is a non-authoritative cross-check. No refresh token is involved.
 */
async function createChildViaExchange(
  subjectToken: string,
  parentId: string,
  childActorSub = "subagent-invoice-extractor",
): Promise<Response> {
  return codeTokenRequest({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    creation_request_id: crypto.randomUUID(),
    parent: parentId,
    login_hint: "alice",
    mission_intent: JSON.stringify({
      intent: {
        goal: "Extract Acme invoices",
        target_resources: [RESOURCE],
        expires_at: FAR_EXP,
      },
    }),
    authorization_details: JSON.stringify(confinedAuthority()),
    child_actor: JSON.stringify({ sub: childActorSub, sub_profile: "ai_agent" }),
  });
}

/**
 * @spec issuance-grant#effective-set-projection (#617 review 1) — the injected
 * authority source's outage switch. Set to a message to make every Effective
 * Authority Set resolution raise the TRANSIENT class; undefined delegates to
 * the kernel (byte-identical to the un-injected default, which is what every
 * other test in this file exercises).
 */
let sourceOutage: string | undefined;

const RETRY_AFTER_SECONDS = 7;

beforeAll(async () => {
  // @spec async-delegation (#651) — the TEST-ONLY child actor registration (see
  // EXCHANGER_CLIENT_ID). The test holds the private half and signs its own
  // client assertions; the AS only ever sees the public JWK.
  const exchangerKeys = await generateKeyPair("ES256", { extractable: true });
  exchangerClientKey = exchangerKeys.privateKey;
  const exchangerJwk = {
    ...(await exportJWK(exchangerKeys.publicKey)),
    kid: `${EXCHANGER_CLIENT_ID}-auth`,
    alg: "ES256",
  };
  const bearerOnlyKeys = await generateKeyPair("ES256", { extractable: true });
  bearerOnlyClientKey = bearerOnlyKeys.privateKey;
  const bearerOnlyJwk = {
    ...(await exportJWK(bearerOnlyKeys.publicKey)),
    kid: `${BEARER_ONLY_CLIENT_ID}-auth`,
    alg: "ES256",
  };
  // A test-held AS token key, so a test can sign a token the AS never mints
  // (one without authorization_details) with a key on jwks_uri.
  const asTokenKeys = await generateKeyPair(TOPOLOGY.keys.asToken.alg, { extractable: true });
  asTokenKey = asTokenKeys.privateKey;
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    testTokenSigningJwk: (await exportJWK(asTokenKeys.privateKey)) as JWK,
    allowHeadlessAdjudication: true, serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: FLOOR_SESSIONS,
    authoritySource: {
      effectiveAuthoritySet: (record) => {
        if (sourceOutage !== undefined) throw new SourceUnavailableError(sourceOutage);
        return as.kernel.effectiveAuthoritySet(record);
      },
    },
    stateRecoveryRetryAfter: RETRY_AFTER_SECONDS,
    testClients: [
      {
        client_id: EXCHANGER_CLIENT_ID,
        client_name: "Invoice Extraction Sub-Agent (token-exchange capable)",
        grant_types: [CHILD_JWT_BEARER_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE, "refresh_token"],
        response_types: [],
        redirect_uris: [],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [exchangerJwk] },
        authorization_details_types: ["mission_resource_access"],
      },
      {
        client_id: BEARER_ONLY_CLIENT_ID,
        client_name: "Invoice Extraction Sub-Agent (jwt-bearer only)",
        grant_types: [CHILD_JWT_BEARER_GRANT_TYPE],
        response_types: [],
        redirect_uris: [],
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        jwks: { keys: [bearerOnlyJwk] },
        authorization_details_types: ["mission_resource_access"],
      },
    ],
    // @spec draft-mcguinness-oauth-mission#per-entry-enforcement — the AS asserts
    // the test-only child actors' type, exactly as config does for the shipped one.
    actorProfiles: { [EXCHANGER_CLIENT_ID]: "ai_agent", [BEARER_ONLY_CLIENT_ID]: "ai_agent" },
  });
  asServer = as.provider.listen(PORT);
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  childClientKey = (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey;
  codeDpop = await generateKeyPair("ES256", { extractable: true });
  // #1157 (D358): the delegation handle keeps the presented token's key, and
  // the exchange proves possession of it, so the family is bound to the
  // code-flow key; there is no separate acting key to re-bind to.
  actingDpop = codeDpop;
  otherDpop = await generateKeyPair("ES256", { extractable: true });
  actingJkt = await calculateJwkThumbprint(await exportJWK(actingDpop.publicKey));
  remoteJwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));
});

afterAll(() => {
  asServer?.close();
});

describe("async-delegation issuance (@spec async-delegation)", () => {
  it("mints an initial DPoP-bound access token (aud=target, mission claim, confined authorization_details) AND a refresh token; request_refresh_token survives stripping", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const res = await asyncDelegate(baseAccessToken, { authorizationDetails: confinedAuthority() });
    const body = (await res.json()) as {
      access_token?: string;
      token_type?: string;
      expires_in?: number;
      refresh_token?: string;
      authorization_details?: unknown;
      error?: string;
    };
    // A 200 with a refresh_token IS the survival proof: had request_refresh_token
    // been stripped, the ICA path would run and reject the missing requested_token_type.
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.token_type).toBe("DPoP");
    expect(typeof body.refresh_token).toBe("string");
    expect((body.refresh_token as string).length).toBeGreaterThan(0);
    expect(body.expires_in).toBeGreaterThan(0);
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(body.authorization_details).toMatchObject(confinedAuthority());

    const { payload } = await jwtVerify(body.access_token as string, remoteJwks, {
      issuer: ISSUER,
      audience: RESOURCE,
    });
    expect(payload.aud).toBe(RESOURCE);
    expect((payload.cnf as { jkt?: string }).jkt).toBe(actingJkt); // sender-constrained to the acting DPoP key
    expect((payload.mission as { id?: string }).id).toBe(missionId);
    expect(payload.authorization_details).toMatchObject(confinedAuthority());

    // @spec capability-binding#capability-source-binding (#657 B2) — the extra
    // member `toMatchObject` tolerates above is the issuer's own recorded
    // provenance, inherited by the wire-confined subset at mint through the
    // asymmetric projection. Assert it exactly, so the relaxed matcher never
    // silently admits something else.
    const minted = (payload.authorization_details as AuthorityEntry[])[0];
    expect(minted?.capability_sources).toEqual(
      (as.kernel.get(missionId)?.authority_set ?? [])
        .flatMap((e) => e.capability_sources ?? [])
        .filter((b) => b.action === "payments:invoice.read"),
    );
    expect(minted?.capability_sources?.length).toBeGreaterThan(0);

    // The family is recorded (grant_id -> mission_id).
    const families = as.delegationFamilyStore.familiesForMission(missionId);
    expect(families).toHaveLength(1);
    expect(as.delegationFamilyStore.resolve(families[0] as string)?.missionId).toBe(missionId);
  });

  it("opens a family only for a target its entries are approved for: a token for one audience opens none for another audience of the Mission, counting no derivation (@spec mission#token-response, mission#error-mapping, #1503 finding 7, D733)", async () => {
    const PLAIN = TOPOLOGY.resources.plainRs;
    const reportsRead = { type: "mission_resource_access", resource: PLAIN, actions: ["reports:report.read"] };
    const { missionId, baseAccessToken } = await issueBaseMission(FAR_EXP, [...fullAuthority(), reportsRead], [RESOURCE, PLAIN]);
    expect(new Set(as.kernel.get(missionId)?.authority_set.map((e) => e.resource))).toEqual(new Set([RESOURCE, PLAIN]));
    // The base token is the payments audience's: the reports entry does not ride in it.
    expect(new Set((decodeJwt(baseAccessToken).authorization_details as AuthorityEntry[]).map((e) => e.resource))).toEqual(
      new Set([RESOURCE]),
    );
    // The handle the transport requires, obtained first: its own exchange is not this one.
    const handle = await delegationHandle(baseAccessToken);
    const before = as.kernel.get(missionId)?.derivation_count;
    const res = await asyncDelegate(handle, { resource: PLAIN, rawSubject: true });
    const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_target");
    expect(body.error_description).toMatch(
      new RegExp(`audience ${PLAIN} is not an original approved audience of any entry the token would carry`),
    );
    expect(body.access_token).toBeUndefined();
    expect(as.delegationFamilyStore.familiesForMission(missionId)).toHaveLength(0);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(before);
  });

  it("confinement: an absent authorization_details confines to the full active Authority Set (the derived set, not the raw proposal)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const derived = as.kernel.get(missionId)?.authority_set;
    const res = await asyncDelegate(baseAccessToken); // no authorization_details
    const body = (await res.json()) as { access_token?: string; authorization_details?: unknown };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.authorization_details).toEqual(derived);
    const { payload } = await jwtVerify(body.access_token as string, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect(payload.authorization_details).toEqual(derived);
  });

  // @spec resource-access#entry-validation (#1278, D457): confinement projects
  // each requested entry, which rebuilds it, so a requested entry carrying
  // `locations` is refused rather than confined with the member dropped.
  it("confinement: a requested entry carrying locations is refused invalid_authorization_details, opening no family and counting no derivation", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    for (const locations of [[], [RESOURCE]]) {
      // The handle request is itself a counted derivation, so it is taken first.
      const handle = await delegationHandle(baseAccessToken);
      const countBefore = as.kernel.get(missionId)?.derivation_count;
      const requested = confinedAuthority().map((e) => ({ ...e, locations }));
      const res = await asyncDelegate(handle, { rawSubject: true, authorizationDetails: requested });
      const body = (await res.json()) as {
        error?: string;
        error_description?: string;
        access_token?: string;
        refresh_token?: string;
      };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toMatch(/locations must be absent/);
      expect(body.access_token).toBeUndefined();
      expect(body.refresh_token).toBeUndefined();
      expect(as.delegationFamilyStore.familiesForMission(missionId)).toEqual([]);
      expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore);
    }
  });

  // @spec mission#subset (#1399, D538): confinement projects each requested
  // entry, which rebuilds it, so a requested entry carrying an unsupported
  // member is refused rather than confined with the member dropped.
  it("confinement: a requested entry carrying an unsupported member is refused invalid_authorization_details, opening no family and counting no derivation", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    for (const invoice_ids of [["INV-7"], []]) {
      // The handle request is itself a counted derivation, so it is taken first.
      const handle = await delegationHandle(baseAccessToken);
      const countBefore = as.kernel.get(missionId)?.derivation_count;
      const requested = confinedAuthority().map((e) => ({ ...e, invoice_ids }));
      const res = await asyncDelegate(handle, { rawSubject: true, authorizationDetails: requested });
      const body = (await res.json()) as {
        error?: string;
        error_description?: string;
        access_token?: string;
        refresh_token?: string;
      };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toMatch(/invoice_ids is not a supported member/);
      expect(body.access_token).toBeUndefined();
      expect(body.refresh_token).toBeUndefined();
      expect(as.delegationFamilyStore.familiesForMission(missionId)).toEqual([]);
      expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore);
    }
  });

  // @spec resource-access#matching-allowed-delegates (#1373): confinement
  // rebuilds each delegate matcher from `sub` and `sub_profile`, so a
  // requested matcher carrying another member is refused rather than confined
  // without it.
  it("confinement: a requested entry whose delegate matcher carries an unrecognized member is refused invalid_authorization_details, opening no family and counting no derivation", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const requestWith = (matcher: Readonly<Record<string, string>>, list: MatcherList) =>
      confinedAuthority().map((e) => ({ ...e, delegation: delegationWithMatcher(matcher, list) }));
    for (const [list, description] of MATCHER_LIST_CASES) {
      // The handle request is itself a counted derivation, so it is taken first.
      const handle = await delegationHandle(baseAccessToken);
      const countBefore = as.kernel.get(missionId)?.derivation_count;
      const res = await asyncDelegate(handle, {
        rawSubject: true,
        authorizationDetails: requestWith(MATCHER_REPRODUCTION, list),
      });
      const body = (await res.json()) as {
        error?: string;
        error_description?: string;
        access_token?: string;
        refresh_token?: string;
      };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toBe(description);
      expect(body.access_token).toBeUndefined();
      expect(body.refresh_token).toBeUndefined();
      expect(as.delegationFamilyStore.familiesForMission(missionId)).toEqual([]);
      expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore);
    }
    // Positive control: with a well-formed matcher, the same request opens a family.
    for (const [list] of MATCHER_LIST_CASES) {
      const handle = await delegationHandle(baseAccessToken);
      const res = await asyncDelegate(handle, {
        rawSubject: true,
        authorizationDetails: requestWith(WELL_FORMED_MATCHER, list),
      });
      const body = (await res.json()) as { access_token?: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
    }
  });
});

describe("the presented token's own authority bounds the family (@spec mission#self-exchange rule 2, #825 PR 2c)", () => {
  /** A family access token confined to the invoice read: a real token narrower than its Mission, same client, no act. */
  async function narrowerToken(): Promise<{ token: string; authority: unknown; derived: unknown }> {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const res = await asyncDelegate(baseAccessToken, { authorizationDetails: confinedAuthority() });
    const body = (await res.json()) as { access_token: string; authorization_details: unknown };
    expect(res.status, JSON.stringify(body)).toBe(200);
    return { token: body.access_token, authority: body.authorization_details, derived: as.kernel.get(missionId)?.authority_set };
  }

  it("confines an absent request to the presented token's authority, never the Mission's", async () => {
    const narrow = await narrowerToken();
    expect(narrow.authority).not.toEqual(narrow.derived);
    const res = await asyncDelegate(narrow.token); // no authorization_details
    const body = (await res.json()) as { access_token?: string; authorization_details?: unknown };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.authorization_details).toEqual(narrow.authority);
    const { payload } = await jwtVerify(body.access_token as string, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect(payload.authorization_details).toEqual(narrow.authority);
  });

  it("refuses a request beyond the presented token's authority, though the Mission allows it", async () => {
    const narrow = await narrowerToken();
    const res = await asyncDelegate(narrow.token, { authorizationDetails: fullAuthority() });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_authorization_details");
    expect(body.error_description).toContain("presented token");
  });

  it("permits a request within the presented token's authority", async () => {
    const narrow = await narrowerToken();
    const res = await asyncDelegate(narrow.token, { authorizationDetails: confinedAuthority() });
    const body = (await res.json()) as { authorization_details?: unknown };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.authorization_details).toEqual(narrow.authority);
  });
});

describe("a retry recovers a recorded family only within the presented token (@spec mission#self-exchange rule 2, #1153 review, D353)", () => {
  /** A broad family under one creation_request_id, plus a narrower and an equivalent token for the same Mission. */
  async function broadFamily(crashed: boolean) {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const narrow = (await (await asyncDelegate(baseAccessToken, { authorizationDetails: confinedAuthority() })).json()) as { access_token: string };
    const equivalent = (await (await asyncDelegate(baseAccessToken)).json()) as { access_token: string };
    const creationRequestId = crypto.randomUUID();
    const res = await asyncDelegate(baseAccessToken, { creationRequestId }); // authorization_details omitted
    const broad = (await res.json()) as { access_token: string; authorization_details: unknown };
    expect(res.status, JSON.stringify(broad)).toBe(200);
    if (crashed) {
      // The crash window: the family exists and was counted, but no response was delivered.
      const grants = as.delegationFamilyStore.familiesForMission(missionId);
      const grantId = grants[grants.length - 1];
      as.kernel.db
        .prepare("UPDATE creation_idempotency SET state = 'reserved', mission_id = NULL, completed_at = NULL, delivery_json = ? WHERE creation_request_id = ?")
        .run(JSON.stringify({ grant_id: grantId, target: RESOURCE }), creationRequestId);
    }
    return { narrow: narrow.access_token, equivalent: equivalent.access_token, creationRequestId, broad };
  }

  for (const crashed of [false, true]) {
    const state = crashed ? "created before a crash" : "completed";
    it(`refuses a narrower token recovering a broader family ${state}, with authorization_details omitted`, async () => {
      const f = await broadFamily(crashed);
      const retry = await asyncDelegate(f.narrow, { creationRequestId: f.creationRequestId });
      const body = (await retry.json()) as { error?: string; error_description?: string };
      expect(retry.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toContain("presented token");
    });

    it(`recovers a family ${state} with an equivalent replacement token`, async () => {
      const f = await broadFamily(crashed);
      const retry = await asyncDelegate(f.equivalent, { creationRequestId: f.creationRequestId });
      const body = (await retry.json()) as { access_token?: string; authorization_details?: unknown };
      expect(retry.status, JSON.stringify(body)).toBe(200);
      expect(body.authorization_details).toEqual(f.broad.authorization_details);
      if (!crashed) expect(body.access_token).toBe(f.broad.access_token);
    });
  }
});

describe("the presented token's authority bounds a Child Mission (@spec child-delegation#attenuation, #825, D353)", () => {
  /** The child-creation exchange as ap-agent, presenting `subjectToken` under `keys`. */
  async function createChild(
    subjectToken: string,
    parentId: string,
    opts: { keys?: Keys; authorizationDetails?: unknown; creationRequestId?: string } = {},
  ): Promise<Response> {
    const params: Record<string, string> = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: subjectToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      creation_request_id: opts.creationRequestId ?? crypto.randomUUID(),
      parent: parentId,
      mission_intent: JSON.stringify({
        intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP },
      }),
      child_actor: JSON.stringify({ sub: "subagent-invoice-extractor", sub_profile: "ai_agent" }),
      authorization_details: JSON.stringify(opts.authorizationDetails ?? confinedAuthority()),
    };
    const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
      fetch(`${ISSUER}/token`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          dpop: await dpopProof(opts.keys ?? actingDpop, extra),
        },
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

  /**
   * A Mission with three narrowed access tokens (@spec mission-base#exchange),
   * all bound to the acting key: `broad` (the Mission's whole authority),
   * `narrow` (the invoice read, keeping the Mission entry's delegation right),
   * and `undelegable` (the invoice read without that right). Each token is
   * checked to carry exactly that authority, so a child test never passes on
   * a token that lost its restriction.
   */
  async function tokens(): Promise<{ missionId: string; broad: string; narrow: string; undelegable: string }> {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const readEntry = as.kernel
      .get(missionId)
      ?.authority_set.find((e) => e.actions.includes("payments:invoice.read"));
    expect(readEntry?.delegation).toBeDefined();
    const broad = await narrowed(baseAccessToken);
    expect(decodeJwt(broad).authorization_details).toEqual(decodeJwt(baseAccessToken).authorization_details);
    const narrow = await narrowed(baseAccessToken, {
      authorizationDetails: confinedAuthority().map((e) => ({ ...e, delegation: readEntry?.delegation })),
    });
    const undelegable = await narrowed(baseAccessToken, { authorizationDetails: confinedAuthority() });
    for (const [jwt, delegation] of [[narrow, readEntry?.delegation], [undelegable, undefined]] as const) {
      const issued = decodeJwt(jwt).authorization_details as Array<{ actions: string[]; delegation?: unknown }>;
      expect(issued.map((e) => e.actions)).toEqual([["payments:invoice.read"]]);
      expect(issued[0]?.delegation).toEqual(delegation);
    }
    return { missionId, broad, narrow, undelegable };
  }

  /**
   * A narrowed token for the invoice read whose delegation right carries the
   * Mission entry's `children` object changed by `restrict`, and the matching
   * child proposal (the same restricted delegation), so the authority bound
   * passes and the token's child-creation controls decide (#1192 review).
   */
  async function restricted(
    baseAccessToken: string,
    missionId: string,
    restrict: (children: Record<string, unknown>) => void,
  ): Promise<{ token: string; proposal: unknown }> {
    const entry = as.kernel.get(missionId)?.authority_set.find((e) => e.actions.includes("payments:invoice.read"));
    const delegation = structuredClone(entry?.delegation) as Record<string, unknown>;
    restrict(delegation.children as Record<string, unknown>);
    const proposal = confinedAuthority().map((e) => ({ ...e, delegation }));
    const token = await narrowed(baseAccessToken, { authorizationDetails: proposal });
    // The narrowed token carries the restricted delegation right as requested.
    const issued = decodeJwt(token).authorization_details as Array<{ delegation?: unknown }>;
    expect(issued).toHaveLength(1);
    expect(issued[0]?.delegation).toEqual(delegation);
    return { token, proposal };
  }

  it.each([
    ["allowed_child_actors: []", (c: Record<string, unknown>) => { c.allowed_child_actors = []; }, "child_actor_not_allowed"],
    ["max_children: 0", (c: Record<string, unknown>) => { c.max_children = 0; }, "fanout_exceeded"],
  ] as const)(
    "the presented token's children control %s refuses this creation, though the parent permits it",
    async (_label, restrict, reason) => {
      const { missionId, baseAccessToken } = await issueBaseMission();
      const { token, proposal } = await restricted(baseAccessToken, missionId, restrict);
      const before = as.kernel.findChildren(missionId).length;
      const res = await createChild(token, missionId, { authorizationDetails: proposal });
      const body = (await res.json()) as { error?: string; mission_denial_reason?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.mission_denial_reason).toBe(reason);
      expect(as.kernel.findChildren(missionId)).toHaveLength(before);
    },
  );

  /**
   * A token whose authority carries two entries the child entry is a subset
   * of, in the given order: the Mission entry's delegation right as is
   * (permissive) and with its `children` object changed by `restrict`
   * (restrictive). Returns both orders' tokens and the child proposal (the
   * restrictive delegation, a subset of both entries).
   */
  async function overlapping(
    baseAccessToken: string,
    missionId: string,
    restrict: (children: Record<string, unknown>) => void,
  ): Promise<{ permissiveFirst: string; restrictiveFirst: string; proposal: unknown }> {
    const entry = as.kernel.get(missionId)?.authority_set.find((e) => e.actions.includes("payments:invoice.read"));
    const permissive = confinedAuthority().map((e) => ({ ...e, delegation: structuredClone(entry?.delegation) }));
    const restrictive = structuredClone(permissive);
    restrict(restrictive[0]?.delegation?.children as Record<string, unknown>);
    const issue = async (authorizationDetails: Array<{ delegation?: unknown }>): Promise<string> => {
      const token = await narrowed(baseAccessToken, { authorizationDetails });
      // Both entries are issued, in request order, each with its own delegation right.
      const issued = decodeJwt(token).authorization_details as Array<{ delegation?: unknown }>;
      expect(issued).toHaveLength(2);
      expect(issued.map((e) => e.delegation)).toEqual(authorizationDetails.map((e) => e.delegation));
      return token;
    };
    return {
      permissiveFirst: await issue([...permissive, ...restrictive]),
      restrictiveFirst: await issue([...restrictive, ...permissive]),
      proposal: restrictive,
    };
  }

  it.each([
    ["actor", (c: Record<string, unknown>) => { c.allowed_child_actors = []; }, "child_actor_not_allowed"],
    ["count", (c: Record<string, unknown>) => { c.max_children = 0; }, "fanout_exceeded"],
  ] as const)(
    "a child entry is attributed to the first matching token entry at creation (%s; #1192 re-review)",
    async (_label, restrict, reason) => {
      const { missionId, baseAccessToken } = await issueBaseMission();
      const { permissiveFirst, restrictiveFirst, proposal } = await overlapping(baseAccessToken, missionId, restrict);
      const refused = await createChild(restrictiveFirst, missionId, { authorizationDetails: proposal });
      const refusedBody = (await refused.json()) as { mission_denial_reason?: string };
      expect(refused.status, JSON.stringify(refusedBody)).toBe(400);
      expect(refusedBody.mission_denial_reason).toBe(reason);
      const admitted = await createChild(permissiveFirst, missionId, { authorizationDetails: proposal });
      expect(admitted.status, JSON.stringify(await admitted.clone().json())).toBe(200);
    },
  );

  it.each([
    ["actor", (c: Record<string, unknown>) => { c.allowed_child_actors = []; }, "child_actor_not_allowed"],
    ["count", (c: Record<string, unknown>) => { c.max_children = 0; }, "fanout_exceeded"],
  ] as const)(
    "a child entry is attributed to the first matching token entry on recovery (%s; #1192 re-review)",
    async (_label, restrict, reason) => {
      const { missionId, baseAccessToken } = await issueBaseMission();
      const { permissiveFirst, restrictiveFirst, proposal } = await overlapping(baseAccessToken, missionId, restrict);
      const broad = await narrowed(baseAccessToken);
      const creationRequestId = crypto.randomUUID();
      const created = await createChild(broad, missionId, { authorizationDetails: proposal, creationRequestId });
      const createdBody = (await created.json()) as { mission_id?: string };
      expect(created.status, JSON.stringify(createdBody)).toBe(200);
      const refused = await createChild(restrictiveFirst, missionId, { authorizationDetails: proposal, creationRequestId });
      const refusedBody = (await refused.json()) as { mission_denial_reason?: string; access_token?: string };
      expect(refused.status, JSON.stringify(refusedBody)).toBe(400);
      expect(refusedBody.mission_denial_reason).toBe(reason);
      expect(refusedBody.access_token).toBeUndefined();
      const recovered = await createChild(permissiveFirst, missionId, { authorizationDetails: proposal, creationRequestId });
      const recoveredBody = (await recovered.json()) as { mission_id?: string; access_token?: string };
      expect(recovered.status, JSON.stringify(recoveredBody)).toBe(200);
      expect(recoveredBody.mission_id).toBe(createdBody.mission_id);
      expect(typeof recoveredBody.access_token).toBe("string");
    },
  );

  it("the presented token's max_children bounds the parent's count; the broad token still creates", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const { token, proposal } = await restricted(baseAccessToken, missionId, (c) => { c.max_children = 1; });
    const first = await createChild(token, missionId, { authorizationDetails: proposal });
    expect(first.status, JSON.stringify(await first.clone().json())).toBe(200);
    const second = await createChild(token, missionId, { authorizationDetails: proposal });
    const body = (await second.json()) as { mission_denial_reason?: string };
    expect(second.status, JSON.stringify(body)).toBe(400);
    expect(body.mission_denial_reason).toBe("fanout_exceeded");
    const broad = await narrowed(baseAccessToken);
    const third = await createChild(broad, missionId, { authorizationDetails: proposal });
    expect(third.status, JSON.stringify(await third.clone().json())).toBe(200);
  });

  it("a retry recovers a recorded child only when the presented token's controls admit it (actor, count)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const broad = await narrowed(baseAccessToken);

    // Actor eligibility: a child recorded under the broad token is not recovered by a token that admits no child actor.
    const actors = await restricted(baseAccessToken, missionId, (c) => { c.allowed_child_actors = []; });
    const cridA = crypto.randomUUID();
    const createdA = await createChild(broad, missionId, { authorizationDetails: actors.proposal, creationRequestId: cridA });
    const createdABody = (await createdA.json()) as { mission_id?: string };
    expect(createdA.status, JSON.stringify(createdABody)).toBe(200);
    const refusedA = await createChild(actors.token, missionId, { authorizationDetails: actors.proposal, creationRequestId: cridA });
    const refusedABody = (await refusedA.json()) as { mission_denial_reason?: string; access_token?: string };
    expect(refusedA.status, JSON.stringify(refusedABody)).toBe(400);
    expect(refusedABody.mission_denial_reason).toBe("child_actor_not_allowed");
    expect(refusedABody.access_token).toBeUndefined();

    // Fan-out: the recorded child counts once. max_children 0 refuses its recovery; max_children 2 admits it.
    const none = await restricted(baseAccessToken, missionId, (c) => { c.max_children = 0; });
    const cridC = crypto.randomUUID();
    const createdC = await createChild(broad, missionId, { authorizationDetails: none.proposal, creationRequestId: cridC });
    const createdCBody = (await createdC.json()) as { mission_id?: string };
    expect(createdC.status, JSON.stringify(createdCBody)).toBe(200);
    const refusedC = await createChild(none.token, missionId, { authorizationDetails: none.proposal, creationRequestId: cridC });
    const refusedCBody = (await refusedC.json()) as { mission_denial_reason?: string };
    expect(refusedC.status, JSON.stringify(refusedCBody)).toBe(400);
    expect(refusedCBody.mission_denial_reason).toBe("fanout_exceeded");
    // Two non-terminal children are now drawn on the entry: a token whose max_children admits them recovers.
    const room = await restricted(baseAccessToken, missionId, (c) => { c.max_children = 2; });
    const recovered = await createChild(room.token, missionId, { authorizationDetails: none.proposal, creationRequestId: cridC });
    const recoveredBody = (await recovered.json()) as { mission_id?: string };
    expect(recovered.status, JSON.stringify(recoveredBody)).toBe(200);
    expect(recoveredBody.mission_id).toBe(createdCBody.mission_id);
  });

  it("creates a child within the presented token's authority", async () => {
    const { missionId, narrow } = await tokens();
    const res = await createChild(narrow, missionId);
    const body = (await res.json()) as { mission_id?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const child = as.kernel.get(body.mission_id as string);
    expect(child?.parent?.id).toBe(missionId);
    expect(child?.authority_set.flatMap((e) => e.actions)).toEqual(["payments:invoice.read"]);
  });

  it("refuses a child from a token without the delegation right, though the parent carries it", async () => {
    const { missionId, undelegable } = await tokens();
    const before = as.kernel.findChildren(missionId).length;
    const res = await createChild(undelegable, missionId);
    const body = (await res.json()) as { error?: string; mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.mission_denial_reason).toBe("not_strict_subset");
    expect(as.kernel.findChildren(missionId)).toHaveLength(before);
  });

  it("refuses a child proposal beyond the presented token's authority with not_strict_subset, though the parent allows it", async () => {
    const { missionId, narrow } = await tokens();
    const before = as.kernel.findChildren(missionId).length;
    const res = await createChild(narrow, missionId, { authorizationDetails: fullAuthority() });
    const body = (await res.json()) as { error?: string; mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.mission_denial_reason).toBe("not_strict_subset");
    expect(as.kernel.findChildren(missionId)).toHaveLength(before);
  });

  it("refuses a subject_token whose authority cannot be read, creating nothing", async () => {
    const { missionId } = await issueBaseMission();
    const actingJkt = await calculateJwkThumbprint(await exportJWK(actingDpop.publicKey));
    const now = Math.floor(Date.now() / 1000);
    const record = as.kernel.get(missionId);
    const token = await new SignJWT({
      client_id: "ap-agent",
      sub: record?.subject.sub,
      mission: { id: missionId, issuer: ISSUER },
      cnf: { jkt: actingJkt },
    })
      .setProtectedHeader({ alg: TOPOLOGY.keys.asToken.alg, kid: TOPOLOGY.keys.asToken.kid, typ: "at+jwt" })
      .setIssuer(ISSUER)
      .setAudience(RESOURCE)
      .setIssuedAt(now)
      .setExpirationTime(now + 120)
      .setJti(crypto.randomUUID())
      .sign(asTokenKey);
    const before = as.kernel.findChildren(missionId).length;
    const res = await createChild(token, missionId);
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    // RFC 8693 Section 2.2.2 (#1178): an unacceptable subject_token.
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("no readable authorization_details");
    expect(as.kernel.findChildren(missionId)).toHaveLength(before);
  });

  it("a retry recovers a recorded child only within the presented token; an equivalent token recovers it", async () => {
    const { missionId, broad, narrow } = await tokens();
    const crid = crypto.randomUUID();
    const first = await createChild(broad, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
    const firstBody = (await first.json()) as { mission_id?: string };
    expect(first.status, JSON.stringify(firstBody)).toBe(200);
    // Same client, key, Mission and request: the narrower token cannot recover the broader child.
    const refused = await createChild(narrow, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
    const refusedBody = (await refused.json()) as { error?: string; mission_denial_reason?: string; access_token?: string };
    expect(refused.status, JSON.stringify(refusedBody)).toBe(400);
    expect(refusedBody.error).toBe("invalid_request");
    expect(refusedBody.mission_denial_reason).toBe("not_strict_subset");
    expect(refusedBody.access_token).toBeUndefined();
    // An equivalent broad token recovers the same child.
    const again = await createChild(broad, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
    const againBody = (await again.json()) as { mission_id?: string };
    expect(again.status, JSON.stringify(againBody)).toBe(200);
    expect(againBody.mission_id).toBe(firstBody.mission_id);
  });

  type RecoveryRefusal = { error?: string; error_description?: string; mission_error?: string; mission_refusal?: string; access_token?: string };

  it("a retry recovering a recorded child that is no longer active carries the child's mission_error only for a token that admits the child (@spec mission#issuance-gating, #1179)", async () => {
    const { missionId, broad, narrow } = await tokens();
    for (const [transition, state, missionError] of [
      ["suspend", "suspended", "suspended"],
      ["revoke", "terminated", "revoked"],
    ] as const) {
      const crid = crypto.randomUUID();
      const first = await createChild(broad, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
      const firstBody = (await first.json()) as { mission_id?: string };
      expect(first.status, JSON.stringify(firstBody)).toBe(200);
      as.kernel.transition(firstBody.mission_id as string, transition);

      // The token that created the child admits it: the refusal names its state.
      const admitted = await createChild(broad, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
      const admittedBody = (await admitted.json()) as RecoveryRefusal;
      expect(admitted.status, JSON.stringify(admittedBody)).toBe(400);
      expect(admittedBody.error).toBe("invalid_request");
      expect(admittedBody.error_description).toBe(`recorded child mission is ${state}`);
      expect(admittedBody.mission_error).toBe(missionError === "suspended" ? undefined : missionError);
      expect(admittedBody.mission_refusal).toBe(missionError === "suspended" ? missionError : undefined);
      expect(admittedBody.access_token).toBeUndefined();

      // A narrower token from the same client and key gets the same refusal, with no state.
      const narrower = await createChild(narrow, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
      const narrowerBody = (await narrower.json()) as RecoveryRefusal;
      expect(narrower.status, JSON.stringify(narrowerBody)).toBe(400);
      expect(narrowerBody.error).toBe("invalid_request");
      expect(narrowerBody.error_description).toBe("recorded child mission is not active");
      expect(narrowerBody.mission_error).toBeUndefined();
      expect(narrowerBody.access_token).toBeUndefined();
    }
  });

  it("a retry recovering a recorded child after its parent is revoked carries mission_error parent_terminated (@spec mission#issuance-gating, child-delegation#child-state, #1179)", async () => {
    const { missionId, broad } = await tokens();
    const crid = crypto.randomUUID();
    const first = await createChild(broad, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
    const firstBody = (await first.json()) as { mission_id?: string };
    expect(first.status, JSON.stringify(firstBody)).toBe(200);
    as.kernel.transition(missionId, "revoke");
    const retry = await createChild(broad, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
    const body = (await retry.json()) as RecoveryRefusal;
    expect(retry.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toBe("recorded child mission is terminated");
    expect(body.mission_error).toBe("parent_terminated");
    expect(body.access_token).toBeUndefined();
  });
});

describe("a no-actor exchange is open only to the Mission's approved agent (@spec mission#self-exchange rule 1, #1153 review, D353)", () => {
  it("refuses invalid_request when the authenticated client is not the Mission Record's client_id, though the token names it", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // The handle is minted while the agent is approved; the AS never issues a
    // mismatched token, so the Mission Record is changed under it.
    const handle = await delegationHandle(baseAccessToken);
    as.kernel.db.prepare("UPDATE missions SET client_id = ? WHERE id = ?").run("another-approved-agent", missionId);
    const res = await asyncDelegate(handle, { rawSubject: true });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("approved agent");
    // The delegation-handle request applies the same rule (#1157).
    const handleRes = await delegationHandleRequest(baseAccessToken);
    const handleBody = (await handleRes.json()) as { error?: string; error_description?: string };
    expect(handleRes.status, JSON.stringify(handleBody)).toBe(400);
    expect(handleBody.error).toBe("invalid_request");
    expect(handleBody.error_description).toContain("approved agent");
  });
});

describe("presentedTokenAuthority reads a token's authority in full or not at all (@spec mission#self-exchange rule 2, #1153 review, D353)", () => {
  const entry = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] };
  it("returns the entries of a well-formed authorization_details", () => {
    expect(presentedTokenAuthority({ authorization_details: [entry] })).toEqual([entry]);
  });
  it.each([
    ["absent", {}],
    ["empty", { authorization_details: [] }],
    ["not an array", { authorization_details: entry }],
    ["an entry without its resource", { authorization_details: [{ type: entry.type, actions: entry.actions }] }],
    ["an entry with a non-string action", { authorization_details: [{ ...entry, actions: [1] }] }],
  ])("returns nothing for authorization_details that is %s", (_label, claims) => {
    expect(presentedTokenAuthority(claims as Record<string, unknown>)).toBeUndefined();
  });
});

describe("async-delegation disconnected refresh (@spec async-delegation)", () => {
  it("grant_type=refresh_token with no resource -> a new access token audienced to the target + a rotated refresh token", async () => {
    const { baseAccessToken } = await issueBaseMission();
    const first = (await (await asyncDelegate(baseAccessToken, { authorizationDetails: confinedAuthority() })).json()) as {
      refresh_token: string;
      access_token: string;
    };

    const res = await refreshFamily(first.refresh_token);
    const body = (await res.json()) as {
      access_token?: string;
      refresh_token?: string;
      token_type?: string;
      error?: string;
    };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.token_type).toBe("DPoP");
    // Mandatory rotation: a fresh refresh token value is returned.
    expect(body.refresh_token).toBeTruthy();
    expect(body.refresh_token).not.toBe(first.refresh_token);

    // The refreshed access token is still audienced to the target (resource carried
    // on the refresh token) and still sender-constrained to the acting key, and it
    // still projects the confined subset (guardrail: refreshed AT authorization_details).
    const { payload } = await jwtVerify(body.access_token as string, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect(payload.aud).toBe(RESOURCE);
    expect((payload.cnf as { jkt?: string }).jkt).toBe(actingJkt);
    expect(payload.authorization_details).toMatchObject(confinedAuthority());
  });

  it("sender-constrained refresh token: a DPoP proof from the WRONG key fails jkt verification", async () => {
    const { baseAccessToken } = await issueBaseMission();
    const { refresh_token } = (await (await asyncDelegate(baseAccessToken)).json()) as { refresh_token: string };
    // Present a key the refresh token is not bound to.
    const res = await refreshFamily(refresh_token, otherDpop);
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
  });
});

describe("containment refresh-path conformance (derivation MUST NOT carry a contained capability)", () => {
  const containRemittance = (missionId: string, eventId: string): void => {
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: new Date().toISOString(),
        event_id: eventId,
      },
      remove: [{ resource: RESOURCE, actions: ["payments:remittance.send"] }],
    });
  };

  /**
   * The Mission's derived set with remittance.send stripped (the expected
   * effective projection). @spec mission#authorization-derivation (#743) —
   * the payments ceiling is now two entries (money-bearing / read-only), so
   * `fullAuthority`'s single mixed proposal derives two fragments; an entry
   * left with zero actions after stripping is dropped, mirroring the real
   * projection (`intersectForProjection` drops an empty-action fragment
   * rather than carrying a dangling entry).
   */
  const withoutRemittance = (missionId: string): unknown =>
    (as.kernel.get(missionId)?.authority_set ?? [])
      .map((e) => ({
        ...e,
        actions: e.actions.filter((a) => a !== "payments:remittance.send"),
      }))
      .filter((e) => e.actions.length > 0);

  it("contain, then refresh the async-delegation family: the refreshed access token EXCLUDES the contained capability", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const first = (await (await asyncDelegate(baseAccessToken)).json()) as {
      refresh_token: string;
      authorization_details?: unknown;
    };
    // Pre-containment the family grant carries the FULL derived set (the rar
    // copied at issuance): this is exactly the copy that must not be echoed.
    expect(first.authorization_details).toEqual(as.kernel.get(missionId)?.authority_set);

    containRemittance(missionId, "ce-async-1");

    const res = await refreshFamily(first.refresh_token);
    const body = (await res.json()) as { access_token?: string; authorization_details?: unknown; error?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    // The stored grant still holds the issuance-time copy, but the token
    // response re-projects it through the effective set: remittance.send is gone.
    expect(body.authorization_details).toEqual(withoutRemittance(missionId));
    const { payload } = await jwtVerify(body.access_token as string, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect(payload.authorization_details).toEqual(withoutRemittance(missionId));
  });

  it("full containment (#589): containing exactly the FAMILY's own narrower ceiling fails the refresh invalid_grant, even though the Mission's wider authority_set is not fully contained", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const first = (await (await asyncDelegate(baseAccessToken, { authorizationDetails: confinedAuthority() })).json()) as {
      refresh_token: string;
      authorization_details?: unknown;
    };
    expect(first.authorization_details).toMatchObject(confinedAuthority());

    // Contain exactly the family's own capability (invoice.read only). The
    // Mission still holds remittance.send, so the MISSION-WIDE effective set
    // is NOT empty (a mission-level-only check, like the pre-#589
    // gateDerivation gate, would miss this): only the FAMILY's narrower
    // ceiling has collapsed.
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: new Date().toISOString(),
        event_id: "ce-async-full-family",
      },
      remove: [{ resource: RESOURCE, actions: ["payments:invoice.read"] }],
    });
    expect(as.kernel.effectiveAuthoritySet(as.kernel.get(missionId) as never)).not.toEqual([]);

    const res = await refreshFamily(first.refresh_token);
    const body = (await res.json()) as { error?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");

    // A retry with the SAME (already rotated-and-discarded) refresh token
    // also fails closed via oidc-provider's ordinary reuse detection,
    // independent of the containment check above: the family is never
    // resurrected by retrying.
    const retry = await refreshFamily(first.refresh_token);
    const retryBody = (await retry.json()) as { error?: string };
    expect(retry.status, JSON.stringify(retryBody)).toBe(400);
    expect(retryBody.error).toBe("invalid_grant");
  });

  it("contain, then refresh the CODE-FLOW mission grant: same conformance on the approval grant's copied rar", async () => {
    const { missionId, missionRefreshToken } = await issueBaseMission();
    containRemittance(missionId, "ce-code-1");
    const res = await refreshFamily(missionRefreshToken, codeDpop); // the mission grant's own RT
    const body = (await res.json()) as { access_token?: string; authorization_details?: unknown; error?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.authorization_details).toEqual(withoutRemittance(missionId));
    const payload = decodeJwt(body.access_token as string);
    expect(payload.authorization_details).toEqual(withoutRemittance(missionId));
  });

  // @spec mission#error-mapping — the requested RAR subset exceeds the
  // Mission's granted authority: the presented handle still carries the
  // contained capability, so only the Mission's effective set refuses it.
  it("contain, then open a family naming the contained capability: refused invalid_authorization_details as exceeding the Mission authority, though the presented token carries it", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const handle = await delegationHandle(baseAccessToken);
    const recorded = as.kernel.get(missionId)?.authority_set ?? [];
    expect(recorded.some((e) => e.actions.includes("payments:remittance.send"))).toBe(true);
    containRemittance(missionId, "ce-async-exceed");
    const countBefore = as.kernel.get(missionId)?.derivation_count;
    const res = await asyncDelegate(handle, { rawSubject: true, authorizationDetails: recorded });
    const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_authorization_details");
    expect(body.error_description).toContain("Mission authority");
    expect(body.access_token).toBeUndefined();
    expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore);
  });

  it("full containment (#589): containing the WHOLE resource fails a CODE-FLOW refresh invalid_grant (authority fully contained)", async () => {
    const { missionId, missionRefreshToken } = await issueBaseMission();
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: new Date().toISOString(),
        event_id: "ce-code-full",
      },
      remove: [{ resource: RESOURCE }],
    });
    expect(as.kernel.effectiveAuthoritySet(as.kernel.get(missionId) as never)).toEqual([]);

    const res = await refreshFamily(missionRefreshToken, codeDpop);
    const body = (await res.json()) as { error?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
  });

  it("#589: a refresh family never re-widens across a contain sequence; the Mission's state version is monotonic and every refresh observes the current (never a rolled-back) one", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const first = (await (await asyncDelegate(baseAccessToken)).json()) as {
      refresh_token: string;
      authorization_details?: unknown;
    };
    const v0 = as.kernel.get(missionId)?.version as number;

    containRemittance(missionId, "ce-async-mono-1");
    const v1 = as.kernel.get(missionId)?.version as number;
    expect(v1).toBeGreaterThan(v0);

    const res1 = await refreshFamily(first.refresh_token);
    const body1 = (await res1.json()) as { refresh_token?: string; authorization_details?: unknown; error?: string };
    expect(res1.status, JSON.stringify(body1)).toBe(200);
    expect(body1.authorization_details).toEqual(withoutRemittance(missionId));

    // A second, independent narrowing: the version advances again, and the
    // NEXT refresh's projected remainder is a subset of the FIRST refresh's
    // remainder, never a superset. The kernel always recomputes from the
    // pristine grant ceiling through the CURRENT (monotonically narrowing)
    // effective set, so there is no separate "ceiling" value that a stale
    // read could roll back: every refresh observes the live, strictly
    // monotonic state version, which is what "retains the highest observed
    // version" reduces to when there is exactly one authoritative record and
    // no external cache in front of it (disclosed in the accompanying report:
    // true rollback defense against a STALE EXTERNAL source has no
    // constructible scenario in this single-process kernel; it matters for
    // the not-yet-implemented issuance-grant external-consuming-AS path).
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: new Date().toISOString(),
        event_id: "ce-async-mono-2",
      },
      remove: [{ resource: RESOURCE, actions: ["payments:invoice.read"] }],
    });
    const v2 = as.kernel.get(missionId)?.version as number;
    expect(v2).toBeGreaterThan(v1);

    const res2 = await refreshFamily(body1.refresh_token as string);
    const body2 = (await res2.json()) as { error?: string };
    expect(res2.status, JSON.stringify(body2)).toBe(400);
    expect(body2.error).toBe("invalid_grant"); // now fully contained: never a re-widened 200
  });

  it("#589: the Mission's grant lineage never re-widens across a contain sequence; the Mission's state version is monotonic and every refresh observes the current (never a rolled-back) one", async () => {
    const { missionId, missionRefreshToken } = await issueBaseMission();
    const v0 = as.kernel.get(missionId)?.version as number;

    containRemittance(missionId, "ce-lineage-mono-1");
    const v1 = as.kernel.get(missionId)?.version as number;
    expect(v1).toBeGreaterThan(v0);

    const res1 = await refreshFamily(missionRefreshToken, codeDpop);
    const body1 = (await res1.json()) as { refresh_token?: string; authorization_details?: unknown; error?: string };
    expect(res1.status, JSON.stringify(body1)).toBe(200);
    expect(body1.authorization_details).toEqual(withoutRemittance(missionId));
    expect(typeof body1.refresh_token).toBe("string");

    // A second, independent narrowing: the version advances again, and the
    // next refresh observes it. The lineage refresh recomputes from the grant
    // ceiling through the CURRENT effective set, never a stale one.
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: new Date().toISOString(),
        event_id: "ce-lineage-mono-2",
      },
      remove: [{ resource: RESOURCE, actions: ["payments:invoice.read"] }],
    });
    const v2 = as.kernel.get(missionId)?.version as number;
    expect(v2).toBeGreaterThan(v1);

    const res2 = await refreshFamily(body1.refresh_token as string, codeDpop);
    const body2 = (await res2.json()) as { error?: string };
    expect(res2.status, JSON.stringify(body2)).toBe(400);
    expect(body2.error).toBe("invalid_grant"); // now fully contained: never a re-widened 200
  });

  it("#589: an active Mission with a still-VALID Status List bit still narrows on refresh (the bit alone is insufficient)", async () => {
    const { missionId, missionRefreshToken } = await issueBaseMission();
    const idx = as.kernel.participateInStatusList(missionId);

    containRemittance(missionId, "ce-async-statuslist");

    // Lifecycle state is untouched by containment: the Mission is still
    // `active`, so its Status List bit is still VALID (0x00).
    const record = as.kernel.get(missionId) as NonNullable<ReturnType<typeof as.kernel.get>>;
    expect(record.state).toBe("active");
    expect(idx).toBeGreaterThanOrEqual(0);

    // Despite the VALID bit, the refresh still narrows: the coarse two-bit
    // lifecycle signal does not observe containment, but the Effective
    // Authority Set projection (which does not consult the Status List bit
    // at all) still does.
    const res = await refreshFamily(missionRefreshToken, codeDpop);
    const body = (await res.json()) as { authorization_details?: unknown; error?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.authorization_details).toEqual(withoutRemittance(missionId));
  });

  it("regression: a no-containment mission's refresh preserves the canonical issuance commitment", async () => {
    const { baseAccessToken, missionRefreshToken, issuedDetails } = await issueBaseMission();
    expect(issuedDetails).toBeDefined();
    const res = await refreshFamily(missionRefreshToken, codeDpop);
    const body = (await res.json()) as { access_token?: string; authorization_details?: unknown; error?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    // Canonical-byte-identical authority across issuance and refresh (JSON member order is not significant).
    expect(canonicalize(body.authorization_details as JsonValue)).toBe(canonicalize(issuedDetails as JsonValue));
    expect(canonicalize(decodeJwt(body.access_token as string).authorization_details as JsonValue)).toBe(
      canonicalize(decodeJwt(baseAccessToken).authorization_details as JsonValue),
    );
  });
});

/**
 * @spec issuance-grant#effective-set-projection (#617 review 1) — the
 * TRANSIENT authority-source class. An unavailable, unverifiable, or
 * rolled-back source says nothing about the credential's authority, so the
 * refusal is `temporarily_unavailable` with HTTP 503 (machine-readable, not an
 * `error_description` to parse) and it consumes NOTHING: the presented
 * credential is retryable exactly as held.
 */
describe("transient authority-source failure (@spec issuance-grant#effective-set-projection)", () => {
  it("on refresh: refuses temporarily_unavailable (503 + Retry-After) and consumes neither the presented refresh token nor its rotation; the SAME token then succeeds", async () => {
    const { missionId, missionRefreshToken } = await issueBaseMission();
    const first = { refresh_token: missionRefreshToken };
    expect(typeof first.refresh_token).toBe("string");
    // The lineage refresh token rotates once 70% of its lifetime has passed:
    // force that, so the refused refresh would have consumed it.
    forceLineageRotation();

    sourceOutage = "mission status source unreachable";
    let res: Response;
    try {
      res = await refreshFamily(first.refresh_token, codeDpop);
    } finally {
      sourceOutage = undefined;
    }
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(503);
    expect(body.error).toBe("temporarily_unavailable");
    // NOT server_error: OIDCProviderError computes expose = status < 500, and
    // err_out.js replaces a non-exposed error with a generic server_error body.
    expect(body.error_description).toMatch(/unreachable/);
    expect(res.headers.get("retry-after")).toBe(String(RETRY_AFTER_SECONDS));

    // The refusal landed in rotateRefreshToken, BEFORE refreshToken.consume()
    // and before the rotated token was saved, so the client's own credential is
    // untouched: the SAME refresh token still redeems once the source recovers.
    // (A refusal thrown from the rar hook or extraTokenClaims instead would have
    // consumed it, and this retry would fail "refresh token already used".)
    const retry = await refreshFamily(first.refresh_token, codeDpop);
    const retryBody = (await retry.json()) as {
      access_token?: string;
      refresh_token?: string;
      authorization_details?: unknown;
      error?: string;
    };
    expect(retry.status, JSON.stringify(retryBody)).toBe(200);
    expect(retryBody.authorization_details).toEqual(as.kernel.get(missionId)?.authority_set);
    expect(typeof retryBody.refresh_token).toBe("string");
    expect(retryBody.refresh_token).not.toBe(first.refresh_token); // rotation happened NOW, not then
  });

  it("at the initial exchange: refuses 503 before the idempotency reservation, so the SAME creation_request_id still redeems", async () => {
    const { baseAccessToken } = await issueBaseMission();
    const creationRequestId = crypto.randomUUID();
    // The handle is minted before the outage: this case is the exchange's own refusal.
    const handle = await delegationHandle(baseAccessToken);

    sourceOutage = "mission status source returned a rolled-back state version";
    let res: Response;
    try {
      res = await asyncDelegate(handle, { creationRequestId, rawSubject: true });
    } finally {
      sourceOutage = undefined;
    }
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(503);
    expect(body.error).toBe("temporarily_unavailable");
    expect(body.error_description).toMatch(/rolled-back/);
    expect(res.headers.get("retry-after")).toBe(String(RETRY_AFTER_SECONDS));

    // Nothing was consumed: no reservation, no family, no derivation count, so
    // the retry is a FIRST presentation of that creation_request_id, not a
    // recovery of a failed one (which would replay the stored refusal).
    const retry = await asyncDelegate(handle, { creationRequestId, rawSubject: true });
    const retryBody = (await retry.json()) as { refresh_token?: string; error?: string };
    expect(retry.status, JSON.stringify(retryBody)).toBe(200);
    expect(typeof retryBody.refresh_token).toBe("string");
  });

  it("the permanent class is unaffected: a fully narrowed family still refuses invalid_grant with 400, never 503", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const first = (await (await asyncDelegate(baseAccessToken, { authorizationDetails: confinedAuthority() })).json()) as {
      refresh_token: string;
    };
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: new Date().toISOString(),
        event_id: "ce-transient-contrast",
      },
      remove: [{ resource: RESOURCE }],
    });
    const res = await refreshFamily(first.refresh_token);
    const body = (await res.json()) as { error?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
    expect(res.headers.get("retry-after")).toBeNull();
  });
});

/**
 * @spec issuance-grant#effective-set-projection (#617 review 3) — the durable
 * Mission-bound grant discriminator. "No Mission resolved" used to mean "not a
 * Mission-bound grant" at both token-plane hooks, so a Mission-bound grant
 * whose record became unresolvable fell through to the fail-OPEN branch: the
 * stored issuance-time authorization_details were reissued, with NO `mission`
 * claim, at exactly the moment the state gate could not be evaluated.
 */
describe("unresolvable Mission fails closed (@spec issuance-grant#effective-set-projection)", () => {
  /** Purge ONLY the Mission record; the index is a separate store by design. */
  const purgeMission = (missionId: string): void => {
    as.kernel.db.prepare("DELETE FROM missions WHERE id = ?").run(missionId);
    expect(as.kernel.get(missionId)).toBeUndefined();
  };

  it("a per-delegation family grant whose Mission record is purged refuses refresh instead of reissuing its stale authority", async () => {
    const { missionId } = await issueBaseMission();
    // A provider grant the index binds to the Mission as a per-delegation
    // family, with a refresh token under it, seeded directly.
    const record = as.kernel.get(missionId) as NonNullable<ReturnType<typeof as.kernel.get>>;
    const confined = pinnedRequest(confinedAuthority()) as unknown[];
    const grant = new as.provider.Grant({ accountId: record.subject.sub, clientId: "ap-agent" });
    for (const entry of confined) (grant as unknown as { addRar: (d: unknown) => void }).addRar(entry);
    const grantId = await grant.save();
    as.kernel.missionBoundGrants.record({ grantId, missionId, kind: "delegation-family" });
    const rt = new as.provider.RefreshToken({
      accountId: record.subject.sub,
      client: await as.provider.Client.find("ap-agent"),
      grantId,
      gty: TOKEN_EXCHANGE_GRANT_TYPE,
      rar: confined,
      resource: RESOURCE,
    } as never);
    (rt as unknown as { jkt: string }).jkt = actingJkt;
    const first = { refresh_token: await rt.save() };
    expect(as.kernel.missionBoundGrants.resolve(grantId)).toMatchObject({ missionId, kind: "delegation-family" });

    purgeMission(missionId);

    const res = await refreshFamily(first.refresh_token);
    const body = (await res.json()) as { error?: string; access_token?: string; authorization_details?: unknown };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
    expect(body.access_token).toBeUndefined();
    expect(body.authorization_details).toBeUndefined();
  });

  it("the Mission's OWN code-flow grant fails closed the same way once its record is purged", async () => {
    const { missionId, missionRefreshToken } = await issueBaseMission();
    purgeMission(missionId);
    const res = await refreshFamily(missionRefreshToken, codeDpop);
    const body = (await res.json()) as { error?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
    expect(body.access_token).toBeUndefined();
  });

  it("a LIVE Mission whose grant_id column has moved on still refreshes, gated and claimed through the index (never a false refusal, never a claimless token)", async () => {
    const { missionId, missionRefreshToken } = await issueBaseMission();
    // Move the Mission's grant column to a different grant id: the credential's
    // own grant is no longer what `missions.grant_id` holds, so findByGrant
    // misses while the Mission is perfectly live. The index must RESOLVE it
    // (gate + project), not refuse it, and not fall through to the claimless
    // pass-through. `kernel.bindGrant` refuses a move (#916), so the column is
    // moved directly, as corrupted state would move it.
    as.kernel.db.prepare("UPDATE missions SET grant_id = ? WHERE id = ?").run("moved-grant-id-for-test", missionId);
    const countBefore = as.kernel.get(missionId)?.derivation_count as number;
    const res = await refreshFamily(missionRefreshToken, codeDpop);
    const body = (await res.json()) as { access_token?: string; authorization_details?: unknown; error?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.authorization_details).toEqual(as.kernel.get(missionId)?.authority_set);
    // @spec mission#issuance-gating (#916): an approval grant the index
    // resolves still counts against the derivation limit.
    expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore + 1);
    const { payload } = await jwtVerify(body.access_token as string, remoteJwks, {
      issuer: ISSUER,
      audience: RESOURCE,
    });
    // The `mission` claim is still attached: extraTokenClaims resolved the
    // Mission through the index rather than returning {}.
    expect((payload.mission as { id?: string } | undefined)?.id).toBe(missionId);
  });

  it("the index is the discriminator: it survives the Mission's deletion, and an unknown grant resolves undefined (the pass-through case)", async () => {
    const { missionId } = await issueBaseMission();

    const recorded = as.kernel.db
      .prepare("SELECT grant_id FROM missions WHERE id = ?")
      .get(missionId) as { grant_id: string };
    expect(as.kernel.missionBoundGrants.resolve(recorded.grant_id)).toEqual({
      missionId,
      kind: "approval",
    });

    purgeMission(missionId);
    // Append-only: the binding outlives the record it refers to, which is the
    // whole point (a discriminator cleaned up with the Mission would answer
    // "not Mission-bound" for exactly the grants it exists to catch).
    expect(as.kernel.missionBoundGrants.resolve(recorded.grant_id)?.missionId).toBe(missionId);
    // An ordinary (never Mission-bound) grant is a miss, so the hooks pass it
    // through untouched rather than refusing it.
    expect(as.kernel.missionBoundGrants.resolve("some-unbound-grant-id")).toBeUndefined();
  });
});

describe("async-delegation single count (@spec async-delegation)", () => {
  it("derivation_count rises by exactly 1 across issuance + N refreshes", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // #1157: the delegation handle is its own counted derivation, requested
    // before the baseline; the counts below are the family exchange's.
    const handle = await delegationHandle(baseAccessToken);
    const before = as.kernel.get(missionId)?.derivation_count as number;

    const first = (await (await asyncDelegate(handle, { rawSubject: true })).json()) as { refresh_token: string };
    const afterExchange = as.kernel.get(missionId)?.derivation_count as number;
    expect(afterExchange - before).toBe(1); // the SINGLE family count (gateDerivation)

    // N refreshes re-gate with gateActive only (no increment).
    let rt = first.refresh_token;
    for (let i = 0; i < 3; i++) {
      const b = (await (await refreshFamily(rt)).json()) as { refresh_token?: string; error?: string };
      expect(b.error, `refresh ${i}`).toBeUndefined();
      rt = b.refresh_token as string;
    }
    const afterRefreshes = as.kernel.get(missionId)?.derivation_count as number;
    expect(afterRefreshes).toBe(afterExchange);
    expect(afterRefreshes - before).toBe(1);
  });

  it("regression: an ordinary code-flow refresh STILL increments derivation_count", async () => {
    const { missionId, missionRefreshToken } = await issueBaseMission();
    const before = as.kernel.get(missionId)?.derivation_count as number;
    const res = await refreshFamily(missionRefreshToken, codeDpop); // the mission grant's own RT
    const body = (await res.json()) as { access_token?: string; error?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const after = as.kernel.get(missionId)?.derivation_count as number;
    expect(after).toBe(before + 1);
  });
});

describe("async-delegation terminal paths (@spec async-delegation)", () => {
  it("revoke Mission -> next refresh invalid_grant + the family is destroyed", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const { refresh_token } = (await (await asyncDelegate(baseAccessToken)).json()) as { refresh_token: string };
    const grantId = as.delegationFamilyStore.familiesForMission(missionId)[0] as string;
    expect(as.delegationFamilyStore.resolve(grantId)?.missionId).toBe(missionId);

    as.kernel.transition(missionId, "revoke");
    // The synchronous projection marked the family terminal at once.
    expect(as.delegationFamilyStore.resolve(grantId)).toBeUndefined();
    // @spec control-plane#fanout — the oidc grant revocation leaves this
    // process, so it is a DURABLE delivery captured in the terminal
    // transition's own transaction, not a fire-and-forget promise with a
    // swallowed rejection. Its row is pending until the drain awaits it.
    const revokeEventId = (
      as.kernel.db
        .prepare("SELECT event_id FROM lifecycle_events WHERE mission_id = ? ORDER BY seq DESC LIMIT 1")
        .get(missionId) as { event_id: string }
    ).event_id;
    expect(as.kernel.outbox.deliveries(revokeEventId)).toEqual([
      expect.objectContaining({
        subscriber: "delegation-family-grant-revoke",
        disposition: "pending",
        attempts: 0,
      }),
    ]);
    expect(await as.provider.Grant.find(grantId)).toBeDefined();

    await as.kernel.drainLifecycleOutbox();
    expect(as.kernel.outbox.deliveries(revokeEventId)[0]?.disposition).toBe("accepted");
    expect(await as.provider.Grant.find(grantId)).toBeUndefined();

    const res = await refreshFamily(refresh_token);
    const body = (await res.json()) as { access_token?: string; error?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    // Assert on the error itself, not merely on "not 200": a claimless 200 must fail loudly.
    expect(body.error).toBe("invalid_grant");
    expect(body.access_token).toBeUndefined();
  });

  it("revoke Mission -> a new async-delegation exchange is refused invalid_request, opening no family and counting no derivation (@spec mission#issuance-gating, #1154)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // The handle is taken while the Mission is active; the async exchange then
    // presents it after the revocation.
    const handle = await delegationHandle(baseAccessToken);
    as.kernel.transition(missionId, "revoke");
    const countBefore = as.kernel.get(missionId)?.derivation_count;
    const res = await asyncDelegate(handle, { rawSubject: true });
    const body = (await res.json()) as { error?: string; access_token?: string; refresh_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    // The exchange refuses invalid_request; a refresh of a family opened before
    // the revocation keeps invalid_grant (the test above).
    expect(body.error).toBe("invalid_request");
    expect(body.access_token).toBeUndefined();
    expect(body.refresh_token).toBeUndefined();
    expect(as.delegationFamilyStore.familiesForMission(missionId)).toEqual([]);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore);
  });

  it("a Mission at its derivation limit refuses a new async-delegation exchange with invalid_request, a limit and not a lifecycle refusal, opening no family (@spec derivation-limits, mission#issuance-gating, #1154)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // The handle request is itself a counted derivation, so the limit is set
    // after it: the async exchange is the derivation the limit refuses.
    const handle = await delegationHandle(baseAccessToken);
    const count = as.kernel.get(missionId)?.derivation_count as number;
    as.kernel.db.prepare("UPDATE missions SET derivation_limit = ? WHERE id = ?").run(count, missionId);
    const res = await asyncDelegate(handle, { rawSubject: true });
    const body = (await res.json()) as { error?: string; refresh_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.refresh_token).toBeUndefined();
    // The provisional family is rolled back: none resolves as live.
    for (const grantId of as.delegationFamilyStore.familiesForMission(missionId)) {
      expect(as.delegationFamilyStore.resolve(grantId)).toBeUndefined();
    }
    expect(as.kernel.get(missionId)?.derivation_count).toBe(count);
  });

  it("absolute-lifetime clamp: the initial access token exp never exceeds the Mission expires_at", async () => {
    const expiresAt = new Date(Date.now() + 60_000).toISOString(); // 60s < the 300s AT default
    const { missionId, baseAccessToken } = await issueBaseMission(expiresAt);
    const { access_token } = (await (await asyncDelegate(baseAccessToken)).json()) as { access_token: string };
    const atExp = decodeJwt(access_token).exp as number;
    const missionExp = Math.floor(Date.parse(as.kernel.get(missionId)?.expires_at as string) / 1000);
    expect(atExp).toBeLessThanOrEqual(missionExp);
    expect(atExp).toBeGreaterThan(Math.floor(Date.now() / 1000)); // still in the future
  });

  it("absolute-lifetime clamp: a family refresh's access token and rotated refresh token never exceed the Mission expires_at (@spec mission#mission-bound-tokens)", async () => {
    // The family refresh is oidc-provider's native refresh_token grant: its
    // access token took the resource server's flat 300 s before ttl.AccessToken
    // clamped it (#894 item 1).
    const expiresAt = new Date(Date.now() + 60_000).toISOString(); // 60s < the 300s AT default
    const { missionId, baseAccessToken } = await issueBaseMission(expiresAt);
    const { refresh_token } = (await (await asyncDelegate(baseAccessToken)).json()) as { refresh_token: string };
    const res = await refreshFamily(refresh_token);
    const body = (await res.json()) as { access_token: string; refresh_token: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const missionExp = Math.floor(Date.parse(as.kernel.get(missionId)?.expires_at as string) / 1000);
    const at = decodeJwt(body.access_token) as { iat: number; exp: number };
    expect(at.exp).toBeLessThanOrEqual(missionExp);
    expect(at.exp - at.iat).toBeLessThan(300);
    const rotated = (await as.provider.RefreshToken.find(body.refresh_token)) as { exp: number } | undefined;
    expect(rotated?.exp).toBeLessThanOrEqual(missionExp);
  });

  /**
   * Count the refresh tokens oidc-provider saves while `fn` runs, with
   * `Date.now` (the clock token lifetimes are computed on) fixed at `nowMs`.
   * The kernel's own clock stays real time, so the Mission is still `active`.
   */
  async function refreshTokensSavedAt<T>(nowMs: number, fn: () => Promise<T>): Promise<{ result: T; saved: number }> {
    let saved = 0;
    const onSaved = () => {
      saved += 1;
    };
    as.provider.on("refresh_token.saved", onSaved);
    vi.spyOn(Date, "now").mockReturnValue(nowMs);
    try {
      return { result: await fn(), saved };
    } finally {
      vi.restoreAllMocks();
      as.provider.removeListener("refresh_token.saved", onSaved);
    }
  }

  /** A Mission expires_at at a whole second plus 500 ms, `seconds` out. */
  const halfSecondExpiry = (seconds: number): { iso: string; ms: number } => {
    const ms = (Math.floor(Date.now() / 1000) + seconds) * 1000 + 500;
    return { iso: new Date(ms).toISOString(), ms };
  };

  it("fractional-second boundary: an async-delegation exchange with 0.9 s of Mission left is refused invalid_request with mission_error expired and saves no family refresh token (@spec mission#mission-bound-tokens, mission#issuance-gating)", async () => {
    const expiry = halfSecondExpiry(10);
    const { baseAccessToken } = await issueBaseMission(expiry.iso);
    // The handle is minted with time to spare; the 0.9 s case is the exchange's.
    const handle = await delegationHandle(baseAccessToken);
    const { result: res, saved } = await refreshTokensSavedAt(expiry.ms - 900, () =>
      asyncDelegate(handle, { rawSubject: true }),
    );
    const body = (await res.json()) as { error?: string; mission_error?: string; mission_refusal?: string; refresh_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    // A Token Exchange refuses a Mission that is not active with invalid_request
    // (RFC 8693 Section 2.2.2, #1154); the family refresh below keeps invalid_grant.
    expect(body.error).toBe("invalid_request");
    expect(body.mission_error).toBe("expired");
    expect(body.refresh_token).toBeUndefined();
    expect(saved).toBe(0);
  });

  it("fractional-second boundary: a family refresh token lives exactly until expires_at, and a family refresh with 0.9 s left is refused invalid_grant with mission_error expired and no refresh token saved (@spec mission#mission-bound-tokens, mission#issuance-gating)", async () => {
    const expiry = halfSecondExpiry(20);
    const { missionId, baseAccessToken } = await issueBaseMission(expiry.iso);
    // Open the family 5.4 s before expires_at: its refresh token's lifetime is
    // the Mission's remaining whole seconds, so it expires at floor(expires_at).
    const opened = await refreshTokensSavedAt(expiry.ms - 5_400, () => asyncDelegate(baseAccessToken));
    const family = (await opened.result.json()) as { refresh_token: string };
    expect(opened.result.status, JSON.stringify(family)).toBe(200);
    expect(opened.saved).toBe(1);
    const missionExp = Math.floor(Date.parse(as.kernel.get(missionId)?.expires_at as string) / 1000);
    const stored = (await as.provider.RefreshToken.find(family.refresh_token)) as { exp: number };
    expect(stored.exp).toBe(missionExp);

    // 0.9 s before expires_at the presented token is still valid, so the
    // refresh reaches rotation: the rotated token would have under a second.
    const { result: res, saved } = await refreshTokensSavedAt(expiry.ms - 900, () => refreshFamily(family.refresh_token));
    const body = (await res.json()) as { error?: string; mission_error?: string; mission_refusal?: string; refresh_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
    expect(body.mission_error).toBe("expired");
    expect(body.refresh_token).toBeUndefined();
    expect(saved).toBe(0);
  });

  it("family lifetime policy: on a Mission longer than 14 days the family refresh token still lives exactly until expires_at (@spec mission#mission-bound-tokens)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission(FAR_EXP);
    const { refresh_token } = (await (await asyncDelegate(baseAccessToken)).json()) as { refresh_token: string };
    const stored = (await as.provider.RefreshToken.find(refresh_token)) as { iat: number; exp: number };
    const missionExp = Math.floor(Date.parse(as.kernel.get(missionId)?.expires_at as string) / 1000);
    expect(stored.exp - stored.iat).toBeGreaterThan(14 * 24 * 60 * 60);
    expect(stored.exp).toBeLessThanOrEqual(missionExp);
    expect(missionExp - stored.exp).toBeLessThanOrEqual(1);
  });

  it("fractional-second boundary: a family refresh token saved 0.9 s before an expires_at at .95 s is refused, never given the 1 s that would outlive the Mission (@spec mission#mission-bound-tokens)", async () => {
    const ms = (Math.floor(Date.now() / 1000) + 20) * 1000 + 950;
    const { missionId, baseAccessToken } = await issueBaseMission(new Date(ms).toISOString());
    const { refresh_token } = (await (await asyncDelegate(baseAccessToken)).json()) as { refresh_token: string };
    expect(refresh_token).toBeTruthy();
    const grantId = as.delegationFamilyStore.familiesForMission(missionId)[0] as string;
    const client = await as.provider.Client.find("ap-agent");
    // floor(now) + 1 here would be one second past floor(expires_at), 50 ms
    // past expires_at itself: the overrun a 1 s floor produced.
    vi.spyOn(Date, "now").mockReturnValue(ms - 900);
    try {
      const rt = new as.provider.RefreshToken({ accountId: "alice", client, grantId });
      await expect(rt.save()).rejects.toMatchObject({ error: "invalid_grant", missionError: "expired" });
    } finally {
      vi.restoreAllMocks();
    }
  });

  it(
    "absolute-lifetime: the refresh token cannot outlive the Mission (ttl.RefreshToken clamp)",
    async () => {
      const expiresAt = new Date(Date.now() + 4_000).toISOString();
      const { missionId, baseAccessToken } = await issueBaseMission(expiresAt);
      const { refresh_token } = (await (await asyncDelegate(baseAccessToken)).json()) as { refresh_token: string };
      const grantId = as.delegationFamilyStore.familiesForMission(missionId)[0] as string;

      // Wait until just past the Mission expires_at (computed relative to expiresAt so
      // setup time cannot cause a false failure). The refresh token TTL was clamped to
      // the Mission lifetime, so it cannot outlive the Mission.
      await sleep(Date.parse(expiresAt) - Date.now() + 700);

      const res = await refreshFamily(refresh_token);
      const body = (await res.json()) as { access_token?: string; error?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_grant");
      expect(body.access_token).toBeUndefined();

      // DISCRIMINATOR for the ttl.RefreshToken clamp: oidc-provider rejected on
      // refresh-token EXPIRY, before any mission gate ran, so the lazy mission-expiry
      // commit never landed and the family is STILL active. Absent the clamp the
      // refresh token would still be valid, the refresh would reach extraTokenClaims
      // -> gateActive -> applyExpiry, and THAT commit would have marked the family
      // terminal (resolve -> undefined). So "still active" proves the clamp fired.
      expect(as.delegationFamilyStore.resolve(grantId)?.state).toBe("active");
    },
    15_000,
  );

  it("terminal subscriber covers a non-revoke path: an expiry commit terminates the family (family-revoke-on-all-terminal-paths)", async () => {
    // A far-future Mission so the family is live; then land the expiry commit
    // explicitly (the same applyExpiry the kernel runs lazily). This exercises the
    // SAME single fan-out funnel as revoke/complete/cascade/supersede, keyed on
    // commit.id, proving the subscriber is not revoke-specific.
    // 3 s, not less: every credential is clamped to the Mission's expires_at
    // (@spec mission#mission-bound-tokens), the authorization code included, so
    // the code flow and the exchange need the Mission to outlive them.
    const shortExp = new Date(Date.now() + 3_000).toISOString();
    const { missionId, baseAccessToken } = await issueBaseMission(shortExp);
    await asyncDelegate(baseAccessToken);
    const grantId = as.delegationFamilyStore.familiesForMission(missionId)[0] as string;
    expect(as.delegationFamilyStore.resolve(grantId)?.missionId).toBe(missionId);

    await sleep(Date.parse(shortExp) - Date.now() + 200); // past shortExp
    // Land the lazy expiry: applyExpiry commits `expired` and fires the fan-out
    // (familyStore terminal marking is synchronous, so resolve is undefined at once).
    const rec = as.kernel.get(missionId);
    as.kernel.applyExpiry(rec as NonNullable<typeof rec>);
    expect(as.kernel.get(missionId)?.termination?.reason).toBe("expired");
    expect(as.delegationFamilyStore.resolve(grantId)).toBeUndefined();
  }, 15_000);
});

describe("the Mission's own grant lineage on refresh (@spec mission#mission-bound-tokens, mission#issuance-gating, #2095)", () => {
  /**
   * Run `fn` with `Date.now` (the clock token lifetimes are computed on) fixed
   * at `nowMs`, counting the refresh tokens oidc-provider saves meanwhile.
   * The kernel's own clock stays real time, so the Mission is still `active`.
   */
  async function savedAt<T>(nowMs: number, fn: () => Promise<T>): Promise<{ result: T; saved: number }> {
    let saved = 0;
    const onSaved = () => {
      saved += 1;
    };
    as.provider.on("refresh_token.saved", onSaved);
    const clock = vi.spyOn(Date, "now").mockReturnValue(nowMs);
    try {
      return { result: await fn(), saved };
    } finally {
      clock.mockRestore();
      as.provider.removeListener("refresh_token.saved", onSaved);
    }
  }

  /** A Mission expires_at at a whole second plus 500 ms, `seconds` out. */
  const halfSecondExpiry = (seconds: number): { iso: string; ms: number } => {
    const ms = (Math.floor(Date.now() / 1000) + seconds) * 1000 + 500;
    return { iso: new Date(ms).toISOString(), ms };
  };
  const expiresAtSeconds = (missionId: string): number =>
    Math.floor(Date.parse(as.kernel.get(missionId)?.expires_at as string) / 1000);
  type Stored = { iat: number; exp: number };

  it("fractional-second boundary: a lineage refresh token lives exactly until expires_at, and a lineage refresh with 0.9 s left is refused invalid_grant with mission_error expired and no refresh token saved (@spec mission#mission-bound-tokens, mission#issuance-gating)", async () => {
    const expiry = halfSecondExpiry(20);
    // The code exchange runs 5.4 s before expires_at: the lineage refresh
    // token's lifetime is the Mission's remaining whole seconds, so it
    // expires at floor(expires_at).
    const issued = await savedAt(expiry.ms - 5_400, () => issueBaseMission(expiry.iso));
    expect(issued.saved).toBe(1);
    const { missionId, missionRefreshToken } = issued.result;
    const stored = (await as.provider.RefreshToken.find(missionRefreshToken)) as Stored;
    expect(stored.exp).toBe(expiresAtSeconds(missionId));

    // 0.9 s before expires_at the presented token is still valid and past 70%
    // of its lifetime, so the refresh reaches rotation: the rotated token
    // would have under a second.
    const { result: res, saved } = await savedAt(expiry.ms - 900, () => refreshFamily(missionRefreshToken, codeDpop));
    const body = (await res.json()) as { error?: string; mission_error?: string; mission_refusal?: string; refresh_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
    expect(body.mission_error).toBe("expired");
    expect(body.refresh_token).toBeUndefined();
    expect(saved).toBe(0);
  });

  it("fractional-second boundary: a lineage refresh token saved 0.9 s before an expires_at at .95 s is refused, never given the 1 s that would outlive the Mission (@spec mission#mission-bound-tokens)", async () => {
    const ms = (Math.floor(Date.now() / 1000) + 20) * 1000 + 950;
    const { missionId } = await issueBaseMission(new Date(ms).toISOString());
    // The Mission's own approval grant: its lineage refresh tokens are saved under it.
    const grantId = as.kernel.get(missionId)?.grant_id as string;
    expect(as.kernel.missionBoundGrants.resolve(grantId)).toEqual({ missionId, kind: "approval" });
    const client = await as.provider.Client.find("ap-agent");
    // floor(now) + 1 here would be one second past floor(expires_at), 50 ms
    // past expires_at itself: the overrun a 1 s floor produced.
    const clock = vi.spyOn(Date, "now").mockReturnValue(ms - 900);
    try {
      const rt = new as.provider.RefreshToken({ accountId: "alice", client, grantId });
      await expect(rt.save()).rejects.toMatchObject({ error: "invalid_grant", missionError: "expired" });
    } finally {
      clock.mockRestore();
    }
  });
});

describe("async-delegation blast-radius isolation (@spec async-delegation)", () => {
  it("a family RT reuse wipe kills THIS family only; the Mission code-flow RT and child-creation still succeed", async () => {
    const { missionId, baseAccessToken, missionRefreshToken } = await issueBaseMission();
    const { refresh_token: familyRt } = (await (await asyncDelegate(baseAccessToken, {
      authorizationDetails: confinedAuthority(),
    })).json()) as { refresh_token: string };
    const grantId = as.delegationFamilyStore.familiesForMission(missionId)[0] as string;

    // Rotate once (familyRt consumed, familyRt2 issued).
    const rotated = (await (await refreshFamily(familyRt)).json()) as { refresh_token: string };
    expect(rotated.refresh_token).toBeTruthy();

    // Retry the CONSUMED familyRt -> reuse detection wipes THIS per-delegation grant.
    const reuse = await refreshFamily(familyRt);
    const reuseBody = (await reuse.json()) as { error?: string };
    expect(reuse.status, JSON.stringify(reuseBody)).toBe(400);
    expect(reuseBody.error).toBe("invalid_grant");

    // The new family RT is now dead too (whole family wiped).
    const deadFamily = await refreshFamily(rotated.refresh_token);
    expect(deadFamily.status).toBe(400);

    // ISOLATION (1): the Mission's code-flow refresh token STILL refreshes -> the
    // Mission approval grant was untouched by the per-delegation wipe.
    const codeRefresh = await refreshFamily(missionRefreshToken, codeDpop);
    const codeBody = (await codeRefresh.json()) as { access_token?: string; error?: string };
    expect(codeRefresh.status, JSON.stringify(codeBody)).toBe(200);
    expect(codeBody.access_token).toBeTruthy();

    // ISOLATION (2): child-creation under the SAME Mission still succeeds -> the
    // base Mission access token still resolves the parent and the grant is intact.
    const created = await createChildViaExchange(baseAccessToken, missionId);
    const createdBody = (await created.json()) as { mission_id?: string; error?: string; mission_denial_reason?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(200);
    expect(createdBody.mission_id).toBeTruthy();

    void grantId;
  });
});

describe("async-delegation creation idempotency (@spec continuation#transport-async — #485)", () => {
  type ExchangeBody = {
    access_token?: string;
    refresh_token?: string;
    authorization_details?: unknown;
    error?: string;
    error_description?: string;
  };

  it("lost-response retry returns the SAME family (stored response verbatim); derivation_count consumed ONCE; no second family", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // #1157: the delegation handle is its own counted derivation, requested
    // before the baseline; the counts below are the family exchange's.
    const handle = await delegationHandle(baseAccessToken);
    const before = as.kernel.get(missionId)?.derivation_count as number;
    const creationRequestId = crypto.randomUUID();

    const first = await asyncDelegate(handle, {
      rawSubject: true,
      authorizationDetails: confinedAuthority(),
      creationRequestId,
    });
    const firstBody = (await first.json()) as ExchangeBody;
    expect(first.status, JSON.stringify(firstBody)).toBe(200);

    // The lost-response retry: same creation_request_id, fresh DPoP proof
    // (same acting key), same inputs.
    const retry = await asyncDelegate(handle, {
      rawSubject: true,
      authorizationDetails: confinedAuthority(),
      creationRequestId,
    });
    const retryBody = (await retry.json()) as ExchangeBody;
    expect(retry.status, JSON.stringify(retryBody)).toBe(200);
    // The initial refresh token is unconsumed: the STORED response is returned.
    expect(retryBody.access_token).toBe(firstBody.access_token);
    expect(retryBody.refresh_token).toBe(firstBody.refresh_token);
    expect(retryBody.authorization_details).toMatchObject(confinedAuthority());

    // ONE family, ONE derivation across both presentations.
    expect(as.delegationFamilyStore.familiesForMission(missionId)).toHaveLength(1);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(before + 1);

    // The recovered refresh token is live: a native refresh succeeds.
    const refreshed = await refreshFamily(retryBody.refresh_token as string);
    expect(refreshed.status).toBe(200);
  });

  it("retry after the initial refresh token was consumed is REFUSED: consumption proves delivery; the rotated head stays the sole live lineage", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // #1157: the delegation handle is its own counted derivation, requested
    // before the baseline; the counts below are the family exchange's.
    const handle = await delegationHandle(baseAccessToken);
    const before = as.kernel.get(missionId)?.derivation_count as number;
    const creationRequestId = crypto.randomUUID();

    const first = (await (
      await asyncDelegate(handle, { rawSubject: true,  authorizationDetails: confinedAuthority(), creationRequestId })
    ).json()) as ExchangeBody;
    // A -> B: consume the initial refresh token (the family's native rotation).
    const rotated = (await (await refreshFamily(first.refresh_token as string)).json()) as ExchangeBody;
    expect(rotated.refresh_token).toBeTruthy();

    // Creation recovery is REFUSED: a rotating family is a single lineage and
    // recovery must never mint an independent sibling refresh token into it.
    const retry = await asyncDelegate(handle, {
      rawSubject: true,
      authorizationDetails: confinedAuthority(),
      creationRequestId,
    });
    const retryBody = (await retry.json()) as ExchangeBody;
    expect(retry.status, JSON.stringify(retryBody)).toBe(400);
    expect(retryBody.error).toBe("invalid_grant");
    expect(retryBody.error_description).toContain("already delivered");

    // ONE family, ONE derivation; nothing new was minted.
    expect(as.delegationFamilyStore.familiesForMission(missionId)).toHaveLength(1);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(before + 1);

    // B stays the SOLE live head: the rotated token still refreshes (no reuse
    // wipe, no sibling), audienced to the target and bound to the acting key.
    const refreshed = await refreshFamily(rotated.refresh_token as string);
    const refreshedBody = (await refreshed.json()) as ExchangeBody;
    expect(refreshed.status, JSON.stringify(refreshedBody)).toBe(200);
    const { payload } = await jwtVerify(refreshedBody.access_token as string, remoteJwks, {
      issuer: ISSUER,
      audience: RESOURCE,
    });
    expect((payload.cnf as { jkt?: string }).jkt).toBe(actingJkt);
    expect((payload.mission as { id?: string }).id).toBe(missionId);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(before + 1);
  });

  it("concurrent first presentations of the same creation_request_id: exactly ONE family + one derivation count; every response is coherent or in-progress", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // #1157: the delegation handle is its own counted derivation, requested
    // before the baseline; the counts below are the family exchange's.
    const handle = await delegationHandle(baseAccessToken);
    const before = as.kernel.get(missionId)?.derivation_count as number;
    const creationRequestId = crypto.randomUUID();

    const results = await Promise.all([
      asyncDelegate(handle, { rawSubject: true,  authorizationDetails: confinedAuthority(), creationRequestId }),
      asyncDelegate(handle, { rawSubject: true,  authorizationDetails: confinedAuthority(), creationRequestId }),
    ]);
    const bodies = (await Promise.all(results.map((r) => r.json()))) as ExchangeBody[];

    // Exactly ONE family and ONE derivation, however the race resolved.
    expect(as.delegationFamilyStore.familiesForMission(missionId)).toHaveLength(1);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(before + 1);

    // Each response is a coherent delivery (200 with a live family refresh
    // token) or the retryable in-progress result; at least one delivered.
    let delivered = 0;
    for (const [i, res] of results.entries()) {
      const body = bodies[i] as ExchangeBody;
      if (res.status === 200) {
        delivered += 1;
        expect(body.refresh_token, JSON.stringify(body)).toBeTruthy();
        expect(body.authorization_details).toMatchObject(confinedAuthority());
      } else {
        expect(res.status, JSON.stringify(body)).toBe(400);
        expect(body.error).toBe("invalid_request");
        expect(body.error_description).toContain("in progress");
      }
    }
    expect(delivered).toBeGreaterThanOrEqual(1);
  });

  it("crash simulation: a family-created reservation without completion RESUMES delivery of the SAME family (no second family, no recount)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // #1157: the delegation handle is its own counted derivation, requested
    // before the baseline; the counts below are the family exchange's.
    const handle = await delegationHandle(baseAccessToken);
    const creationRequestId = crypto.randomUUID();
    const first = (await (
      await asyncDelegate(handle, { rawSubject: true,  authorizationDetails: confinedAuthority(), creationRequestId })
    ).json()) as ExchangeBody;
    const after = as.kernel.get(missionId)?.derivation_count as number;
    const grantId = as.delegationFamilyStore.familiesForMission(missionId)[0] as string;

    // Rewind the operation to FAMILY-CREATED: as if the process crashed after
    // the atomic family-created transition (family + single count committed)
    // but before the response was delivered.
    as.kernel.db
      .prepare(
        "UPDATE creation_idempotency SET state = 'reserved', mission_id = NULL, completed_at = NULL, delivery_json = ? WHERE creation_request_id = ?",
      )
      .run(JSON.stringify({ grant_id: grantId, target: RESOURCE }), creationRequestId);

    const retry = await asyncDelegate(handle, {
      rawSubject: true,
      authorizationDetails: confinedAuthority(),
      creationRequestId,
    });
    const body = (await retry.json()) as ExchangeBody;
    expect(retry.status, JSON.stringify(body)).toBe(200);
    // Freshly issued initial tokens for the RECORDED family.
    expect(body.refresh_token).toBeTruthy();
    expect(body.refresh_token).not.toBe(first.refresh_token);
    expect(body.authorization_details).toMatchObject(confinedAuthority());

    // The SAME family, no recount.
    expect(as.delegationFamilyStore.familiesForMission(missionId)).toHaveLength(1);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(after);

    // The resumed delivery is live: it refreshes under the recorded family.
    const refreshed = await refreshFamily(body.refresh_token as string);
    expect(refreshed.status).toBe(200);
    // And the operation is completed again: a further retry returns the
    // resumed response verbatim while its refresh token is unconsumed... but
    // the refresh above consumed it, so creation recovery now refuses.
    const post = await asyncDelegate(handle, {
      rawSubject: true,
      authorizationDetails: confinedAuthority(),
      creationRequestId,
    });
    const postBody = (await post.json()) as ExchangeBody;
    expect(post.status, JSON.stringify(postBody)).toBe(400);
    expect(postBody.error).toBe("invalid_grant");
    expect(postBody.error_description).toContain("already delivered");
  });

  it("a recorded family that outlives its provider grant, as across a restart, is refused at both recovery points and never re-issued (#250)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const handle = await delegationHandle(baseAccessToken);
    const creationRequestId = crypto.randomUUID();
    const first = (await (
      await asyncDelegate(handle, { rawSubject: true, authorizationDetails: confinedAuthority(), creationRequestId })
    ).json()) as ExchangeBody;
    const after = as.kernel.get(missionId)?.derivation_count as number;
    const grantId = as.delegationFamilyStore.familiesForMission(missionId)[0] as string;

    // What a process restart does to these records: the family and the
    // creation operation are on the kernel's database and survive; the
    // provider's grant and refresh token are in its memory and do not.
    const models = as.provider as unknown as {
      RefreshToken: { find: (v: string) => Promise<{ destroy: () => Promise<void> } | undefined> };
      Grant: { find: (id: string) => Promise<{ destroy: () => Promise<void> } | undefined> };
    };
    await (await models.RefreshToken.find(first.refresh_token as string))?.destroy();
    await (await models.Grant.find(grantId))?.destroy();
    expect(as.delegationFamilyStore.resolve(grantId)).toEqual({ missionId, state: "active" });

    // Completed: the stored response's refresh token is gone, so it is not replayed.
    const completed = await asyncDelegate(handle, { rawSubject: true, authorizationDetails: confinedAuthority(), creationRequestId });
    const completedBody = (await completed.json()) as ExchangeBody;
    expect(completed.status, JSON.stringify(completedBody)).toBe(400);
    expect(completedBody.error).toBe("invalid_grant");
    expect(completedBody.refresh_token).toBeUndefined();

    // Family created but never delivered: the grant is gone, so delivery is not resumed.
    as.kernel.db
      .prepare(
        "UPDATE creation_idempotency SET state = 'reserved', mission_id = NULL, completed_at = NULL, delivery_json = ? WHERE creation_request_id = ?",
      )
      .run(JSON.stringify({ grant_id: grantId, target: RESOURCE }), creationRequestId);
    const resumed = await asyncDelegate(handle, { rawSubject: true, authorizationDetails: confinedAuthority(), creationRequestId });
    const resumedBody = (await resumed.json()) as ExchangeBody;
    expect(resumed.status, JSON.stringify(resumedBody)).toBe(400);
    expect(resumedBody.error).toBe("invalid_grant");
    expect(resumedBody.error_description).toContain("no longer exists");

    // Nothing was issued or counted, and no second family appeared.
    expect(as.delegationFamilyStore.familiesForMission(missionId)).toEqual([grantId]);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(after);
  });

  it("same creation_request_id + different fingerprint -> invalid_request (identifier reuse, not a retry)", async () => {
    const { baseAccessToken } = await issueBaseMission();
    const creationRequestId = crypto.randomUUID();
    const first = await asyncDelegate(baseAccessToken, {
      authorizationDetails: confinedAuthority(),
      creationRequestId,
    });
    expect(first.status).toBe(200);

    // Same identifier, DIFFERENT requested confined subset (the full set).
    const reused = await asyncDelegate(baseAccessToken, { creationRequestId });
    const body = (await reused.json()) as ExchangeBody;
    expect(reused.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("different creation request");
  });

  it("missing creation_request_id -> invalid_request", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // #1157: the delegation handle is its own counted derivation, requested
    // before the baseline; the counts below are the family exchange's.
    const handle = await delegationHandle(baseAccessToken);
    const before = as.kernel.get(missionId)?.derivation_count as number;
    const res = await asyncDelegate(handle, { rawSubject: true,  creationRequestId: null });
    const body = (await res.json()) as ExchangeBody;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("creation_request_id");
    // Nothing was created or counted.
    expect(as.delegationFamilyStore.familiesForMission(missionId)).toHaveLength(0);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(before);
  });
});

describe("async-delegation family fallback preserves lineage (@spec child-delegation#parent-member, expansion#predecessor-member, #651)", () => {
  /** A narrower authority than fullAuthority(), so an expansion below genuinely widens. */
  const readOnlyAuthority = () => [
    {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.read"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
  ];

  it("successor-rooted: a family opened from a Successor Mission's own access token preserves `predecessor` on the initial token and after refresh", async () => {
    const { missionId: predecessorId, baseAccessToken: predecessorAccessToken } = await issueBaseMission(
      FAR_EXP,
      readOnlyAuthority(),
    );

    // Widen via the expansion exchange (deferred): ap-agent + codeDpop, the same
    // client/key the predecessor's own code flow authenticated with.
    const opened = await codeTokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: predecessorAccessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: {
          goal: "Widen for the async-delegation family lineage regression (#651)",
          target_resources: [RESOURCE],
          expires_at: FAR_EXP,
        },
      }),
      authorization_details: JSON.stringify(fullAuthority()),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");

    as.expansionDeferrals.approve(ob.deferral_code as string, {
      approver: { iss: ISSUER, sub: "bob" },
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId: `apev-651-${crypto.randomUUID()}`,
      approvedUntil: FAR_EXP,
    });
    const poll = await codeTokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferral_code: ob.deferral_code as string,
    });
    const pb = (await poll.json()) as { access_token?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    const successorAccessToken = pb.access_token as string;
    const successorClaims = decodeJwt(successorAccessToken) as {
      client_id?: string;
      mission?: { id?: string; predecessor?: string };
    };
    // asyncDelegate()'s default acting client is ap-agent: the successor must
    // still be owned by it (expansion never reassigns client_id).
    expect(successorClaims.client_id).toBe("ap-agent");
    const successorId = successorClaims.mission?.id as string;
    expect(successorClaims.mission?.predecessor).toBe(predecessorId);

    // Open an async-delegation family ROOTED at the Successor Mission's OWN
    // access token (subject_token). Before the fix this silently dropped
    // `predecessor` from the family fallback's claim (provider.ts #651).
    const first = await asyncDelegate(successorAccessToken);
    const firstBody = (await first.json()) as { access_token?: string; refresh_token?: string };
    expect(first.status, JSON.stringify(firstBody)).toBe(200);
    const { payload: initialPayload } = await jwtVerify(firstBody.access_token as string, remoteJwks, {
      issuer: ISSUER,
      audience: RESOURCE,
    });
    const initialMission = initialPayload.mission as { id?: string; predecessor?: string };
    expect(initialMission.id).toBe(successorId);
    expect(initialMission.predecessor).toBe(predecessorId);

    // The family fallback re-projects lineage on every refresh too.
    const refreshed = await refreshFamily(firstBody.refresh_token as string);
    const refreshedBody = (await refreshed.json()) as { access_token?: string };
    expect(refreshed.status, JSON.stringify(refreshedBody)).toBe(200);
    const { payload: refreshedPayload } = await jwtVerify(refreshedBody.access_token as string, remoteJwks, {
      issuer: ISSUER,
      audience: RESOURCE,
    });
    const refreshedMission = refreshedPayload.mission as { id?: string; predecessor?: string };
    expect(refreshedMission.id).toBe(successorId);
    expect(refreshedMission.predecessor).toBe(predecessorId);
  });

  it("child-rooted: a family opened from a Child Mission's own access token preserves `parent` on the initial token and after refresh", async () => {
    // The parent Mission, then a Child Mission whose actor is the test-only
    // child client (the shipped one cannot exchange; see the negative below).
    const { missionId: parentId, baseAccessToken } = await issueBaseMission();
    const created = await createChildViaExchange(baseAccessToken, parentId, EXCHANGER_CLIENT_ID);
    const createdBody = (await created.json()) as { access_token?: string; mission_id?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(200);
    const childId = createdBody.mission_id as string;

    // @spec child-delegation#child-client-identity — the child redeems its OWN
    // child-bound assertion AS ITSELF for its own DPoP-bound access token.
    const redeemed = await childRedeem(createdBody.access_token as string, "exchanger");
    const redeemedBody = (await redeemed.json()) as { access_token?: string };
    expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
    const childAccessToken = redeemedBody.access_token as string;
    const childClaims = decodeJwt(childAccessToken) as {
      client_id?: string;
      mission?: { id?: string; parent?: { id?: string } };
    };
    expect(childClaims.client_id).toBe(EXCHANGER_CLIENT_ID);
    expect(childClaims.mission?.id).toBe(childId);
    expect(childClaims.mission?.parent?.id).toBe(parentId);

    // Open an async-delegation family ROOTED at the Child Mission's OWN access
    // token (subject_token), authenticated as the child actor itself. Before
    // the fix the INITIAL mint silently dropped `parent` (provider.ts #651).
    const first = await asyncDelegate(childAccessToken, { actingAs: "exchanger" });
    const firstBody = (await first.json()) as { access_token?: string; refresh_token?: string };
    expect(first.status, JSON.stringify(firstBody)).toBe(200);
    const { payload: initialPayload } = await jwtVerify(firstBody.access_token as string, remoteJwks, {
      issuer: ISSUER,
      audience: RESOURCE,
    });
    const initialMission = initialPayload.mission as { id?: string; parent?: { id?: string } };
    expect(initialMission.id).toBe(childId);
    expect(initialMission.parent?.id).toBe(parentId);

    // The family fallback re-projects lineage on every refresh too. The
    // per-delegation Grant is owned by the child actor, so it refreshes as itself.
    const refreshed = await refreshFamily(firstBody.refresh_token as string, actingDpop, "exchanger");
    const refreshedBody = (await refreshed.json()) as { access_token?: string };
    expect(refreshed.status, JSON.stringify(refreshedBody)).toBe(200);
    const { payload: refreshedPayload } = await jwtVerify(refreshedBody.access_token as string, remoteJwks, {
      issuer: ISSUER,
      audience: RESOURCE,
    });
    const refreshedMission = refreshedPayload.mission as { id?: string; parent?: { id?: string } };
    expect(refreshedMission.id).toBe(childId);
    expect(refreshedMission.parent?.id).toBe(parentId);
  });

  /**
   * The grant-registration boundary: a child actor registered for the
   * jwt-bearer grant alone redeems its assertion but cannot open a delegation
   * family. Pinned on a distinct test-only client (#1158, D361): the shipped
   * child actor carries token exchange.
   */
  it("a jwt-bearer-only child actor registration permits redemption but refuses the async-delegation exchange", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const created = await createChildViaExchange(baseAccessToken, missionId, BEARER_ONLY_CLIENT_ID);
    const createdBody = (await created.json()) as { access_token?: string; mission_id?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(200);

    const redeemed = await childRedeem(createdBody.access_token as string, "bearerOnly");
    const redeemedBody = (await redeemed.json()) as { access_token?: string };
    expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
    const childAccessToken = redeemedBody.access_token as string;

    // The grant-type refusal precedes any exchange handler, so the raw token
    // shows it (a delegation-handle request is refused the same way).
    const res = await asyncDelegate(childAccessToken, { actingAs: "bearerOnly", rawSubject: true });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not allowed for this client");
  });

  it("the TEST-ONLY testClients seam refuses to redefine a config-shipped client", async () => {
    // The seam ADDS registrations; a duplicate client_id would silently
    // redefine what config/clients.json ships.
    await expect(
      buildAuthorizationServer({
        issuer: `http://localhost:${PORT + 1}`,
        testClients: [{ client_id: "subagent-invoice-extractor", grant_types: [TOKEN_EXCHANGE_GRANT_TYPE] }],
      }),
    ).rejects.toThrow(/MUST NOT redefine the config-shipped client subagent-invoice-extractor/);
  });
});

describe("the narrowing exchange preserves the Mission's lineage members (@spec child-delegation#parent-member, expansion#predecessor-member, mission-base#exchange, #651)", () => {
  /** A narrower authority than fullAuthority(), so an expansion below genuinely widens. */
  const readOnlyAuthority = () => [
    {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.read"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
  ];

  it("successor-rooted: a token narrowed from a Successor Mission's own access token preserves `predecessor`", async () => {
    const { missionId: predecessorId, baseAccessToken: predecessorAccessToken } = await issueBaseMission(
      FAR_EXP,
      readOnlyAuthority(),
    );

    // Widen via the expansion exchange (deferred): ap-agent + codeDpop, the same
    // client/key the predecessor's own code flow authenticated with.
    const opened = await codeTokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: predecessorAccessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: {
          goal: "Widen for the narrowing exchange lineage regression (#651)",
          target_resources: [RESOURCE],
          expires_at: FAR_EXP,
        },
      }),
      authorization_details: JSON.stringify(fullAuthority()),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");

    as.expansionDeferrals.approve(ob.deferral_code as string, {
      approver: { iss: ISSUER, sub: "bob" },
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId: `apev-651-${crypto.randomUUID()}`,
      approvedUntil: FAR_EXP,
    });
    const poll = await codeTokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferral_code: ob.deferral_code as string,
    });
    const pb = (await poll.json()) as { access_token?: string };
    expect(poll.status, JSON.stringify(pb)).toBe(200);
    const successorAccessToken = pb.access_token as string;
    const successorClaims = decodeJwt(successorAccessToken) as {
      client_id?: string;
      mission?: { id?: string; predecessor?: string };
    };
    // The narrowing exchange is open to the Mission's own client: expansion
    // never reassigns client_id.
    expect(successorClaims.client_id).toBe("ap-agent");
    const successorId = successorClaims.mission?.id as string;
    expect(successorClaims.mission?.predecessor).toBe(predecessorId);

    // Narrow the Successor Mission's OWN access token: the issued token names
    // the successor and keeps `predecessor` (provider.ts #651).
    const issued = await narrowed(successorAccessToken);
    const { payload } = await jwtVerify(issued, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    const mission = payload.mission as { id?: string; predecessor?: string };
    expect(mission.id).toBe(successorId);
    expect(mission.predecessor).toBe(predecessorId);
  });

  it("child-rooted: a token narrowed from a Child Mission's own access token preserves `parent`", async () => {
    // The parent Mission, then a Child Mission whose actor is the test-only
    // token-exchange-capable child client.
    const { missionId: parentId, baseAccessToken } = await issueBaseMission();
    const created = await createChildViaExchange(baseAccessToken, parentId, EXCHANGER_CLIENT_ID);
    const createdBody = (await created.json()) as { access_token?: string; mission_id?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(200);
    const childId = createdBody.mission_id as string;

    // @spec child-delegation#child-client-identity: the child redeems its OWN
    // child-bound assertion AS ITSELF for its own DPoP-bound access token.
    const redeemed = await childRedeem(createdBody.access_token as string, "exchanger");
    const redeemedBody = (await redeemed.json()) as { access_token?: string };
    expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
    const childAccessToken = redeemedBody.access_token as string;
    const childClaims = decodeJwt(childAccessToken) as {
      client_id?: string;
      mission?: { id?: string; parent?: { id?: string } };
    };
    expect(childClaims.client_id).toBe(EXCHANGER_CLIENT_ID);
    expect(childClaims.mission?.id).toBe(childId);
    expect(childClaims.mission?.parent?.id).toBe(parentId);

    // Narrow the Child Mission's OWN access token, authenticated as the child
    // actor itself: the issued token names the child and keeps `parent`.
    const issued = await narrowed(childAccessToken, { actingAs: "exchanger" });
    const { payload } = await jwtVerify(issued, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    const mission = payload.mission as { id?: string; parent?: { id?: string } };
    expect(mission.id).toBe(childId);
    expect(mission.parent?.id).toBe(parentId);
  });
});

describe("async-delegation discovery (@spec async-delegation#discovery)", () => {
  it("advertises delegated_refresh_token_profile_supported (alongside identity_continuation_supported)", async () => {
    const meta = (await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    expect(meta.delegated_refresh_token_profile_supported).toBe(true);
    expect(meta.identity_continuation_supported).toBe(true);
  });
});

describe("the async-delegation subject_token is a delegation handle (@spec continuation#transport-async, draft-zhu-oauth-async-delegation-05 Section 4.3, #1157)", () => {
  it("refuses a resource-audienced Mission access token: its audience is not the acting client", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    expect(decodeJwt(baseAccessToken).aud).toBe(RESOURCE);
    const count = as.kernel.get(missionId)?.derivation_count;
    const res = await asyncDelegate(baseAccessToken, { rawSubject: true });
    const body = (await res.json()) as { error?: string; error_description?: string; refresh_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    // RFC 8693 Section 2.2.2 (#1178): the token's own aud, an unacceptable subject_token.
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not a delegation handle audienced to the acting client");
    expect(body.refresh_token).toBeUndefined();
    expect(as.kernel.get(missionId)?.derivation_count).toBe(count);
  });

  it("refuses a handle presented under another key: client authentication never satisfies its sender constraint", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const handle = await delegationHandle(baseAccessToken);
    const count = as.kernel.get(missionId)?.derivation_count;
    const res = await asyncDelegate(handle, { rawSubject: true, keys: otherDpop });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("does not match the subject_token confirmation key");
    expect(as.kernel.get(missionId)?.derivation_count).toBe(count);
  });

  it("recovery revalidates the handle: a retry presenting the raw token or another key never retrieves the recorded family", async () => {
    const { baseAccessToken } = await issueBaseMission();
    const handle = await delegationHandle(baseAccessToken);
    const creationRequestId = crypto.randomUUID();
    const first = await asyncDelegate(handle, { rawSubject: true, creationRequestId });
    const firstBody = (await first.json()) as { refresh_token?: string };
    expect(first.status, JSON.stringify(firstBody)).toBe(200);

    const raw = await asyncDelegate(baseAccessToken, { rawSubject: true, creationRequestId });
    const rawBody = (await raw.json()) as { error?: string; error_description?: string; refresh_token?: string };
    expect(raw.status, JSON.stringify(rawBody)).toBe(400);
    expect(rawBody.error_description).toContain("not a delegation handle");
    expect(rawBody.refresh_token).toBeUndefined();

    const wrongKey = await asyncDelegate(handle, { rawSubject: true, creationRequestId, keys: otherDpop });
    const wrongBody = (await wrongKey.json()) as { error?: string; error_description?: string; refresh_token?: string };
    expect(wrongKey.status, JSON.stringify(wrongBody)).toBe(400);
    expect(wrongBody.error_description).toContain("does not match the subject_token confirmation key");
    expect(wrongBody.refresh_token).toBeUndefined();

    // The handle itself still recovers the recorded family.
    const again = await asyncDelegate(handle, { rawSubject: true, creationRequestId });
    const againBody = (await again.json()) as { refresh_token?: string };
    expect(again.status, JSON.stringify(againBody)).toBe(200);
    expect(againBody.refresh_token).toBe(firstBody.refresh_token);
  });
});

describe("the delegation-handle request (@spec continuation#transport-async, mission#self-exchange, #1157, D358)", () => {
  it("mints a handle audienced to the requesting client, under the presented token's key, with its authority and no scope, as one counted derivation", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const count = as.kernel.get(missionId)?.derivation_count;
    const res = await delegationHandleRequest(baseAccessToken);
    const body = (await res.json()) as {
      access_token?: string;
      issued_token_type?: string;
      token_type?: string;
      scope?: string;
      authorization_details?: unknown;
    };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.issued_token_type).toBe(ACCESS_TOKEN_TOKEN_TYPE);
    expect(body.token_type).toBe("DPoP");
    expect(body.scope).toBeUndefined();
    expect(res.headers.get("cache-control")).toContain("no-store");
    const claims = decodeJwt(body.access_token as string);
    expect(claims.aud).toBe("ap-agent");
    expect(claims.client_id).toBe("ap-agent");
    expect((claims.cnf as { jkt?: string }).jkt).toBe(actingJkt);
    expect((claims.mission as { id?: string }).id).toBe(missionId);
    expect(claims.scope).toBeUndefined();
    expect(claims.authorization_details).toEqual(decodeJwt(baseAccessToken).authorization_details);
    expect(body.authorization_details).toEqual(claims.authorization_details);
    // Core Self-Exchange rule 3: the exchange is a derivation, counted once.
    expect(as.kernel.get(missionId)?.derivation_count).toBe((count as number) + 1);
  });

  it("bounds the handle by the presented token's own authority, never the Mission's (rule 2)", async () => {
    const { baseAccessToken } = await issueBaseMission();
    // A narrower Mission access token: a family token confined to one action.
    const family = await asyncDelegate(baseAccessToken, { authorizationDetails: confinedAuthority() });
    const familyBody = (await family.json()) as { access_token?: string };
    expect(family.status, JSON.stringify(familyBody)).toBe(200);
    const res = await delegationHandleRequest(familyBody.access_token as string);
    const body = (await res.json()) as { access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const actions = (decodeJwt(body.access_token as string).authorization_details as Array<{ actions: string[] }>)
      .flatMap((e) => e.actions);
    expect(actions).toEqual(["payments:invoice.read"]);
  });

  it("refuses an audience other than the requesting client's own client_id", async () => {
    const { baseAccessToken } = await issueBaseMission();
    const res = await delegationHandleRequest(baseAccessToken, undefined, actingDpop, { audience: RESOURCE });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_target");
    expect(body.error_description).toContain("own client_id");
  });

  it("refuses a DPoP proof under a key other than the presented token's", async () => {
    const { baseAccessToken } = await issueBaseMission();
    const res = await delegationHandleRequest(baseAccessToken, undefined, otherDpop);
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("does not match the subject_token confirmation key");
  });

  it("refuses a client presenting a token issued to another client", async () => {
    const { baseAccessToken } = await issueBaseMission();
    const res = await delegationHandleRequest(baseAccessToken, "child");
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not issued to the requesting client");
  });

  it("refuses a Mission that is no longer active", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    as.kernel.transition(missionId, "revoke");
    const res = await delegationHandleRequest(baseAccessToken);
    const body = (await res.json()) as { error?: string; error_description?: string; mission_error?: string; mission_refusal?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    // @spec mission#issuance-gating (#1154, D369): a Token Exchange refuses an
    // inactive Mission with invalid_request, keeping mission_error.
    expect(body.error).toBe("invalid_request");
    expect(body.mission_error).toBe("revoked");
    expect(body.error_description).toContain("terminated");
  });

  it("narrows the handle by the Mission's current effective set, and refuses when nothing survives", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const contain = (eventId: string, remove: Array<{ resource: string; actions?: string[] }>) =>
      as.kernel.contain(missionId, {
        event: {
          type: "tainted_read",
          source: "https://siem.example/detections",
          observed_at: new Date().toISOString(),
          event_id: eventId,
        },
        remove,
      });
    contain(crypto.randomUUID(), [{ resource: RESOURCE, actions: ["payments:remittance.send"] }]);
    const narrowed = await delegationHandleRequest(baseAccessToken);
    const narrowedBody = (await narrowed.json()) as { access_token?: string };
    expect(narrowed.status, JSON.stringify(narrowedBody)).toBe(200);
    const actions = (decodeJwt(narrowedBody.access_token as string).authorization_details as Array<{ actions: string[] }>)
      .flatMap((e) => e.actions);
    expect(actions).toContain("payments:invoice.read");
    expect(actions).not.toContain("payments:remittance.send");

    contain(crypto.randomUUID(), [{ resource: RESOURCE }]);
    const none = await delegationHandleRequest(baseAccessToken);
    const noneBody = (await none.json()) as { error?: string; error_description?: string };
    expect(none.status, JSON.stringify(noneBody)).toBe(400);
    expect(noneBody.error).toBe("invalid_grant");
    expect(noneBody.error_description).toContain("no longer within the Mission's effective authority");
  });

  it("a lifecycle refusal at the handle's counted derivation is invalid_request with mission_error; a derivation-cap refusal is invalid_request too (D369, #2095)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const spy = vi.spyOn(as.kernel, "gateDerivation");
    try {
      // A Mission that expires between the early check and the count.
      spy.mockImplementationOnce(() => {
        throw new GateError("mission_expired", `mission ${missionId} is expired`);
      });
      const lifecycle = await delegationHandleRequest(baseAccessToken);
      const lifecycleBody = (await lifecycle.json()) as { error?: string; mission_error?: string; mission_refusal?: string; access_token?: string };
      expect(lifecycle.status, JSON.stringify(lifecycleBody)).toBe(400);
      expect(lifecycleBody.error).toBe("invalid_request");
      expect(lifecycleBody.mission_error).toBe("expired");
      expect(lifecycleBody.access_token).toBeUndefined();

      spy.mockImplementationOnce(() => {
        throw new GateError("derivation_cap_exhausted", `mission ${missionId} has no derivations left`);
      });
      const capped = await delegationHandleRequest(baseAccessToken);
      const cappedBody = (await capped.json()) as { error?: string };
      expect(capped.status, JSON.stringify(cappedBody)).toBe(400);
      expect(cappedBody.error).toBe("invalid_request");

      // A Mission revoked between the early check and the count: the
      // diagnostic is read from the Mission as observed at the refusal.
      spy.mockImplementationOnce(() => {
        as.kernel.transition(missionId, "revoke");
        throw new GateError("mission_not_active", `mission ${missionId} is terminated`);
      });
      const revoked = await delegationHandleRequest(baseAccessToken);
      const revokedBody = (await revoked.json()) as { error?: string; mission_error?: string; mission_refusal?: string };
      expect(revoked.status, JSON.stringify(revokedBody)).toBe(400);
      expect(revokedBody.error).toBe("invalid_request");
      expect(revokedBody.mission_error).toBe("revoked");
    } finally {
      spy.mockRestore();
    }
  });

  it("refuses audience combined with the async selector before routing: no family and no derivation count (#1157 review P2)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const handle = await delegationHandle(baseAccessToken);
    const count = as.kernel.get(missionId)?.derivation_count;
    // The async exchange carrying audience, with or without the access-token
    // requested_token_type: both are refused before either exchange runs.
    const cases = [
      asyncDelegate(handle, { rawSubject: true, extraParams: { audience: "ap-agent" } }),
      asyncDelegate(handle, {
        rawSubject: true,
        extraParams: { audience: "ap-agent", requested_token_type: ACCESS_TOKEN_TOKEN_TYPE },
      }),
    ];
    for (const res of await Promise.all(cases)) {
      const body = (await res.json()) as { error?: string; error_description?: string; refresh_token?: string };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toContain("cannot be combined with request_refresh_token");
      expect(body.refresh_token).toBeUndefined();
    }
    expect(as.delegationFamilyStore.familiesForMission(missionId)).toHaveLength(0);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(count);
  });

  it("refuses scope and authorization_details, and never routes a request combining audience with another exchange's parameter", async () => {
    const { baseAccessToken } = await issueBaseMission();
    const refusal = async (extra: Record<string, string>) => {
      const res = await delegationHandleRequest(baseAccessToken, undefined, actingDpop, extra);
      return { status: res.status, ...((await res.json()) as { error?: string; error_description?: string }) };
    };
    const scoped = await refusal({ scope: "payments" });
    expect(scoped.status).toBe(400);
    expect(scoped.error).toBe("invalid_scope");
    const detailed = await refusal({ authorization_details: JSON.stringify(confinedAuthority()) });
    expect(detailed.status).toBe(400);
    expect(detailed.error).toBe("invalid_request");
    expect(detailed.error_description).toContain("narrow it at the async-delegation exchange");
    for (const [param, value] of [
      ["mission_intent", "{}"],
      ["resource", RESOURCE],
      ["creation_request_id", crypto.randomUUID()],
    ] as const) {
      const combined = await refusal({ [param]: value });
      expect(combined.status, param).toBe(400);
      expect(combined.error, param).toBe("invalid_request");
      expect(combined.error_description, param).toContain(`cannot be combined with ${param}`);
    }
  });
});

/**
 * @spec continuation#transport-async, RFC 8693 Section 2.2.2 (#1178, D415):
 * the async exchange's subject_token cases, each built from a real delegation
 * handle and checked inline by the transport (it has its own resolution, not
 * the shared possession check), with its error_description fragment.
 */
const ASYNC_SUBJECT_TOKENS: readonly SubjectTokenCase[] = [
  ["an unverifiable delegation handle", (token) => forge(token), "subject_token verification failed"],
  [
    "a delegation handle without a mission claim",
    (token, key) => resignWith(token, key, (c) => delete c.mission),
    "missing the mission claim",
  ],
  [
    "a delegation handle issued to another client",
    (token, key) => resignWith(token, key, (c) => { c.client_id = "subagent-invoice-extractor"; }),
    "not issued to the acting client",
  ],
  [
    "a delegation handle whose own aud is not the acting client",
    (token, key) => resignWith(token, key, (c) => { c.aud = RESOURCE; }),
    "not a delegation handle audienced to the acting client",
  ],
  [
    "an mTLS-bound delegation handle",
    (token, key) => resignWithCnf(token, key, MTLS_CNF),
    "does not match the subject_token confirmation key",
  ],
  [
    "a delegation handle bound to another key than the proof's",
    (token, key) => resignWithCnf(token, key, UNHELD_KEY_CNF),
    "does not match the subject_token confirmation key",
  ],
  [
    "a delegation handle naming an unknown Mission",
    (token, key) =>
      resignWith(token, key, (c) => {
        c.mission = { ...(c.mission as Record<string, unknown>), id: "msn_unknown_1178" };
      }),
    "mission not found",
  ],
  [
    "a delegation handle without readable authorization_details",
    (token, key) => resignWith(token, key, (c) => delete c.authorization_details),
    "no readable authorization_details",
  ],
];

/** The handle request's own subject_token cases beyond the shared possession check's. */
const HANDLE_SUBJECT_TOKENS: readonly SubjectTokenCase[] = [
  ...INVALID_SUBJECT_TOKENS,
  [
    "a subject_token issued to another client",
    (token, key) => resignWith(token, key, (c) => { c.client_id = "subagent-invoice-extractor"; }),
    "not issued to the requesting client",
  ],
  [
    "a subject_token without readable authorization_details",
    (token, key) => resignWith(token, key, (c) => delete c.authorization_details),
    "no readable authorization_details",
  ],
];

describe("invalid or unacceptable subject tokens at the async exchange and the delegation-handle request (@spec continuation#transport-async, RFC 8693 Section 2.2.2, #1178)", () => {
  it.each(ASYNC_SUBJECT_TOKENS)(
    "the async exchange refuses %s with invalid_request, no Mission diagnostic, and no family, reservation or count",
    async (_name, make, description) => {
      const { missionId, baseAccessToken } = await issueBaseMission();
      const handle = await delegationHandle(baseAccessToken);
      const count = as.kernel.get(missionId)?.derivation_count;
      const creationRequestId = crypto.randomUUID();
      const res = await asyncDelegate(await make(handle, asTokenKey), { rawSubject: true, creationRequestId });
      const body = (await res.json()) as Record<string, unknown>;
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toContain(description);
      expect(Object.keys(body).sort()).toEqual([...BARE_REFUSAL_MEMBERS]);
      expect(as.kernel.get(missionId)?.derivation_count).toBe(count);
      expect(as.creationIdempotency.find("ap-agent", creationRequestId)).toBeUndefined();
    },
  );

  it.each(HANDLE_SUBJECT_TOKENS)(
    "the delegation-handle request refuses %s with invalid_request, no Mission diagnostic, and no handle or count",
    async (_name, make, description) => {
      const { missionId, baseAccessToken } = await issueBaseMission();
      const count = as.kernel.get(missionId)?.derivation_count;
      const res = await delegationHandleRequest(await make(baseAccessToken, asTokenKey));
      const body = (await res.json()) as Record<string, unknown>;
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toContain(description);
      expect(Object.keys(body).sort()).toEqual([...BARE_REFUSAL_MEMBERS]);
      expect(as.kernel.get(missionId)?.derivation_count).toBe(count);
    },
  );

  it("both keep invalid_dpop_proof for a proof that fails its own checks, distinct from a valid proof under another key", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const handle = await delegationHandle(baseAccessToken);
    const count = as.kernel.get(missionId)?.derivation_count;
    const wrongUri = { htu: `${ISSUER}/elsewhere` };
    for (const res of [
      await fetch(`${ISSUER}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(actingDpop, wrongUri) },
        body: new URLSearchParams({
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          request_refresh_token: "true",
          subject_token: handle,
          subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          resource: RESOURCE,
          creation_request_id: crypto.randomUUID(),
          client_assertion: await clientAssertion(),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      }),
      await fetch(`${ISSUER}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(actingDpop, wrongUri) },
        body: new URLSearchParams({
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: baseAccessToken,
          subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
          audience: "ap-agent",
          client_assertion: await clientAssertion(),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      }),
    ]) {
      const body = (await res.json()) as Record<string, unknown>;
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_dpop_proof");
      expect(body.mission_error).toBeUndefined();
    }
    expect(as.kernel.get(missionId)?.derivation_count).toBe(count);
  });
});

describe("a fully contained family is refused before rotation, within the owner's boundary (#914 ruling 3; #1377 review of #1891)", () => {
  const contain = (missionId: string, eventId: string, remove: Array<{ resource: string; actions?: string[] }>) =>
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: new Date().toISOString(),
        event_id: eventId,
      },
      remove,
    });
  const remittanceOnly = () => [
    {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:remittance.send"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
  ];
  const actionsOf = (details: unknown): string[] =>
    ((details ?? []) as Array<{ actions: string[] }>).flatMap((e) => e.actions);
  /** Run `fn`, counting the refresh tokens oidc-provider saves meanwhile. */
  async function savingRefreshTokens<T>(fn: () => Promise<T>): Promise<{ result: T; saved: number }> {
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

  it("(a) and (b): a family whose ENTIRE confined subset is contained is refused, while a sibling family and the approval grant with surviving authority still refresh", async () => {
    const { missionId, baseAccessToken, missionRefreshToken } = await issueBaseMission();
    const a = (await (await asyncDelegate(baseAccessToken, { authorizationDetails: confinedAuthority() })).json()) as {
      refresh_token: string;
    };
    const b = (await (await asyncDelegate(baseAccessToken, { authorizationDetails: restatedFrom(missionId, remittanceOnly()) })).json()) as {
      refresh_token: string;
    };
    // Contain exactly family A's whole subset (invoice.read); B's survives.
    contain(missionId, "ce-family-a-whole", [{ resource: RESOURCE, actions: ["payments:invoice.read"] }]);

    const refusedA = await savingRefreshTokens(() => refreshFamily(a.refresh_token));
    const bodyA = (await refusedA.result.json()) as { error?: string; access_token?: string };
    expect(refusedA.result.status, JSON.stringify(bodyA)).toBe(400);
    expect(bodyA.error).toBe("invalid_grant");
    expect(bodyA.access_token).toBeUndefined();
    // Refused before rotation: the refresh pre-check raises the projection's
    // refusal before consumption, so no rotated token is saved (#1377 review
    // of #1891). The boundary permitted the earlier ordering at the `rar`
    // hook; it did not require it.
    expect(refusedA.saved).toBe(0);

    const okB = await refreshFamily(b.refresh_token);
    const bodyB = (await okB.json()) as { authorization_details?: unknown };
    expect(okB.status, JSON.stringify(bodyB)).toBe(200);
    expect(actionsOf(bodyB.authorization_details)).toEqual(["payments:remittance.send"]);

    const okApproval = await refreshFamily(missionRefreshToken, codeDpop);
    const bodyApproval = (await okApproval.json()) as { authorization_details?: unknown };
    expect(okApproval.status, JSON.stringify(bodyApproval)).toBe(200);
    expect(actionsOf(bodyApproval.authorization_details)).not.toContain("payments:invoice.read");
  });

  it("boundary: a family whose confined subset is only PARTLY contained narrows and is not refused", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    // The full derived set: invoice.read and remittance.send.
    const c = (await (await asyncDelegate(baseAccessToken)).json()) as { refresh_token: string };
    contain(missionId, "ce-family-c-part", [{ resource: RESOURCE, actions: ["payments:invoice.read"] }]);
    const res = await refreshFamily(c.refresh_token);
    const body = (await res.json()) as { authorization_details?: unknown };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(actionsOf(body.authorization_details)).toEqual(["payments:remittance.send"]);
  });

  it("(c): an Expansion successor is authorized from a Mission access token, never from the contained family's consumed refresh token", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const a = (await (await asyncDelegate(baseAccessToken, { authorizationDetails: confinedAuthority() })).json()) as {
      refresh_token: string;
    };
    contain(missionId, "ce-family-a-expansion", [{ resource: RESOURCE, actions: ["payments:invoice.read"] }]);
    expect((await refreshFamily(a.refresh_token)).status).toBe(400); // A's token is now consumed

    // Restoring invoice.read widens the contained effective set: an expansion,
    // whose subject_token is the predecessor's Mission ACCESS token (#448: a
    // refresh token is never accepted there).
    const opened = await codeTokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: baseAccessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Restore invoice reads after review", target_resources: [RESOURCE], expires_at: FAR_EXP },
      }),
      authorization_details: JSON.stringify(fullAuthority()),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");
    as.expansionDeferrals.approve(ob.deferral_code as string, {
      approver: { iss: ISSUER, sub: "bob" },
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId: "apev-restore-after-family-containment",
      approvedUntil: FAR_EXP,
    });
    const polled = await codeTokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferral_code: ob.deferral_code as string,
    });
    const pb = (await polled.json()) as { access_token?: string; mission_id?: string; authorization_details?: unknown };
    expect(polled.status, JSON.stringify(pb)).toBe(200);
    expect(pb.mission_id).not.toBe(missionId);
    expect(actionsOf(pb.authorization_details)).toContain("payments:invoice.read");
  });
});

describe("an Expansion successor restores a contained capability from a Mission access token (#914 ruling 3; #1377 review of #1891)", () => {
  const actionsOf = (details: unknown): string[] =>
    ((details ?? []) as Array<{ actions: string[] }>).flatMap((e) => e.actions);

  it("(c): an Expansion successor restoring a contained capability is authorized from the Mission's access token, which still carries it", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: new Date().toISOString(),
        event_id: "ce-mission-expansion-restore",
      },
      remove: [{ resource: RESOURCE, actions: ["payments:invoice.read"] }],
    });
    expect(actionsOf(as.kernel.effectiveAuthoritySet(as.kernel.get(missionId) as NonNullable<ReturnType<typeof as.kernel.get>>))).not.toContain("payments:invoice.read");
    expect(actionsOf(decodeJwt(baseAccessToken).authorization_details)).toContain("payments:invoice.read");

    // Restoring invoice.read widens the contained effective set: an expansion,
    // whose subject_token is the predecessor's Mission ACCESS token (#448: a
    // refresh token is never accepted there).
    const opened = await codeTokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: baseAccessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Restore invoice reads after review", target_resources: [RESOURCE], expires_at: FAR_EXP },
      }),
      authorization_details: JSON.stringify(fullAuthority()),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    const ob = (await opened.json()) as { error?: string; deferral_code?: string };
    expect(opened.status, JSON.stringify(ob)).toBe(400);
    expect(ob.error).toBe("authorization_pending");
    as.expansionDeferrals.approve(ob.deferral_code as string, {
      approver: { iss: ISSUER, sub: "bob" },
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId: "apev-restore-after-mission-containment",
      approvedUntil: FAR_EXP,
    });
    const polled = await codeTokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferral_code: ob.deferral_code as string,
    });
    const pb = (await polled.json()) as { access_token?: string; mission_id?: string; authorization_details?: unknown };
    expect(polled.status, JSON.stringify(pb)).toBe(200);
    expect(pb.mission_id).not.toBe(missionId);
    expect(actionsOf(pb.authorization_details)).toContain("payments:invoice.read");
  });
});

describe("the Mission member on the async-delegation exchange's explicit lifecycle refusals (@spec mission#issuance-gating, #1179)", () => {
  type Refusal = { error?: string; error_description?: string; mission_error?: string; mission_refusal?: string; access_token?: string; refresh_token?: string };

  for (const [transition, state, missionError, member] of [
    ["suspend", "suspended", "suspended", "mission_refusal"],
    ["revoke", "terminated", "revoked", "mission_error"],
  ] as const) {
    it(`a new exchange on a ${missionError} Mission is refused invalid_request with ${member} ${missionError}, opening no family and counting no derivation; a proof under another key gets none`, async () => {
      const { missionId, baseAccessToken } = await issueBaseMission();
      const handle = await delegationHandle(baseAccessToken);
      as.kernel.transition(missionId, transition);
      const countBefore = as.kernel.get(missionId)?.derivation_count;
      const res = await asyncDelegate(handle, { rawSubject: true });
      const body = (await res.json()) as Refusal;
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toBe(`mission ${missionId} is ${state}`);
      expect(body.mission_error).toBe(missionError === "suspended" ? undefined : missionError);
      expect(body.mission_refusal).toBe(missionError === "suspended" ? missionError : undefined);
      expect(body.refresh_token).toBeUndefined();
      expect(as.delegationFamilyStore.familiesForMission(missionId)).toEqual([]);
      expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore);

      // Possession fails before the lifecycle check: no Mission state is disclosed.
      const wrongKey = await asyncDelegate(handle, { rawSubject: true, keys: otherDpop });
      const wrongBody = (await wrongKey.json()) as Refusal;
      expect(wrongKey.status, JSON.stringify(wrongBody)).toBe(400);
      expect(wrongBody.error_description).toContain("does not match the subject_token confirmation key");
      expect(wrongBody.mission_error).toBeUndefined();
    });
  }

  it("a refusal at the family's counted derivation rolls the family back and carries the Mission member in the response and in its replay: mission_error revoked for a lifecycle refusal, mission_refusal derivations_exhausted for the cap", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const handle = await delegationHandle(baseAccessToken);
    const countBefore = as.kernel.get(missionId)?.derivation_count;
    const capRequestId = crypto.randomUUID();
    const revokeRequestId = crypto.randomUUID();
    const realReserve = as.creationIdempotency.reserve.bind(as.creationIdempotency);
    const gate = vi.spyOn(as.kernel, "gateDerivation");
    const reserve = vi.spyOn(as.creationIdempotency, "reserve");
    let capped: Refusal;
    let revoked: Refusal;
    try {
      gate.mockImplementationOnce(() => {
        throw new GateError("derivation_cap_exhausted", `mission ${missionId} has no derivations left`);
      });
      const capRes = await asyncDelegate(handle, { rawSubject: true, creationRequestId: capRequestId });
      capped = (await capRes.json()) as Refusal;
      expect(capRes.status, JSON.stringify(capped)).toBe(400);
      expect(capped.error).toBe("invalid_request");
      expect(capped.mission_refusal).toBe("derivations_exhausted");

      // The Mission is revoked after the exchange's early check and before its
      // counted transaction, so the real derivation gate refuses it.
      reserve.mockImplementationOnce((reservation) => {
        as.kernel.transition(missionId, "revoke");
        return realReserve(reservation);
      });
      const revokeRes = await asyncDelegate(handle, { rawSubject: true, creationRequestId: revokeRequestId });
      revoked = (await revokeRes.json()) as Refusal;
      expect(revokeRes.status, JSON.stringify(revoked)).toBe(400);
      expect(revoked.error).toBe("invalid_request");
      expect(revoked.mission_error).toBe("revoked");
      expect(revoked.refresh_token).toBeUndefined();
    } finally {
      gate.mockRestore();
      reserve.mockRestore();
    }
    for (const grantId of as.delegationFamilyStore.familiesForMission(missionId)) {
      expect(as.delegationFamilyStore.resolve(grantId)).toBeUndefined();
      expect(await as.provider.Grant.find(grantId)).toBeUndefined();
    }
    expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore);

    // A replay to the same client and key repeats each stored refusal, diagnostic included.
    for (const [creationRequestId, stored] of [
      [capRequestId, capped],
      [revokeRequestId, revoked],
    ] as const) {
      expect(as.creationIdempotency.find("ap-agent", creationRequestId)?.state).toBe("failed");
      const replay = await asyncDelegate(handle, { rawSubject: true, creationRequestId });
      expect(replay.status).toBe(400);
      expect(await replay.json()).toEqual(stored);
    }
    const wrongKey = await asyncDelegate(handle, { rawSubject: true, creationRequestId: revokeRequestId, keys: otherDpop });
    const wrongBody = (await wrongKey.json()) as Refusal;
    expect(wrongKey.status, JSON.stringify(wrongBody)).toBe(400);
    expect(wrongBody.mission_error).toBeUndefined();
  });

  it("a retry of a completed family is refused invalid_request with mission_refusal once its Mission is suspended and mission_error once revoked, counting nothing", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const handle = await delegationHandle(baseAccessToken);
    const creationRequestId = crypto.randomUUID();
    const first = await asyncDelegate(handle, { rawSubject: true, creationRequestId });
    expect(first.status, JSON.stringify(await first.clone().json())).toBe(200);
    const count = as.kernel.get(missionId)?.derivation_count;
    for (const [transition, state, missionError] of [
      ["suspend", "suspended", "suspended"],
      ["revoke", "terminated", "revoked"],
    ] as const) {
      as.kernel.transition(missionId, transition);
      const retry = await asyncDelegate(handle, { rawSubject: true, creationRequestId });
      const body = (await retry.json()) as Refusal;
      expect(retry.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toBe(`recorded mission is ${state}`);
      expect(body.mission_error).toBe(missionError === "suspended" ? undefined : missionError);
      expect(body.mission_refusal).toBe(missionError === "suspended" ? missionError : undefined);
      expect(body.access_token).toBeUndefined();
      expect(body.refresh_token).toBeUndefined();
    }
    expect(as.kernel.get(missionId)?.derivation_count).toBe(count);
  });
});

describe("child creation acting-agent authorization (@spec child-delegation#request-processing step 4, #1326)", () => {
  type Refusal = { error?: string; error_description?: string; mission_error?: string; mission_refusal?: string; mission_id?: string; access_token?: string };

  /**
   * The child-creation exchange presenting `subjectToken` under `actingDpop`,
   * authenticated as `actingAs` (default ap-agent), naming `childActor` as the
   * child's actor.
   */
  async function createChildAs(
    subjectToken: string,
    parentId: string,
    creationRequestId: string,
    actingAs?: ActingClient,
    childActor = "subagent-invoice-extractor",
  ): Promise<Response> {
    const params: Record<string, string> = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: subjectToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      creation_request_id: creationRequestId,
      parent: parentId,
      mission_intent: JSON.stringify({
        intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP },
      }),
      authorization_details: JSON.stringify(confinedAuthority()),
      child_actor: JSON.stringify({ sub: childActor, sub_profile: "ai_agent" }),
    };
    const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
      fetch(`${ISSUER}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(actingDpop, extra) },
        body: new URLSearchParams({
          ...params,
          client_assertion: await assertionFor(actingAs),
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }).toString(),
      });
    let res = await send();
    const nonce = res.headers.get("dpop-nonce");
    if (res.status === 400 && nonce) res = await send({ nonce });
    return res;
  }

  it("an unrelated client holding the parent token and key is refused invalid_request, creating no child, reservation or child grant; the parent's own client creates the same child", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const before = as.kernel.findChildren(missionId).length;
    const crid = crypto.randomUUID();
    const res = await createChildAs(baseAccessToken, missionId, crid, "exchanger");
    const body = (await res.json()) as Refusal;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not authorized to create a child");
    expect(body.access_token).toBeUndefined();
    expect(body.mission_id).toBeUndefined();
    expect(body.mission_error).toBeUndefined();
    expect(as.kernel.findChildren(missionId)).toHaveLength(before);
    expect(as.creationIdempotency.find(EXCHANGER_CLIENT_ID, crid)).toBeUndefined();

    const own = await createChildAs(baseAccessToken, missionId, crypto.randomUUID());
    const ownBody = (await own.json()) as Refusal;
    expect(own.status, JSON.stringify(ownBody)).toBe(200);
    expect(typeof ownBody.access_token).toBe("string");
    expect(as.kernel.findChildren(missionId)).toHaveLength(before + 1);
  });

  it("a retained child-creation operation another client recorded is refused before recovery, minting no fresh child grant", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const crid = crypto.randomUUID();
    // Seeded as an operation recorded before the check existed: while the
    // parent briefly names the unrelated client as its own, that client
    // creates a child under one creation_request_id.
    const setClient = (clientId: string) =>
      as.kernel.db.prepare("UPDATE missions SET client_id = ? WHERE id = ?").run(clientId, missionId);
    setClient(EXCHANGER_CLIENT_ID);
    let created: Response;
    try {
      created = await createChildAs(baseAccessToken, missionId, crid, "exchanger");
    } finally {
      setClient("ap-agent");
    }
    const createdBody = (await created.json()) as Refusal;
    expect(created.status, JSON.stringify(createdBody)).toBe(200);
    expect(as.creationIdempotency.find(EXCHANGER_CLIENT_ID, crid)?.state).toBe("completed");

    const retry = await createChildAs(baseAccessToken, missionId, crid, "exchanger");
    const body = (await retry.json()) as Refusal;
    expect(retry.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not authorized to create a child");
    expect(body.access_token).toBeUndefined();
    expect(body.mission_id).toBeUndefined();
  });

  it("the remediation revokes the children another client created before the check, refusing a retained grant and a refresh family opened from one; a child the parent's own client created keeps refreshing", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    /** A child of the parent, created by `creator`, whose actor is the token-exchange-capable child client. */
    const create = async (creator?: ActingClient): Promise<{ id: string; grant: string }> => {
      const res = await createChildAs(baseAccessToken, missionId, crypto.randomUUID(), creator, EXCHANGER_CLIENT_ID);
      const body = (await res.json()) as { access_token: string; mission_id: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
      return { id: body.mission_id, grant: body.access_token };
    };
    /** The child redeems its grant as itself and opens a refresh family from its own access token. */
    const openFamily = async (grant: string): Promise<string> => {
      const redeemed = await childRedeem(grant, "exchanger");
      const redeemedBody = (await redeemed.json()) as { access_token: string };
      expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
      const family = await asyncDelegate(redeemedBody.access_token, { actingAs: "exchanger" });
      const familyBody = (await family.json()) as { refresh_token: string };
      expect(family.status, JSON.stringify(familyBody)).toBe(200);
      return familyBody.refresh_token;
    };

    const own = await create();
    const ownFamily = await openFamily(own.grant);
    // Seeded as children created before the check existed: while the parent
    // briefly names the unrelated client as its own, that client creates two.
    const setClient = (clientId: string) =>
      as.kernel.db.prepare("UPDATE missions SET client_id = ? WHERE id = ?").run(clientId, missionId);
    setClient(EXCHANGER_CLIENT_ID);
    let redeemedChild: { id: string; grant: string };
    let heldChild: { id: string; grant: string };
    try {
      redeemedChild = await create("exchanger");
      heldChild = await create("exchanger");
    } finally {
      setClient("ap-agent");
    }
    const unauthorizedFamily = await openFamily(redeemedChild.grant);

    const revoked = revokeChildrenCreatedByAnotherClient(as.kernel, as.creationIdempotency);
    expect(revoked).toEqual(expect.arrayContaining([redeemedChild.id, heldChild.id]));
    expect(revoked).not.toContain(own.id);
    await as.kernel.drainLifecycleOutbox();
    for (const { id } of [redeemedChild, heldChild]) {
      expect(as.kernel.get(id)?.termination?.reason).toBe("revoked");
    }

    // The family opened from the unauthorized child, and its retained grant, are refused.
    const refreshed = await refreshFamily(unauthorizedFamily, actingDpop, "exchanger");
    const refreshedBody = (await refreshed.json()) as Refusal;
    expect(refreshed.status, JSON.stringify(refreshedBody)).toBe(400);
    expect(refreshedBody.error).toBe("invalid_grant");
    expect(refreshedBody.access_token).toBeUndefined();
    const held = await childRedeem(heldChild.grant, "exchanger");
    const heldBody = (await held.json()) as Refusal;
    expect(held.status, JSON.stringify(heldBody)).toBe(400);
    expect(heldBody.access_token).toBeUndefined();

    // The parent's own child is untouched, and a second run revokes nothing.
    expect(as.kernel.get(own.id)?.state).toBe("active");
    const ownRefreshed = await refreshFamily(ownFamily, actingDpop, "exchanger");
    expect(ownRefreshed.status, JSON.stringify(await ownRefreshed.clone().json())).toBe(200);
    expect(revokeChildrenCreatedByAnotherClient(as.kernel, as.creationIdempotency)).toEqual([]);
  });

  it("the remediation revokes the children another client created before the check, refusing a retained grant and a Token Exchange of a redeemed child's access token; a child the parent's own client created still exchanges", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    /** A child of the parent, created by `creator`, whose actor is the token-exchange-capable child client. */
    const create = async (creator?: ActingClient): Promise<{ id: string; grant: string }> => {
      const res = await createChildAs(baseAccessToken, missionId, crypto.randomUUID(), creator, EXCHANGER_CLIENT_ID);
      const body = (await res.json()) as { access_token: string; mission_id: string };
      expect(res.status, JSON.stringify(body)).toBe(200);
      return { id: body.mission_id, grant: body.access_token };
    };
    /** The child redeems its grant as itself for its own access token. */
    const redeem = async (grant: string): Promise<string> => {
      const redeemed = await childRedeem(grant, "exchanger");
      const redeemedBody = (await redeemed.json()) as { access_token: string };
      expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
      return redeemedBody.access_token;
    };

    const own = await create();
    const ownAccessToken = await redeem(own.grant);
    // Seeded as children created before the check existed: while the parent
    // briefly names the unrelated client as its own, that client creates two.
    const setClient = (clientId: string) =>
      as.kernel.db.prepare("UPDATE missions SET client_id = ? WHERE id = ?").run(clientId, missionId);
    setClient(EXCHANGER_CLIENT_ID);
    let redeemedChild: { id: string; grant: string };
    let heldChild: { id: string; grant: string };
    try {
      redeemedChild = await create("exchanger");
      heldChild = await create("exchanger");
    } finally {
      setClient("ap-agent");
    }
    const unauthorizedAccessToken = await redeem(redeemedChild.grant);

    const revoked = revokeChildrenCreatedByAnotherClient(as.kernel, as.creationIdempotency);
    expect(revoked).toEqual(expect.arrayContaining([redeemedChild.id, heldChild.id]));
    expect(revoked).not.toContain(own.id);
    await as.kernel.drainLifecycleOutbox();
    for (const { id } of [redeemedChild, heldChild]) {
      expect(as.kernel.get(id)?.termination?.reason).toBe("revoked");
    }

    // A Token Exchange of the unauthorized child's access token, and its retained grant, are refused.
    const exchanged = await narrowRequest(unauthorizedAccessToken, { actingAs: "exchanger" });
    const exchangedBody = (await exchanged.json()) as Refusal;
    expect(exchanged.status, JSON.stringify(exchangedBody)).toBe(400);
    expect(exchangedBody.error).toBe("invalid_request");
    expect(exchangedBody.mission_error).toBe("revoked");
    expect(exchangedBody.access_token).toBeUndefined();
    const held = await childRedeem(heldChild.grant, "exchanger");
    const heldBody = (await held.json()) as Refusal;
    expect(held.status, JSON.stringify(heldBody)).toBe(400);
    expect(heldBody.access_token).toBeUndefined();

    // The parent's own child is untouched, and a second run revokes nothing.
    expect(as.kernel.get(own.id)?.state).toBe("active");
    await narrowed(ownAccessToken, { actingAs: "exchanger" });
    expect(revokeChildrenCreatedByAnotherClient(as.kernel, as.creationIdempotency)).toEqual([]);
  });
});

describe("successor remediation (@spec expansion#verification-order step 4, #1349)", () => {
  type Refusal = { error?: string; mission_error?: string; mission_refusal?: string; access_token?: string };
  const readOnlyAuthority = () => [
    {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.read"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
  ];

  /** A predecessor its own client expanded through a deferral, with the successor's access token. */
  async function expanded(): Promise<{
    predecessorId: string;
    successorId: string;
    deferralCode: string;
    accessToken: string;
  }> {
    const { missionId: predecessorId, baseAccessToken } = await issueBaseMission(FAR_EXP, readOnlyAuthority());
    const opened = await codeTokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: baseAccessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Widen to add remittance", target_resources: [RESOURCE], expires_at: FAR_EXP },
      }),
      authorization_details: JSON.stringify(fullAuthority()),
      creation_request_id: crypto.randomUUID(),
      completion_mode: "deferred",
    });
    const { deferral_code: deferralCode } = (await opened.json()) as { deferral_code: string };
    as.expansionDeferrals.approve(deferralCode, {
      approver: { iss: ISSUER, sub: "bob" },
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId: `apev-1349-${crypto.randomUUID()}`,
      approvedUntil: FAR_EXP,
    });
    const poll = await codeTokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferral_code: deferralCode,
    });
    const polled = (await poll.json()) as { access_token: string; mission_id: string };
    expect(poll.status, JSON.stringify(polled)).toBe(200);
    return { predecessorId, successorId: polled.mission_id, deferralCode, accessToken: polled.access_token };
  }

  /**
   * A predecessor its own client expanded through a deferral, with the
   * successor's access token and a refresh family opened from it.
   */
  async function expandedWithCredentials(): Promise<{
    predecessorId: string;
    successorId: string;
    deferralCode: string;
    accessToken: string;
    refreshToken: string;
  }> {
    const successor = await expanded();
    const family = await asyncDelegate(successor.accessToken);
    const familyBody = (await family.json()) as { refresh_token: string };
    expect(family.status, JSON.stringify(familyBody)).toBe(200);
    return { ...successor, refreshToken: familyBody.refresh_token };
  }

  it("revokes a successor whose committed deferral another client opened, refusing its kernel gate, Token Exchange and refresh family while its issued access token still verifies offline until exp; the predecessor stays superseded and an own-client successor keeps refreshing", async () => {
    const target = await expandedWithCredentials();
    const own = await expandedWithCredentials();
    // Seeded as the provenance a deployment before #1340 retains: another
    // client opened the committed deferral. The credentials stand for any the
    // successor holds; that client's own poll could mint none (the mint
    // refuses any client but the Mission's).
    as.expansionDeferrals.db
      .prepare("UPDATE expansion_deferrals SET client_id = ? WHERE deferral_code = ?")
      .run(EXCHANGER_CLIENT_ID, target.deferralCode);
    const before = as.kernel.get(target.successorId) as NonNullable<ReturnType<typeof as.kernel.get>>;
    const predecessorBefore = as.kernel.get(target.predecessorId);
    expect(as.kernel.checkDerivation(target.successorId).state).toBe("active");

    const remediation = revokeSuccessorsExpandedByAnotherClient(as.kernel, as.expansionDeferrals);
    expect(remediation.revoked).toEqual([target.successorId]);
    await as.kernel.drainLifecycleOutbox();

    // Issuer and state-aware paths refuse.
    expect(as.kernel.get(target.successorId)).toMatchObject({
      state: "terminated",
      termination: { reason: "revoked" },
      version: before.version + 1,
    });
    expect(() => as.kernel.checkDerivation(target.successorId)).toThrow(GateError);
    const exchanged = await delegationHandleRequest(target.accessToken);
    const exchangedBody = (await exchanged.json()) as Refusal;
    expect(exchanged.status, JSON.stringify(exchangedBody)).toBe(400);
    expect(exchangedBody.error).toBe("invalid_request");
    expect(exchangedBody.mission_error).toBe("revoked");
    expect(exchangedBody.access_token).toBeUndefined();
    const refreshed = await refreshFamily(target.refreshToken);
    const refreshedBody = (await refreshed.json()) as Refusal;
    expect(refreshed.status, JSON.stringify(refreshedBody)).toBe(400);
    expect(refreshedBody.error).toBe("invalid_grant");
    expect(refreshedBody.access_token).toBeUndefined();

    // The disclosed residual: a token-only resource verifying offline still
    // accepts the issued access token, inside its declared lifetime.
    const { payload } = await jwtVerify(target.accessToken, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect((payload.exp as number) - (payload.iat as number)).toBeLessThanOrEqual(TOPOLOGY.ttls.accessTokenSeconds);

    // The predecessor is not revived; the own-client successor is untouched.
    expect(as.kernel.get(target.predecessorId)).toEqual(predecessorBefore);
    expect(as.kernel.get(target.predecessorId)?.termination).toMatchObject({ reason: "superseded", successor: target.successorId });
    expect(as.kernel.get(own.successorId)?.state).toBe("active");
    const ownRefreshed = await refreshFamily(own.refreshToken);
    expect(ownRefreshed.status, JSON.stringify(await ownRefreshed.clone().json())).toBe(200);
    expect(revokeSuccessorsExpandedByAnotherClient(as.kernel, as.expansionDeferrals).revoked).toEqual([]);
  });

  it("revokes a successor whose committed deferral another client opened, refusing its kernel gate and a Token Exchange of its access token while that token still verifies offline until exp; the predecessor stays superseded and an own-client successor still exchanges", async () => {
    const target = await expanded();
    const own = await expanded();
    // Seeded as the provenance a deployment before #1340 retains: another
    // client opened the committed deferral. The credentials stand for any the
    // successor holds; that client's own poll could mint none (the mint
    // refuses any client but the Mission's).
    as.expansionDeferrals.db
      .prepare("UPDATE expansion_deferrals SET client_id = ? WHERE deferral_code = ?")
      .run(EXCHANGER_CLIENT_ID, target.deferralCode);
    const before = as.kernel.get(target.successorId) as NonNullable<ReturnType<typeof as.kernel.get>>;
    const predecessorBefore = as.kernel.get(target.predecessorId);
    expect(as.kernel.checkDerivation(target.successorId).state).toBe("active");

    const remediation = revokeSuccessorsExpandedByAnotherClient(as.kernel, as.expansionDeferrals);
    expect(remediation.revoked).toEqual([target.successorId]);
    await as.kernel.drainLifecycleOutbox();

    // Issuer and state-aware paths refuse.
    expect(as.kernel.get(target.successorId)).toMatchObject({
      state: "terminated",
      termination: { reason: "revoked" },
      version: before.version + 1,
    });
    expect(() => as.kernel.checkDerivation(target.successorId)).toThrow(GateError);
    const exchanged = await narrowRequest(target.accessToken);
    const exchangedBody = (await exchanged.json()) as Refusal;
    expect(exchanged.status, JSON.stringify(exchangedBody)).toBe(400);
    expect(exchangedBody.error).toBe("invalid_request");
    expect(exchangedBody.mission_error).toBe("revoked");
    expect(exchangedBody.access_token).toBeUndefined();

    // The disclosed residual: a token-only resource verifying offline still
    // accepts the issued access token, inside its declared lifetime.
    const { payload } = await jwtVerify(target.accessToken, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect((payload.exp as number) - (payload.iat as number)).toBeLessThanOrEqual(TOPOLOGY.ttls.accessTokenSeconds);

    // The predecessor is not revived; the own-client successor is untouched.
    expect(as.kernel.get(target.predecessorId)).toEqual(predecessorBefore);
    expect(as.kernel.get(target.predecessorId)?.termination).toMatchObject({ reason: "superseded", successor: target.successorId });
    expect(as.kernel.get(own.successorId)?.state).toBe("active");
    await narrowed(own.accessToken);
    expect(revokeSuccessorsExpandedByAnotherClient(as.kernel, as.expansionDeferrals).revoked).toEqual([]);
  });
});

/**
 * @spec mission#subset, mission#error-mapping (#1513, D625, D620): an
 * async-delegation family is created from exactly the entries requested, or
 * not at all. A requested entry within the Mission that the effective-set
 * projection cannot issue whole (an unrecorded capability binding, a
 * non-decimal maximum, an empty vendor list) is refused, never trimmed to the
 * remaining entries, as #1508 does on the refresh and code paths.
 */
describe("a requested family set the projection cannot issue whole is refused, never trimmed (@spec mission#subset, mission#error-mapping, #1513)", () => {
  const LIMITS = { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] };
  const entryOf = (actions: string[], constraints: Record<string, unknown> = LIMITS) => ({
    type: "mission_resource_access",
    resource: RESOURCE,
    actions,
    constraints,
  });

  it("each vector is refused invalid_authorization_details, creating no family and counting nothing; the whole request still creates the family", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const WHOLE = "requested authorization_details cannot be issued whole";
    const cases: Array<[Record<string, unknown>, string]> = [
      // A capability_sources binding the Mission does not record for the action.
      [{ ...entryOf(["payments:remittance.send"]), capability_sources: [{ action: "payments:remittance.send" }] }, WHOLE],
      // A max_amount the intake schema admits that is not a decimal. Here the
      // subset check against the presented token already refuses it (the
      // comparison fails closed), before any projection.
      [
        entryOf(["payments:remittance.send"], { ...LIMITS, max_amount: { amount: "abc", currency: "USD" } }),
        "requested authorization_details exceed the presented token's authority",
      ],
      // An empty vendor list under the vendors-constrained grant.
      [entryOf(["payments:remittance.send"], { ...LIMITS, vendors: [] }), WHOLE],
    ];
    for (const [poisoned, description] of cases) {
      // The handle request is itself a counted derivation, so it is taken first.
      const handle = await delegationHandle(baseAccessToken);
      const countBefore = as.kernel.get(missionId)?.derivation_count;
      const res = await asyncDelegate(handle, {
        rawSubject: true,
        authorizationDetails: restatedFrom(missionId, [entryOf(["payments:invoice.read"]), poisoned]),
      });
      const body = (await res.json()) as {
        error?: string;
        error_description?: string;
        access_token?: string;
        refresh_token?: string;
      };
      expect(res.status, JSON.stringify({ poisoned, body })).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toBe(description);
      expect(body.access_token).toBeUndefined();
      expect(body.refresh_token).toBeUndefined();
      expect(as.delegationFamilyStore.familiesForMission(missionId)).toEqual([]);
      expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore);
    }
    const whole = await asyncDelegate(baseAccessToken, {
      authorizationDetails: restatedFrom(missionId, [entryOf(["payments:invoice.read"]), entryOf(["payments:remittance.send"])]),
    });
    const wholeBody = (await whole.json()) as { authorization_details?: Array<{ actions: string[] }> };
    expect(whole.status, JSON.stringify(wholeBody)).toBe(200);
    expect((wholeBody.authorization_details ?? []).flatMap((e) => e.actions).sort()).toEqual([
      "payments:invoice.read",
      "payments:remittance.send",
    ]);
  });

  // @spec mission#subset (#1513 review): an entry the projection drops is
  // refused even beside an entry for the same action that is issued and covers
  // it once bindings are set aside; the binding the Mission records is issued.
  it("an entry the projection drops is refused beside an overlapping entry that is issued; the recorded binding is issued", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const action = "payments:invoice.read";
    const binding = (as.kernel.get(missionId)?.authority_set ?? [])
      .flatMap((e) => e.capability_sources ?? [])
      .find((b) => b.action === action);
    expect(binding, "the base Mission records a binding for the read action").toBeDefined();
    const recorded = binding as NonNullable<typeof binding>;
    const kept = entryOf([action]);
    const narrower = { ...LIMITS, max_amount: { amount: "100.00", currency: "USD" } };
    const cases = [
      // The recorded binding with another definition's digest.
      { ...entryOf([action], narrower), capability_sources: [{ ...recorded, source_digest: `sha-256:${"A".repeat(43)}` }] },
      // An empty vendor list, which the kept entry's vendors cover.
      entryOf([action], { ...LIMITS, vendors: [] }),
    ];
    for (const poisoned of cases) {
      for (const details of [[poisoned], [kept, poisoned]]) {
        const handle = await delegationHandle(baseAccessToken);
        const countBefore = as.kernel.get(missionId)?.derivation_count;
        const res = await asyncDelegate(handle, { rawSubject: true, authorizationDetails: details });
        const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
        expect(res.status, JSON.stringify({ details, body })).toBe(400);
        expect(body.error).toBe("invalid_authorization_details");
        expect(body.error_description).toBe("requested authorization_details cannot be issued whole");
        expect(body.access_token).toBeUndefined();
        expect(as.delegationFamilyStore.familiesForMission(missionId)).toEqual([]);
        expect(as.kernel.get(missionId)?.derivation_count).toBe(countBefore);
      }
    }
    const named = { ...entryOf([action], narrower), capability_sources: [recorded] };
    const ok = await asyncDelegate(baseAccessToken, { authorizationDetails: [kept, named] });
    const okBody = (await ok.json()) as { authorization_details?: Array<{ capability_sources?: unknown[] }> };
    expect(ok.status, JSON.stringify(okBody)).toBe(200);
    expect(okBody.authorization_details).toHaveLength(2);
    expect(okBody.authorization_details?.every((e) => JSON.stringify(e.capability_sources) === JSON.stringify([recorded]))).toBe(true);
  });
});
