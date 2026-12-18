/**
 * Token Exchange and refresh on the real /token endpoint (@spec
 * mission-base#exchange, #2095, D1378): a child created from a presented token
 * stays within that token's
 * authority; containment and a transient authority-source failure on refresh;
 * an unresolvable Mission failing closed; the Mission's own grant lineage on
 * refresh; the narrowing exchange preserving the lineage members; and the
 * acting-agent checks on child creation and successor remediation.
 */

import { FIXTURE_BROWSER_LOGIN, floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { ApprovalSessionStore } from "../src/index.js";
const FLOOR_SESSIONS = new ApprovalSessionStore();


import { type Server } from "node:http";
import { canonicalize, type JsonValue } from "@mission/core";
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
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";
import { nestedPastStrictReader, withRawBrackets } from "./nested-json.helper.js";
import { roundedIntegersByEntry } from "../src/kernel/intent.js";

const PORT = 14480;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE; // served by ISSUER (intra-domain target)
const FAR_EXP = FIXTURE_EXPIRES_AT;
/**
 * @spec child-delegation#child-client-identity (#651): the TEST-ONLY child
 * actor client, with the jwt-bearer, token-exchange and refresh_token grant
 * types, so a Child Mission naming it as `child_actor` can redeem its grant
 * and narrow its own access token through /token. Registered through the AS
 * builder's `testClients` seam; config/clients.json is untouched.
 */
const EXCHANGER_CLIENT_ID = "test-child-exchanger";
/**
 * The TEST-ONLY jwt-bearer-only child actor (#1158, D361): a registration
 * without the token-exchange grant, which redeems its child grant but cannot
 * make a Token Exchange. The shipped `subagent-invoice-extractor` carries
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
let actingDpop: Keys; // DPoP key for the exchanges + refreshes (the code-flow key, #1157)
let actingJkt: string;
let remoteJwks: ReturnType<typeof createRemoteJWKSet>;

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
  const { code, verifier } = await approvedCode(expiresAt, authority, targets);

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

/** PAR -> approval: the authorization code of an ACTIVE Mission, and its PKCE verifier. */
async function approvedCode(
  expiresAt: string = FAR_EXP,
  authority: unknown = fullAuthority(),
  targets: string[] = [RESOURCE],
): Promise<{ code: string; verifier: string }> {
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
  return { code, verifier };
}

/**
 * Which registered client a /token request authenticates as. Default (absent) is
 * the acting client `ap-agent`. @spec #651: the narrowing exchange requires the
 * `subject_token`'s client_id to equal the authenticated client, so a Child
 * Mission's own access token is exchanged by that Mission's OWN child actor:
 * `child` is the shipped one, `exchanger` the test-only one, `bearerOnly` the
 * test-only jwt-bearer-only one (so the exchange is refused).
 */
type ActingClient = "child" | "exchanger" | "bearerOnly";

interface ExchangeOpts {
  authorizationDetails?: unknown;
  resource?: string;
  /** A `creation_request_id`; `null` omits it. */
  creationRequestId?: string | null;
  /** Authenticate as a child actor client instead of `ap-agent` (@see ActingClient). */
  actingAs?: ActingClient;
  /** The key the exchange's DPoP proof is signed under (default: `actingDpop`). */
  keys?: Keys;
  /** Extra request parameters (the conflict cases). */
  extraParams?: Record<string, string>;
}

/**
 * POST /token: a Token Exchange requesting a refresh token
 * (`request_refresh_token=true`), presenting `baseAccessToken` as is. The
 * exchange is refused (@spec mission-base#exchange, #2095, D1378); the one
 * remaining caller shows the client's grant-type refusal coming first.
 */
async function asyncDelegate(baseAccessToken: string, opts: ExchangeOpts = {}): Promise<Response> {
  const subjectToken = baseAccessToken;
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
 * actingDpop), refreshing a Mission's grant lineage as the client `actingAs`
 * names (default `ap-agent`): a Child Mission's lineage (#651) refreshes as
 * its child actor.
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
  // @spec child-delegation#child-client-identity (#651): the TEST-ONLY child
  // actor registration (see EXCHANGER_CLIENT_ID). The test holds the private
  // half and signs its own client assertions; the AS only ever sees the
  // public JWK.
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
        // No token-exchange grant, which is what this registration is for;
        // issued refresh tokens, so its Child Missions receive the refresh
        // form (D1411).
        grant_types: [CHILD_JWT_BEARER_GRANT_TYPE, "refresh_token"],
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
  // #1157 (D358): a Token Exchange keeps the presented token's key and proves
  // possession of it, so the exchanges and refreshes here use the code-flow
  // key; there is no separate acting key to re-bind to.
  actingDpop = codeDpop;
  actingJkt = await calculateJwkThumbprint(await exportJWK(actingDpop.publicKey));
  remoteJwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));
});

afterAll(() => {
  asServer?.close();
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

  // A submitted max_children is a positive integer (#2096), so the count control
  // is witnessed at capacity: `drawn` children already draw on the entry,
  // created under the broad token, which the parent's own control admits.
  it.each([
    ["allowed_child_actors: []", (c: Record<string, unknown>) => { c.allowed_child_actors = []; }, "child_actor_not_allowed", 0],
    ["max_children: 1, with one child drawn", (c: Record<string, unknown>) => { c.max_children = 1; }, "fanout_exceeded", 1],
  ] as const)(
    "the presented token's children control %s refuses this creation, though the parent permits it",
    async (_label, restrict, reason, drawn) => {
      const { missionId, baseAccessToken } = await issueBaseMission();
      const { token, proposal } = await restricted(baseAccessToken, missionId, restrict);
      const broad = await narrowed(baseAccessToken);
      for (let i = 0; i < drawn; i += 1) {
        const prior = await createChild(broad, missionId, { authorizationDetails: proposal });
        expect(prior.status, JSON.stringify(await prior.clone().json())).toBe(200);
      }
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
    ["actor", (c: Record<string, unknown>) => { c.allowed_child_actors = []; }, "child_actor_not_allowed", 0],
    ["count", (c: Record<string, unknown>) => { c.max_children = 1; }, "fanout_exceeded", 1],
  ] as const)(
    "a child entry is attributed to the first matching token entry at creation (%s; #1192 re-review)",
    async (_label, restrict, reason, drawn) => {
      const { missionId, baseAccessToken } = await issueBaseMission();
      const { permissiveFirst, restrictiveFirst, proposal } = await overlapping(baseAccessToken, missionId, restrict);
      // The count control at capacity (#2096): one child already draws on the entry.
      const broad = await narrowed(baseAccessToken);
      for (let i = 0; i < drawn; i += 1) {
        const prior = await createChild(broad, missionId, { authorizationDetails: proposal });
        expect(prior.status, JSON.stringify(await prior.clone().json())).toBe(200);
      }
      const refused = await createChild(restrictiveFirst, missionId, { authorizationDetails: proposal });
      const refusedBody = (await refused.json()) as { mission_denial_reason?: string };
      expect(refused.status, JSON.stringify(refusedBody)).toBe(400);
      expect(refusedBody.mission_denial_reason).toBe(reason);
      const admitted = await createChild(permissiveFirst, missionId, { authorizationDetails: proposal });
      expect(admitted.status, JSON.stringify(await admitted.clone().json())).toBe(200);
    },
  );

  it.each([
    ["actor", (c: Record<string, unknown>) => { c.allowed_child_actors = []; }, "child_actor_not_allowed", 0],
    ["count", (c: Record<string, unknown>) => { c.max_children = 1; }, "fanout_exceeded", 1],
  ] as const)(
    "a child entry is attributed to the first matching token entry on recovery (%s; #1192 re-review)",
    async (_label, restrict, reason, drawn) => {
      const { missionId, baseAccessToken } = await issueBaseMission();
      const { permissiveFirst, restrictiveFirst, proposal } = await overlapping(baseAccessToken, missionId, restrict);
      const broad = await narrowed(baseAccessToken);
      // The count control past capacity (#2096): another child draws on the entry beside the recorded one.
      for (let i = 0; i < drawn; i += 1) {
        const prior = await createChild(broad, missionId, { authorizationDetails: proposal });
        expect(prior.status, JSON.stringify(await prior.clone().json())).toBe(200);
      }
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

  it("a child proposal whose delegation carries max_children 0 is refused invalid_authorization_details, creating nothing; 1 is admitted (@spec child-delegation#fanout, #2096)", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const broad = await narrowed(baseAccessToken);
    const entry = as.kernel.get(missionId)?.authority_set.find((e) => e.actions.includes("payments:invoice.read"));
    const withMaxChildren = (maxChildren: number) =>
      confinedAuthority().map((e) => {
        const delegation = structuredClone(entry?.delegation) as Record<string, unknown>;
        (delegation.children as Record<string, unknown>).max_children = maxChildren;
        return { ...e, delegation };
      });
    const before = as.kernel.findChildren(missionId).length;
    const refused = await createChild(broad, missionId, { authorizationDetails: withMaxChildren(0) });
    const body = (await refused.json()) as { error?: string; error_description?: string };
    expect(refused.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_authorization_details");
    expect(body.error_description).toContain("max_children must be a positive integer");
    expect(as.kernel.findChildren(missionId)).toHaveLength(before);
    const admitted = await createChild(broad, missionId, { authorizationDetails: withMaxChildren(1) });
    expect(admitted.status, JSON.stringify(await admitted.clone().json())).toBe(200);
  });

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

    // Fan-out: the recorded child counts once. With two children drawn on the entry, max_children 1 refuses
    // its recovery; max_children 2 admits it. (A submitted max_children is a positive integer, #2096.)
    const one = await restricted(baseAccessToken, missionId, (c) => { c.max_children = 1; });
    const cridC = crypto.randomUUID();
    const createdC = await createChild(broad, missionId, { authorizationDetails: one.proposal, creationRequestId: cridC });
    const createdCBody = (await createdC.json()) as { mission_id?: string };
    expect(createdC.status, JSON.stringify(createdCBody)).toBe(200);
    const refusedC = await createChild(one.token, missionId, { authorizationDetails: one.proposal, creationRequestId: cridC });
    const refusedCBody = (await refusedC.json()) as { mission_denial_reason?: string };
    expect(refusedC.status, JSON.stringify(refusedCBody)).toBe(400);
    expect(refusedCBody.mission_denial_reason).toBe("fanout_exceeded");
    // Two non-terminal children are now drawn on the entry: a token whose max_children admits them recovers.
    const room = await restricted(baseAccessToken, missionId, (c) => { c.max_children = 2; });
    const recovered = await createChild(room.token, missionId, { authorizationDetails: one.proposal, creationRequestId: cridC });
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

  it("a retry recovering a recorded child whose stored lifecycle cannot be read is refused 503 temporarily_unavailable with neither Mission member for a token that admits the child, and for a narrower token as an ended child is, never the 503; once readable, the retry recovers the child (@spec mission-base#gating, mission#issuance-gating, #2095, D1378)", async () => {
    const { missionId, broad, narrow } = await tokens();
    // The narrowed tokens are minted on the real clock; the creation and its
    // retries run at a fixed instant, one second after the later of them.
    const issuedAt = Math.max(decodeJwt(broad).iat as number, decodeJwt(narrow).iat as number);
    await atInstant((issuedAt + 1) * 1000, async () => {
      const crid = crypto.randomUUID();
      const first = await createChild(broad, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
      const firstBody = (await first.json()) as { mission_id?: string };
      expect(first.status, JSON.stringify(firstBody)).toBe(200);
      const childId = firstBody.mission_id as string;
      as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", childId);
      try {
        const admitted = await createChild(broad, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
        const admittedBody = (await admitted.json()) as RecoveryRefusal;
        expect(admitted.status, JSON.stringify(admittedBody)).toBe(503);
        expect(admittedBody.error).toBe("temporarily_unavailable");
        expect(admittedBody.mission_error).toBeUndefined();
        expect(admittedBody.mission_refusal).toBeUndefined();
        expect(admittedBody.access_token).toBeUndefined();

        const narrower = await createChild(narrow, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
        const narrowerBody = (await narrower.json()) as RecoveryRefusal;
        expect(narrower.status, JSON.stringify(narrowerBody)).toBe(400);
        expect(narrowerBody.error).toBe("invalid_request");
        expect(narrowerBody.error_description).toBe("recorded child mission is not active");
        expect(narrowerBody.mission_error).toBeUndefined();
        expect(narrowerBody.mission_refusal).toBeUndefined();
        expect(narrowerBody.access_token).toBeUndefined();
      } finally {
        as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(childId);
      }
      const again = await createChild(broad, missionId, { authorizationDetails: fullAuthority(), creationRequestId: crid });
      const againBody = (await again.json()) as { mission_id?: string };
      expect(again.status, JSON.stringify(againBody)).toBe(200);
      expect(againBody.mission_id).toBe(childId);
    });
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

describe("a code-flow refresh counts one derivation (@spec mission#issuance-gating)", () => {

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

  it("fractional-second boundary: a lineage refresh token lives exactly until expires_at, and a lineage refresh with 0.9 s left is refused invalid_grant with neither Mission member, no refresh token saved and the presented one kept (@spec mission#mission-bound-tokens, mission#issuance-gating, D1384 G)", async () => {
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
    expect(body.mission_error).toBeUndefined();
    expect(body.mission_refusal).toBeUndefined();
    expect(body.refresh_token).toBeUndefined();
    expect(saved).toBe(0);
    // Refused before rotation: the presented refresh token is not consumed.
    const kept = (await as.provider.RefreshToken.find(missionRefreshToken)) as unknown as { consumed?: unknown } | undefined;
    expect(kept).toBeDefined();
    expect(kept?.consumed).toBeUndefined();
  });

  it("fractional-second boundary: a lineage refresh token saved 0.9 s before an expires_at at .95 s is refused with no Mission member, never given the 1 s that would outlive the Mission (@spec mission#mission-bound-tokens, D1384 G)", async () => {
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
      const refusal = await rt.save().then(
        () => undefined,
        (e: unknown) => e as { error?: string; missionError?: string },
      );
      expect(refusal?.error).toBe("invalid_grant");
      expect(refusal?.missionError).toBeUndefined();
    } finally {
      clock.mockRestore();
    }
  });
});

describe("child actor grant registration and the test-client seam (@spec child-delegation#parent-member, #651, #1158)", () => {
  /**
   * The grant-registration boundary: a child actor registered for the
   * jwt-bearer grant alone redeems its assertion but cannot narrow its token
   * through a Token Exchange. Pinned on a distinct test-only client (#1158, D361): the shipped
   * child actor carries token exchange.
   */
  it("a jwt-bearer-only child actor registration permits redemption but refuses the narrowing exchange", async () => {
    const { missionId, baseAccessToken } = await issueBaseMission();
    const created = await createChildViaExchange(baseAccessToken, missionId, BEARER_ONLY_CLIENT_ID);
    const createdBody = (await created.json()) as { access_token?: string; mission_id?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(200);

    const redeemed = await childRedeem(createdBody.access_token as string, "bearerOnly");
    const redeemedBody = (await redeemed.json()) as { access_token?: string };
    expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
    const childAccessToken = redeemedBody.access_token as string;

    // The grant-type refusal precedes any exchange handler.
    const res = await asyncDelegate(childAccessToken, { actingAs: "bearerOnly" });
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

  it("successor-rooted: a token narrowed from a Successor Mission's own access token, and a refresh of the successor's own grant lineage, preserve `predecessor`", async () => {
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
    const pb = (await poll.json()) as { access_token?: string; refresh_token?: string };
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

    // @spec expansion#completion-modes (#2095, owner ruling D1379): the poll
    // started the successor's own grant lineage; a refresh of it names the
    // successor and keeps `predecessor` too.
    const refreshed = await refreshFamily(pb.refresh_token as string, codeDpop);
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

  /** A predecessor its own client expanded through a deferral, with the successor's access and refresh tokens. */
  async function expanded(): Promise<{
    predecessorId: string;
    successorId: string;
    deferralCode: string;
    accessToken: string;
    refreshToken: string;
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
    const polled = (await poll.json()) as { access_token: string; refresh_token: string; mission_id: string };
    expect(poll.status, JSON.stringify(polled)).toBe(200);
    return {
      predecessorId,
      successorId: polled.mission_id,
      deferralCode,
      accessToken: polled.access_token,
      refreshToken: polled.refresh_token,
    };
  }

  it("revokes a successor whose committed deferral another client opened, refusing its kernel gate, a Token Exchange of its access token and a refresh of its grant lineage while that token still verifies offline until exp; the predecessor stays superseded and an own-client successor still exchanges and refreshes", async () => {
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
    const refreshed = await refreshFamily(target.refreshToken, codeDpop);
    const refreshedBody = (await refreshed.json()) as Refusal;
    expect(refreshed.status, JSON.stringify(refreshedBody)).toBe(400);
    expect(refreshedBody.error).toBe("invalid_grant");
    expect(refreshedBody.mission_error).toBe("revoked");
    expect(refreshedBody.access_token).toBeUndefined();

    // The disclosed residual: a token-only resource verifying offline still
    // accepts the issued access token, inside its declared lifetime.
    const { payload } = await jwtVerify(target.accessToken, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect((payload.exp as number) - (payload.iat as number)).toBeLessThanOrEqual(TOPOLOGY.ttls.accessTokenSeconds);

    // The predecessor is not revived; the own-client successor is untouched.
    expect(as.kernel.get(target.predecessorId)).toEqual(predecessorBefore);
    expect(as.kernel.get(target.predecessorId)?.termination).toMatchObject({ reason: "superseded", successor: target.successorId });
    expect(as.kernel.get(own.successorId)?.state).toBe("active");
    await narrowed(own.accessToken);
    const ownRefreshed = await refreshFamily(own.refreshToken, codeDpop);
    const ownRefreshedBody = (await ownRefreshed.json()) as { access_token?: string };
    expect(ownRefreshed.status, JSON.stringify(ownRefreshedBody)).toBe(200);
    expect((decodeJwt(ownRefreshedBody.access_token as string) as { mission: { id: string } }).mission.id).toBe(own.successorId);
    expect(revokeSuccessorsExpandedByAnotherClient(as.kernel, as.expansionDeferrals).revoked).toEqual([]);
  });
});

/**
 * @spec resource-access#entry-validation, child-delegation#fanout (#2096,
 * D1404): a delegation limit a client requests at the token endpoint is read
 * as at creation, from the client's text: `max_depth` a non-negative integer,
 * `children.max_children` and `max_child_depth` positive integers, each a safe
 * integer written as an integer.
 */
describe("a delegation limit requested at the token endpoint is read as at creation (@spec resource-access#entry-validation, child-delegation#fanout, #2096)", () => {
  type Limit = "max_depth" | "max_children" | "max_child_depth";
  const REFUSAL: Record<Limit, string> = {
    max_depth: "delegation.max_depth must be a non-negative integer",
    max_children: "delegation.children.max_children must be a positive integer",
    max_child_depth: "delegation.children.max_child_depth must be a positive integer",
  };
  /** Fractions binary64 reads as the integer 1. */
  const ROUNDED = ["1.0000000000000001", "0.99999999999999999"];
  const REFUSED: Record<Limit, string[]> = {
    max_depth: ["-1", "1.5", "9007199254740992", ...ROUNDED],
    max_children: ["0", "-0", "0.0", "-1", "1.5", "9007199254740992", ...ROUNDED],
    max_child_depth: ["0", "-1", "1.5", "9007199254740992", ...ROUNDED],
  };
  const ADMITTED: Record<Limit, Array<[string, number]>> = {
    max_depth: [["0", 0], ["1.0", 1], ["1e0", 1]],
    max_children: [["1", 1], ["1.0", 1], ["1e0", 1]],
    max_child_depth: [["1", 1], ["1.0", 1], ["10E-1", 1]],
  };
  const LIMITS = Object.keys(REFUSAL) as Limit[];

  /** A Mission, and the invoice read under its entry's delegation right with `member` written as `text`. */
  async function limitRequest(): Promise<{
    missionId: string;
    baseAccessToken: string;
    missionRefreshToken: string;
    textWith: (member: Limit, text: string) => string;
  }> {
    const m = await issueBaseMission();
    const entry = as.kernel.get(m.missionId)?.authority_set.find((e) => e.actions.includes("payments:invoice.read"));
    const delegation = entry?.delegation as Record<string, unknown>;
    expect((delegation.children as Record<string, unknown>).max_children, "the entry permits children").toBeDefined();
    const textWith = (member: Limit, text: string): string => {
      const d = structuredClone(delegation);
      (member === "max_depth" ? d : (d.children as Record<string, unknown>))[member] = 7777777;
      const out = JSON.stringify(pinnedRequest(confinedAuthority().map((e) => ({ ...e, delegation: d }))));
      expect(out.split("7777777")).toHaveLength(2);
      return out.replace("7777777", text);
    };
    return { ...m, textWith };
  }
  const derivations = (missionId: string) => (as.kernel.get(missionId) as { derivation_count?: number }).derivation_count ?? 0;
  const issuedLimit = (accessToken: string, member: Limit): unknown => {
    const d = (decodeJwt(accessToken).authorization_details as Array<{ delegation: Record<string, unknown> }>)[0]?.delegation;
    return (member === "max_depth" ? d : (d?.children as Record<string, unknown>))?.[member];
  };

  it("the narrowing exchange refuses a requested max_depth, max_children or max_child_depth that is not a safe integer written as an integer at its floor, client-supplied zeros included, with invalid_authorization_details naming it, issuing and counting nothing; 1.0, 1e0 and 10E-1 are issued as 1, max_depth 0 and max_children 1 as written (D1404)", async () => {
    const { missionId, baseAccessToken, textWith } = await limitRequest();
    for (const member of LIMITS) {
      for (const text of REFUSED[member]) {
        const label = `${member} ${text}`;
        const before = derivations(missionId);
        const res = await narrowRequest(baseAccessToken, { extraParams: { authorization_details: textWith(member, text) } });
        const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string; mission_error?: string };
        expect(res.status, `${label} ${JSON.stringify(body)}`).toBe(400);
        expect(body.error, label).toBe("invalid_authorization_details");
        expect(body.error_description, label).toBe(REFUSAL[member]);
        expect(body.access_token, label).toBeUndefined();
        expect(body.mission_error, label).toBeUndefined();
        expect(derivations(missionId), label).toBe(before);
      }
      for (const [text, value] of ADMITTED[member]) {
        const res = await narrowRequest(baseAccessToken, { extraParams: { authorization_details: textWith(member, text) } });
        const body = (await res.json()) as { access_token?: string };
        expect(res.status, `${member} ${text} ${JSON.stringify(body)}`).toBe(200);
        expect(issuedLimit(body.access_token as string, member), `${member} ${text}`).toBe(value);
      }
    }
  });

  it("a refresh's subset request refuses a requested max_depth, max_children or max_child_depth that is not a safe integer written as an integer at its floor, client-supplied zeros included, with invalid_authorization_details naming it and no token; 1.0 and 1e0 are issued as 1 (D1404)", async () => {
    const { missionRefreshToken, textWith } = await limitRequest();
    const refresh = (text: string) =>
      codeTokenRequest({ grant_type: "refresh_token", refresh_token: missionRefreshToken, authorization_details: text });
    for (const member of LIMITS) {
      for (const text of REFUSED[member]) {
        const label = `${member} ${text}`;
        const res = await refresh(textWith(member, text));
        const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
        expect(res.status, `${label} ${JSON.stringify(body)}`).toBe(400);
        expect(body.error, label).toBe("invalid_authorization_details");
        expect(body.error_description, label).toBe(REFUSAL[member]);
        expect(body.access_token, label).toBeUndefined();
      }
      for (const text of ["1.0", "1e0"]) {
        const res = await refresh(textWith(member, text));
        const body = (await res.json()) as { access_token?: string };
        expect(res.status, `${member} ${text} ${JSON.stringify(body)}`).toBe(200);
        expect(issuedLimit(body.access_token as string, member), `${member} ${text}`).toBe(1);
      }
    }
  });

  it("text the strict reader cannot read, an entry nested past its stack, is refused as text that does not parse: invalid_request at the narrowing exchange and at a refresh's subset request, issuing and counting nothing (D1404)", async () => {
    const { missionId, baseAccessToken, missionRefreshToken, textWith } = await limitRequest();
    const text = nestedPastStrictReader(textWith("max_depth", ROUNDED[0]));
    expect(() => JSON.parse(text), "JSON.parse reads it").not.toThrow();
    expect(roundedIntegersByEntry(text), "the strict reader does not").toBeUndefined();
    const before = derivations(missionId);
    const ex = await withRawBrackets(() => narrowRequest(baseAccessToken, { extraParams: { authorization_details: text } }));
    const exBody = (await ex.json()) as { error?: string; error_description?: string; access_token?: string };
    expect(ex.status, JSON.stringify(exBody)).toBe(400);
    expect(exBody.error).toBe("invalid_request");
    expect(exBody.error_description).toBe("authorization_details must be a JSON array");
    expect(exBody.access_token).toBeUndefined();
    expect(derivations(missionId)).toBe(before);
    const rf = await withRawBrackets(() =>
      codeTokenRequest({ grant_type: "refresh_token", refresh_token: missionRefreshToken, authorization_details: text }),
    );
    const rfBody = (await rf.json()) as { error?: string; error_description?: string; access_token?: string };
    expect(rf.status, JSON.stringify(rfBody)).toBe(400);
    expect(rfBody.error, JSON.stringify(rfBody)).toBe("invalid_request");
    expect(rfBody.error_description).toBe("could not parse the authorization_details parameter JSON");
    expect(rfBody.access_token).toBeUndefined();
  });

  it("a zero a historical record's entry carries is kept: with nothing requested the narrowing exchange and a refresh issue it, and a request restating it is refused as a client's zero, issuing nothing (D1404, D1406)", async () => {
    // Derivation leaves a children grant that permits no child out (D1406,
    // childless-grant.test.ts), so only a record committed before that carries
    // a zero. Its commitment is kept, and its tokens carry what it records. The
    // witness writes such an entry into the stored record and restores it after.
    const { missionId, baseAccessToken, missionRefreshToken } = await limitRequest();
    const row = as.kernel.db.prepare("SELECT authority_set_json FROM missions WHERE id = ?").get(missionId) as { authority_set_json: string };
    const entries = JSON.parse(row.authority_set_json) as Array<{ actions: string[]; delegation?: { children?: Record<string, unknown> } }>;
    expect(entries.every((e) => e.delegation?.children?.max_children !== undefined), "every entry permits children").toBe(true);
    for (const e of entries) (e.delegation?.children as Record<string, unknown>).max_children = 0;
    const issuedChildren = (accessToken: string): unknown[] =>
      (decodeJwt(accessToken).authorization_details as Array<{ delegation?: { children?: { max_children?: unknown } } }>).map(
        (e) => e.delegation?.children?.max_children,
      );
    const restated = JSON.stringify(pinnedRequest(entries.filter((e) => e.actions.includes("payments:invoice.read"))));
    as.kernel.db.prepare("UPDATE missions SET authority_set_json = ? WHERE id = ?").run(JSON.stringify(entries), missionId);
    try {
      const before = derivations(missionId);
      const ex = await narrowRequest(baseAccessToken);
      const exBody = (await ex.json()) as { access_token?: string };
      expect(ex.status, JSON.stringify(exBody)).toBe(200);
      expect(new Set(issuedChildren(exBody.access_token as string))).toEqual(new Set([0]));
      expect(derivations(missionId)).toBe(before + 1);
      const rf = await codeTokenRequest({ grant_type: "refresh_token", refresh_token: missionRefreshToken });
      const rfBody = (await rf.json()) as { access_token?: string; refresh_token?: string };
      expect(rf.status, JSON.stringify(rfBody)).toBe(200);
      expect(new Set(issuedChildren(rfBody.access_token as string))).toEqual(new Set([0]));
      const issuedCount = derivations(missionId);
      const ex2 = await narrowRequest(baseAccessToken, { extraParams: { authorization_details: restated } });
      const ex2Body = (await ex2.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(ex2.status, JSON.stringify(ex2Body)).toBe(400);
      expect(ex2Body.error).toBe("invalid_authorization_details");
      expect(ex2Body.error_description).toBe(REFUSAL.max_children);
      expect(ex2Body.access_token).toBeUndefined();
      expect(derivations(missionId)).toBe(issuedCount);
      const rf2 = await codeTokenRequest({
        grant_type: "refresh_token",
        refresh_token: rfBody.refresh_token ?? missionRefreshToken,
        authorization_details: restated,
      });
      const rf2Body = (await rf2.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(rf2.status, JSON.stringify(rf2Body)).toBe(400);
      expect(rf2Body.error).toBe("invalid_authorization_details");
      expect(rf2Body.error_description).toBe(REFUSAL.max_children);
      expect(rf2Body.access_token).toBeUndefined();
      expect(derivations(missionId)).toBe(issuedCount);
    } finally {
      as.kernel.db.prepare("UPDATE missions SET authority_set_json = ? WHERE id = ?").run(row.authority_set_json, missionId);
    }
  });

  it("an authorization code's subset request refuses a delegation limit written as a fraction binary64 reads as an integer, with invalid_authorization_details naming it and no token; 1.0 is issued as 1 (D1404)", async () => {
    // The same policy derives the same delegation for each approval, so one Mission's entry phrases every request.
    const { textWith } = await limitRequest();
    const redeem = async (text: string): Promise<Response> => {
      const { code, verifier } = await approvedCode();
      return codeTokenRequest({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: verifier,
        resource: RESOURCE,
        authorization_details: text,
      });
    };
    for (const member of LIMITS) {
      for (const text of ROUNDED) {
        const label = `${member} ${text}`;
        const res = await redeem(textWith(member, text));
        const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
        expect(res.status, `${label} ${JSON.stringify(body)}`).toBe(400);
        expect(body.error, label).toBe("invalid_authorization_details");
        expect(body.error_description, label).toBe(REFUSAL[member]);
        expect(body.access_token, label).toBeUndefined();
      }
    }
    const ok = await redeem(textWith("max_children", "1.0"));
    const okBody = (await ok.json()) as { access_token?: string };
    expect(ok.status, JSON.stringify(okBody)).toBe(200);
    expect(issuedLimit(okBody.access_token as string, "max_children")).toBe(1);
  });

  it("an ended Mission answers mission_error before a requested delegation limit is read: at the narrowing exchange with invalid_request, at a refresh with invalid_grant (@spec mission-base#exchange, mission-base#gating, D1404)", async () => {
    const { missionId, baseAccessToken, missionRefreshToken, textWith } = await limitRequest();
    as.kernel.transition(missionId, "revoke");
    for (const [member, text] of [["max_children", "0"], ["max_depth", "1.0000000000000001"]] as const) {
      const te = await narrowRequest(baseAccessToken, { extraParams: { authorization_details: textWith(member, text) } });
      const teBody = (await te.json()) as { error?: string; mission_error?: string; access_token?: string };
      expect(te.status, `exchange ${member} ${text} ${JSON.stringify(teBody)}`).toBe(400);
      expect(teBody.error).toBe("invalid_request");
      expect(teBody.mission_error).toBe("revoked");
      expect(teBody.access_token).toBeUndefined();
      const rf = await codeTokenRequest({ grant_type: "refresh_token", refresh_token: missionRefreshToken, authorization_details: textWith(member, text) });
      const rfBody = (await rf.json()) as { error?: string; mission_error?: string; access_token?: string };
      expect(rf.status, `refresh ${member} ${text} ${JSON.stringify(rfBody)}`).toBe(400);
      expect(rfBody.error).toBe("invalid_grant");
      expect(rfBody.mission_error).toBe("revoked");
      expect(rfBody.access_token).toBeUndefined();
    }
  });
});
