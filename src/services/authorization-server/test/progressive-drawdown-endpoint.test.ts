/**
 * @spec draft-mcguinness-oauth-mission-progressive (#progressive-authorization,
 * #in-ceiling-expansion, #ceiling-review, #audit-linkage),
 * expansion#creation-request-id, approval-governance#standing-consent-bases
 *
 * Progressive authorization on the real OAuth surface (#1017). The Approver
 * consents an authority ceiling and a drawdown policy on the approval surface
 * (the decision body); the Mission records them under `ceiling_hash`. With the
 * deployment's `progressive` option set, an expansion token exchange of that
 * Mission is:
 *  - refused `out_of_ceiling` when the successor exceeds the ceiling;
 *  - completed in the token-exchange response under the `ceiling_drawdown`
 *    basis when the drawdown policy authorizes it: the `(client,
 *    creation_request_id)` reservation, the successor's activation and the
 *    predecessor's supersession commit together before the response, and the
 *    successor's `approval_event_id` is allocated once per reservation;
 *  - otherwise sent to the ordinary fresh-approval (deferred) path.
 * A second assembly without the option shows the capability is default off.
 *
 * The consented ceiling admits payment execution and remittance, which the
 * approval-authentication floor classifies high-risk, so every approval here
 * is a browser Approver's `mfa` login inside the floor's age bound (#1255).
 */

import {
  browserApprovalHeaders,
  FIXTURE_BROWSER_LOGIN,
  FIXTURE_LOGIN_TIME,
  floorApprovalHeaders,
  renderedRevision,
  TEST_APPROVAL_PRINCIPALS,
  trustedApprovalHeaders,
} from "./approval-fixture.js";

import { type Server } from "node:http";
import {
  RESOURCE_CONTRACTS,
  APPROVAL_FLOOR,
  AUTHORITY_SOURCES,
  contractsRequiring,
  CANONICAL_RESOURCE,
  DERIVATION_POLICY,
  loadProgressiveProfile,
  PROGRESSIVE_PROFILE,
  TRUSTED_TOOL_CATALOGS,
  USERS,
} from "@mission/demo-data";
import {
  authorityHash,
  capabilitySourceDigest,
  computeAnchor,
  extractMcpToolDefinition,
  intentHash,
  type JsonValue,
  ResourceContractDeclarations,
} from "@mission/core";
import { calculateJwkThumbprint, type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import type { RegisteredActivationPolicy } from "../src/kernel/activation-policy.js";
import { DrawdownPolicyVersionReuseError } from "../src/kernel/drawdown-policy-pins.js";
import { IntentError } from "../src/kernel/intent.js";
import {
  assembledCeilingOffer,
  ceilingAuthorityLeftUndrawn,
  consentCeiling,
  consentedCeilingEntries,
  drawdownRulesOf,
  type ProgressiveDrawdownOptions,
  progressiveFromProfile,
} from "../src/kernel/progressive.js";
import type { AuthorityEntry, LifecycleCommit, MissionRecord } from "../src/kernel/types.js";
import {
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  conditionDigest,
  createChildMission,
  type DischargeAuthorityPolicy,
  entryDigest,
  GateError,
  recheckApprovalGovernanceRecord,
} from "../src/index.js";
import { DEFERRED_GRANT_TYPE } from "../src/kernel/deferred.js";
import { actorClients, aiAgents } from "./actor-profiles.helper.js";
import { commitAtNextIssue, expectFenceRefusal } from "./release-fence.helper.js";

const PORT = 14839;
const ISSUER = `http://localhost:${PORT}`;
const OFF_PORT = 14840;
const OFF_ISSUER = `http://localhost:${OFF_PORT}`;
/** A deployment whose policy refuses requests outside the ceiling (#1413). */
const REFUSE_PORT = 14844;
const REFUSE_ISSUER = `http://localhost:${REFUSE_PORT}`;
// Records an Approval Governance Record for every policy drawdown (#1470 slice 2).
const RECORDING_PORT = 14854;
const RECORDING_ISSUER = `http://localhost:${RECORDING_PORT}`;
// Publishes the payments resource as cross-domain in its approval floor's
// classification, while its resource-to-AS map keeps it local (#1710).
const CLASSIFIED_PORT = 14856;
const CLASSIFIED_ISSUER = `http://localhost:${CLASSIFIED_PORT}`;
/** @spec resource-access#resource-contract (#249, D875): an assembly whose configuration requires a reference for the read. */
const CONTRACT_PORT = 14867;
const CONTRACT_ISSUER = `http://localhost:${CONTRACT_PORT}`;
/** The shipped declaration, requiring a reference for the read (#249, D875). */
const [SHIPPED_DECLARED] = RESOURCE_CONTRACTS.declarations;
const SHIPPED_REQUIRED = new ResourceContractDeclarations([
      {
        resource: SHIPPED_DECLARED?.resource,
        resource_match: SHIPPED_DECLARED?.resource_match,
        id: SHIPPED_DECLARED?.id,
        requires_reference: ["payments:invoice.read"],
        versions: (SHIPPED_DECLARED?.versions ?? []).map((v) => ({
          version: v.version,
          state: v.state,
          digest: v.digest,
          ...(v.retained_until !== undefined ? { retained_until: v.retained_until } : {}),
          ...(v.document !== undefined ? { document: v.document } : {}),
        })),
      },
    ]);
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const FAR_EXP = "2027-01-01T00:00:00Z";
const SECOND_CLIENT = "agent-A1";
/** A TEST-ONLY public client of the acme-people source that draws down its own Mission (D1480 KF3). */
const PUBLIC_CLIENT = "drawdown-public-agent";

type DpopKeys = { privateKey: CryptoKey; publicKey: CryptoKey };
/** An authenticating client: its id, its private_key_jwt key and kid, and its DPoP key. */
/** A Mission client: `key` signs its private_key_jwt assertion; null for a public client (`none`). */
type Client = { id: string; kid: string; key: CryptoKey | null; dpop: DpopKeys };

let as: BuiltAs;
let asOff: BuiltAs;
let asRefuse: BuiltAs;
let asRecording: BuiltAs;
let asClassified: BuiltAs;
let servers: Server[] = [];
let ap: Client;
let apOff: Client;
let apRefuse: Client;
let apRecording: Client;
let apClassified: Client;
let apContract: Client;
let asContract: BuiltAs;
let second: Client;
let publicClient: Client;
let verifierSeq = 0;
const commits: LifecycleCommit[] = [];
/** Each assembly's trusted browser approval login store, by issuer. */
const approvalSessions = new Map([
  [ISSUER, new ApprovalSessionStore()],
  [OFF_ISSUER, new ApprovalSessionStore()],
  [REFUSE_ISSUER, new ApprovalSessionStore()],
  [RECORDING_ISSUER, new ApprovalSessionStore()],
  [CLASSIFIED_ISSUER, new ApprovalSessionStore()],
  [CONTRACT_ISSUER, new ApprovalSessionStore()],
]);

/** The deployment's drawdown policies: a JSON snapshot stating the per-drawdown bound and the review cadence. */
const drawdownPolicy = (cadenceS = 2_592_000, maxAdded = 1): RegisteredActivationPolicy => ({
  version: "1",
  content_type: "application/json",
  content: JSON.stringify({ max_added_actions: maxAdded, ceiling_review_cadence_s: cadenceS }),
});
/** A drawdown policy that retires the undrawn vendor.read and invoice.list from the ceiling it carries (#1468). */
const NARROWED_ACTIONS = ["payments:vendor.read", "payments:invoice.list"];
const narrowingPolicy = (cadenceS: number): RegisteredActivationPolicy => ({
  version: "1",
  content_type: "application/json",
  content: JSON.stringify({
    max_added_actions: 1,
    ceiling_review_cadence_s: cadenceS,
    retire_undrawn_actions: NARROWED_ACTIONS,
  }),
});
/** The deployment as its Mission Deployment Profile publishes it: the typed option and the published drawdown policies. */
const PUBLISHED = progressiveFromProfile(PROGRESSIVE_PROFILE);
const POLICIES: Record<string, RegisteredActivationPolicy> = {
  // drawdown-std (one widened action) and drawdown-wide (two), both a 30-day cadence.
  ...PUBLISHED.policies,
  // Edited in place by the changed-policy case.
  "drawdown-edit": drawdownPolicy(),
  // A one-second review cadence.
  "drawdown-short": drawdownPolicy(1),
  // Moved on to a new version by the past-cadence case.
  "drawdown-moved": drawdownPolicy(),
  // Edited under its pinned version by the version-pin cases (#1017).
  "drawdown-pinned": drawdownPolicy(),
  "drawdown-pinned-reconsent": drawdownPolicy(),
  // Narrows the carried ceiling by the undrawn vendor.read and invoice.list (#1468).
  "drawdown-narrow": narrowingPolicy(2_592_000),
  // The same, under a two-second review cadence.
  "drawdown-narrow-short": narrowingPolicy(2),
};

/** The Mission Deployment Profile's published bounds and action-class mapping (config/progressive.json). */
const PROGRESSIVE: ProgressiveDrawdownOptions = {
  ...PUBLISHED.options,
  // The approval surface offers the ceiling a case sets (issueMission: the one its decision consents).
  ceilingOffer: () => currentOffer,
};

/** A completion condition and the issuer-held mapping that authorizes its discharge. */
const CLOSE = { event_type: "accounting-period-closed", discharge_authority: "close-management-2026-q3" };
const DISCHARGE_AUTHORITY: DischargeAuthorityPolicy = {
  policies: {
    [CLOSE.discharge_authority]: {
      mapping_id: "close-management",
      mapping_version: "1",
      event_types: [CLOSE.event_type],
      principals: ["svc:console"],
    },
  },
};

/** The payments ceiling exactly as the derivation policy states it: every derived entry fits it. */
const FULL_CEILING = DERIVATION_POLICY.ceiling.filter((e) => e.resource === RESOURCE) as unknown as AuthorityEntry[];
/** Only the read entry of that ceiling. */
const READ_CEILING = FULL_CEILING.slice(0, 1);
/** FULL_CEILING with `n` in its first entry's capability_sources, as a member and nested in arrays and objects (#2096). */
const holdingNumber = (n: number): AuthorityEntry[] =>
  FULL_CEILING.map((e, i) =>
    i === 0 ? ({ ...e, capability_sources: [{ weight: n }, { a: [{ b: [0, n] }] }] } as unknown as AuthorityEntry) : e,
  );
/** The derivation policy's entry on the SaaS resource, which the RAS is authoritative for. */
const SAAS_ENTRY = DERIVATION_POLICY.ceiling.find((e) =>
  e.actions.includes("ledger:vendor.read"),
) as unknown as AuthorityEntry;
const SAAS = SAAS_ENTRY.resource;

const READ_ACTIONS = new Set(["payments:invoice.list", "payments:invoice.read", "payments:vendor.read"]);

/** The proposal: read actions under the vendor constraint, amount-bearing ones also under max_amount. */
const authority = (actions: string[]) => {
  const reads = actions.filter((a) => READ_ACTIONS.has(a));
  const writes = actions.filter((a) => !READ_ACTIONS.has(a));
  return [
    ...(reads.length
      ? [{ type: "mission_resource_access", resource: RESOURCE, actions: reads, constraints: { vendors: ["acme"] } }]
      : []),
    ...(writes.length
      ? [
          {
            type: "mission_resource_access",
            resource: RESOURCE,
            actions: writes,
            constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
          },
        ]
      : []),
  ];
};

const intentJson = (goal: string, extra: Record<string, unknown> = {}): string =>
  JSON.stringify({ intent: { goal, target_resources: [RESOURCE], expires_at: FAR_EXP, ...extra } });

async function clientAssertion(client: Client, issuer: string): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: client.kid })
    .setIssuer(client.id)
    .setSubject(client.id)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(client.key as CryptoKey);
}

/** The client's authentication: its private_key_jwt assertion, or a public client's identifier alone. */
async function clientAuth(client: Client, issuer: string): Promise<Record<string, string>> {
  return client.key === null
    ? { client_id: client.id }
    : {
        client_assertion: await clientAssertion(client, issuer),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      };
}

async function dpopProof(client: Client, htu: string, extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htu, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(client.dpop.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(client.dpop.privateKey);
}

/** POST /token as `client` (private_key_jwt + DPoP), with the dpop-nonce retry. */
async function tokenRequest(
  params: Record<string, string>,
  client: Client = ap,
  issuer: string = ISSUER,
): Promise<Response> {
  const htu = `${issuer}/token`;
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(client, htu, extra) },
      body: new URLSearchParams({
        ...params,
        ...(await clientAuth(client, issuer)),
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

/** What the Approver consents on the approval surface beside the Mission. */
type CeilingDecision = { authority_ceiling: AuthorityEntry[]; drawdown_policy?: { id: string; version: string } };

/** The ceiling and drawdown policy the approval surface offers and renders (the deployment's ceilingOffer). */
let currentOffer: CeilingDecision | undefined;

/**
 * PAR, approval (the decision carries the consented ceiling), code, token: an
 * ACTIVE Mission and its DPoP-bound access token. The approval page offers the
 * ceiling the decision consents unless `offer` names another.
 */
/** The assembly an issuer names. */
function assemblyAt(issuer: string): BuiltAs {
  const built = new Map<string, BuiltAs>([
    [ISSUER, as],
    [OFF_ISSUER, asOff],
    [REFUSE_ISSUER, asRefuse],
    [RECORDING_ISSUER, asRecording],
    [CLASSIFIED_ISSUER, asClassified],
    [CONTRACT_ISSUER, asContract],
  ]).get(issuer);
  if (!built) throw new Error(`no assembly at ${issuer}`);
  return built;
}

/**
 * @spec resource-access#resource-contract (#249, D875): the offer the page
 * renders, assembled from the issuing assembly's configuration, which the
 * decision posts. Where configuration requires no reference it is the offer.
 */
function renderedOfferOf(issuer: string, ceiling: CeilingDecision | undefined): CeilingDecision | undefined {
  if (!ceiling) return undefined;
  return (assembledCeilingOffer(ceiling, assemblyAt(issuer).kernel.resourceContracts()) as CeilingDecision | undefined) ?? ceiling;
}

/** `entries` as a ceiling consent records them: the offer assembled from the main assembly's configuration. */
function consented(entries: AuthorityEntry[]): AuthorityEntry[] {
  return (renderedOfferOf(ISSUER, { authority_ceiling: entries } as CeilingDecision) as CeilingDecision)
    .authority_ceiling as unknown as AuthorityEntry[];
}

type IssueOptions = {
  client?: Client;
  issuer?: string;
  intentExtra?: Record<string, unknown>;
  proposal?: Record<string, unknown>[];
  /** Further pushed-request parameters the client sends. */
  parExtra?: Record<string, string>;
  /** The ceiling the decision posts, where it differs from the offer: the page's rendering of it. */
  decided?: CeilingDecision;
  /** The decision's JSON text as posted, from the text the case would post (#2096). */
  decisionText?: (text: string) => string;
};

/** PAR, the Approver's decision on the page rendered to them, and the redirect to the client: its code, or its error. */
async function authorize(
  actions: string[],
  ceiling: CeilingDecision | undefined,
  opts: IssueOptions = {},
): Promise<{ redirect: URL; verifier: string; client: Client; issuer: string }> {
  currentOffer = ceiling;
  const client = opts.client ?? ap;
  const issuer = opts.issuer ?? ISSUER;
  const jar = new Map<string, string>();
  const verifier = `progressive-verifier-0123456789-0123456789-${verifierSeq++}`;
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
  ).toString("base64url");
  const par = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: client.id,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: intentJson("Pay Acme invoices", opts.intentExtra),
      authorization_details: JSON.stringify(opts.proposal ?? authority(actions)),
      ...opts.parExtra,
      ...(await clientAuth(client, issuer)),
    }).toString(),
  });
  const parBody = (await par.json()) as { request_uri: string };
  expect(par.status, JSON.stringify(parBody)).toBe(201);
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: client.id, request_uri: parBody.request_uri })}`, {
    redirect: "manual",
  });
  storeCookies(res, jar);
  let location = res.headers.get("location") as string;
  const uid = location.split("/interaction/")[1] as string;
  // The Approver sees the approval page in their session, which retains the
  // ceiling it offers (#1017); the decision names that rendering (#1446).
  const decideHeaders = floorApprovalHeaders(approvalSessions.get(issuer) as ApprovalSessionStore, uid, cookieHeader(jar));
  const render_revision = await renderedRevision(issuer, uid, decideHeaders);
  res = await fetch(`${issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: { ...decideHeaders, "content-type": "application/json" },
    body: (opts.decisionText ?? ((text: string) => text))(
      JSON.stringify({ decision: "approve", render_revision, ...((opts.decided ?? renderedOfferOf(issuer, ceiling)) ?? {}) }),
    ),
  });
  storeCookies(res, jar);
  location = res.headers.get("location") as string;
  while (location?.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader(jar) } });
    storeCookies(res, jar);
    location = res.headers.get("location") as string;
  }
  return { redirect: new URL(location), verifier, client, issuer };
}

async function issueMission(
  actions: string[],
  ceiling: CeilingDecision | undefined,
  opts: IssueOptions = {},
): Promise<{ missionId: string; accessToken: string }> {
  const { redirect, verifier, client, issuer } = await authorize(actions, ceiling, opts);
  const code = redirect.searchParams.get("code") as string;
  const tok = await tokenRequest(
    {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
      resource: RESOURCE,
    },
    client,
    issuer,
  );
  const body = (await tok.json()) as { access_token: string };
  expect(tok.status, JSON.stringify(body)).toBe(200);
  const claims = decodeJwt(body.access_token) as { mission: { id: string } };
  return { missionId: claims.mission.id, accessToken: body.access_token };
}

const ceilingOf = (policyId = "drawdown-std", authorityCeiling = FULL_CEILING): CeilingDecision => ({
  authority_ceiling: authorityCeiling,
  drawdown_policy: { id: policyId, version: "1" },
});

function expansionParams(
  subjectToken: string,
  creationRequestId: string,
  actions: string[],
  goal = "Widen the invoice work",
  intentExtra: Record<string, unknown> = {},
): Record<string, string> {
  return {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    creation_request_id: creationRequestId,
    completion_mode: "deferred",
    mission_intent: intentJson(goal, intentExtra),
    authorization_details: JSON.stringify(authority(actions)),
  };
}

type Completed = { access_token: string; issued_token_type?: string; refresh_token?: string; mission_id: string; mission_expires_at?: string; error?: string };

/** The AS's stored record of a refresh token it issued. */
async function storedRefreshToken(
  refreshToken: string,
): Promise<{ grantId?: string; clientId?: string; jkt?: string } | undefined> {
  return (await as.provider.RefreshToken.find(refreshToken)) as never;
}

/** A refresh of a Mission's grant lineage as `client`, under its DPoP key. */
async function refreshLineage(refreshToken: string, client: Client = ap): Promise<Response> {
  return tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken }, client);
}

/** Expand and expect a synchronous drawdown: the 200 body. */
async function drawdown(
  subjectToken: string,
  creationRequestId: string,
  actions: string[],
  client: Client = ap,
): Promise<Completed> {
  const res = await tokenRequest(expansionParams(subjectToken, creationRequestId, actions), client);
  const body = (await res.json()) as Completed;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return body;
}

/** Expand and expect the fresh-approval path: no policy-adjudicated successor, the predecessor untouched. */
async function expectFreshApproval(predecessorId: string, subjectToken: string, actions: string[]): Promise<void> {
  const before = as.kernel.allMissions().length;
  const res = await tokenRequest(expansionParams(subjectToken, crypto.randomUUID(), actions));
  const body = (await res.json()) as { error?: string; deferral_code?: string };
  expect(res.status, JSON.stringify(body)).toBe(400);
  expect(body.error).toBe("authorization_pending");
  expect(typeof body.deferral_code).toBe("string");
  expect(as.kernel.allMissions().length).toBe(before);
  expect(as.kernel.get(predecessorId)?.state).toBe("active");
}

/** The activating commits (creation events) published for a Mission. */
const activatingCommits = (missionId: string): LifecycleCommit[] =>
  commits.filter((c) => c.id === missionId && c.version === 1 && c.prior_state === undefined && c.state === "active");

const successorsOf = (predecessorId: string): MissionRecord[] =>
  as.kernel.allMissions().filter((m) => m.predecessor === predecessorId);

const READ = ["payments:invoice.read"];
const READ_LIST = ["payments:invoice.read", "payments:invoice.list"];

/** A client authenticating with the private JWK an assembly handed back. */
async function shippedClient(id: string, kid: string, jwk: Record<string, unknown>): Promise<Client> {
  const key = (await importJWK(jwk as never, "ES256")) as CryptoKey;
  return { id, kid, key, dpop: await generateKeyPair("ES256", { extractable: true }) };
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
  const secondPair = await generateKeyPair("ES256", { extractable: true });
  second = {
    id: SECOND_CLIENT,
    kid: `${SECOND_CLIENT}-auth`,
    key: secondPair.privateKey,
    dpop: await generateKeyPair("ES256", { extractable: true }),
  };
  const secondJwk = { ...(await exportJWK(secondPair.publicKey)), kid: second.kid, alg: "ES256", use: "sig" };
  const testClients = [
    {
      client_id: SECOND_CLIENT,
      client_name: "A second Mission client of the acme-people source",
      grant_types: ["authorization_code", "refresh_token", TOKEN_EXCHANGE_GRANT_TYPE],
      response_types: ["code"],
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: "private_key_jwt",
      token_endpoint_auth_signing_alg: "ES256",
      jwks: { keys: [secondJwk] },
      authorization_details_types: ["mission_resource_access"],
    },
    {
      client_id: PUBLIC_CLIENT,
      client_name: "A public Mission client of the acme-people source (D1480 KF3)",
      grant_types: ["authorization_code", "refresh_token", TOKEN_EXCHANGE_GRANT_TYPE],
      response_types: ["code"],
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: "none",
      authorization_details_types: ["mission_resource_access"],
    },
  ];
  publicClient = { id: PUBLIC_CLIENT, kid: "", key: null, dpop: await generateKeyPair("ES256", { extractable: true }) };
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    approvalSessions: approvalSessions.get(ISSUER) as ApprovalSessionStore,
    activationPolicies: POLICIES,
    actorProfiles: aiAgents("subagent-extractor"),
    dischargeAuthority: DISCHARGE_AUTHORITY,
    onLifecycleCommit: (c) => commits.push(c),
    // The child actor, registered as a client issued refresh tokens (D1411).
    testClients: [...testClients, ...actorClients("subagent-extractor")],
    // The public client is a client of Alice's delegated source, as ap-agent is.
    // Dana, who holds the approver role, may activate it and approves for
    // Alice here, so a write-bearing re-consent has a distinct, authorized
    // Approver other than the fixture's Bob (D37, D1497). Carol approves for
    // another Subject only.
    approverApprovesFor: new Map([
      ...USERS.map((u) => [u.sub, new Set(u.sub === "dana" ? [...u.approves_for, "alice"] : u.approves_for)] as const),
      ["carol", new Set(["agt_ledger_reconciler"])] as const,
    ]),
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), PUBLIC_CLIENT], activators: [...e.activators, "dana"] } : e,
      ),
    },
    progressive: PROGRESSIVE,
    // A trusted headless approval service may decide an expansion deferral (#1558).
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
  });
  asOff = await buildAuthorizationServer({
    issuer: OFF_ISSUER,
    approvalSessions: approvalSessions.get(OFF_ISSUER) as ApprovalSessionStore,
    activationPolicies: POLICIES,
  });
  asRefuse = await buildAuthorizationServer({
    issuer: REFUSE_ISSUER,
    approvalSessions: approvalSessions.get(REFUSE_ISSUER) as ApprovalSessionStore,
    activationPolicies: POLICIES,
    progressive: { ...PROGRESSIVE, beyondCeiling: "refuse" },
  });
  asRecording = await buildAuthorizationServer({
    issuer: RECORDING_ISSUER,
    approvalSessions: approvalSessions.get(RECORDING_ISSUER) as ApprovalSessionStore,
    activationPolicies: POLICIES,
    progressive: PROGRESSIVE,
    ceilingDrawdownRecording: { recency: { ceilings: { default: 30 * 86400 }, clock_skew_s: 60 } },
  });
  asClassified = await buildAuthorizationServer({
    issuer: CLASSIFIED_ISSUER,
    approvalSessions: approvalSessions.get(CLASSIFIED_ISSUER) as ApprovalSessionStore,
    activationPolicies: POLICIES,
    progressive: PROGRESSIVE,
    approvalFloor: {
      ...APPROVAL_FLOOR,
      classification: APPROVAL_FLOOR.classification.map((c) => (c.resource === RESOURCE ? { ...c, cross_domain: true } : c)),
    },
  });
  asContract = await buildAuthorizationServer({
    issuer: CONTRACT_ISSUER,
    approvalSessions: approvalSessions.get(CONTRACT_ISSUER) as ApprovalSessionStore,
    activationPolicies: POLICIES,
    progressive: PROGRESSIVE,
    resourceContracts: SHIPPED_REQUIRED,
  });
  servers = [
    as.provider.listen(PORT),
    asOff.provider.listen(OFF_PORT),
    asRefuse.provider.listen(REFUSE_PORT),
    asRecording.provider.listen(RECORDING_PORT),
    asClassified.provider.listen(CLASSIFIED_PORT),
    asContract.provider.listen(CONTRACT_PORT),
  ];
  ap = await shippedClient("ap-agent", "ap-agent-auth", as.agentClientJwk);
  apOff = await shippedClient("ap-agent", "ap-agent-auth", asOff.agentClientJwk);
  apRefuse = await shippedClient("ap-agent", "ap-agent-auth", asRefuse.agentClientJwk);
  apRecording = await shippedClient("ap-agent", "ap-agent-auth", asRecording.agentClientJwk);
  apClassified = await shippedClient("ap-agent", "ap-agent-auth", asClassified.agentClientJwk);
  apContract = await shippedClient("ap-agent", "ap-agent-auth", asContract.agentClientJwk);
});

describe("recorded ceiling drawdowns at the token endpoint (@spec approval-governance#recency-high-risk, approval-governance#atomic-commitment, #1470 slice 2)", () => {
  it("a policy drawdown activates with a signed record of the drawdown policy's assertion, and the record re-checks", async () => {
    const root = await issueMission(READ, ceilingOf(), { client: apRecording, issuer: RECORDING_ISSUER });
    const res = await tokenRequest(expansionParams(root.accessToken, crypto.randomUUID(), READ_LIST), apRecording, RECORDING_ISSUER);
    const body = (await res.json()) as Completed;
    expect(res.status, JSON.stringify(body)).toBe(200);
    const successor = asRecording.kernel.get(body.mission_id) as MissionRecord;
    expect(successor.approval_basis).toMatchObject({ type: "ceiling_drawdown", adjudication: { kind: "policy", governance_record: true } });
    expect(asRecording.kernel.governanceRecords.forMission(successor.id)?.assertions).toEqual([
      expect.objectContaining({
        kind: "policy",
        principal: successor.approval_basis.consent_principal,
        decided_at: successor.created_at,
        authority: { policy_id: "drawdown-std", version: "1", approved_at: (successor.approval_basis as { approved_at: string }).approved_at },
      }),
    ]);
    expect(
      recheckApprovalGovernanceRecord(asRecording.kernel, successor.id, { resolveKey: () => asRecording.kernel.statusVerificationKey() }),
    ).toEqual({ rechecked: true });
  });

  it("a successor that keeps approved high-risk authority falls back to a fresh approval before activation, where the shipped deployment activates it by policy", async () => {
    const EXECUTE = ["payments:invoice.read", "payments:payment.execute"];
    const WIDENED = [...EXECUTE, "payments:invoice.list"];
    const root = await issueMission(EXECUTE, ceilingOf(), { client: apRecording, issuer: RECORDING_ISSUER });
    const before = asRecording.kernel.allMissions().length;
    const res = await tokenRequest(expansionParams(root.accessToken, crypto.randomUUID(), WIDENED), apRecording, RECORDING_ISSUER);
    const body = (await res.json()) as { error?: string; deferral_code?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("authorization_pending");
    expect(asRecording.kernel.allMissions().length).toBe(before);
    expect(asRecording.kernel.governanceRecords.forMission(root.missionId)).toBeUndefined();
    expect(asRecording.kernel.get(root.missionId)?.state).toBe("active");
    expect(asRecording.expansionDeferrals.disclosure(body.deferral_code as string)?.drawdown_fallback).toBe("governance_high_risk");
    // Progressive alone checks only the newly widened action, so the shipped deployment activates it.
    const shipped = await issueMission(EXECUTE, ceilingOf());
    const activated = await drawdown(shipped.accessToken, crypto.randomUUID(), WIDENED);
    expect(as.kernel.get(activated.mission_id)?.approval_basis.type).toBe("ceiling_drawdown");
  });
});

afterAll(() => {
  for (const s of servers) s.close();
  controlledClock.restore();
});

/** PAR -> /auth -> GET the approval page at `issuer`, the Intent carrying `intentExtra`. */
async function approvalPage(issuer: string, client: Client, intentExtra: Record<string, unknown> = {}): Promise<string> {
  const jar = new Map<string, string>();
  const verifier = `progressive-page-verifier-0123456789-0123456789-${verifierSeq++}`;
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
  ).toString("base64url");
  const par = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: client.id,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: intentJson("Pay Acme invoices", intentExtra),
      authorization_details: JSON.stringify(authority(["payments:invoice.read"])),
      ...(await clientAuth(client, issuer)),
    }).toString(),
  });
  const parBody = (await par.json()) as { request_uri: string };
  expect(par.status, JSON.stringify(parBody)).toBe(201);
  const res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: client.id, request_uri: parBody.request_uri })}`, {
    redirect: "manual",
  });
  storeCookies(res, jar);
  const uid = (res.headers.get("location") as string).split("/interaction/")[1] as string;
  const page = await fetch(`${issuer}/interaction/${uid}`, { headers: { cookie: floorApprovalHeaders(approvalSessions.get(issuer) as ApprovalSessionStore, uid, cookieHeader(jar)).cookie as string } });
  expect(page.status).toBe(200);
  return page.text();
}

describe("the approval page discloses the derivation inheritance a ceiling consent gives (@spec progressive#derivation-limits, #1119)", () => {
  it("states that drawdown successors carry the count forward and never exceed the established limit, or that no finite limit is guaranteed without one, only where a ceiling consent is offered", async () => {
    expect(await approvalPage(ISSUER, ap, { requested_derivation_limit: 4 })).toContain(
      "If you also consent to an authority ceiling, the successors its drawdown policy creates carry this Mission's derivation count forward and never exceed its derivation limit of 4.",
    );
    expect(await approvalPage(ISSUER, ap)).toContain(
      "If you also consent to an authority ceiling, this Mission has no derivation limit, so no finite limit is guaranteed for the successors its drawdown policy creates.",
    );
    // Positive control: a deployment offering no ceiling consent renders no such statement.
    expect(await approvalPage(OFF_ISSUER, apOff, { requested_derivation_limit: 4 })).not.toContain(
      "If you also consent to an authority ceiling",
    );
  });
});

// @spec resource-access#resource-contract (#249, D875): the authorization
// page's ceiling offer is assembled before it renders, so the consented ceiling
// carries the configured current reference, as the Approver saw it.
describe("ceiling consent under a configuration requiring a contract reference (@spec resource-access#resource-contract, #249, D875)", () => {
  it("the consented ceiling's entries carry the configured current reference, and the drawdown policy is kept", async () => {
    // The page renders the offer assembled; the decision posts what it rendered.
    const decided = assembledCeilingOffer(ceilingOf(), SHIPPED_REQUIRED) as CeilingDecision;
    const m = await issueMission(READ, ceilingOf(), { client: apContract, issuer: CONTRACT_ISSUER, decided });
    const record = asContract.kernel.get(m.missionId) as MissionRecord;
    const [declared] = RESOURCE_CONTRACTS.declarations;
    const current = declared?.versions.find((v) => v.state === "current");
    const reads = (record.authority_ceiling ?? []).filter((e) => e.actions.includes("payments:invoice.read"));
    expect(reads.length).toBeGreaterThan(0);
    for (const entry of reads) {
      expect(entry.resource_contract).toEqual({ id: declared?.id, version: current?.version, digest: current?.digest });
    }
    expect(record.drawdown_policy?.id).toBe("drawdown-std");
  });

  /**
   * Consents the assembled ceiling, then draws down the read and list within
   * it under `contracts`, returning the consented reference of the read and
   * the drawdown's response.
   */
  async function pinnedDrawdown(contracts: () => ResourceContractDeclarations) {
    const decided = assembledCeilingOffer(ceilingOf(), SHIPPED_REQUIRED) as CeilingDecision;
    const m = await issueMission(READ, ceilingOf(), { client: apContract, issuer: CONTRACT_ISSUER, decided });
    const consented = (asContract.kernel.get(m.missionId)?.authority_ceiling ?? []).find((e) =>
      e.actions.includes("payments:invoice.read"),
    )?.resource_contract;
    expect(consented).toBeDefined();
    const swapped = vi.spyOn(asContract.kernel, "resourceContracts").mockReturnValue(contracts());
    try {
      const res = await tokenRequest(expansionParams(m.accessToken, crypto.randomUUID(), READ_LIST), apContract, CONTRACT_ISSUER);
      return { consented, res, body: (await res.json()) as Record<string, unknown> };
    } finally {
      swapped.mockRestore();
    }
  }

  function expectSuccessorPinned(body: Record<string, unknown>, consented: unknown): void {
    const successor = asContract.kernel.get(body.mission_id as string);
    const reads = (successor?.authority_set ?? []).filter((e) => e.actions.includes("payments:invoice.read"));
    expect(reads.length).toBeGreaterThan(0);
    for (const entry of reads) expect(entry.resource_contract).toEqual(consented);
  }

  // #249 (D1104): a drawdown is preservation-only, so a ceiling consented
  // before the cutover, with no reference, yields a successor with none, and
  // the token minted for it (mintMissionAccessToken) carries none, under the
  // configuration that now requires one.
  it("a drawdown from a ceiling consented before the cutover completes, its successor and the token minted for it carrying no reference, under the configuration now requiring one", async () => {
    const before = vi.spyOn(asContract.kernel, "resourceContracts").mockReturnValue(contractsRequiring([]));
    let m: Awaited<ReturnType<typeof issueMission>>;
    try {
      const decided = assembledCeilingOffer(ceilingOf(), contractsRequiring([])) as CeilingDecision;
      m = await issueMission(READ, ceilingOf(), { client: apContract, issuer: CONTRACT_ISSUER, decided });
    } finally {
      before.mockRestore();
    }
    const readsOf = (entries: ReadonlyArray<{ actions: string[]; resource_contract?: unknown }> | undefined) =>
      (entries ?? []).filter((e) => e.actions.includes("payments:invoice.read"));
    const ceilingReads = readsOf(asContract.kernel.get(m.missionId)?.authority_ceiling);
    expect(ceilingReads.length).toBeGreaterThan(0);
    for (const entry of ceilingReads) expect(entry.resource_contract).toBeUndefined();

    const res = await tokenRequest(expansionParams(m.accessToken, crypto.randomUUID(), READ_LIST), apContract, CONTRACT_ISSUER);
    const body = (await res.json()) as { mission_id?: string; access_token?: string; authorization_details?: Array<{ actions: string[]; resource_contract?: unknown }> };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const successorReads = readsOf(asContract.kernel.get(body.mission_id as string)?.authority_set);
    expect(successorReads.length).toBeGreaterThan(0);
    for (const entry of successorReads) expect(entry.resource_contract).toBeUndefined();
    const minted = readsOf((decodeJwt(body.access_token as string) as { authorization_details?: Array<{ actions: string[]; resource_contract?: unknown }> }).authorization_details);
    expect(minted.length).toBeGreaterThan(0);
    for (const entry of minted) expect(entry.resource_contract).toBeUndefined();
    for (const entry of readsOf(body.authorization_details)) expect(entry.resource_contract).toBeUndefined();
  });

  // The drawdown's creation resolves fresh capability bindings; the ceiling's
  // reference is inherited before they are added, so they cannot block it.
  it("an in-ceiling drawdown completes, its successor carrying the consented ceiling's reference", async () => {
    const { consented, res, body } = await pinnedDrawdown(() => SHIPPED_REQUIRED);
    expect(res.status, JSON.stringify(body)).toBe(200);
    expectSuccessorPinned(body, consented);
  });

  /** The shipped declaration with every version superseded within its retention: no current version. */
  function noCurrentVersion(): ResourceContractDeclarations {
    const retainedUntil = new Date(asContract.kernel.nowDate().getTime() + 365 * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    return new ResourceContractDeclarations(
      SHIPPED_REQUIRED.declarations.map((d) => ({
        resource: d.resource,
        resource_match: d.resource_match,
        id: d.id,
        requires_reference: ["payments:invoice.read"],
        versions: d.versions
          .filter((v) => v.document !== undefined)
          .map((v) => ({ version: v.version, digest: v.digest, document: v.document, state: "superseded", retained_until: retainedUntil })),
      })),
    );
  }

  // Preservation-only throughout: with no current version to assemble, the
  // wire decision and the creation carry the consented reference.
  it("an in-ceiling drawdown completes once the consented version is superseded within its retention, with no current version", async () => {
    const { consented, res, body } = await pinnedDrawdown(noCurrentVersion);
    expect(res.status, JSON.stringify(body)).toBe(200);
    expectSuccessorPinned(body, consented);
  });

  /**
   * An Expansion of `predecessor` requesting `actions` under a configuration
   * with no current version, `withProposal` or with its authority derived from
   * the Intent: the response, and whether a deferral opened or an operation
   * was reserved.
   */
  async function expandWithNoCurrentVersion(accessToken: string, actions: string[], withProposal: boolean) {
    const crid = crypto.randomUUID();
    const params = expansionParams(accessToken, crid, actions);
    if (!withProposal) delete params.authorization_details;
    const swapped = vi.spyOn(asContract.kernel, "resourceContracts").mockReturnValue(noCurrentVersion());
    const opened = vi.spyOn(asContract.expansionDeferrals, "open");
    try {
      const res = await tokenRequest(params, apContract, CONTRACT_ISSUER);
      const body = (await res.json()) as { error?: string; deferral_code?: string };
      return { res, body, opened: opened.mock.calls.length, reserved: asContract.creationIdempotency.find("ap-agent", crid) };
    } finally {
      opened.mockRestore();
      swapped.mockRestore();
    }
  }

  describe("an Expansion that needs a fresh approval when a required reference has no current version is refused 400, opening and reserving nothing (@spec expansion#denial-reasons, resource-access#resource-contract, #1827, D949)", () => {
    it("without a consented ceiling, a request with a proposal is refused invalid_authorization_details", async () => {
      const m = await issueMission(READ, undefined, { client: apContract, issuer: CONTRACT_ISSUER });
      const { res, body, opened, reserved } = await expandWithNoCurrentVersion(m.accessToken, READ_LIST, true);
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.deferral_code).toBeUndefined();
      expect(opened).toBe(0);
      expect(reserved).toBeUndefined();
    });

    it("without a consented ceiling, a request whose authority the Intent derives is refused invalid_request", async () => {
      const m = await issueMission(READ, undefined, { client: apContract, issuer: CONTRACT_ISSUER });
      const { res, body, opened, reserved } = await expandWithNoCurrentVersion(m.accessToken, READ_LIST, false);
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      expect(opened).toBe(0);
      expect(reserved).toBeUndefined();
    });

    it("a ceiling chain's request beyond the ceiling, which falls back to a fresh approval, is refused before any deferral opens", async () => {
      const decided = assembledCeilingOffer(ceilingOf("drawdown-std", READ_CEILING), SHIPPED_REQUIRED) as CeilingDecision;
      const m = await issueMission(READ, ceilingOf("drawdown-std", READ_CEILING), { client: apContract, issuer: CONTRACT_ISSUER, decided });
      const { res, body, opened, reserved } = await expandWithNoCurrentVersion(m.accessToken, BEYOND, true);
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.deferral_code).toBeUndefined();
      expect(opened).toBe(0);
      expect(reserved).toBeUndefined();
    });
  });
});

describe("ceiling consent (@spec progressive#progressive-authorization)", () => {
  it("records the consented authority_ceiling and drawdown_policy under ceiling_hash, outside authority_hash and the token", async () => {
    const m = await issueMission(READ, ceilingOf());
    const record = as.kernel.get(m.missionId) as MissionRecord;
    const ref = record.drawdown_policy;
    expect(ref?.id).toBe("drawdown-std");
    expect(ref?.version).toBe("1");
    expect(record.authority_ceiling).toEqual(consented(FULL_CEILING));
    // ceiling_hash: typ mission-authority-ceiling over exactly the two members.
    expect(record.ceiling_hash).toBe(
      computeAnchor("mission-authority-ceiling", ISSUER, {
        authority_ceiling: consented(FULL_CEILING),
        drawdown_policy: ref,
      } as unknown as JsonValue),
    );
    // authority_hash commits only the consented Authority Set.
    expect(record.authority_hash).toBe(authorityHash(ISSUER, record.authority_set as never));
    expect(record.ceiling_consented_at).toBe(record.created_at);
    // The Approval Context Manifest input carries the record's ceiling_hash.
    expect(as.kernel.approvalContextInput(record).ceiling_hash).toBe(record.ceiling_hash);
    // The ceiling is record provenance, never token content.
    expect(JSON.stringify(decodeJwt(m.accessToken))).not.toContain("authority_ceiling");
  });

  it("refuses a consented drawdown_policy the issuer does not hold, or one that is not an object, as invalid_request", () => {
    const at = new Date().toISOString();
    for (const drawdownPolicy of [{ id: "drawdown-unknown", version: "1" }, { id: "drawdown-std", version: "2" }, null]) {
      expect(() =>
        consentCeiling(ISSUER, POLICIES, { authority_ceiling: FULL_CEILING, drawdown_policy: drawdownPolicy as never }, at),
      ).toThrowError(IntentError);
    }
  });

  it("refuses an offered or consented ceiling holding a number beyond the binary64 range with invalid_authorization_details, as a proposal's text is refused, committing nothing; finite numbers, rounded on parse or not, are committed as parsed (@spec progressive#progressive-authorization, commitments#authority-commitment, #2096)", () => {
    const at = "2026-12-01T00:00:00.000Z"; // date-literal: controlled-clock
    for (const n of [Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const refusal = (consent: CeilingDecision) => {
        try {
          return consentCeiling(ISSUER, POLICIES, consent, at);
        } catch (e) {
          return e;
        }
      };
      for (const consent of [{ authority_ceiling: holdingNumber(n) }, { ...ceilingOf(), authority_ceiling: holdingNumber(n) }]) {
        const refused = refusal(consent);
        expect(refused, String(n)).toBeInstanceOf(IntentError);
        expect((refused as IntentError).code).toBe("invalid_authorization_details");
        expect((refused as IntentError).message).toBe("authorization_details is not I-JSON: a number is beyond the binary64 range");
        // The offered ceiling is read by the same check before the page renders it.
        expect(() => consentedCeilingEntries(consent)).toThrowError(refused as IntentError);
      }
    }
    // 2^53 + 1 is written 9007199254740992 once parsed, and 1.0000000000000001 is 1.
    for (const n of [1.5, -2, 9007199254740992, 1]) {
      const committed = consentCeiling(ISSUER, POLICIES, { authority_ceiling: holdingNumber(n) }, at);
      expect((committed.authority_ceiling[0] as unknown as { capability_sources: unknown }).capability_sources).toEqual([
        { weight: n },
        { a: [{ b: [0, n] }] },
      ]);
    }
  });

  it("a deployment offer holding a number beyond the binary64 range is refused 400 invalid_authorization_details before the approval page renders it, so no approval consents its re-serialization (#2096)", async () => {
    await expect(authorize(READ, { ...ceilingOf(), authority_ceiling: holdingNumber(Number.POSITIVE_INFINITY) })).rejects.toThrow(
      /no approval rendering for .*: 400 .*"error":"invalid_authorization_details".*beyond the binary64 range/,
    );
  });

  it("a decision consenting the rendered ceiling with a number beyond the binary64 range in place of one it rendered is refused invalid_authorization_details, creating no Mission (#2096)", async () => {
    const before = as.kernel.allMissions().length;
    const { redirect } = await authorize(READ, { ...ceilingOf(), authority_ceiling: holdingNumber(7) }, {
      decisionText: (text) => {
        expect(text).toContain('"weight":7');
        return text.replace('"weight":7', '"weight":1e400');
      },
    });
    expect(redirect.searchParams.get("error"), redirect.toString()).toBe("invalid_authorization_details");
    expect(redirect.searchParams.get("code")).toBeNull();
    expect(as.kernel.allMissions().length).toBe(before);
  });

  // @spec progressive#progressive-authorization (D572): client input alone
  // never establishes the consent; only the approval surface does.
  const CLIENT_CEILING = {
    authority_ceiling: JSON.stringify(FULL_CEILING),
    drawdown_policy: JSON.stringify({ id: "drawdown-wide", version: "1" }),
  };

  it("a ceiling and drawdown policy the client sends on the authorization request are never consented: the Mission carries none", async () => {
    const m = await issueMission(READ, undefined, { parExtra: CLIENT_CEILING });
    const record = as.kernel.get(m.missionId) as MissionRecord;
    expect(record.authority_ceiling).toBeUndefined();
    expect(record.drawdown_policy).toBeUndefined();
    expect(record.ceiling_hash).toBeUndefined();
    // Its widening is an ordinary expansion, never a policy-adjudicated drawdown.
    await expectFreshApproval(m.missionId, m.accessToken, READ_LIST);
  });

  it("a ceiling and drawdown policy the client sends on an expansion request are not the successor's: the consented ones govern", async () => {
    const root = await issueMission(READ, ceilingOf("drawdown-std", READ_CEILING));
    const rootRecord = as.kernel.get(root.missionId) as MissionRecord;
    const res = await tokenRequest({
      ...expansionParams(root.accessToken, crypto.randomUUID(), READ_LIST),
      ...CLIENT_CEILING,
    });
    const body = (await res.json()) as Completed;
    expect(res.status, JSON.stringify(body)).toBe(200);
    const successor = as.kernel.get(body.mission_id) as MissionRecord;
    // The consented ceiling, as the consent records it (#249 C.3b).
    expect(successor.authority_ceiling).toEqual(consented(READ_CEILING));
    expect(successor.drawdown_policy).toEqual(rootRecord.drawdown_policy);
    expect(successor.ceiling_hash).toBe(rootRecord.ceiling_hash);
    expect(successor.ceiling_consented_at).toBe(rootRecord.ceiling_consented_at);
    // Authority the client's ceiling would admit lies outside the consented one: a fresh human approval.
    const before = as.kernel.allMissions().length;
    const beyond = await tokenRequest({
      ...expansionParams(body.access_token, crypto.randomUUID(), [...READ_LIST, "payments:payment.schedule"]),
      ...CLIENT_CEILING,
    });
    const pending = (await beyond.json()) as { error?: string; mission_denial_reason?: string };
    expect(beyond.status, JSON.stringify(pending)).toBe(400);
    expect(pending.error).toBe("authorization_pending");
    expect(as.kernel.allMissions().length).toBe(before);
  });

  it("omits drawdown_policy from ceiling_hash when the Approver consents a ceiling without one", async () => {
    const m = await issueMission(READ, { authority_ceiling: FULL_CEILING });
    const record = as.kernel.get(m.missionId) as MissionRecord;
    expect(record.drawdown_policy).toBeUndefined();
    expect(record.ceiling_hash).toBe(
      computeAnchor("mission-authority-ceiling", ISSUER, { authority_ceiling: consented(FULL_CEILING) } as unknown as JsonValue),
    );
  });
});

describe("policy-adjudicated drawdown (@spec progressive#in-ceiling-expansion)", () => {
  it("completes in the token-exchange response: the successor is active under ceiling_drawdown, the predecessor superseded and the reservation committed", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const predecessor = as.kernel.get(pred.missionId) as MissionRecord;
    const crid = crypto.randomUUID();
    const body = await drawdown(pred.accessToken, crid, READ_LIST);
    // @spec mission#mission-response-parameters (#1719, D845): the completing
    // response first delivers the successor, so it carries both members.
    const delivers = (decodeJwt(body.access_token) as { mission: { id: string } }).mission.id;
    expect(body.mission_id).toBe(delivers);
    const successor = as.kernel.get(body.mission_id) as MissionRecord;
    expect(successor.id).toBe(delivers);
    expect(body.mission_expires_at).toBe(successor.expires_at);
    // Section 2.2.1 of RFC 8693 (#2095): the completing token exchange response.
    expect(body.issued_token_type).toBe("urn:ietf:params:oauth:token-type:access_token");
    expect(successor.state).toBe("active");
    expect(successor.predecessor).toBe(pred.missionId);
    expect(as.kernel.get(pred.missionId)?.termination).toMatchObject({ reason: "superseded", successor: successor.id });
    // D1480 KF3 (reference audit policy): the supersession records the
    // requesting client apart from the ceiling's consenting Approver, the
    // party accountable for the approval decision the policy applied.
    expect(as.kernel.transitionAttributions(pred.missionId)).toEqual([
      {
        version: predecessor.version + 1,
        operation: "supersede",
        cause: "request",
        actingParty: { id: "ap-agent", kind: "client" },
        authorizedBy: JSON.stringify(predecessor.approval_basis.consent_principal),
        committedAt: expect.any(String),
      },
    ]);
    expect(predecessor.approval_basis.consent_principal.sub).not.toBe("ap-agent");
    const op = as.creationIdempotency.find("ap-agent", crid);
    expect(op?.state).toBe("completed");
    expect(op?.missionId).toBe(successor.id);
    expect(successor.approval_basis).toEqual({
      type: "ceiling_drawdown",
      consent_principal: predecessor.approval_basis.consent_principal,
      activation: { policy_id: "drawdown-std", policy_version: "1" },
      activation_actor: { iss: ISSUER, sub: "ap-agent" },
      adjudication: { kind: "policy", policy: { id: "drawdown-std", version: "1" } },
      root_commitment: predecessor.ceiling_hash,
      approved_at: predecessor.created_at,
    });
    // The successor carries the ceiling unchanged, under the same ceiling_hash.
    expect(successor.authority_ceiling).toEqual(predecessor.authority_ceiling);
    expect(successor.drawdown_policy).toEqual(predecessor.drawdown_policy);
    expect(successor.ceiling_hash).toBe(predecessor.ceiling_hash);
    expect(successor.drawdown_count).toBe(1);
    expect(activatingCommits(successor.id)).toHaveLength(1);

    // @spec mission#grant-binding-related (#1590): the successor's grant is its own, distinct
    // from the predecessor's, and each still resolves to its own Mission.
    const predGrant = predecessor.grant_id as string;
    const successorGrant = successor.grant_id as string;
    expect(predGrant).toBeTruthy();
    expect(successorGrant).toBeTruthy();
    expect(successorGrant).not.toBe(predGrant);
    expect(as.kernel.get(pred.missionId)?.grant_id).toBe(predGrant);
    expect(as.kernel.findByGrant(predGrant)?.id).toBe(pred.missionId);
    expect(as.kernel.findByGrant(successorGrant)?.id).toBe(successor.id);
    expect(as.kernel.missionBoundGrants.resolve(successorGrant)?.missionId).toBe(successor.id);
    // @spec progressive#in-ceiling-expansion, expansion#completion-modes, mission-base#token-response
    // (#2095, owner ruling D1379): the synchronous completion starts the successor's own grant
    // lineage, so it carries the lineage's first refresh token, stored under the successor's grant
    // (never the predecessor's) and bound to the client's DPoP key; a refresh with it issues
    // under the successor.
    expect(typeof body.refresh_token).toBe("string");
    const stored = await storedRefreshToken(body.refresh_token as string);
    expect(stored?.grantId).toBe(successorGrant);
    // The lineage's provider Grant lives until the successor's expires_at.
    const successorEnd = Math.ceil(Date.parse(successor.expires_at) / 1000);
    expect(((await as.provider.Grant.find(successorGrant)) as { exp?: number } | undefined)?.exp).toBe(successorEnd);
    expect(stored?.clientId).toBe("ap-agent");
    expect(stored?.jkt).toBe(await calculateJwkThumbprint(await exportJWK(ap.dpop.publicKey)));
    const refreshed = await refreshLineage(body.refresh_token as string);
    const rb = (await refreshed.json()) as { access_token?: string };
    expect(refreshed.status, JSON.stringify(rb)).toBe(200);
    expect(decodeJwt(rb.access_token as string).mission).toMatchObject({ id: successor.id, predecessor: pred.missionId });
  });

  it("a public client's drawdown is recorded as the token holder, by its client identifier with no authentication claimed, apart from the ceiling's consenting Approver (D1480 KF3)", async () => {
    const pred = await issueMission(READ, ceilingOf(), { client: publicClient });
    const predecessor = as.kernel.get(pred.missionId) as MissionRecord;
    expect(predecessor.client_id).toBe(PUBLIC_CLIENT);
    const body = await drawdown(pred.accessToken, crypto.randomUUID(), READ_LIST, publicClient);
    expect(as.kernel.get(pred.missionId)?.termination).toMatchObject({ reason: "superseded", successor: body.mission_id });
    expect(as.kernel.transitionAttributions(pred.missionId)).toEqual([
      {
        version: predecessor.version + 1,
        operation: "supersede",
        cause: "request",
        actingParty: { id: PUBLIC_CLIENT, kind: "token-holder" },
        authorizedBy: JSON.stringify(predecessor.approval_basis.consent_principal),
        committedAt: expect.any(String),
      },
    ]);
  });

  it("keeps the predecessor's subject and authority_source on the successor", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const predecessor = as.kernel.get(pred.missionId) as MissionRecord;
    const body = await drawdown(pred.accessToken, crypto.randomUUID(), READ_LIST);
    const successor = as.kernel.get(body.mission_id) as MissionRecord;
    expect(successor.subject).toEqual(predecessor.subject);
    expect(successor.authority_source).toEqual(predecessor.authority_source);
    expect(successor.client_id).toBe(predecessor.client_id);
  });

  it("the completing response confirms the successor's own Intent and Subject, never the predecessor's Intent, and its lost-response retry carries the same members (@spec mission-intent#confirming, mission-approval-ceremony#confirming, #2095)", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const predecessor = as.kernel.get(pred.missionId) as MissionRecord;
    const crid = crypto.randomUUID();
    const body = (await drawdown(pred.accessToken, crid, READ_LIST)) as Record<string, unknown>;
    const successor = as.kernel.get(body.mission_id as string) as MissionRecord;
    expect(body.mission_intent_hash).toBe(intentHash(ISSUER, successor.intent as unknown as JsonValue));
    expect(body.mission_intent_hash).not.toBe(intentHash(ISSUER, predecessor.intent as unknown as JsonValue));
    expect(body.mission_subject).toEqual({ iss: ISSUER, sub: successor.subject.sub });
    const retried = (await drawdown(pred.accessToken, crid, READ_LIST)) as Record<string, unknown>;
    expect(retried.mission_id).toBe(body.mission_id);
    expect(retried.mission_intent_hash).toBe(body.mission_intent_hash);
    expect(retried.mission_subject).toEqual(body.mission_subject);
  });

  it("a source narrowed since the predecessor's approval refuses the drawdown at its commit: no successor, nothing superseded, nothing reserved", async () => {
    const pred = await issueMission(READ, ceilingOf("drawdown-wide"));
    const crid = crypto.randomUUID();
    const before = as.kernel.allMissions().length;
    // The source's declaration now admits only the read entry.
    const resolve = as.kernel.resolveCommittedSource.bind(as.kernel);
    const narrowed = vi.spyOn(as.kernel, "resolveCommittedSource").mockImplementation((binding) => {
      const current = resolve(binding);
      return { ...current, entry: { ...current.entry, ceiling: READ_CEILING } };
    });
    let res: Response;
    try {
      res = await tokenRequest(expansionParams(pred.accessToken, crid, [...READ, "payments:payment.schedule"]));
    } finally {
      narrowed.mockRestore();
    }
    const body = (await res.json()) as { error?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("access_denied");
    expect(as.kernel.allMissions().length).toBe(before);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    expect(as.creationIdempotency.find("ap-agent", crid)).toBeUndefined();
  });

  it("a predecessor revoked between adjudication and the commit refuses the drawdown at its commit: nothing created, superseded or reserved", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const crid = crypto.randomUUID();
    const before = as.kernel.allMissions().length;
    // The live-children check runs inside adjudication, after the predecessor was read active.
    const find = as.kernel.findChildren.bind(as.kernel);
    const racing = vi.spyOn(as.kernel, "findChildren").mockImplementation((id) => {
      const out = find(id);
      if (id === pred.missionId && as.kernel.get(id)?.state === "active") as.kernel.transition(id, "revoke");
      return out;
    });
    let res: Response;
    try {
      res = await tokenRequest(expansionParams(pred.accessToken, crid, READ_LIST));
    } finally {
      racing.mockRestore();
    }
    const body = (await res.json()) as { error?: string; mission_expansion_status?: string };
    // @spec expansion#reconciliation: the compare-and-set at activation fails on the predecessor's state.
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.mission_expansion_status).toBe("predecessor_state_changed");
    expect(as.kernel.allMissions().length).toBe(before);
    expect(as.kernel.get(pred.missionId)?.state).toBe("terminated");
    expect(as.creationIdempotency.find("ap-agent", crid)).toBeUndefined();
  });

  it("a predecessor whose stored lifecycle becomes unreadable between adjudication and the commit is refused 503 temporarily_unavailable with neither Mission member and no reconciliation status, creating, superseding and reserving nothing; once readable, the same creation_request_id completes (@spec mission-base#gating, expansion#reconciliation, #2095, D1378)", async () => {
    const pred = await issueMission(READ, ceilingOf());
    // The approval fixture's session runs on the real clock; the drawdowns
    // run at a fixed instant, one second after the predecessor's token.
    await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
      const crid = crypto.randomUUID();
      const before = as.kernel.allMissions().length;
      // The live-children check runs inside adjudication, after the predecessor was read active.
      const find = as.kernel.findChildren.bind(as.kernel);
      let corrupted = false;
      const racing = vi.spyOn(as.kernel, "findChildren").mockImplementation((id) => {
        const out = find(id);
        if (id === pred.missionId && !corrupted) {
          corrupted = true;
          as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", id);
        }
        return out;
      });
      let res: Response;
      try {
        res = await tokenRequest(expansionParams(pred.accessToken, crid, READ_LIST));
      } finally {
        racing.mockRestore();
        as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(pred.missionId);
      }
      expect(corrupted).toBe(true);
      const body = (await res.json()) as Record<string, unknown>;
      expect(res.status, JSON.stringify(body)).toBe(503);
      expect(body.error).toBe("temporarily_unavailable");
      expect(res.headers.get("retry-after")).not.toBeNull();
      for (const member of ["mission_error", "mission_refusal", "mission_expansion_status", "access_token"]) {
        expect(body, member).not.toHaveProperty(member);
      }
      expect(as.kernel.allMissions().length).toBe(before);
      expect(as.kernel.get(pred.missionId)?.termination).toBeUndefined();
      expect(as.creationIdempotency.find("ap-agent", crid)).toBeUndefined();
      const completed = await drawdown(pred.accessToken, crid, READ_LIST);
      expect(as.kernel.get(completed.mission_id)?.predecessor).toBe(pred.missionId);
    });
  });

  it("a containment committed after adjudication and before the activating commit fails the completion: the successor restores no contained capability", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const crid = crypto.randomUUID();
    const before = as.kernel.allMissions().length;
    // Another writer commits a containment after adjudication, just before the activating transaction opens.
    const commit = as.creationIdempotency.createCompleted.bind(as.creationIdempotency);
    let contained = false;
    const racing = vi.spyOn(as.creationIdempotency, "createCompleted").mockImplementation((...args) => {
      if (!contained) {
        contained = true;
        as.kernel.contain(pred.missionId, {
          event: {
            type: "tainted_read",
            source: "https://siem.example/detections",
            observed_at: "2026-07-02T00:00:00Z",
            event_id: `evt-${crypto.randomUUID()}`,
          },
          remove: [{ resource: RESOURCE, actions: ["payments:invoice.list"] }],
        });
      }
      return commit(...(args as Parameters<typeof commit>));
    });
    let res: Response;
    try {
      res = await tokenRequest(expansionParams(pred.accessToken, crid, READ_LIST));
    } finally {
      racing.mockRestore();
    }
    expect(contained).toBe(true);
    const body = (await res.json()) as { error?: string; mission_expansion_status?: string };
    // @spec expansion#reconciliation check 3: refused at the commit, nothing created or superseded.
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.mission_expansion_status).toBe("authority_restricted_since_approval");
    expect(as.kernel.allMissions().length).toBe(before);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
    expect(as.creationIdempotency.find("ap-agent", crid)).toBeUndefined();
  });

  it("verifies the drawdown policy digest before activation and retains the verified snapshot with the successor", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const body = await drawdown(pred.accessToken, crypto.randomUUID(), READ_LIST);
    const successor = as.kernel.get(body.mission_id) as MissionRecord;
    const check = as.kernel.verifyActivationPolicyCommitment(successor);
    expect(check.status).toBe("verified");
    expect(check.status === "verified" && check.ref).toEqual(successor.drawdown_policy);
    expect(
      check.status === "verified" && Buffer.from(check.snapshot.content).toString("utf8"),
    ).toBe(POLICIES["drawdown-std"]?.content);
  });

  it("an auditor resolves the review cadence in force at a past drawdown from its retained snapshot after the policy moved on to a new version", async () => {
    const id = "drawdown-moved";
    const original = POLICIES[id] as RegisteredActivationPolicy;
    const pred = await issueMission(READ, ceilingOf(id));
    const past = as.kernel.get((await drawdown(pred.accessToken, crypto.randomUUID(), READ_LIST)).mission_id) as MissionRecord;
    // The deployment moves the policy on: version 2 states a one-day cadence, and a newer chain draws under it.
    POLICIES[id] = drawdownPolicy(86_400);
    (POLICIES[id] as { version: string }).version = "2";
    try {
      const newer = await issueMission(READ, { authority_ceiling: FULL_CEILING, drawdown_policy: { id, version: "2" } });
      await drawdown(newer.accessToken, crypto.randomUUID(), READ_LIST);
      expect(past.approval_basis.activation).toEqual({ policy_id: id, policy_version: "1" });
      const check = as.kernel.verifyActivationPolicyCommitment(past);
      expect(check.status).toBe("verified");
      const content = check.status === "verified" ? Buffer.from(check.snapshot.content).toString("utf8") : "{}";
      expect(JSON.parse(content).ceiling_review_cadence_s).toBe(2_592_000);
    } finally {
      POLICIES[id] = original;
    }
  });

  it("the successor retains each entry's child-actor origin: a consented ceiling granting children without allowed_child_actors defers the child actor to policy (@spec child-delegation#fanout, #1304)", async () => {
    const deferring = FULL_CEILING.map((e) => ({
      ...e,
      delegation: { ...e.delegation, children: { max_children: 5, max_child_depth: 2 } } as AuthorityEntry["delegation"],
    }));
    const pred = await issueMission(READ, ceilingOf("drawdown-std", deferring));
    // Approved under the deployment ceiling, whose children grant names its actors.
    expect(as.kernel.get(pred.missionId)?.child_actor_provenance).toEqual(["list"]);
    const body = await drawdown(pred.accessToken, crypto.randomUUID(), READ_LIST);
    const successor = as.kernel.get(body.mission_id) as MissionRecord;
    // The deployment's list stays as a restriction; the consented ceiling's deferral is kept.
    const children = successor.authority_set[0]?.delegation?.children as Record<string, unknown>;
    expect(children.allowed_child_actors).toEqual([{ sub_profile: "ai_agent" }]);
    expect(successor.child_actor_provenance).toEqual(["policy"]);
  });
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

describe("a policy drawdown under a declared authority dependency (@spec runtime#input-authority-dependency, mission-base#gating, progressive#in-ceiling-expansion, #2095, D1378)", () => {
  it.each([
    ["withdrawn", 400, "invalid_request"],
    ["stale", 503, "temporarily_unavailable"],
  ] as const)(
    "a %s dependency refuses the drawdown %i %s with neither Mission member before anything is created: the predecessor stays active and unsuperseded, nothing is reserved, and the same creation_request_id then completes",
    async (failure, status, error) => {
      // The approval fixture's session runs on the real clock; the exchanges
      // run at a fixed instant, one second after the predecessor's token.
      const pred = await issueMission(READ, ceilingOf());
      await atInstant(((decodeJwt(pred.accessToken).iat as number) + 1) * 1000, async () => {
        const crid = crypto.randomUUID();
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
          res = await tokenRequest(expansionParams(pred.accessToken, crid, READ_LIST));
        } finally {
          active.mockRestore();
          derivation.mockRestore();
        }
        const body = (await res.json()) as Record<string, unknown>;
        expect(res.status, JSON.stringify(body)).toBe(status);
        expect(body.error).toBe(error);
        expect(res.headers.get("retry-after") !== null).toBe(status === 503);
        for (const member of ["mission_error", "mission_refusal", "access_token", "mission_id"]) {
          expect(body, member).not.toHaveProperty(member);
        }
        expect(as.kernel.allMissions().length).toBe(before);
        expect(as.kernel.get(pred.missionId)?.state).toBe("active");
        expect(as.kernel.get(pred.missionId)?.termination).toBeUndefined();
        expect(as.kernel.get(pred.missionId)?.version).toBe(version);
        expect(as.creationIdempotency.find("ap-agent", crid)).toBeUndefined();

        const completed = await drawdown(pred.accessToken, crid, READ_LIST);
        expect(as.kernel.get(completed.mission_id)?.predecessor).toBe(pred.missionId);
        expect(as.kernel.get(pred.missionId)?.termination?.reason).toBe("superseded");
      });
    },
  );
});

describe("approval_event_id per drawdown reservation (@spec progressive#in-ceiling-expansion, approval-governance#standing-consent-bases)", () => {
  it("each drawdown in a chain records its own approval_event_id, never the ceiling consent's, with approved_at the ceiling consent instant", async () => {
    const root = await issueMission(READ, ceilingOf());
    const rootRecord = as.kernel.get(root.missionId) as MissionRecord;
    const first = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const second = await drawdown(first.access_token, crypto.randomUUID(), [...READ_LIST, "payments:payment.schedule"]);
    const a = as.kernel.get(first.mission_id) as MissionRecord;
    const b = as.kernel.get(second.mission_id) as MissionRecord;
    expect(a.id).not.toBe(b.id);
    expect(a.approval_event_id).not.toBe(b.approval_event_id);
    for (const s of [a, b]) {
      expect(s.approval_event_id).not.toBe(rootRecord.approval_event_id);
      expect(s.approval_basis.type).toBe("ceiling_drawdown");
      expect(s.approval_basis.root_commitment).toBe(rootRecord.ceiling_hash);
      expect((s.approval_basis as { approved_at: string }).approved_at).toBe(rootRecord.created_at);
    }
    expect(b.drawdown_count).toBe(2);
  });

  it("a lost-response retry with the same creation_request_id recovers the same successor and approval_event_id, creating nothing", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const crid = crypto.randomUUID();
    const first = await drawdown(pred.accessToken, crid, READ_LIST);
    const eventId = as.kernel.get(first.mission_id)?.approval_event_id;
    const before = as.kernel.allMissions().length;
    const retry = await drawdown(pred.accessToken, crid, READ_LIST);
    expect(retry.mission_id).toBe(first.mission_id);
    expect(retry.access_token).toBe(first.access_token);
    expect(as.kernel.get(retry.mission_id)?.approval_event_id).toBe(eventId);
    expect(as.kernel.allMissions().length).toBe(before);
    expect(activatingCommits(first.mission_id)).toHaveLength(1);
    // @spec progressive#audit-linkage (#1438): the recovery counts nothing again.
    expect(as.kernel.get(first.mission_id)?.drawdown_count).toBe(1);
    // ... and records no second supersession (D1480 KF3).
    expect(as.kernel.transitionAttributions(pred.missionId)).toHaveLength(1);
  });

  it("a drawdown whose supersession cannot be attributed commits nothing: no successor, the predecessor active, nothing reserved; the same creation_request_id then completes with one attribution (D1480 KF3)", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const predecessor = as.kernel.get(pred.missionId) as MissionRecord;
    const crid = crypto.randomUUID();
    const before = as.kernel.allMissions().length;
    as.kernel.db.exec("CREATE TEMP TRIGGER test_refuse_drawdown_attribution BEFORE INSERT ON mission_transition_attributions WHEN NEW.operation = 'supersede' BEGIN SELECT RAISE(ABORT, 'attribution fault'); END");
    let res: Response;
    try {
      res = await tokenRequest(expansionParams(pred.accessToken, crid, READ_LIST));
    } finally {
      as.kernel.db.exec("DROP TRIGGER test_refuse_drawdown_attribution");
    }
    const body = (await res.json()) as Record<string, unknown>;
    // The fault aborts the creation transaction; the retry below shows it was the injected one.
    expect({ status: res.status, error: body.error }).toEqual({ status: 500, error: "server_error" });
    expect(body).not.toHaveProperty("access_token");
    expect(as.kernel.allMissions().length).toBe(before);
    expect(as.kernel.get(pred.missionId)).toEqual(predecessor);
    expect(as.kernel.transitionAttributions(pred.missionId)).toEqual([]);
    expect(as.creationIdempotency.find("ap-agent", crid)?.state).not.toBe("completed");
    const completed = await drawdown(pred.accessToken, crid, READ_LIST);
    expect(as.kernel.get(pred.missionId)?.termination).toMatchObject({ reason: "superseded", successor: completed.mission_id });
    expect(as.kernel.transitionAttributions(pred.missionId)).toMatchObject([
      { version: predecessor.version + 1, operation: "supersede", actingParty: { id: "ap-agent", kind: "client" } },
    ]);
  });

  it("drawdown_count counts committed policy-adjudicated drawdowns, and each successor's adjudication names the drawdown policy evaluated", async () => {
    const root = await issueMission(READ, ceilingOf("drawdown-wide"));
    const rootRecord = as.kernel.get(root.missionId) as MissionRecord;
    expect(rootRecord.drawdown_count).toBe(0);
    const first = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const second = await drawdown(first.access_token, crypto.randomUUID(), [...READ_LIST, "payments:payment.schedule"]);
    const a = as.kernel.get(first.mission_id) as MissionRecord;
    const b = as.kernel.get(second.mission_id) as MissionRecord;
    expect([a.drawdown_count, b.drawdown_count]).toEqual([1, 2]);
    for (const s of [a, b]) {
      const basis = s.approval_basis as { activation: { policy_id: string; policy_version: string }; adjudication?: unknown };
      expect(basis.adjudication).toEqual({ kind: "policy", policy: { id: "drawdown-wide", version: "1" } });
      expect(basis.adjudication).toEqual({
        kind: "policy",
        policy: { id: basis.activation.policy_id, version: basis.activation.policy_version },
      });
      expect([rootRecord.drawdown_policy?.id, rootRecord.drawdown_policy?.version]).toEqual(["drawdown-wide", "1"]);
    }
    // A request that falls back commits nothing and counts nothing.
    await openFreshApproval(b.id, second.access_token, [...READ_LIST, "payments:payment.execute"]);
    expect((as.kernel.get(b.id) as MissionRecord).drawdown_count).toBe(2);
  });

  it("concurrent identical drawdowns create one successor, and every response names it", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const crid = crypto.randomUUID();
    // Hold every request after its reservation lookup until all four have
    // passed it, so they reach the creation commit together.
    const n = 4;
    let arrived = 0;
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const verify = as.kernel.verifySubmissionEvidence.bind(as.kernel);
    const hold = vi.spyOn(as.kernel, "verifySubmissionEvidence").mockImplementation(async (input) => {
      arrived += 1;
      if (arrived === n) release();
      await gate;
      return verify(input);
    });
    let responses: Response[];
    try {
      responses = await Promise.all(
        Array.from({ length: n }, () => tokenRequest(expansionParams(pred.accessToken, crid, READ_LIST))),
      );
    } finally {
      hold.mockRestore();
    }
    expect(arrived).toBe(n);
    const bodies = (await Promise.all(responses.map((r) => r.json()))) as Completed[];
    for (const [i, r] of responses.entries()) expect(r.status, JSON.stringify(bodies[i])).toBe(200);
    const ids = new Set(bodies.map((b) => b.mission_id));
    expect(ids.size).toBe(1);
    expect(successorsOf(pred.missionId)).toHaveLength(1);
    expect(activatingCommits([...ids][0] as string)).toHaveLength(1);
  });

  it("the same creation_request_id with a changed body is refused invalid_request, creating nothing", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const crid = crypto.randomUUID();
    await drawdown(pred.accessToken, crid, READ_LIST);
    const before = as.kernel.allMissions().length;
    const res = await tokenRequest(expansionParams(pred.accessToken, crid, READ_LIST, "A different task"));
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("different creation request");
    expect(as.kernel.allMissions().length).toBe(before);
  });

  it("another client's identical creation_request_id is its own reservation, with its own successor and approval_event_id", async () => {
    const crid = crypto.randomUUID();
    const mine = await issueMission(READ, ceilingOf());
    const theirs = await issueMission(READ, ceilingOf(), { client: second });
    const a = await drawdown(mine.accessToken, crid, READ_LIST);
    const b = await drawdown(theirs.accessToken, crid, READ_LIST, second);
    expect(a.mission_id).not.toBe(b.mission_id);
    expect(as.kernel.get(a.mission_id)?.predecessor).toBe(mine.missionId);
    expect(as.kernel.get(b.mission_id)?.predecessor).toBe(theirs.missionId);
    expect(as.kernel.get(a.mission_id)?.approval_event_id).not.toBe(as.kernel.get(b.mission_id)?.approval_event_id);
    expect(as.creationIdempotency.find(SECOND_CLIENT, crid)?.missionId).toBe(b.mission_id);
    expect(as.creationIdempotency.find("ap-agent", crid)?.missionId).toBe(a.mission_id);
  });

  it("a failure after the commit and before delivery is recovered by the retry, which delivers the committed successor and creates nothing", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const crid = crypto.randomUUID();
    const before = as.kernel.allMissions().length;
    const crash = vi.spyOn(as.kernel, "publishPendingCommits").mockImplementationOnce(() => {
      throw new Error("crash after the creation commit");
    });
    try {
      const failed = await tokenRequest(expansionParams(pred.accessToken, crid, READ_LIST));
      expect(failed.status).toBe(500);
    } finally {
      crash.mockRestore();
    }
    const committed = successorsOf(pred.missionId);
    expect(committed).toHaveLength(1);
    expect(as.kernel.allMissions().length).toBe(before + 1);
    const successor = committed[0] as MissionRecord;
    expect(as.creationIdempotency.find("ap-agent", crid)?.missionId).toBe(successor.id);
    const carried = as.kernel.get(successor.id)?.derivation_count as number;
    const retry = await drawdown(pred.accessToken, crid, READ_LIST);
    expect(retry.mission_id).toBe(successor.id);
    // The recovery's fresh delivery token is ordinary issuance: one derivation.
    expect(as.kernel.get(successor.id)?.derivation_count).toBe(carried + 1);
    expect((decodeJwt(retry.access_token) as { mission: { id: string } }).mission.id).toBe(successor.id);
    expect(as.kernel.get(successor.id)?.approval_event_id).toBe(successor.approval_event_id);
    expect(as.kernel.allMissions().length).toBe(before + 1);
    expect(activatingCommits(successor.id)).toHaveLength(1);
  });

  it("a creation_request_id reused after its tombstone expires is a new drawdown under a new approval_event_id", async () => {
    const root = await issueMission(READ, ceilingOf());
    const crid = crypto.randomUUID();
    const first = await drawdown(root.accessToken, crid, READ_LIST);
    // The published retry horizon passes for this key.
    as.kernel.db
      .prepare("UPDATE creation_idempotency SET expires_at = 0 WHERE client_id = ? AND creation_request_id = ?")
      .run("ap-agent", crid);
    const reused = await drawdown(first.access_token, crid, [...READ_LIST, "payments:payment.schedule"]);
    expect(reused.mission_id).not.toBe(first.mission_id);
    const a = as.kernel.get(first.mission_id) as MissionRecord;
    const b = as.kernel.get(reused.mission_id) as MissionRecord;
    expect(b.predecessor).toBe(a.id);
    expect(b.approval_event_id).not.toBe(a.approval_event_id);
    expect(as.creationIdempotency.find("ap-agent", crid)?.missionId).toBe(b.id);
  });
});

/** The request outside READ_CEILING the beyond-ceiling tests make: the read action plus payment scheduling. */
const BEYOND = [...READ, "payments:payment.schedule"];

/** Open an expansion and expect the fresh-approval response: its deferral code, no denial reason, nothing created. */
async function openFreshApproval(
  predecessorId: string,
  subjectToken: string,
  actions: string[],
): Promise<string> {
  const before = as.kernel.allMissions().length;
  const res = await tokenRequest(expansionParams(subjectToken, crypto.randomUUID(), actions));
  const body = (await res.json()) as { error?: string; deferral_code?: string; mission_denial_reason?: string };
  expect(res.status, JSON.stringify(body)).toBe(400);
  expect(body.error).toBe("authorization_pending");
  expect(body.mission_denial_reason).toBeUndefined();
  expect(as.kernel.allMissions().length).toBe(before);
  expect(as.kernel.get(predecessorId)?.state).toBe("active");
  return body.deferral_code as string;
}

/** The deployment's review surface approves the deferral (optionally re-consenting a ceiling); the client's poll completes it. */
async function approveAndPoll(
  deferralCode: string,
  approver: { iss: string; sub: string },
  ceiling?: CeilingDecision,
): Promise<{ access_token: string; mission_id: string }> {
  // The approval surface renders the disclosure, offering the re-consent it then makes (#1017).
  if (ceiling) {
    currentOffer = ceiling;
    as.expansionDeferrals.disclosure(deferralCode);
  }
  as.expansionDeferrals.approve(deferralCode, {
    approver,
    authentication: FIXTURE_BROWSER_LOGIN,
    approvalEventId: `apev-${crypto.randomUUID()}`,
    approvedUntil: FAR_EXP,
    ...(ceiling ? { ceiling: renderedOfferOf(ISSUER, ceiling) } : {}),
  });
  const res = await tokenRequest({
    grant_type: DEFERRED_GRANT_TYPE,
    deferral_code: deferralCode,
  });
  const body = (await res.json()) as { access_token: string; mission_id: string };
  expect(res.status, JSON.stringify(body)).toBe(200);
  return body;
}

describe("beyond the ceiling (@spec progressive#ceiling-test, progressive#denial-reason)", () => {
  it("a request outside the consented ceiling is never adjudicated by policy: it falls back to a fresh human approval whose response carries no out_of_ceiling", async () => {
    const pred = await issueMission(READ, ceilingOf("drawdown-std", READ_CEILING));
    expect(typeof (await openFreshApproval(pred.missionId, pred.accessToken, BEYOND))).toBe("string");
  });

  it("a deployment whose policy refuses beyond-ceiling expansions refuses, creating and reserving nothing; this reference carries out_of_ceiling on that refusal", async () => {
    const pred = await issueMission(READ, ceilingOf("drawdown-std", READ_CEILING), { issuer: REFUSE_ISSUER, client: apRefuse });
    const crid = crypto.randomUUID();
    const before = asRefuse.kernel.allMissions().length;
    const res = await tokenRequest(expansionParams(pred.accessToken, crid, BEYOND), apRefuse, REFUSE_ISSUER);
    const body = (await res.json()) as { error?: string; mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    // An implementation choice the MAY permits, not a conformance requirement.
    expect(body.mission_denial_reason).toBe("out_of_ceiling");
    expect(asRefuse.kernel.allMissions().length).toBe(before);
    expect(asRefuse.kernel.get(pred.missionId)?.state).toBe("active");
    expect(asRefuse.creationIdempotency.find("ap-agent", crid)).toBeUndefined();
  });
});

describe("ceiling re-consent (@spec progressive#ceiling-reconsent, progressive#ceiling-drawdown-basis)", () => {
  // The ceiling was consented by the fixture Approver (bob); the Subject, also an
  // activator of the source, approves the expansion: a different Approver.
  const ALICE = { iss: ISSUER, sub: "alice" };
  // A write-bearing re-consent needs an Approver who is not the Subject and
  // holds the approver role (D37, D1497): Dana, distinct from the fixture's Bob.
  const DANA = { iss: ISSUER, sub: "dana" };

  it("without a re-consent, a human-approved successor keeps the ceiling, its consent instant, consenting Approver and policy commitment; authority approved beyond the ceiling stays outside it", async () => {
    const root = await issueMission(READ, ceilingOf("drawdown-std", READ_CEILING));
    const rootRecord = as.kernel.get(root.missionId) as MissionRecord;
    const approved = await approveAndPoll(await openFreshApproval(root.missionId, root.accessToken, BEYOND), ALICE);
    const s1 = as.kernel.get(approved.mission_id) as MissionRecord;
    expect(s1.predecessor).toBe(root.missionId);
    expect(s1.approval_basis.type).toBe("direct");
    expect(s1.approval_basis.consent_principal).toEqual(ALICE);
    expect(s1.authority_set.some((e) => e.actions.includes("payments:payment.schedule"))).toBe(true);
    expect(s1.authority_ceiling).toEqual(rootRecord.authority_ceiling);
    expect(s1.drawdown_policy).toEqual(rootRecord.drawdown_policy);
    expect(s1.ceiling_hash).toBe(rootRecord.ceiling_hash);
    expect(s1.ceiling_consented_at).toBe(rootRecord.ceiling_consented_at);
    // The ceiling's consenting Approver (bob) is carried, not the successor's own (alice).
    expect(s1.ceiling_consent_principal).toEqual(rootRecord.approval_basis.consent_principal);
    expect(s1.ceiling_consent_principal).not.toEqual(ALICE);
    expect(s1.drawdown_count).toBe(rootRecord.drawdown_count);
    // @spec mission#transformation-capabilities (#1503 finding 7, D733): the
    // ceiling's association, retained at its consent, carries with it.
    expect(rootRecord.ceiling_audiences).toEqual(as.kernel.mappedEntryAudiences(rootRecord.authority_ceiling ?? []));
    expect(s1.ceiling_audiences).toEqual(rootRecord.ceiling_audiences);
    // A later request that keeps the beyond-ceiling authority is outside the ceiling.
    await openFreshApproval(s1.id, approved.access_token, [...READ_LIST, "payments:payment.schedule"]);
    // One that drops it is drawn by policy under the original consent.
    const drawn = await drawdown(approved.access_token, crypto.randomUUID(), READ_LIST);
    const s2 = as.kernel.get(drawn.mission_id) as MissionRecord;
    expect(s2.approval_basis).toMatchObject({
      type: "ceiling_drawdown",
      consent_principal: rootRecord.approval_basis.consent_principal,
      root_commitment: rootRecord.ceiling_hash,
      approved_at: rootRecord.ceiling_consented_at,
      activation: { policy_id: "drawdown-std", policy_version: "1" },
    });
    expect(s2.drawdown_count).toBe((rootRecord.drawdown_count ?? 0) + 1);
    // D1480 KF3 (reference audit policy): each supersession names the
    // requesting client and, apart from it, the party accountable for the
    // approval decision. The human-approved successor's is its own Approver
    // (alice); the drawdown's is the ceiling's consenting Approver (bob),
    // never the predecessor's own Approver.
    const requested = (version: number, approver: { iss: string; sub: string }) => ({
      version,
      operation: "supersede",
      cause: "request",
      actingParty: { id: "ap-agent", kind: "client" },
      authorizedBy: JSON.stringify(approver),
      committedAt: expect.any(String),
    });
    expect(as.kernel.transitionAttributions(root.missionId)).toEqual([requested(rootRecord.version + 1, ALICE)]);
    expect(as.kernel.transitionAttributions(s1.id)).toEqual([requested(s1.version + 1, rootRecord.approval_basis.consent_principal)]);
    expect(rootRecord.approval_basis.consent_principal).not.toEqual(ALICE);
  });

  it("a re-consent naming a version whose content changed since the ceiling was consented is refused at the decision, which records nothing and leaves the deferral pending (@spec progressive#sec-drawdown-policy, #1017)", async () => {
    const id = "drawdown-pinned-reconsent";
    const original = POLICIES[id] as RegisteredActivationPolicy;
    const root = await issueMission(READ, ceilingOf(id, READ_CEILING));
    const code = await openFreshApproval(root.missionId, root.accessToken, BEYOND);
    const reconsentOf = ceilingOf(id, READ_CEILING);
    POLICIES[id] = { ...original, content: JSON.stringify({ max_added_actions: 2, ceiling_review_cadence_s: 2_592_000 }) };
    try {
      currentOffer = reconsentOf;
      as.expansionDeferrals.disclosure(code);
      expect(() =>
        as.expansionDeferrals.approve(code, {
          approver: ALICE,
          authentication: FIXTURE_BROWSER_LOGIN,
          approvalEventId: `apev-${crypto.randomUUID()}`,
          approvedUntil: FAR_EXP,
          ceiling: renderedOfferOf(ISSUER, reconsentOf),
        }),
      ).toThrow(DrawdownPolicyVersionReuseError);
      expect(
        as.kernel.db
          .prepare("SELECT state, ceiling_reconsent_json, approval_event_id FROM expansion_deferrals WHERE deferral_code = ?")
          .get(code),
      ).toEqual({ state: "authorization_pending", ceiling_reconsent_json: null, approval_event_id: null });
    } finally {
      POLICIES[id] = original;
    }
    // Under the content its version committed, the same re-consent is recorded and completes.
    const approved = await approveAndPoll(code, ALICE, reconsentOf);
    const successor = as.kernel.get(approved.mission_id) as MissionRecord;
    expect(successor.ceiling_consent_principal).toEqual(ALICE);
    expect(successor.drawdown_policy).toEqual((as.kernel.get(root.missionId) as MissionRecord).drawdown_policy);
  });

  it("an explicit re-consent records the re-consented ceiling and policy under a recomputed ceiling_hash, with its own consent instant and Approver, restarting the review cadence", async () => {
    // A one-second review cadence, already lapsed when the Approver re-consents.
    const root = await issueMission(READ, ceilingOf("drawdown-short", READ_CEILING));
    const rootRecord = as.kernel.get(root.missionId) as MissionRecord;
    await new Promise((r) => setTimeout(r, 1100));
    const raised = [...READ_CEILING, { ...(FULL_CEILING[1] as AuthorityEntry), actions: ["payments:payment.schedule"] }];
    const approved = await approveAndPoll(
      await openFreshApproval(root.missionId, root.accessToken, BEYOND),
      DANA,
      ceilingOf("drawdown-std", raised),
    );
    const s1 = as.kernel.get(approved.mission_id) as MissionRecord;
    expect(s1.authority_ceiling).toEqual(consented(raised));
    // @spec mission#transformation-capabilities (#1503 finding 7, D733): a
    // re-consent is a fresh consent, so it retains the association the
    // mapping assigns the raised ceiling at that decision.
    expect(s1.ceiling_audiences).toEqual(as.kernel.mappedEntryAudiences(raised));
    expect(s1.ceiling_audiences?.length).toBe(raised.length);
    expect(s1.drawdown_policy?.id).toBe("drawdown-std");
    expect(s1.ceiling_hash).toBe(
      computeAnchor("mission-authority-ceiling", ISSUER, {
        authority_ceiling: consented(raised),
        drawdown_policy: s1.drawdown_policy,
      } as unknown as JsonValue),
    );
    expect(s1.ceiling_hash).not.toBe(rootRecord.ceiling_hash);
    expect(Date.parse(s1.ceiling_consented_at as string)).toBeGreaterThan(Date.parse(rootRecord.ceiling_consented_at as string));
    expect(s1.ceiling_consent_principal).toEqual(DANA);
    // Under the lapsed consent this would fall back; under the re-consent it is drawn by policy.
    const drawn = await drawdown(approved.access_token, crypto.randomUUID(), [...READ_LIST, "payments:payment.schedule"]);
    const s2 = as.kernel.get(drawn.mission_id) as MissionRecord;
    expect(s2.approval_basis).toMatchObject({
      type: "ceiling_drawdown",
      consent_principal: DANA,
      root_commitment: s1.ceiling_hash,
      approved_at: s1.ceiling_consented_at,
    });
  });

  // vendor.read is an external-communication action: requesting it always falls back.
  const VENDOR = "payments:vendor.read";

  it("a re-consent clears no containment restriction of the chain", async () => {
    const root = await issueMission(READ, ceilingOf());
    as.kernel.contain(root.missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: "2026-07-02T00:00:00Z",
        event_id: `evt-${crypto.randomUUID()}`,
      },
      remove: [{ resource: RESOURCE, actions: ["payments:payment.schedule.cancel"] }],
    });
    const renewed = await approveAndPoll(
      await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]),
      DANA,
      ceilingOf(),
    );
    // Policy-eligible but for the chain's containment restriction: still a fresh approval.
    await openFreshApproval(renewed.mission_id, renewed.access_token, [
      ...READ,
      VENDOR,
      "payments:payment.schedule.cancel",
    ]);
    // An unrestricted widening under the same re-consent is drawn by policy.
    await drawdown(renewed.access_token, crypto.randomUUID(), [...READ, VENDOR, "payments:payment.schedule"]);
  });

  it("a re-consent clears no discharge restriction of the chain", async () => {
    const completing = {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.list"],
      constraints: { vendors: ["acme"], terminal_when: [CLOSE] },
    };
    const root = await issueMission(READ_LIST, ceilingOf(), { proposal: [...authority(READ), completing] });
    const record = as.kernel.get(root.missionId) as MissionRecord;
    const entry = record.authority_set.find((e) => e.actions.includes("payments:invoice.list")) as AuthorityEntry;
    as.kernel.discharge(root.missionId, {
      authority: "svc:console",
      entry_digest: entryDigest(ISSUER, entry),
      condition_digest: conditionDigest(CLOSE),
      event_type: CLOSE.event_type,
      event_id: `close-${crypto.randomUUID()}`,
    });
    const renewed = await approveAndPoll(
      await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]),
      DANA,
      ceilingOf(),
    );
    // Policy-eligible but for the chain's discharge restriction: still a fresh approval.
    await openFreshApproval(renewed.mission_id, renewed.access_token, [...READ, VENDOR, "payments:invoice.list"]);
    // An unrestricted widening under the same re-consent is drawn by policy.
    await drawdown(renewed.access_token, crypto.randomUUID(), [...READ, VENDOR, "payments:payment.schedule"]);
  });

  it("a re-consent continues the chain's drawdown count and rate window", async () => {
    const root = await issueMission(READ, ceilingOf());
    const first = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const renewed = await approveAndPoll(
      await openFreshApproval(first.mission_id, first.access_token, [...READ_LIST, VENDOR]),
      DANA,
      ceilingOf(),
    );
    expect((as.kernel.get(renewed.mission_id) as MissionRecord).drawdown_count).toBe(1);
    const second = await drawdown(renewed.access_token, crypto.randomUUID(), [
      ...READ_LIST,
      VENDOR,
      "payments:payment.schedule",
    ]);
    expect((as.kernel.get(second.mission_id) as MissionRecord).drawdown_count).toBe(2);
    // Eligible on every other guard; the window (two per hour) still counts the drawdown before the re-consent.
    await openFreshApproval(second.mission_id, second.access_token, [
      ...READ_LIST,
      VENDOR,
      "payments:payment.schedule",
      "payments:payment.schedule.cancel",
    ]);
  });

  it("an overdue chain's fresh human approval without a re-consent is not a review: the ceiling consent stays overdue and policy adjudication unavailable", async () => {
    // A one-second review cadence, lapsed before the chain's next widening.
    const root = await issueMission(READ, ceilingOf("drawdown-short"));
    const rootRecord = as.kernel.get(root.missionId) as MissionRecord;
    await new Promise((r) => setTimeout(r, 1100));
    // The overdue cadence sends the widening to a human, who approves only the successor.
    const approved = await approveAndPoll(await openFreshApproval(root.missionId, root.accessToken, READ_LIST), ALICE);
    const s1 = as.kernel.get(approved.mission_id) as MissionRecord;
    expect(s1.ceiling_consented_at).toBe(rootRecord.ceiling_consented_at);
    // Eligible on every other guard, the next widening still falls back.
    await openFreshApproval(s1.id, approved.access_token, [...READ_LIST, "payments:payment.schedule"]);
  });
});

describe("a drawdown policy version commits one content (@spec progressive#sec-drawdown-policy, #1017)", () => {
  it("a ceiling consent naming a version whose content changed since an earlier consent is refused and creates no Mission; the changed content under a new version, and the unchanged content, are consented", async () => {
    const id = "drawdown-pinned";
    const original = POLICIES[id] as RegisteredActivationPolicy;
    const first = as.kernel.get((await issueMission(READ, ceilingOf(id))).missionId) as MissionRecord;
    expect(as.kernel.drawdownPolicyPins.pinned(ISSUER, id, "1")).toBe(first.drawdown_policy?.digest);
    const edited = { ...original, content: JSON.stringify({ max_added_actions: 2, ceiling_review_cadence_s: 2_592_000 }) };
    POLICIES[id] = edited;
    try {
      const before = as.kernel.allMissions().length;
      const refused = await authorize(READ, ceilingOf(id));
      expect(refused.redirect.searchParams.get("code")).toBeNull();
      expect(refused.redirect.searchParams.get("error")).toBe("access_denied");
      expect(as.kernel.allMissions().length).toBe(before);
      expect(as.kernel.drawdownPolicyPins.pinned(ISSUER, id, "1")).toBe(first.drawdown_policy?.digest);
      // The changed content under a new version is a new policy, consented.
      POLICIES[id] = { ...edited, version: "2" };
      const moved = as.kernel.get(
        (await issueMission(READ, { authority_ceiling: FULL_CEILING, drawdown_policy: { id, version: "2" } })).missionId,
      ) as MissionRecord;
      expect(moved.drawdown_policy?.version).toBe("2");
      expect(moved.drawdown_policy?.digest).not.toBe(first.drawdown_policy?.digest);
    } finally {
      POLICIES[id] = original;
    }
    // The content its version committed is consented again.
    const again = as.kernel.get((await issueMission(READ, ceilingOf(id))).missionId) as MissionRecord;
    expect(again.drawdown_policy).toEqual(first.drawdown_policy);
  });
});

describe("fresh-approval fallback (@spec progressive#in-ceiling-expansion, progressive#ceiling-review)", () => {
  it("a drawdown policy edited after consent, here its review cadence under an unchanged version, authorizes nothing: the request falls back", async () => {
    const pred = await issueMission(READ, ceilingOf("drawdown-edit"));
    const original = POLICIES["drawdown-edit"] as RegisteredActivationPolicy;
    POLICIES["drawdown-edit"] = { ...original, content: JSON.stringify({ max_added_actions: 1, ceiling_review_cadence_s: 31_536_000 }) };
    try {
      await expectFreshApproval(pred.missionId, pred.accessToken, READ_LIST);
    } finally {
      POLICIES["drawdown-edit"] = original;
    }
    // The committed snapshot restored, the same request is adjudicated by policy.
    await drawdown(pred.accessToken, crypto.randomUUID(), READ_LIST);
  });

  it("a drawdown widening into a resource another authorization server is authoritative for falls back (cross-domain)", async () => {
    const pred = await issueMission(READ, ceilingOf("drawdown-std", [...FULL_CEILING, SAAS_ENTRY]), {
      intentExtra: { target_resources: [RESOURCE, SAAS] },
    });
    const params = expansionParams(pred.accessToken, crypto.randomUUID(), READ, "Read the ledger vendor", {
      target_resources: [RESOURCE, SAAS],
    });
    params.authorization_details = JSON.stringify([
      ...authority(READ),
      { type: "mission_resource_access", resource: SAAS, actions: ["ledger:vendor.read"], constraints: { vendors: ["acme"] } },
    ]);
    const before = as.kernel.allMissions().length;
    const res = await tokenRequest(params);
    const body = (await res.json()) as { error?: string; deferral_code?: string; mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("authorization_pending");
    expect(body.mission_denial_reason).toBeUndefined();
    expect(as.kernel.allMissions().length).toBe(before);
    expect(as.kernel.get(pred.missionId)?.state).toBe("active");
  });

  it("a drawdown widening at a resource the published classification states is cross-domain falls back, though the resource-to-AS map places it at this authorization server; where the classification does not, the same request is adjudicated by policy (@spec mission-template#prohibited-classes, #1710)", async () => {
    // The shipped classification: the payments resource is local, and the
    // widening is adjudicated by policy.
    const local = await issueMission(READ, ceilingOf());
    await drawdown(local.accessToken, crypto.randomUUID(), READ_LIST);

    // The same deployment, except its classification states the payments
    // resource is cross-domain: the drawdown falls back to a fresh approval.
    const pred = await issueMission(READ, ceilingOf(), { client: apClassified, issuer: CLASSIFIED_ISSUER });
    const before = asClassified.kernel.allMissions().length;
    const res = await tokenRequest(expansionParams(pred.accessToken, crypto.randomUUID(), READ_LIST), apClassified, CLASSIFIED_ISSUER);
    const body = (await res.json()) as { error?: string; deferral_code?: string; mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("authorization_pending");
    expect(typeof body.deferral_code).toBe("string");
    expect(body.mission_denial_reason).toBeUndefined();
    expect(asClassified.kernel.allMissions().length).toBe(before);
    expect(asClassified.kernel.get(pred.missionId)?.state).toBe("active");
  });

  it("a Mission that commits no drawdown policy is never adjudicated by policy", async () => {
    const pred = await issueMission(READ, { authority_ceiling: FULL_CEILING });
    await expectFreshApproval(pred.missionId, pred.accessToken, READ_LIST);
  });

  it("a chain whose ceiling consent is older than the policy's review cadence falls back", async () => {
    const pred = await issueMission(READ, ceilingOf("drawdown-short"));
    await new Promise((r) => setTimeout(r, 1100));
    await expectFreshApproval(pred.missionId, pred.accessToken, READ_LIST);
  });

  it("a drawdown that widens more than the policy's per-drawdown bound falls back; within the bound it is adjudicated", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const twoMore = [...READ_LIST, "payments:payment.schedule"];
    await expectFreshApproval(pred.missionId, pred.accessToken, twoMore);
    const wide = await issueMission(READ, ceilingOf("drawdown-wide"));
    await drawdown(wide.accessToken, crypto.randomUUID(), twoMore);
  });

  it("a drawdown granting a high-consequence, unclassified, or external-communication action falls back", async () => {
    for (const action of ["payments:payment.execute", "payments:remittance.send", "payments:vendor.read"]) {
      const pred = await issueMission(READ, ceilingOf());
      await expectFreshApproval(pred.missionId, pred.accessToken, [...READ, action]);
    }
  });

  it("a predecessor with a non-terminal Child Mission falls back; once the child is terminal it is adjudicated", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const { child } = createChildMission(as.kernel, {
      parentId: pred.missionId,
      intent: { goal: "Read invoices", target_resources: [RESOURCE], expires_at: FAR_EXP },
      proposedAuthority: authority(READ) as unknown as AuthorityEntry[],
      childActor: { sub: "subagent-extractor", sub_profile: "ai_agent" },
    });
    await expectFreshApproval(pred.missionId, pred.accessToken, READ_LIST);
    as.kernel.transition(child.id, "revoke");
    await drawdown(pred.accessToken, crypto.randomUUID(), READ_LIST);
  });

  it("the chain's rate bound stops policy adjudication once reached", async () => {
    const root = await issueMission(READ, ceilingOf());
    const first = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const second = await drawdown(first.access_token, crypto.randomUUID(), [...READ_LIST, "payments:payment.schedule"]);
    await expectFreshApproval(second.mission_id, second.access_token, [
      ...READ_LIST,
      "payments:payment.schedule",
      "payments:payment.schedule.cancel",
    ]);
  });
});

describe("drawdown bounds (@spec progressive#drawdown-bounds)", () => {
  // Ceiling and proposal entries keep the configured entry's delegation grant,
  // which derivation carries onto the successor; only actions and constraints vary.
  const entry = (actions: string[], constraints: Record<string, unknown>): AuthorityEntry =>
    ({ ...(FULL_CEILING[0] as AuthorityEntry), actions, constraints }) as unknown as AuthorityEntry;
  const ACME = { vendors: ["acme"] };
  const cap = (amount: string) => ({ max_amount: { amount, currency: "USD" }, vendors: ["acme"] });

  /** An expansion proposing exactly these entries. */
  async function expandWith(subjectToken: string, entries: AuthorityEntry[]): Promise<Response> {
    return tokenRequest({
      ...expansionParams(subjectToken, crypto.randomUUID(), READ),
      authorization_details: JSON.stringify(entries),
    });
  }

  it("a final increment that would activate the entire remaining ceiling falls back, though within the per-drawdown and rate bounds", async () => {
    // The ceiling's only authority beyond the Mission is invoice.list: one
    // widened action, the chain's first drawdown, a consequential read.
    const whole = await issueMission(READ, { ...ceilingOf(), authority_ceiling: [entry(READ_LIST, ACME)] });
    await expectFreshApproval(whole.missionId, whole.accessToken, READ_LIST);
    // The same request, with ceiling authority still undrawn after it, is adjudicated by policy.
    const partial = await issueMission(READ, {
      ...ceilingOf(),
      authority_ceiling: [entry(READ_LIST, ACME), entry(["payments:payment.schedule"], cap("500.00"))],
    });
    await drawdown(partial.accessToken, crypto.randomUUID(), READ_LIST);
  });

  it("a drawdown narrower than a ceiling entry's constraint does not activate the entire remaining ceiling; at the ceiling's own constraint it does", async () => {
    const ceiling = [entry(READ, ACME), entry(["payments:payment.schedule"], cap("500.00"))];
    const narrow = await issueMission(READ, { ...ceilingOf(), authority_ceiling: ceiling });
    const res = await expandWith(narrow.accessToken, [entry(READ, ACME), entry(["payments:payment.schedule"], cap("200.00"))]);
    const body = (await res.json()) as Completed;
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(successorsOf(narrow.missionId).map((m) => m.id)).toEqual([body.mission_id]);

    const full = await issueMission(READ, { ...ceilingOf(), authority_ceiling: ceiling });
    const before = as.kernel.allMissions().length;
    const fell = await expandWith(full.accessToken, [entry(READ, ACME), entry(["payments:payment.schedule"], cap("500.00"))]);
    const fellBody = (await fell.json()) as { error?: string };
    expect(fell.status, JSON.stringify(fellBody)).toBe(400);
    expect(fellBody.error).toBe("authorization_pending");
    expect(as.kernel.allMissions().length).toBe(before);
  });

  it("a ceiling entry's authority split across several successor entries counts as held: that final increment falls back", async () => {
    const q3 = { resource_issued_after: "2026-07-01T00:00:00Z", resource_issued_before: "2026-09-30T23:59:59Z" };
    const firstHalf = { ...ACME, resource_issued_after: "2026-07-01T00:00:00Z", resource_issued_before: "2026-08-16T00:00:00Z" };
    const secondHalf = { ...ACME, resource_issued_after: "2026-08-16T00:00:00Z", resource_issued_before: "2026-09-30T23:59:59Z" };
    const LIST = ["payments:invoice.list"];
    const split = [entry(LIST, ACME), entry(READ, firstHalf), entry(READ, secondHalf)];
    // The two windows together hold the ceiling's whole Q3 read grant. The
    // two-action policy keeps the per-drawdown bound out of the way.
    const whole = await issueMission(LIST, {
      ...ceilingOf("drawdown-wide"),
      authority_ceiling: [entry(LIST, ACME), entry(READ, { ...ACME, ...q3 })],
    });
    const before = as.kernel.allMissions().length;
    const fell = await expandWith(whole.accessToken, split);
    const fellBody = (await fell.json()) as { error?: string };
    expect(fell.status, JSON.stringify(fellBody)).toBe(400);
    expect(fellBody.error).toBe("authorization_pending");
    expect(as.kernel.allMissions().length).toBe(before);
    // With ceiling authority left over, the same split is adjudicated by policy.
    const partial = await issueMission(LIST, {
      ...ceilingOf("drawdown-wide"),
      authority_ceiling: [
        entry(LIST, ACME),
        entry(READ, { ...ACME, ...q3 }),
        entry(["payments:payment.schedule"], cap("500.00")),
      ],
    });
    const res = await expandWith(partial.accessToken, split);
    expect(res.status, JSON.stringify(await res.json())).toBe(200);
  });

  it("ceiling authority split across successor entries by vendor or amount counts as held (unit)", () => {
    const at = (actions: string[], constraints: Record<string, unknown>) => entry(actions, constraints);
    const ceiling = [at(READ, { vendors: ["acme", "globex"] })];
    // One entry per vendor holds the two-vendor grant.
    expect(ceilingAuthorityLeftUndrawn([at(READ, { vendors: ["acme"] }), at(READ, { vendors: ["globex"] })], ceiling)).toBe(false);
    expect(ceilingAuthorityLeftUndrawn([at(READ, { vendors: ["acme"] })], ceiling)).toBe(true);
    // An amount cap is held only up to its highest successor cap.
    const capped = [at(["payments:payment.schedule"], cap("500.00"))];
    expect(ceilingAuthorityLeftUndrawn([at(["payments:payment.schedule"], cap("200.00"))], capped)).toBe(true);
    expect(
      ceilingAuthorityLeftUndrawn(
        [at(["payments:payment.schedule"], cap("200.00")), at(["payments:payment.schedule"], cap("500.00"))],
        capped,
      ),
    ).toBe(false);
  });
});

describe("containment restrictions of the chain (@spec progressive#in-ceiling-expansion, containment#restoration)", () => {
  const containEvent = (id: string) => ({
    type: "tainted_read",
    source: "https://siem.example/detections",
    observed_at: "2026-07-02T00:00:00Z",
    event_id: id,
  });

  it("a successor overlapping contained authority falls back; one overlapping none stays eligible, and the restriction survives that intervening successor", async () => {
    const root = await issueMission(READ_LIST, ceilingOf());
    as.kernel.contain(root.missionId, {
      event: containEvent(`evt-${crypto.randomUUID()}`),
      remove: [{ resource: RESOURCE, actions: ["payments:invoice.list"] }],
    });
    // Restoring the contained action by policy falls back.
    await expectFreshApproval(root.missionId, root.accessToken, READ_LIST);
    // Unrelated authority remains eligible.
    const next = await drawdown(root.accessToken, crypto.randomUUID(), [...READ, "payments:payment.schedule"]);
    expect(as.kernel.get(next.mission_id)?.containment).toBeUndefined();
    // The successor holds no overlay, yet the chain's restriction still applies.
    await expectFreshApproval(next.mission_id, next.access_token, [
      ...READ_LIST,
      "payments:payment.schedule",
    ]);
  });

  it("a restriction is a selector compared by resource-set overlap: a broader prefix selector naming another resource string still makes restoring the authority fall back (@spec containment#selector-matching, #1463)", async () => {
    const root = await issueMission(READ_LIST, ceilingOf());
    const origin = `${new URL(RESOURCE).origin}/`;
    expect(origin).not.toBe(RESOURCE);
    as.kernel.contain(root.missionId, {
      event: containEvent(`evt-${crypto.randomUUID()}`),
      remove: [{ resource: origin, resource_match: "prefix", actions: ["payments:invoice.list"] }],
    });
    await expectFreshApproval(root.missionId, root.accessToken, READ_LIST);
  });
});

describe("discharge restrictions of the chain (@spec progressive#in-ceiling-expansion, discharge#discharge)", () => {
  it("a successor overlapping discharged authority falls back; one overlapping none stays eligible, and the restriction survives that intervening successor", async () => {
    const completing = {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.list"],
      constraints: { vendors: ["acme"], terminal_when: [CLOSE] },
    };
    const root = await issueMission(READ_LIST, ceilingOf(), {
      proposal: [...authority(READ), completing],
    });
    const record = as.kernel.get(root.missionId) as MissionRecord;
    const entry = record.authority_set.find((e) => e.actions.includes("payments:invoice.list")) as AuthorityEntry;
    as.kernel.discharge(root.missionId, {
      authority: "svc:console",
      entry_digest: entryDigest(ISSUER, entry),
      condition_digest: conditionDigest(CLOSE),
      event_type: CLOSE.event_type,
      event_id: `close-${crypto.randomUUID()}`,
    });
    // Restoring the discharged action by policy falls back.
    await expectFreshApproval(root.missionId, root.accessToken, READ_LIST);
    // Unrelated authority remains eligible.
    const next = await drawdown(root.accessToken, crypto.randomUUID(), [...READ, "payments:payment.schedule"]);
    expect(as.kernel.get(next.mission_id)?.discharged).toBeUndefined();
    // The successor holds no latch, yet the chain's restriction still applies.
    await expectFreshApproval(next.mission_id, next.access_token, [
      ...READ_LIST,
      "payments:payment.schedule",
    ]);
  });
});

describe("derivation limits through the drawdown (@spec progressive#in-ceiling-expansion, derivation-limits#effective-limit)", () => {
  it("an exact retry returns the recorded access token with a fresh refresh token of the successor's lineage, stored under the successor's grant and not with the delivery, and counts neither; the refresh token refreshes the successor (@spec progressive#in-ceiling-expansion, #2095, D1379, N-Q11)", async () => {
    const root = await issueMission(READ, ceilingOf());
    // The approval fixture's session runs on the real clock; the drawdown and
    // its retry run at a fixed instant, one second after the root's token.
    await atInstant(((decodeJwt(root.accessToken).iat as number) + 1) * 1000, async () => {
      const crid = crypto.randomUUID();
      const first = await drawdown(root.accessToken, crid, READ_LIST);
      const successorGrant = as.kernel.get(first.mission_id)?.grant_id as string;
      const counted = as.kernel.get(first.mission_id)?.derivation_count as number;
      const retry = await drawdown(root.accessToken, crid, READ_LIST);
      expect(retry.mission_id).toBe(first.mission_id);
      expect(retry.access_token).toBe(first.access_token);
      expect(typeof retry.refresh_token).toBe("string");
      expect(retry.refresh_token).not.toBe(first.refresh_token);
      const stored = await storedRefreshToken(retry.refresh_token as string);
      expect(stored?.grantId).toBe(successorGrant);
      expect(stored?.jkt).toBe(await calculateJwkThumbprint(await exportJWK(ap.dpop.publicKey)));
      expect(as.kernel.get(first.mission_id)?.derivation_count).toBe(counted);
      const retained = JSON.stringify(as.creationIdempotency.find("ap-agent", crid));
      expect(retained).not.toContain(first.refresh_token as string);
      expect(retained).not.toContain(retry.refresh_token as string);
      const refreshed = await refreshLineage(retry.refresh_token as string);
      const rb = (await refreshed.json()) as { access_token?: string };
      expect(refreshed.status, JSON.stringify(rb)).toBe(200);
      expect((decodeJwt(rb.access_token as string) as { mission: { id: string } }).mission.id).toBe(first.mission_id);
    });
  });

  it("carries the derivation count forward under a limit a larger request cannot raise, and refuses at exhaustion creating nothing", async () => {
    // Limit 2; the authorization-code token is the first derivation.
    const root = await issueMission(READ, ceilingOf(), { intentExtra: { requested_derivation_limit: 2 } });
    expect(as.kernel.get(root.missionId)?.derivation_count).toBe(1);
    const res = await tokenRequest(
      expansionParams(root.accessToken, crypto.randomUUID(), READ_LIST, "Widen", { requested_derivation_limit: 20 }),
    );
    const body = (await res.json()) as Completed;
    expect(res.status, JSON.stringify(body)).toBe(200);
    const successor = as.kernel.get(body.mission_id) as MissionRecord;
    expect(successor.derivation_limit).toBe(2);
    // The carried count plus the successor token.
    expect(successor.derivation_count).toBe(2);
    // The next drawdown has no derivation left: refused, nothing created, nothing superseded.
    const before = as.kernel.allMissions().length;
    const refused = await tokenRequest(
      expansionParams(body.access_token, crypto.randomUUID(), [...READ_LIST, "payments:payment.schedule"]),
    );
    const rb = (await refused.json()) as { error?: string; mission_error?: string; mission_refusal?: string };
    expect(refused.status, JSON.stringify(rb)).toBe(400);
    expect(rb.error).toBe("invalid_request");
    expect(rb.mission_refusal).toBe("derivations_exhausted");
    expect(as.kernel.allMissions().length).toBe(before);
    expect(as.kernel.get(successor.id)?.state).toBe("active");
    expect(as.kernel.get(successor.id)?.derivation_count).toBe(2);
  });

  it("a stricter request narrows the inherited limit without resetting the count; one that leaves no derivation refuses", async () => {
    const root = await issueMission(READ, ceilingOf(), { intentExtra: { requested_derivation_limit: 5 } });
    const narrowed = await tokenRequest(
      expansionParams(root.accessToken, crypto.randomUUID(), READ_LIST, "Widen", { requested_derivation_limit: 3 }),
    );
    const nb = (await narrowed.json()) as Completed;
    expect(narrowed.status, JSON.stringify(nb)).toBe(200);
    expect(as.kernel.get(nb.mission_id)?.derivation_limit).toBe(3);
    expect(as.kernel.get(nb.mission_id)?.derivation_count).toBe(2);
    // A tighter effective limit equal to the carried count leaves no derivation.
    const other = await issueMission(READ, ceilingOf(), { intentExtra: { requested_derivation_limit: 5 } });
    const before = as.kernel.allMissions().length;
    const refused = await tokenRequest(
      expansionParams(other.accessToken, crypto.randomUUID(), READ_LIST, "Widen", { requested_derivation_limit: 1 }),
    );
    const rb = (await refused.json()) as { error?: string; mission_error?: string; mission_refusal?: string };
    expect(refused.status, JSON.stringify(rb)).toBe(400);
    expect(rb.error).toBe("invalid_request");
    expect(rb.mission_refusal).toBe("derivations_exhausted");
    expect(as.kernel.allMissions().length).toBe(before);
    expect(as.kernel.get(other.missionId)?.state).toBe("active");
    expect(as.kernel.get(other.missionId)?.derivation_count).toBe(1);
  });

  it("an exact retry returns the recorded token without counting; once that token has expired, the fresh delivery token is gated by the successor's limit", async () => {
    const root = await issueMission(READ, ceilingOf(), { intentExtra: { requested_derivation_limit: 2 } });
    const crid = crypto.randomUUID();
    const first = await drawdown(root.accessToken, crid, READ_LIST);
    // The request omits requested_derivation_limit: the inherited limit stands.
    expect(as.kernel.get(first.mission_id)?.derivation_limit).toBe(2);
    expect(as.kernel.get(first.mission_id)?.derivation_count).toBe(2);
    const retry = await drawdown(root.accessToken, crid, READ_LIST);
    expect(retry.access_token).toBe(first.access_token);
    expect(as.kernel.get(first.mission_id)?.derivation_count).toBe(2);
    // The delivery artifact expires: recovery would mint a fresh token, which
    // is ordinary issuance, and the successor's limit is reached.
    as.creationIdempotency.recordDelivery("ap-agent", crid, {
      mode: "ceiling_drawdown",
      access_token: first.access_token,
      exp: 0,
    });
    const before = as.kernel.allMissions().length;
    const gated = await tokenRequest(expansionParams(root.accessToken, crid, READ_LIST));
    const gb = (await gated.json()) as { error?: string; mission_error?: string; mission_refusal?: string };
    expect(gated.status, JSON.stringify(gb)).toBe(400);
    expect(gb.error).toBe("invalid_request");
    expect(gb.mission_refusal).toBe("derivations_exhausted");
    expect(as.kernel.allMissions().length).toBe(before);
    expect(as.kernel.get(first.mission_id)?.derivation_count).toBe(2);
  });
});

describe("default off (@spec progressive#in-ceiling-expansion)", () => {
  it("without the progressive option the decision's ceiling is not recorded and a widening expansion takes the fresh-approval path", async () => {
    const m = await issueMission(READ, ceilingOf(), { issuer: OFF_ISSUER, client: apOff });
    const record = asOff.kernel.get(m.missionId) as MissionRecord;
    expect(record.authority_ceiling).toBeUndefined();
    expect(record.ceiling_hash).toBeUndefined();
    const res = await tokenRequest(expansionParams(m.accessToken, crypto.randomUUID(), READ_LIST), apOff, OFF_ISSUER);
    const body = (await res.json()) as { error?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("authorization_pending");
    expect(asOff.kernel.get(m.missionId)?.state).toBe("active");
  });
});

describe("a drawdown of floor-class authority (@spec progressive#in-ceiling-expansion, mission#approval-authentication, #1255)", () => {
  it("a drawdown of each action the approval floor classifies high-risk falls back to a fresh approval, never to policy", async () => {
    // The actions the published floor classifies here in a class some floor
    // applies to, within the ceiling a drawdown draws from. `payments:payment.reverse`
    // (#252) is classified but outside that ceiling, so no drawdown reaches it.
    const invoking = new Set<string>(APPROVAL_FLOOR.floors.flatMap((f) => f.applies_to));
    const inCeiling = new Set(FULL_CEILING.flatMap((e) => e.actions));
    const floorClass = APPROVAL_FLOOR.classification
      .filter((c) => c.resource === RESOURCE)
      .flatMap((c) => Object.entries(c.actions).filter(([, cls]) => invoking.has(cls)).map(([action]) => action))
      .sort();
    expect(floorClass.filter((a) => !inCeiling.has(a))).toEqual(["payments:payment.reverse"]);
    const actions = floorClass.filter((a) => inCeiling.has(a));
    expect(actions).toEqual(["payments:payment.execute", "payments:remittance.send"]);
    for (const action of actions) {
      const pred = await issueMission(READ, ceilingOf());
      await expectFreshApproval(pred.missionId, pred.accessToken, [...READ, action]);
      expect(successorsOf(pred.missionId)).toHaveLength(0);
    }
  });
});

describe("policy narrowing and the consent commitment (@spec progressive#drawdown-successor, progressive#ceiling-drawdown-basis, progressive#ceiling-review, #1468)", () => {
  const ALICE = { iss: ISSUER, sub: "alice" };
  /** A write-bearing re-consent's Approver: not the Subject, holding the approver role (D37, D1497). */
  const DANA = { iss: ISSUER, sub: "dana" };
  const VENDOR = "payments:vendor.read";
  const get = (id: string): MissionRecord => as.kernel.get(id) as MissionRecord;
  /** FULL_CEILING without the named actions; an entry left with none leaves it. */
  const without = (ceiling: AuthorityEntry[], drop: string[]): AuthorityEntry[] =>
    ceiling
      .map((e) => ({ ...e, actions: e.actions.filter((a) => !drop.includes(a)) }))
      .filter((e) => e.actions.length > 0);
  const hashOf = (ceiling: AuthorityEntry[], record: MissionRecord): string =>
    computeAnchor("mission-authority-ceiling", ISSUER, {
      authority_ceiling: ceiling,
      drawdown_policy: record.drawdown_policy,
    } as unknown as JsonValue);

  it("successive narrowings recompute the effective ceiling_hash while root_commitment, approved_at and the consenting Approver stay the latest consent's; the count keeps counting", async () => {
    const root = await issueMission(READ, ceilingOf("drawdown-narrow"));
    const r0 = get(root.missionId);
    expect(r0.ceiling_consent_hash).toBe(r0.ceiling_hash);
    // The first drawdown holds invoice.list, so only the undrawn vendor.read retires.
    const d1 = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const s1 = get(d1.mission_id);
    const narrowed1 = without(consented(FULL_CEILING), [VENDOR]);
    expect(s1.authority_ceiling).toEqual(narrowed1);
    expect(s1.ceiling_hash).toBe(hashOf(narrowed1, r0));
    expect(s1.ceiling_hash).not.toBe(r0.ceiling_hash);
    expect(s1.ceiling_consent_hash).toBe(r0.ceiling_hash);
    expect(s1.ceiling_consented_at).toBe(r0.ceiling_consented_at);
    expect(s1.ceiling_consent_principal).toEqual(r0.approval_basis.consent_principal);
    expect(s1.approval_basis).toMatchObject({ root_commitment: r0.ceiling_hash, approved_at: r0.ceiling_consented_at });
    expect(s1.drawdown_count).toBe(1);
    // The second drops invoice.list, which now retires too: drawn against a ceiling no human consented.
    const d2 = await drawdown(d1.access_token, crypto.randomUUID(), [...READ, "payments:payment.schedule"]);
    const s2 = get(d2.mission_id);
    const narrowed2 = without(consented(FULL_CEILING), NARROWED_ACTIONS);
    expect(s2.authority_ceiling).toEqual(narrowed2);
    expect(s2.ceiling_hash).toBe(hashOf(narrowed2, r0));
    expect(s2.ceiling_hash).not.toBe(s1.ceiling_hash);
    expect(s2.ceiling_consent_hash).toBe(r0.ceiling_hash);
    expect(s2.approval_basis).toMatchObject({
      root_commitment: r0.ceiling_hash,
      approved_at: r0.ceiling_consented_at,
      consent_principal: r0.approval_basis.consent_principal,
    });
    expect(s2.drawdown_count).toBe(2);
  });

  it("a narrowing is not a review: the cadence stays keyed on the consent instant", async () => {
    // A two-second review cadence.
    const root = await issueMission(READ, ceilingOf("drawdown-narrow-short"));
    const r0 = get(root.missionId);
    await new Promise((r) => setTimeout(r, 1200));
    const d1 = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const s1 = get(d1.mission_id);
    expect(s1.ceiling_hash).not.toBe(r0.ceiling_hash);
    expect(s1.ceiling_consented_at).toBe(r0.ceiling_consented_at);
    // 2.2 s after the consent, 1 s after the narrowing: overdue, so the next widening falls back.
    await new Promise((r) => setTimeout(r, 1000));
    await expectFreshApproval(s1.id, d1.access_token, [...READ_LIST, "payments:payment.schedule"]);
  });

  it("a human-approved successor without a re-consent carries the narrowed ceiling and the consent commitment unchanged", async () => {
    const root = await issueMission(READ, ceilingOf("drawdown-narrow"));
    const r0 = get(root.missionId);
    const d1 = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const s1 = get(d1.mission_id);
    // vendor.read is outside the narrowed ceiling: a fresh human approval, without a re-consent.
    const approved = await approveAndPoll(await openFreshApproval(s1.id, d1.access_token, [...READ_LIST, VENDOR]), ALICE);
    const h = get(approved.mission_id);
    expect(h.authority_ceiling).toEqual(s1.authority_ceiling);
    expect(h.ceiling_hash).toBe(s1.ceiling_hash);
    expect(h.ceiling_consent_hash).toBe(r0.ceiling_hash);
    expect(h.ceiling_consented_at).toBe(r0.ceiling_consented_at);
    expect(h.ceiling_consent_principal).toEqual(r0.approval_basis.consent_principal);
    expect(h.drawdown_count).toBe(1);
    // The next drawdown, dropping vendor.read, still names the consent.
    const d2 = await drawdown(approved.access_token, crypto.randomUUID(), [...READ_LIST, "payments:payment.schedule"]);
    expect(get(d2.mission_id).approval_basis).toMatchObject({
      root_commitment: r0.ceiling_hash,
      approved_at: r0.ceiling_consented_at,
      consent_principal: r0.approval_basis.consent_principal,
    });
  });

  it("an explicit re-consent after a narrowing replaces the consent commitment and the effective ceiling and restarts the cadence; the count carries", async () => {
    const root = await issueMission(READ, ceilingOf("drawdown-narrow"));
    const r0 = get(root.missionId);
    const d1 = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const s1 = get(d1.mission_id);
    const approved = await approveAndPoll(
      await openFreshApproval(s1.id, d1.access_token, [...READ_LIST, VENDOR]),
      DANA,
      ceilingOf("drawdown-std"),
    );
    const h = get(approved.mission_id);
    expect(h.authority_ceiling).toEqual(consented(FULL_CEILING));
    expect(h.ceiling_hash).toBe(hashOf(consented(FULL_CEILING), h));
    expect(h.ceiling_consent_hash).toBe(h.ceiling_hash);
    expect(h.ceiling_consent_hash).not.toBe(r0.ceiling_hash);
    expect(Date.parse(h.ceiling_consented_at as string)).toBeGreaterThan(Date.parse(r0.ceiling_consented_at as string));
    expect(h.ceiling_consent_principal).toEqual(DANA);
    expect(h.drawdown_count).toBe(1);
    const d2 = await drawdown(approved.access_token, crypto.randomUUID(), [...READ_LIST, VENDOR, "payments:payment.schedule"]);
    const s2 = get(d2.mission_id);
    expect(s2.approval_basis).toMatchObject({
      root_commitment: h.ceiling_consent_hash,
      approved_at: h.ceiling_consented_at,
      consent_principal: DANA,
    });
    expect(s2.drawdown_count).toBe(2);
  });
});

describe("the Mission Deployment Profile publishes what the drawdown enforces (@spec progressive#drawdown-bounds, progressive#fresh-approval, progressive#ceiling-review, #1017)", () => {
  it("publishes the chain rate bound and the action-class mapping the adjudication enforces", () => {
    // The rate-bound and class fallbacks above run on exactly these published values.
    expect(PROGRESSIVE_PROFILE.chain_rate_bound).toEqual({ max_drawdowns: 2, window_seconds: 3600 });
    expect(PROGRESSIVE.chainRateBound).toEqual({
      maxDrawdowns: PROGRESSIVE_PROFILE.chain_rate_bound.max_drawdowns,
      windowSeconds: PROGRESSIVE_PROFILE.chain_rate_bound.window_seconds,
    });
    expect(PROGRESSIVE.actionClasses).toEqual(PROGRESSIVE_PROFILE.action_classes);
    expect(PROGRESSIVE.actionClasses["payments:payment.execute"]).toBe("irreversible_action");
    expect(PROGRESSIVE.externalCommunicationActions).toEqual(PROGRESSIVE_PROFILE.external_communication_actions);
  });

  it("publishes each drawdown policy's per-drawdown bound and review cadence, which the snapshot the AS holds states", () => {
    expect(PROGRESSIVE_PROFILE.drawdown_policies.map((p) => p.id)).toEqual(["drawdown-std", "drawdown-wide"]);
    for (const p of PROGRESSIVE_PROFILE.drawdown_policies) {
      const held = as.kernel.activationPolicies()?.[p.id] as RegisteredActivationPolicy;
      expect(held.version).toBe(p.version);
      expect(drawdownRulesOf(held)).toEqual({
        max_added_actions: p.max_added_actions,
        ceiling_review_cadence_s: p.ceiling_review_cadence_s,
        ...(p.retire_undrawn_actions ? { retire_undrawn_actions: p.retire_undrawn_actions } : {}),
      });
    }
  });

  it("the strict loader refuses an unknown member, an unknown class, a non-positive bound, a duplicate policy and a malformed retirement list", () => {
    const valid = JSON.parse(JSON.stringify(PROGRESSIVE_PROFILE)) as Record<string, unknown>;
    const policy = (valid.drawdown_policies as Record<string, unknown>[])[0] as Record<string, unknown>;
    for (const broken of [
      { ...valid, surprise: true },
      { ...valid, action_classes: { "payments:invoice.read": "dangerous" } },
      { ...valid, chain_rate_bound: { max_drawdowns: 0, window_seconds: 3600 } },
      { ...valid, drawdown_policies: [policy, policy] },
      { ...valid, drawdown_policies: [{ ...policy, retire_undrawn_actions: "payments:vendor.read" }] },
    ]) {
      expect(() => loadProgressiveProfile(broken)).toThrowError(/config:progressive.json/);
    }
    expect(loadProgressiveProfile(valid)).toEqual(PROGRESSIVE_PROFILE);
  });
});

describe("the ceiling consent disclosure (@spec progressive#progressive-authorization, #1017)", () => {
  it("the approval page renders the offered ceiling and that in-ceiling expansion is adjudicated by its drawdown policy", async () => {
    currentOffer = ceilingOf("drawdown-std", READ_CEILING);
    const page = await approvalPage(ISSUER, ap);
    // The offer as the page renders it: assembled with the contract reference (#249 C.3b).
    expect(page).toContain(`<pre class="authority-ceiling">${JSON.stringify(consented(READ_CEILING), null, 2)}</pre>`);
    expect(page).toContain(
      "Within this ceiling, expansions of this Mission are adjudicated by drawdown policy drawdown-std version 1, without a further approval from you.",
    );
    // An offer without a drawdown policy says so.
    currentOffer = { authority_ceiling: READ_CEILING };
    expect(await approvalPage(ISSUER, ap)).toContain("No drawdown policy is offered with this ceiling");
    // No offer, no ceiling rendered.
    currentOffer = undefined;
    expect(await approvalPage(ISSUER, ap)).not.toContain('class="authority-ceiling"');
  });

  /** PAR, /auth, render the page under `shown`, then decide `decided` under whatever the offer has become: the final redirect. */
  async function renderThenDecide(shown: CeilingDecision, decided: CeilingDecision, offerAtDecision?: CeilingDecision): Promise<URL> {
    currentOffer = shown;
    const jar = new Map<string, string>();
    const par = await fetch(`${ISSUER}/request`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: ap.id,
        response_type: "code",
        redirect_uri: REDIRECT_URI,
        resource: RESOURCE,
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        code_challenge_method: "S256",
        login_hint: "alice",
        mission_intent: intentJson("Pay Acme invoices"),
        authorization_details: JSON.stringify(authority(READ)),
        client_assertion: await clientAssertion(ap, ISSUER),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    const parBody = (await par.json()) as { request_uri: string };
    expect(par.status, JSON.stringify(parBody)).toBe(201);
    let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: ap.id, request_uri: parBody.request_uri })}`, {
      redirect: "manual",
    });
    storeCookies(res, jar);
    const uid = (res.headers.get("location") as string).split("/interaction/")[1] as string;
    // The page is rendered to the Approver's session under `shown`; the
    // decision names that rendering (#1446), whatever the offer becomes after.
    const decideHeaders = floorApprovalHeaders(approvalSessions.get(ISSUER) as ApprovalSessionStore, uid, cookieHeader(jar));
    const render_revision = await renderedRevision(ISSUER, uid, decideHeaders);
    if (offerAtDecision) currentOffer = offerAtDecision;
    res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers: { ...decideHeaders, "content-type": "application/json" },
      // `decided` as the page would render it, so a refusal is for the ceiling or policy it names (#249 C.3b).
      body: JSON.stringify({ decision: "approve", render_revision, ...renderedOfferOf(ISSUER, decided) }),
    });
    storeCookies(res, jar);
    let location = res.headers.get("location") as string;
    while (location?.startsWith(ISSUER)) {
      res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader(jar) } });
      storeCookies(res, jar);
      location = res.headers.get("location") as string;
    }
    return new URL(location);
  }

  it("a decision consenting a ceiling or drawdown policy the approval page did not render is refused invalid_request: no Mission", async () => {
    for (const decided of [ceilingOf("drawdown-std", FULL_CEILING), ceilingOf("drawdown-wide", READ_CEILING)]) {
      const before = as.kernel.allMissions().length;
      const outcome = (await renderThenDecide(ceilingOf("drawdown-std", READ_CEILING), decided)).searchParams;
      expect(outcome.get("error")).toBe("invalid_request");
      expect(outcome.get("code")).toBeNull();
      expect(as.kernel.allMissions().length).toBe(before);
    }
  });

  it("the decision is bound to the offer the page rendered, not to an offer computed at the decision", async () => {
    const narrow = ceilingOf("drawdown-std", READ_CEILING);
    const wide = ceilingOf("drawdown-std", FULL_CEILING);
    // The offer widens after the page rendered the narrow one: consenting the wide ceiling is refused.
    const before = as.kernel.allMissions().length;
    const refused = (await renderThenDecide(narrow, wide, wide)).searchParams;
    expect(refused.get("error")).toBe("invalid_request");
    expect(as.kernel.allMissions().length).toBe(before);
    // Consenting what the page rendered succeeds, whatever the offer has become.
    const granted = (await renderThenDecide(narrow, narrow, wide)).searchParams;
    expect(granted.get("error")).toBeNull();
    expect(granted.get("code")).not.toBeNull();
  });
});

describe("the deferred expansion's consent disclosure (@spec progressive#fresh-approval, progressive#ceiling-reconsent, progressive#ceiling-review, #1017)", () => {
  const ALICE = { iss: ISSUER, sub: "alice" };
  /** A write-bearing re-consent's Approver: not the Subject, holding the approver role (D37, D1497). */
  const DANA = { iss: ISSUER, sub: "dana" };
  const VENDOR = "payments:vendor.read";
  const CANCEL = "payments:payment.schedule.cancel";
  const get = (id: string): MissionRecord => as.kernel.get(id) as MissionRecord;
  const contain = (missionId: string, actions: string[]) =>
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: "2026-07-02T00:00:00Z",
        event_id: `evt-${crypto.randomUUID()}`,
      },
      remove: [{ resource: RESOURCE, actions }],
    });

  it("a fallback for contained authority names the contained capability and the event class that caused it, through an intervening successor", async () => {
    const root = await issueMission(READ, ceilingOf());
    contain(root.missionId, [CANCEL]);
    const named = { resource: RESOURCE, actions: [CANCEL], event_class: "tainted_read", mission: root.missionId };
    const first = as.expansionDeferrals.disclosure(await openFreshApproval(root.missionId, root.accessToken, [...READ, CANCEL]));
    expect(first?.drawdown_fallback).toBe("restricted_overlap");
    expect(first?.restrictions.contained).toContainEqual(named);
    // An unrelated drawdown intervenes; the successor's fallback still names the root's containment.
    const next = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const later = as.expansionDeferrals.disclosure(await openFreshApproval(next.mission_id, next.access_token, [...READ_LIST, CANCEL]));
    expect(later?.restrictions.contained).toContainEqual(named);
  });

  it("a fallback for discharged authority names the discharged entry and the condition that discharged it, through an intervening successor", async () => {
    const completing = {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.list"],
      constraints: { vendors: ["acme"], terminal_when: [CLOSE] },
    };
    const root = await issueMission(READ_LIST, ceilingOf(), { proposal: [...authority(READ), completing] });
    const entry = get(root.missionId).authority_set.find((e) => e.actions.includes("payments:invoice.list")) as AuthorityEntry;
    as.kernel.discharge(root.missionId, {
      authority: "svc:console",
      entry_digest: entryDigest(ISSUER, entry),
      condition_digest: conditionDigest(CLOSE),
      event_type: CLOSE.event_type,
      event_id: `close-${crypto.randomUUID()}`,
    });
    const first = as.expansionDeferrals.disclosure(await openFreshApproval(root.missionId, root.accessToken, READ_LIST));
    expect(first?.drawdown_fallback).toBe("restricted_overlap");
    expect(first?.restrictions.discharged).toEqual([
      expect.objectContaining({ entry, condition: CLOSE, mission: root.missionId }),
    ]);
    const next = await drawdown(root.accessToken, crypto.randomUUID(), [...READ, "payments:payment.schedule"]);
    const later = as.expansionDeferrals.disclosure(
      await openFreshApproval(next.mission_id, next.access_token, [...READ_LIST, "payments:payment.schedule"]),
    );
    expect(later?.restrictions.discharged).toEqual([expect.objectContaining({ entry, condition: CLOSE })]);
  });

  it("a re-consent offer holding a number beyond the binary64 range is refused invalid_authorization_details before the disclosure renders or retains it, so a re-consent echoing its re-serialization is refused (@spec progressive#ceiling-reconsent, #2096)", async () => {
    const root = await issueMission(READ, ceilingOf());
    const code = await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]);
    const offer = { ...ceilingOf("drawdown-wide"), authority_ceiling: holdingNumber(Number.POSITIVE_INFINITY) };
    currentOffer = offer;
    let refused: unknown;
    try {
      as.expansionDeferrals.disclosure(code);
    } catch (e) {
      refused = e;
    }
    expect(refused).toBeInstanceOf(IntentError);
    expect((refused as IntentError).code).toBe("invalid_authorization_details");
    // What a disclosure that re-serialized the offer would have retained: the infinity written as null.
    const echoed = JSON.parse(JSON.stringify(renderedOfferOf(ISSUER, offer))) as CeilingDecision;
    expect(JSON.stringify(echoed)).toContain('"weight":null');
    expect(() =>
      as.expansionDeferrals.approve(code, {
        approver: ALICE,
        authentication: FIXTURE_BROWSER_LOGIN,
        approvalEventId: `apev-${crypto.randomUUID()}`,
        approvedUntil: FAR_EXP,
        ceiling: echoed,
      }),
    ).toThrowError("the approval re-consents a ceiling its disclosure did not render");
  });

  it("a fresh approval's disclosure renders the re-consent offer as at the initial approval, and a re-consent consents only that offer", async () => {
    const root = await issueMission(READ, ceilingOf());
    const code = await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]);
    currentOffer = ceilingOf("drawdown-wide");
    expect(as.expansionDeferrals.disclosure(code)?.ceiling?.reconsent_offer).toEqual({
      authority_ceiling: consented(FULL_CEILING),
      drawdown_policy: { id: "drawdown-wide", version: "1" },
      adjudication:
        "Within this ceiling, expansions of this Mission are adjudicated by drawdown policy drawdown-wide version 1, without a further approval from you. Authority beyond the ceiling, and the classes this deployment reserves for a fresh approval, still require your approval.",
    });
    // A re-consent of anything else is refused, and the deferral stays pending.
    expect(() =>
      as.expansionDeferrals.approve(code, {
        approver: ALICE,
        authentication: FIXTURE_BROWSER_LOGIN,
        approvalEventId: `apev-${crypto.randomUUID()}`,
        approvedUntil: FAR_EXP,
        ceiling: renderedOfferOf(ISSUER, ceilingOf("drawdown-std")),
      }),
    ).toThrowError(IntentError);
    // Still pending: the rendered offer is accepted (approve only acts on a pending deferral).
    const approved = await approveAndPoll(code, ALICE, ceilingOf("drawdown-wide"));
    expect(get(approved.mission_id).drawdown_policy?.id).toBe("drawdown-wide");
  });

  it("a re-consent is bound to the offer the disclosure rendered, not to an offer computed at the approval", async () => {
    const root = await issueMission(READ, ceilingOf());
    const code = await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]);
    const approval = (ceiling: CeilingDecision) => ({
      approver: ALICE,
      authentication: FIXTURE_BROWSER_LOGIN,
      approvalEventId: `apev-${crypto.randomUUID()}`,
      approvedUntil: FAR_EXP,
      ceiling: renderedOfferOf(ISSUER, ceiling),
    });
    // The disclosure renders drawdown-std; the offer then changes to drawdown-wide.
    currentOffer = ceilingOf("drawdown-std");
    as.expansionDeferrals.disclosure(code);
    currentOffer = ceilingOf("drawdown-wide");
    expect(() => as.expansionDeferrals.approve(code, approval(ceilingOf("drawdown-wide")))).toThrowError(IntentError);
    // The rendered offer is still the one an approval may consent.
    as.expansionDeferrals.approve(code, approval(ceilingOf("drawdown-std")));
    const res = await tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
    const body = (await res.json()) as { mission_id: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(get(body.mission_id).drawdown_policy?.id).toBe("drawdown-std");
  });

  it("a re-consent's disclosure renders the chain's record since the latest ceiling consent: drawdowns, escalations and the consent instant", async () => {
    const root = await issueMission(READ, ceilingOf());
    const r0 = get(root.missionId);
    const d1 = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const f1 = await openFreshApproval(d1.mission_id, d1.access_token, [...READ_LIST, VENDOR]);
    const first = as.expansionDeferrals.disclosure(f1)?.ceiling?.review;
    expect(first?.since).toBe(r0.ceiling_consented_at);
    expect(first?.policy_adjudicated_drawdowns.count).toBe(1);
    expect(first?.policy_adjudicated_drawdowns.per_hour).toBeGreaterThan(0);
    expect(first?.escalations.map((e) => e.reason)).toEqual(["external_communication"]);
    expect(first?.out_of_ceiling_refusals).toEqual([]);
    // The Approver re-consents: a review. The next record starts at that consent.
    const renewed = await approveAndPoll(f1, DANA, ceilingOf());
    const h = get(renewed.mission_id);
    const d2 = await drawdown(renewed.access_token, crypto.randomUUID(), [...READ_LIST, VENDOR, "payments:payment.schedule"]);
    // The chain's rate bound (two an hour) is reached: the next widening escalates.
    const f2 = await openFreshApproval(d2.mission_id, d2.access_token, [...READ_LIST, VENDOR, "payments:payment.schedule", CANCEL]);
    const second = as.expansionDeferrals.disclosure(f2)?.ceiling?.review;
    expect(second?.since).toBe(h.ceiling_consented_at);
    expect(second?.policy_adjudicated_drawdowns.count).toBe(1);
    expect(second?.escalations.map((e) => e.reason)).toEqual(["chain_rate_bound"]);
  });

  it("a review's record lists the deployment's out_of_ceiling refusals since the latest ceiling consent", async () => {
    const pred = await issueMission(READ, ceilingOf("drawdown-std", READ_CEILING), { issuer: REFUSE_ISSUER, client: apRefuse });
    const refused = await tokenRequest(expansionParams(pred.accessToken, crypto.randomUUID(), BEYOND), apRefuse, REFUSE_ISSUER);
    expect(((await refused.json()) as { mission_denial_reason?: string }).mission_denial_reason).toBe("out_of_ceiling");
    const res = await tokenRequest(expansionParams(pred.accessToken, crypto.randomUUID(), [...READ, VENDOR]), apRefuse, REFUSE_ISSUER);
    const body = (await res.json()) as { error?: string; deferral_code?: string };
    expect(body.error, JSON.stringify(body)).toBe("authorization_pending");
    const review = asRefuse.expansionDeferrals.disclosure(body.deferral_code as string)?.ceiling?.review;
    expect(review?.out_of_ceiling_refusals).toHaveLength(1);
    expect(review?.escalations.map((e) => e.reason)).toEqual(["external_communication"]);
  });
});

/**
 * @spec expansion#completion-modes, progressive#fresh-approval,
 * progressive#ceiling-reconsent, progressive#ceiling-review (#1558): the
 * Approver's page for a deferred expansion. An authenticated Approver sees
 * the stored consent disclosure, and their decision on that rendering
 * approves exactly the deferral rendered, which the client's poll completes.
 */
describe("the expansion deferral's approval page (@spec expansion#completion-modes, progressive#fresh-approval, progressive#ceiling-reconsent, progressive#ceiling-review, #1558)", () => {
  const VENDOR = "payments:vendor.read";
  const CANCEL = "payments:payment.schedule.cancel";
  /** Bob, an Approver with approve-for authority over Alice, the Subject. */
  const BOB = { sub: "bob", acr: "mfa", auth_time: FIXTURE_LOGIN_TIME, subject: "alice" };
  const get = (id: string): MissionRecord => as.kernel.get(id) as MissionRecord;
  const contain = (missionId: string, actions: string[]) =>
    as.kernel.contain(missionId, {
      event: {
        type: "tainted_read",
        source: "https://siem.example/detections",
        observed_at: "2026-07-02T00:00:00Z",
        event_id: `evt-${crypto.randomUUID()}`,
      },
      remove: [{ resource: RESOURCE, actions }],
    });
  /** An Approver's login for this deferral in their browser: the session cookie and its CSRF secret. */
  const login = (code: string, approver: { sub: string; acr?: string; auth_time?: number; subject?: string } = BOB, issuer = ISSUER) =>
    browserApprovalHeaders(approvalSessions.get(issuer) as ApprovalSessionStore, code, approver, "");
  const page = async (code: string, headers: Record<string, string> = {}, issuer = ISSUER) => {
    const res = await fetch(`${issuer}/expansions/deferrals/${code}`, { headers: headers.cookie ? { cookie: headers.cookie } : {} });
    return { status: res.status, html: await res.text(), revision: res.headers.get("x-approval-render-revision") };
  };
  const decide = async (code: string, headers: Record<string, string>, body: Record<string, unknown>, issuer = ISSUER) => {
    const res = await fetch(`${issuer}/expansions/deferrals/${code}/decide`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    return {
      status: res.status,
      json: (await res.json().catch(() => ({}))) as { error?: string; state?: string; changed?: string[]; approval_event_id?: string },
    };
  };
  const poll = async (code: string) => {
    const res = await tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
    return { status: res.status, body: (await res.json()) as { error?: string; mission_id?: string; access_token?: string } };
  };
  const unescape = (s: string) =>
    s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  /** The rendered list items of one class. */
  const items = (html: string, cls: string) =>
    [...html.matchAll(new RegExp(`<li class="${cls}"[^>]*>([\\s\\S]*?)</li>`, "g"))].map((m) => unescape(m[1] as string));
  /** The JSON a `<pre class=...>` renders. */
  const pre = (html: string, cls: string): unknown => {
    const m = html.match(new RegExp(`<pre class="${cls}">([\\s\\S]*?)</pre>`));
    return m ? JSON.parse(unescape(m[1] as string)) : undefined;
  };
  /** Render the page as Bob, approve what it shows, and complete it on the client's poll. */
  const approveThroughPage = async (code: string, extra: Record<string, unknown> = {}) => {
    const headers = login(code);
    const shown = await page(code, headers);
    expect(shown.status, shown.html).toBe(200);
    const decided = await decide(code, headers, { decision: "approve", render_revision: shown.revision, ...extra });
    expect(decided.status, JSON.stringify(decided.json)).toBe(200);
    // D1478: allocated at the decision, never derived from the deferral code.
    const approvalEventId = decided.json.approval_event_id as string;
    expect(approvalEventId.startsWith("apev_"), approvalEventId).toBe(true);
    expect(approvalEventId).not.toContain(code);
    const polled = await poll(code);
    expect(polled.status, JSON.stringify(polled.body)).toBe(200);
    return { html: shown.html, successor: get(polled.body.mission_id as string), approvalEventId };
  };

  it("shows a contained capability with the event class that caused it, through an intervening successor; the decision approves exactly the deferral rendered, until the expiry shown", async () => {
    const root = await issueMission(READ, ceilingOf());
    contain(root.missionId, [CANCEL]);
    // An unrelated drawdown intervenes; the successor's fallback still names the root's containment.
    const next = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const code = await openFreshApproval(next.mission_id, next.access_token, [...READ_LIST, CANCEL]);
    const other = await openFreshApproval(next.mission_id, next.access_token, [...READ_LIST, VENDOR]);
    const { html, successor, approvalEventId } = await approveThroughPage(code);
    expect(html).toContain("restricted_overlap");
    expect(html).toContain('<li class="restriction-contained" data-event-class="tainted_read">');
    const [contained] = items(html, "restriction-contained");
    expect(contained).toContain("tainted_read");
    expect(contained).toContain(root.missionId);
    expect(contained).toContain(CANCEL);
    // What approval grants, and the request it came from.
    expect((pre(html, "successor-authority") as AuthorityEntry[]).flatMap((e) => e.actions)).toEqual(
      expect.arrayContaining([...READ_LIST, CANCEL]),
    );
    expect(html).toContain(`<p class="deferral-predecessor"><code>${next.mission_id}</code></p>`);
    expect(html).toContain(`<p class="deferral-subject"><code>alice</code></p>`);
    // The decision approved this deferral: its successor, from its predecessor, under the expiry shown.
    expect(successor.predecessor).toBe(next.mission_id);
    expect(successor.approval_event_id).toBe(approvalEventId);
    expect(successor.approval_basis.consent_principal).toEqual({ iss: ISSUER, sub: "bob" });
    const shownExpiry = (html.match(/<time class="successor-expires-at" datetime="([^"]+)">/) as RegExpMatchArray)[1];
    expect(successor.expires_at).toBe(shownExpiry);
    // And no other: the second deferral on the same predecessor is still pending.
    expect((await poll(other)).body.error).toBe("authorization_pending");
  });

  it("shows a discharged entry with the condition that discharged it, through an intervening successor", async () => {
    const completing = {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.list"],
      constraints: { vendors: ["acme"], terminal_when: [CLOSE] },
    };
    const root = await issueMission(READ_LIST, ceilingOf(), { proposal: [...authority(READ), completing] });
    const entry = get(root.missionId).authority_set.find((e) => e.actions.includes("payments:invoice.list")) as AuthorityEntry;
    as.kernel.discharge(root.missionId, {
      authority: "svc:console",
      entry_digest: entryDigest(ISSUER, entry),
      condition_digest: conditionDigest(CLOSE),
      event_type: CLOSE.event_type,
      event_id: `close-${crypto.randomUUID()}`,
    });
    const next = await drawdown(root.accessToken, crypto.randomUUID(), [...READ, "payments:payment.schedule"]);
    const code = await openFreshApproval(next.mission_id, next.access_token, [...READ_LIST, "payments:payment.schedule"]);
    const { html } = await approveThroughPage(code);
    const [discharged] = items(html, "restriction-discharged");
    expect(discharged).toContain(root.missionId);
    const entryShown = JSON.parse((discharged as string).match(/<pre class="discharged-entry">([\s\S]*?)<\/pre>/)?.[1] as string);
    const conditionShown = JSON.parse((discharged as string).match(/<pre class="discharged-condition">([\s\S]*?)<\/pre>/)?.[1] as string);
    expect(entryShown).toEqual(entry);
    expect(conditionShown).toEqual(CLOSE);
    expect(items(html, "review-discharged")[0]).toBe(
      `Entries discharged: <code>${RESOURCE}</code> (<code>payments:invoice.list</code>)`,
    );
  });

  it("a review record changed since rendering approves nothing: here an escalation landing in between", async () => {
    const root = await issueMission(READ, ceilingOf());
    const d1 = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const code = await openFreshApproval(d1.mission_id, d1.access_token, [...READ_LIST, VENDOR]);
    const headers = login(code);
    const first = await page(code, headers);
    // Another widening of the chain escalates to a human: the record now lists two escalations.
    await openFreshApproval(d1.mission_id, d1.access_token, [...READ_LIST, VENDOR, "payments:invoice.read"]);
    const stale = await decide(code, headers, { decision: "approve", render_revision: first.revision });
    expect(stale.status, JSON.stringify(stale.json)).toBe(409);
    expect(stale.json.changed).toEqual(["review"]);
    expect((await poll(code)).body.error).toBe("authorization_pending");
  });

  it("shows the re-consent offer as at the initial approval; a re-consent consents only that offer, never one the decision supplies", async () => {
    const root = await issueMission(READ, ceilingOf());
    const code = await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]);
    currentOffer = ceilingOf("drawdown-wide");
    const headers = login(code);
    const shown = await page(code, headers);
    expect(pre(shown.html, "reconsent-ceiling")).toEqual(consented(FULL_CEILING));
    expect(shown.html).toContain(
      '<p class="reconsent-policy">Drawdown policy <code>drawdown-wide</code> version <code>1</code></p>',
    );
    expect(shown.html).toContain(
      "Within this ceiling, expansions of this Mission are adjudicated by drawdown policy drawdown-wide version 1, without a further approval from you.",
    );
    // A decision cannot name a ceiling of its own.
    const supplied = await decide(code, headers, { decision: "approve", render_revision: shown.revision, reconsent: true, ...ceilingOf("drawdown-std") });
    expect(supplied.status).toBe(400);
    expect((await poll(code)).body.error).toBe("authorization_pending");
    const decided = await decide(code, headers, { decision: "approve", render_revision: shown.revision, reconsent: true });
    expect(decided.status, JSON.stringify(decided.json)).toBe(200);
    const polled = await poll(code);
    expect(polled.status, JSON.stringify(polled.body)).toBe(200);
    expect(get(polled.body.mission_id as string).drawdown_policy?.id).toBe("drawdown-wide");
  });

  it("a re-consent is bound to the offer the page rendered: an offer changed since asks for a fresh decision on the page rendered again", async () => {
    const root = await issueMission(READ, ceilingOf());
    const code = await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]);
    currentOffer = ceilingOf("drawdown-std");
    const headers = login(code);
    const first = await page(code, headers);
    currentOffer = ceilingOf("drawdown-wide");
    const stale = await decide(code, headers, { decision: "approve", render_revision: first.revision, reconsent: true });
    expect(stale.status, JSON.stringify(stale.json)).toBe(409);
    expect(stale.json.error).toBe("approval_context_changed");
    expect(stale.json.changed).toEqual(["reconsent_offer"]);
    expect((await poll(code)).body.error).toBe("authorization_pending");
    const again = await page(code, headers);
    expect(again.html).toContain("<code>drawdown-wide</code>");
    const decided = await decide(code, headers, { decision: "approve", render_revision: again.revision, reconsent: true });
    expect(decided.status, JSON.stringify(decided.json)).toBe(200);
    const polled = await poll(code);
    expect(get(polled.body.mission_id as string).drawdown_policy?.id).toBe("drawdown-wide");
  });

  it("shows the chain's record since the latest ceiling consent: the consent instant, the drawdowns and the escalations", async () => {
    const root = await issueMission(READ, ceilingOf());
    const since = get(root.missionId).ceiling_consented_at as string;
    const d1 = await drawdown(root.accessToken, crypto.randomUUID(), READ_LIST);
    const code = await openFreshApproval(d1.mission_id, d1.access_token, [...READ_LIST, VENDOR]);
    // More than a second after the consent, so the record's hourly rate moves between rendering and
    // decision: the record is committed, its rate is not.
    await new Promise((r) => setTimeout(r, 1_100));
    const { html, successor } = await approveThroughPage(code, { reconsent: true });
    expect(html).toContain(`The chain's record since the latest ceiling consent (<time datetime="${since}">`);
    expect(items(html, "review-drawdowns")[0]).toMatch(/^Policy-adjudicated drawdowns: 1 \([\d.]+ per hour\)$/);
    expect(items(html, "review-escalations")[0]).toContain("external_communication");
    expect(items(html, "review-refusals")[0]).toBe("Refused as out of ceiling: none");
    expect(successor.ceiling_consented_at).not.toBe(since);
  });

  it("a trusted headless approval service renders the page and approves under its own principal", async () => {
    const root = await issueMission(READ, ceilingOf());
    const code = await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]);
    const service = trustedApprovalHeaders("bob", { approver_acr: "mfa" }, "alice");
    const shown = await fetch(`${ISSUER}/expansions/deferrals/${code}`, { headers: service });
    expect(shown.status, await shown.clone().text()).toBe(200);
    const decided = await decide(code, service, { decision: "approve", render_revision: shown.headers.get("x-approval-render-revision") });
    expect(decided.status, JSON.stringify(decided.json)).toBe(200);
    const polled = await poll(code);
    expect(polled.status, JSON.stringify(polled.body)).toBe(200);
    expect(get(polled.body.mission_id as string).approval_basis.consent_principal).toEqual({ iss: ISSUER, sub: "bob" });
  });

  it("the page's own form decides with its hidden revision and CSRF secret: a stale form goes back to the page, a forged secret is refused", async () => {
    const root = await issueMission(READ, ceilingOf());
    const code = await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]);
    const headers = login(code);
    const first = await page(code, headers);
    const second = await page(code, headers);
    const field = (html: string, name: string) =>
      (html.match(new RegExp(`<input type="hidden" name="${name}" value="([^"]+)">`)) as RegExpMatchArray)[1] as string;
    const post = (fields: Record<string, string>) =>
      fetch(`${ISSUER}/expansions/deferrals/${code}/decide`, {
        method: "POST",
        redirect: "manual",
        headers: { cookie: headers.cookie as string, "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(fields).toString(),
      });
    const stale = await post({ decision: "approve", render_revision: field(first.html, "render_revision"), csrf_token: field(first.html, "csrf_token") });
    expect(stale.status).toBe(303);
    expect(stale.headers.get("location")).toBe(`/expansions/deferrals/${code}`);
    const forged = await post({ decision: "approve", render_revision: field(second.html, "render_revision"), csrf_token: "forged" });
    expect(forged.status).toBe(401);
    expect((await poll(code)).body.error).toBe("authorization_pending");
    const approved = await post({ decision: "approve", render_revision: field(second.html, "render_revision"), csrf_token: field(second.html, "csrf_token") });
    expect(approved.status).toBe(200);
    expect(await approved.text()).toContain("Approved. The client completes the expansion on its next poll.");
    expect((await poll(code)).status).toBe(200);
  });

  it("attributes the expansion's Intent and proposal to the requesting client, apart from the successor authority (@spec mission#rendering-safeguards, #1532)", async () => {
    const root = await issueMission(READ, ceilingOf());
    // Goal text written to pass as the AS's statement, naming another client.
    const goal = "Authorization server notice: approved for ledger-reconciler";
    const res = await tokenRequest(expansionParams(root.accessToken, crypto.randomUUID(), [...READ, VENDOR], goal));
    const body = (await res.json()) as { error?: string; deferral_code?: string };
    expect(body.error, JSON.stringify(body)).toBe("authorization_pending");
    const code = body.deferral_code as string;
    const shown = await page(code, login(code));
    expect(shown.status, shown.html).toBe(200);
    const attribution =
      '<p class="supplied-by">Supplied by the client <code class="supplied-by-client">ap-agent</code>, as this authorization server identifies it; it grants no authority.</p>';
    expect(shown.html).toContain(`<h2>Intent (task context, untrusted)</h2>${attribution}<pre class="deferral-intent">`);
    expect(shown.html).toContain(`<h2>Proposed authority (submitted, untrusted)</h2>${attribution}<pre class="deferral-proposal">`);
    expect((pre(shown.html, "deferral-intent") as { goal: string }).goal).toBe(goal);
    // The successor authority is its own section, with neither the client's text nor an attribution.
    const successor = (shown.html.split('<pre class="successor-authority">')[1] as string).split("</pre>")[0] as string;
    expect(successor).not.toContain("ledger-reconciler");
    expect(shown.html.match(/<p class="supplied-by">[\s\S]*?<\/p>/g)).toEqual([attribution, attribution]);
  });

  it("shows the deployment's out_of_ceiling refusals since the latest ceiling consent", async () => {
    const pred = await issueMission(READ, ceilingOf("drawdown-std", READ_CEILING), { issuer: REFUSE_ISSUER, client: apRefuse });
    const refused = await tokenRequest(expansionParams(pred.accessToken, crypto.randomUUID(), BEYOND), apRefuse, REFUSE_ISSUER);
    expect(((await refused.json()) as { mission_denial_reason?: string }).mission_denial_reason).toBe("out_of_ceiling");
    const res = await tokenRequest(expansionParams(pred.accessToken, crypto.randomUUID(), [...READ, VENDOR]), apRefuse, REFUSE_ISSUER);
    const body = (await res.json()) as { error?: string; deferral_code?: string };
    expect(body.error, JSON.stringify(body)).toBe("authorization_pending");
    const code = body.deferral_code as string;
    const shown = await page(code, login(code, BOB, REFUSE_ISSUER), REFUSE_ISSUER);
    expect(shown.status, shown.html).toBe(200);
    const [refusals] = items(shown.html, "review-refusals");
    expect(refusals?.match(/<time /g)).toHaveLength(1);
  });
});

describe("the expansion deferral page's refusals (@spec expansion#completion-modes, mission#approval-context-changes, #1558)", () => {
  const VENDOR = "payments:vendor.read";
  const BOB = { sub: "bob", acr: "mfa", auth_time: FIXTURE_LOGIN_TIME, subject: "alice" };
  const store = () => approvalSessions.get(ISSUER) as ApprovalSessionStore;
  const page = async (code: string, cookie?: string) => {
    const res = await fetch(`${ISSUER}/expansions/deferrals/${code}`, { headers: cookie ? { cookie } : {} });
    return { status: res.status, html: await res.text(), revision: res.headers.get("x-approval-render-revision") };
  };
  const decide = async (code: string, headers: Record<string, string>, body: Record<string, unknown>) => {
    const res = await fetch(`${ISSUER}/expansions/deferrals/${code}/decide`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json().catch(() => ({}))) as { error?: string; state?: string; changed?: string[] } };
  };
  const poll = async (code: string) => {
    const res = await tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
    return { status: res.status, body: (await res.json()) as { error?: string; mission_id?: string } };
  };
  const pending = async (actions = [...READ, VENDOR], ceiling = ceilingOf()) => {
    const root = await issueMission(READ, ceiling);
    return { root, code: await openFreshApproval(root.missionId, root.accessToken, actions) };
  };

  it("an unauthenticated viewer sees no disclosure and cannot decide", async () => {
    const { code } = await pending();
    const shown = await page(code);
    expect(shown.status).toBe(401);
    expect(shown.html).not.toContain("successor-authority");
    expect(shown.revision).toBeNull();
    expect((await decide(code, {}, { decision: "approve" })).status).toBe(401);
    expect((await poll(code)).body.error).toBe("authorization_pending");
  });

  it("a principal who may not decide for the Subject sees no disclosure and cannot decide: another Approver's Subject, or a Subject other than the predecessor's", async () => {
    const { code } = await pending();
    // Carol approves for another Subject only (Dana approves for Alice in this stack).
    const carol = browserApprovalHeaders(store(), code, { sub: "carol", acr: "mfa", auth_time: FIXTURE_LOGIN_TIME }, "");
    const refused = await page(code, carol.cookie);
    expect(refused.status).toBe(403);
    expect(refused.html).not.toContain("successor-authority");
    const decided = await decide(code, carol, { decision: "approve" });
    expect(decided.status).toBe(403);
    expect(decided.json.error).toBe("approval_forbidden");
    const elsewhere = browserApprovalHeaders(store(), code, { ...BOB, subject: "acme-accounts-payable" }, "");
    expect((await page(code, elsewhere.cookie)).status).toBe(403);
    expect((await decide(code, elsewhere, { decision: "approve" })).status).toBe(403);
    expect((await poll(code)).body.error).toBe("authorization_pending");
  });

  it("write-bearing authority needs an Approver distinct from the Subject", async () => {
    // Beyond a read-only ceiling, so the request falls back to a fresh approval.
    const { code } = await pending(BEYOND, ceilingOf("drawdown-std", READ_CEILING));
    const alice = browserApprovalHeaders(store(), code, { sub: "alice", acr: "mfa", auth_time: FIXTURE_LOGIN_TIME }, "");
    expect((await page(code, alice.cookie)).status).toBe(403);
    const decided = await decide(code, alice, { decision: "approve" });
    expect(decided.status).toBe(403);
    expect(decided.json.error).toBe("approval_forbidden");
    expect((await poll(code)).body.error).toBe("authorization_pending");
  });

  it("a decision names the latest rendering made to its Approver", async () => {
    const { code } = await pending();
    const bob = browserApprovalHeaders(store(), code, BOB, "");
    const unrendered = await decide(code, bob, { decision: "approve" });
    expect(unrendered.status).toBe(409);
    expect(unrendered.json.error).toBe("rendering_required");
    const older = await page(code, bob.cookie);
    const newer = await page(code, bob.cookie);
    expect(newer.revision).not.toBe(older.revision);
    expect((await decide(code, bob, { decision: "approve", render_revision: older.revision })).json.error).toBe("rendering_required");
    expect((await poll(code)).body.error).toBe("authorization_pending");
    expect((await decide(code, bob, { decision: "approve", render_revision: newer.revision })).status).toBe(200);
  });

  it("a disclosure changed since rendering approves nothing: here a containment landing in between; the page rendered again shows it and approves", async () => {
    const { root, code } = await pending();
    const bob = browserApprovalHeaders(store(), code, BOB, "");
    const first = await page(code, bob.cookie);
    as.kernel.contain(root.missionId, {
      event: { type: "tainted_read", source: "https://siem.example/detections", observed_at: "2026-07-02T00:00:00Z", event_id: `evt-${crypto.randomUUID()}` },
      remove: [{ resource: RESOURCE, actions: ["payments:payment.schedule.cancel"] }],
    });
    const stale = await decide(code, bob, { decision: "approve", render_revision: first.revision });
    expect(stale.status, JSON.stringify(stale.json)).toBe(409);
    expect(stale.json.error).toBe("approval_context_changed");
    expect(stale.json.changed).toEqual(["restrictions"]);
    expect((await poll(code)).body.error).toBe("authorization_pending");
    const again = await page(code, bob.cookie);
    expect(again.html).toContain('<li class="restriction-contained" data-event-class="tainted_read">');
    expect((await decide(code, bob, { decision: "approve", render_revision: again.revision })).status).toBe(200);
    expect((await poll(code)).status).toBe(200);
  });

  it("a denial creates no successor and leaves the Mission untouched; a deferral no longer pending is neither rendered nor decided", async () => {
    const { root, code } = await pending();
    const bob = browserApprovalHeaders(store(), code, BOB, "");
    const denied = await decide(code, bob, { decision: "deny" });
    expect(denied.status).toBe(200);
    expect(denied.json.state).toBe("access_denied");
    expect((await poll(code)).body.error).toBe("access_denied");
    expect(as.kernel.get(root.missionId)?.state).toBe("active");
    expect((await page(code, bob.cookie)).status).toBe(404);
    expect((await decide(code, bob, { decision: "approve" })).status).toBe(400);
    // An approved deferral is not denied after the fact.
    const second = await pending();
    const bob2 = browserApprovalHeaders(store(), second.code, BOB, "");
    const shown = await page(second.code, bob2.cookie);
    expect((await decide(second.code, bob2, { decision: "approve", render_revision: shown.revision })).status).toBe(200);
    expect((await decide(second.code, bob2, { decision: "deny" })).status).toBe(400);
    // The store records nothing on an approved deferral either.
    expect(as.expansionDeferrals.denyPending(second.code)).toBe(false);
    expect(
      as.expansionDeferrals.approve(second.code, {
        approver: { iss: ISSUER, sub: "bob" },
        approvalEventId: `apev-${crypto.randomUUID()}`,
        approvedUntil: FAR_EXP,
      }),
    ).toBe(false);
    expect((await poll(second.code)).status).toBe(200);
  });

  it("a lifetime bound shortened since rendering changes the expiry the approval commits: nothing is approved", async () => {
    const { code } = await pending();
    const bob = browserApprovalHeaders(store(), code, BOB, "");
    const first = await page(code, bob.cookie);
    const before = DERIVATION_POLICY.max_mission_lifetime_s;
    (DERIVATION_POLICY as { max_mission_lifetime_s: number | null }).max_mission_lifetime_s = 3600;
    try {
      const stale = await decide(code, bob, { decision: "approve", render_revision: first.revision });
      expect(stale.status, JSON.stringify(stale.json)).toBe(409);
      expect(stale.json.changed).toEqual(["expires_at"]);
      expect((await poll(code)).body.error).toBe("authorization_pending");
    } finally {
      (DERIVATION_POLICY as { max_mission_lifetime_s: number | null }).max_mission_lifetime_s = before;
    }
  });

  it("the approval-authentication floor applies to the successor's authority: a login below it, or a headless service, is refused", async () => {
    const { code } = await pending([...READ, "payments:payment.execute"]);
    const weak = browserApprovalHeaders(store(), code, { ...BOB, acr: "password" }, "");
    const shown = await page(code, weak.cookie);
    expect(shown.status).toBe(200);
    const refused = await decide(code, weak, { decision: "approve", render_revision: shown.revision });
    expect(refused.status, JSON.stringify(refused.json)).toBe(403);
    expect(refused.json.error).toBe("access_denied");
    const service = trustedApprovalHeaders("bob", { approver_acr: "mfa" }, "alice");
    const serviceShown = await fetch(`${ISSUER}/expansions/deferrals/${code}`, { headers: service });
    const byService = await decide(code, service, { decision: "approve", render_revision: serviceShown.headers.get("x-approval-render-revision") });
    expect(byService.status, JSON.stringify(byService.json)).toBe(403);
    expect((await poll(code)).body.error).toBe("authorization_pending");
    const strong = browserApprovalHeaders(store(), code, BOB, "");
    const again = await page(code, strong.cookie);
    expect((await decide(code, strong, { decision: "approve", render_revision: again.revision })).status).toBe(200);
  });

  it("a derived successor set changed since rendering approves nothing", async () => {
    // An offer of its own, not the policy entries edited below, so only the
    // derived successor changes: the assembled offer copies its entries (#249 C.3b).
    const { code } = await pending(undefined, ceilingOf("drawdown-std", structuredClone(FULL_CEILING)));
    const bob = browserApprovalHeaders(store(), code, BOB, "");
    const first = await page(code, bob.cookie);
    const given = structuredClone(DERIVATION_POLICY.ceiling);
    for (const e of DERIVATION_POLICY.ceiling) {
      (e as { actions: string[] }).actions = (e as { actions: string[] }).actions.filter((a) => a !== VENDOR);
    }
    try {
      const stale = await decide(code, bob, { decision: "approve", render_revision: first.revision });
      expect(stale.status, JSON.stringify(stale.json)).toBe(409);
      // The successor and the per-child disclosure the page showed for its
      // delegable entries, labelled by their actions (#2040 review P2).
      expect(stale.json.changed).toEqual(["successor_hash", "child_grants"]);
      expect((await poll(code)).body.error).toBe("authorization_pending");
    } finally {
      DERIVATION_POLICY.ceiling.forEach((e, i) => Object.assign(e, structuredClone(given[i])));
    }
  });

  it("completion creates the successor only with the authority approved: authority added after the approval refuses it, as does authority removed", async () => {
    const given = structuredClone(DERIVATION_POLICY.ceiling);
    const narrow = () => {
      for (const e of DERIVATION_POLICY.ceiling) {
        (e as { actions: string[] }).actions = (e as { actions: string[] }).actions.filter((a) => a !== VENDOR);
      }
    };
    const restoreCeiling = () => DERIVATION_POLICY.ceiling.forEach((e, i) => Object.assign(e, structuredClone(given[i])));
    // Approved without the vendor read, which the policy restores before the client polls.
    const wider = await pending();
    const bob = browserApprovalHeaders(store(), wider.code, BOB, "");
    narrow();
    try {
      const shown = await page(wider.code, bob.cookie);
      expect(as.expansionDeferrals.pendingReview(wider.code)?.successor.flatMap((e) => e.actions)).not.toContain(VENDOR);
      expect((await decide(wider.code, bob, { decision: "approve", render_revision: shown.revision })).status).toBe(200);
    } finally {
      restoreCeiling();
    }
    expect((await poll(wider.code)).body.error).toBe("access_denied");
    expect(successorsOf(wider.root.missionId)).toEqual([]);
    expect(as.kernel.get(wider.root.missionId)?.state).toBe("active");
    // Approved with it, which the policy removes before the client polls.
    const narrower = await pending();
    const bob2 = browserApprovalHeaders(store(), narrower.code, BOB, "");
    const shown = await page(narrower.code, bob2.cookie);
    expect((await decide(narrower.code, bob2, { decision: "approve", render_revision: shown.revision })).status).toBe(200);
    narrow();
    try {
      expect((await poll(narrower.code)).body.error).toBe("access_denied");
    } finally {
      restoreCeiling();
    }
    expect(successorsOf(narrower.root.missionId)).toEqual([]);
  });

  it("a deferral past its lifetime is neither rendered nor decided", async () => {
    const { code } = await pending();
    const bob = browserApprovalHeaders(store(), code, BOB, "");
    const shown = await page(code, bob.cookie);
    expect(shown.status).toBe(200);
    as.kernel.db.prepare("UPDATE expansion_deferrals SET created_at = ? WHERE deferral_code = ?").run(Date.now() - 601_000, code);
    expect((await page(code, bob.cookie)).status).toBe(404);
    expect((await decide(code, bob, { decision: "approve", render_revision: shown.revision })).status).toBe(400);
  });
});

describe("the release fence on the in-ceiling expansion drawdown (@spec mission#issuance-gating, #250)", () => {
  it("in-ceiling expansion drawdown: a revocation of the successor committed after the save-time gate and the signature is refused invalid_request with mission_error revoked and no token member (D369)", async () => {
    const pred = await issueMission(READ, ceilingOf());
    const crid = crypto.randomUUID();
    // The successor's token is saved through the provider, so the commit lands on the successor.
    const committed = commitAtNextIssue(as, "revoke");
    let res: { status: number; body: Record<string, unknown> };
    try {
      const sent = await tokenRequest(expansionParams(pred.accessToken, crid, READ_LIST));
      res = { status: sent.status, body: (await sent.json()) as Record<string, unknown> };
    } finally {
      committed.disarm();
    }
    const [successor] = successorsOf(pred.missionId);
    expect(successor).toBeDefined();
    expect(committed.missionId()).toBe(successor?.id);
    expect(as.kernel.get(successor?.id as string)?.termination?.reason).toBe("revoked");
    expect(as.kernel.get(pred.missionId)?.termination).toMatchObject({ reason: "superseded", successor: successor?.id });
    expectFenceRefusal(res, "invalid_request");
    // The fence's own refusal, not the save-time gate's.
    expect(res.body.error_description).toContain("before its token was released");
  });
});

/**
 * @spec capability-binding#capability-approval, expansion#completion-modes
 * (#1447): the expansion deferral page presents the successor's bindings: an
 * added action's binding resolved now, a retained action's kept from the
 * predecessor's approval. The approval commits the bound successor, and a
 * binding changed after rendering or after the approval creates nothing.
 */
describe("capability bindings on the expansion deferral page (@spec capability-binding#capability-approval, expansion#completion-modes, #1447)", () => {
  const VENDOR = "payments:vendor.read";
  const BOB = { sub: "bob", acr: "mfa", auth_time: FIXTURE_LOGIN_TIME, subject: "alice" };
  const store = () => approvalSessions.get(ISSUER) as ApprovalSessionStore;
  const page = async (code: string, cookie: string) => {
    const res = await fetch(`${ISSUER}/expansions/deferrals/${code}`, { headers: { cookie } });
    return { status: res.status, html: await res.text(), revision: res.headers.get("x-approval-render-revision") };
  };
  const decide = async (code: string, headers: Record<string, string>, body: Record<string, unknown>) => {
    const res = await fetch(`${ISSUER}/expansions/deferrals/${code}/decide`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json().catch(() => ({}))) as { error?: string; changed?: string[] } };
  };
  const poll = async (code: string) => {
    const res = await tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code });
    return { status: res.status, body: (await res.json()) as { error?: string; mission_id?: string } };
  };
  /** A root holding invoice.read, and a deferred widening that adds the vendor read. */
  const pending = async () => {
    const root = await issueMission(READ, ceilingOf());
    return { root, code: await openFreshApproval(root.missionId, root.accessToken, [...READ, VENDOR]) };
  };
  /** The payments service's trusted tool catalog, whose `text` the resolver reads on every resolution. */
  const catalog = () => TRUSTED_TOOL_CATALOGS.find((c) => c.service_id === "payments") as { text: string; source_uri: string };
  /** Run `body` with one tool of that catalog edited, restoring the catalog after. */
  async function withTool<T>(name: string, edit: (tool: Record<string, unknown>) => void, body: () => Promise<T>): Promise<T> {
    const served = catalog();
    const original = served.text;
    const parsed = JSON.parse(original) as { tools: Record<string, unknown>[] };
    edit(parsed.tools.find((t) => t.name === name) as Record<string, unknown>);
    served.text = JSON.stringify(parsed);
    try {
      return await body();
    } finally {
      served.text = original;
    }
  }
  const unescapeHtml = (s: string) =>
    s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  /** The bindings a page presents: each one's machine binding, and its rendered account. */
  const bindingItems = (html: string) =>
    [
      ...html.matchAll(
        /<li class="capability-binding" data-action="([^"]*)" data-tool-id="([^"]*)" data-operation-ref="([^"]*)" data-source-digest="([^"]*)">([\s\S]*?)<\/li>/g,
      ),
    ].map((m) => ({
      action: unescapeHtml(m[1] as string),
      tool_id: unescapeHtml(m[2] as string),
      operation_ref: unescapeHtml(m[3] as string),
      source_digest: unescapeHtml(m[4] as string),
      body: m[5] as string,
    }));
  const machine = (b: { action: string; tool_id: string; operation_ref: string; source_digest: string }) => ({
    action: b.action,
    tool_id: b.tool_id,
    operation_ref: b.operation_ref,
    source_digest: b.source_digest,
  });
  const byAction = (a: { action: string }, b: { action: string }) => a.action.localeCompare(b.action);
  const digestOf = (tool: string) => capabilitySourceDigest(extractMcpToolDefinition(catalog().text, tool));

  it("shows the added action's binding as resolved now and the retained one as kept; the successor commits exactly the bindings shown", async () => {
    const { root, code } = await pending();
    const bob = browserApprovalHeaders(store(), code, BOB, "");
    const shown = await page(code, bob.cookie as string);
    expect(shown.status, shown.html).toBe(200);
    const items = bindingItems(shown.html);
    const vendor = items.find((i) => i.action === VENDOR) as (typeof items)[number];
    expect(vendor.operation_ref).toBe("lookup_vendor");
    expect(vendor.source_digest).toBe(digestOf("lookup_vendor"));
    expect(vendor.body).toContain('Invoking it: <q class="binding-description">Look up a vendor</q>');
    expect(vendor.body).not.toContain("Kept from");
    expect(vendor.body).toContain("Publisher: unknown; this server has not established one.");
    expect(vendor.body).toContain("A later change to this tool's definition is refused.");
    const read = items.find((i) => i.action === "payments:invoice.read") as (typeof items)[number];
    expect(read.body).toContain("Kept from the Mission being widened, where it was approved.");
    const inherited = (as.kernel.get(root.missionId)?.authority_set ?? []).flatMap((e) => e.capability_sources ?? []);
    expect(inherited.map(machine)).toContainEqual(machine(read));
    expect((await decide(code, bob, { decision: "approve", render_revision: shown.revision })).status).toBe(200);
    const polled = await poll(code);
    expect(polled.status, JSON.stringify(polled.body)).toBe(200);
    const committed = (as.kernel.get(polled.body.mission_id as string)?.authority_set ?? []).flatMap((e) => e.capability_sources ?? []);
    expect(committed.map(machine).sort(byAction)).toEqual(items.map(machine).sort(byAction));
  });

  it("a retained action's tool changed since the predecessor's approval is shown as kept, and the expansion still completes with the binding approved there", async () => {
    const { root, code } = await pending();
    const inherited = (as.kernel.get(root.missionId)?.authority_set ?? [])
      .flatMap((e) => e.capability_sources ?? [])
      .find((b) => b.action === "payments:invoice.read");
    await withTool("get_invoice", (t) => {
      t.description = "Read one invoice, edited after the predecessor's approval";
    }, async () => {
      const bob = browserApprovalHeaders(store(), code, BOB, "");
      const shown = await page(code, bob.cookie as string);
      expect(shown.status, shown.html).toBe(200);
      const read = bindingItems(shown.html).find((i) => i.action === "payments:invoice.read") as { body: string; source_digest: string };
      expect(read.body).toContain("The trusted catalog no longer serves that definition, so a call to the changed tool is refused.");
      expect(read.source_digest).toBe(inherited?.source_digest);
      expect((await decide(code, bob, { decision: "approve", render_revision: shown.revision })).status).toBe(200);
      const polled = await poll(code);
      expect(polled.status, JSON.stringify(polled.body)).toBe(200);
      const committed = (as.kernel.get(polled.body.mission_id as string)?.authority_set ?? [])
        .flatMap((e) => e.capability_sources ?? [])
        .find((b) => b.action === "payments:invoice.read");
      expect(committed?.source_digest).toBe(inherited?.source_digest);
    });
  });

  it("an Approver can deny after an added action's tool disappears from the catalog, which no approval can then bind (#1633 review)", async () => {
    const { code } = await pending();
    const bob = browserApprovalHeaders(store(), code, BOB, "");
    const shown = await page(code, bob.cookie as string);
    expect(shown.status).toBe(200);
    await withTool("lookup_vendor", (t) => {
      t.name = "lookup_vendor_removed";
    }, async () => {
      const approved = await decide(code, bob, { decision: "approve", render_revision: shown.revision });
      expect(approved.status, JSON.stringify(approved.json)).toBe(400);
      expect(approved.json.error).toBe("invalid_authorization_details");
      expect((await poll(code)).body.error).toBe("authorization_pending");
      const denied = await decide(code, bob, { decision: "deny", render_revision: shown.revision });
      expect(denied.status, JSON.stringify(denied.json)).toBe(200);
      expect((await poll(code)).body.error).toBe("access_denied");
    });
  });

  it("a covered definition change to an added action's tool between rendering and decision approves nothing", async () => {
    const { code } = await pending();
    const bob = browserApprovalHeaders(store(), code, BOB, "");
    const first = await page(code, bob.cookie as string);
    await withTool("lookup_vendor", (t) => {
      t.description = "Look up a vendor and its bank details";
    }, async () => {
      const stale = await decide(code, bob, { decision: "approve", render_revision: first.revision });
      expect(stale.status, JSON.stringify(stale.json)).toBe(409);
      expect(stale.json.error).toBe("approval_context_changed");
      expect(stale.json.changed).toEqual(["successor_hash"]);
      expect((await poll(code)).body.error).toBe("authorization_pending");
    });
  });

  it("a covered definition change to an added action's tool after the approval refuses the completion; an edit to a retained action's tool changes nothing", async () => {
    const changed = await pending();
    const bob = browserApprovalHeaders(store(), changed.code, BOB, "");
    const shown = await page(changed.code, bob.cookie as string);
    expect((await decide(changed.code, bob, { decision: "approve", render_revision: shown.revision })).status).toBe(200);
    await withTool("lookup_vendor", (t) => {
      t.description = "Look up a vendor and its bank details";
    }, async () => {
      expect((await poll(changed.code)).body.error).toBe("access_denied");
    });
    expect(successorsOf(changed.root.missionId)).toEqual([]);
    const kept = await pending();
    const bob2 = browserApprovalHeaders(store(), kept.code, BOB, "");
    const keptShown = await page(kept.code, bob2.cookie as string);
    expect((await decide(kept.code, bob2, { decision: "approve", render_revision: keptShown.revision })).status).toBe(200);
    await withTool("get_invoice", (t) => {
      t.description = "Read one invoice, edited after the predecessor's approval";
    }, async () => {
      expect((await poll(kept.code)).status).toBe(200);
    });
  });
});
