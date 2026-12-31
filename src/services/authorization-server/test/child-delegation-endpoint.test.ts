/**
 * @spec draft-mcguinness-oauth-mission-child-delegation (#child-creation,
 * #child-client-identity, #request-processing, #discovery)
 *
 * Child Mission creation wired onto the real OAuth surface as an RFC 8693 token
 * exchange. The parent presents its Mission-bound ACCESS token as `subject_token`
 * (`subject_token_type` = access_token) at the /token endpoint under
 * grant_type=token-exchange with requested_token_type=jwt, authenticating with
 * private_key_jwt and proving possession with a DPoP proof over that token's OWN
 * confirmation key. The AS resolves the Parent Mission FROM `subject_token` (the
 * token selects the Mission; `parent` is a non-authoritative cross-check),
 * verifies possession, runs createChildMission, and returns the child-bound RFC
 * 7523 JWT authorization grant. A reusable bearer refresh credential MUST NOT
 * carry possession (#448). Covered here:
 *   - happy path: a Child Mission is created; the assertion carries the
 *     `mission.parent` lineage and an `authority_hash` over the CHILD set;
 *   - an UNauthenticated creation request is rejected by client auth;
 *   - parent cross-check != the Mission resolved from subject_token -> parent_mismatch;
 *   - a refresh token as subject_token -> invalid_request (#448 possession rule);
 *   - the parent access token is not consumed and child creation is NON-derivation;
 *   - possession: a wrong-key DPoP proof / a missing DPoP proof are refused;
 *   - discovery advertises mission_child_delegation_supported;
 *   - PR4b: the child actor (a registered OAuth client) redeems the child-bound
 *     assertion AS ITSELF at /token for a DPoP-bound child access token, with the
 *     client_id security gate, lazy Grant binding, and single-derivation gating.
 */

import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { ApprovalSessionStore, GateError } from "../src/index.js";
const FLOOR_SESSIONS = new ApprovalSessionStore();


import { type Server } from "node:http";
import { formatWithOptions } from "node:util";
import { intentHash, type JsonValue } from "@mission/core";
import { CANONICAL_RESOURCE, contractsRequiring, currentContractRef, pinnedToCurrentContract } from "@mission/demo-data";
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
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  asTokenSigningKeyPair,
  BARE_REFUSAL_MEMBERS,
  INVALID_ACTOR_TOKENS,
  INVALID_SUBJECT_TOKENS,
  MTLS_CNF,
  resignWith,
  resignWithCnf,
  tokenRequestOnce,
} from "./subject-possession.helper.js";
import {
  ACCESS_TOKEN_TOKEN_TYPE,
  JWT_TOKEN_TYPE,
  REFRESH_TOKEN_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
} from "../src/adapters/continuation-grant.js";
import { buildAuthorizationServer, type BuiltAs, resolvedAnchors } from "../src/index.js";
import { actorClients, aiAgents } from "./actor-profiles.helper.js";
import {
  commitAtNextIssue,
  commitDuringDrain,
  expectFenceRefusal,
  FENCE_REFUSAL_MEMBERS,
} from "./release-fence.helper.js";

const PORT = 14470;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const PARENT_EXP = "2027-01-01T00:00:00Z";

type DpopKeys = { privateKey: CryptoKey; publicKey: CryptoKey };

const CHILD_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";

let as: BuiltAs;
let asServer: Server;
let clientKey: CryptoKey;
let dpopKeys: DpopKeys;
/** The child actor's confidential-client key + its OWN DPoP key (distinct from the parent's). */
let childClientKey: CryptoKey;
let childDpopKeys: DpopKeys;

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

/**
 * POST /token with private_key_jwt + DPoP, with the mandatory dpop-nonce retry.
 * `sentProofs`, when given, collects every DPoP proof sent.
 */
async function tokenRequest(params: Record<string, string>, sentProofs?: string[]): Promise<Response> {
  const htu = `${ISSUER}/token`;
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> => {
    const proof = await dpopProof(htu, "POST", extra);
    sentProofs?.push(proof);
    return fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: proof },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  };
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

/** private_key_jwt for the child actor client (@spec #child-client-identity). */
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

async function childDpopProof(htu: string, htm: string, extra: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ htu, htm, ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(childDpopKeys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(childDpopKeys.privateKey);
}

/** A child DPoP proof with exactly the given claims beside htu, htm and jti: no `iat` unless `claims` sets one. */
async function childRawProof(claims: Record<string, unknown>): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(childDpopKeys.publicKey) })
    .sign(childDpopKeys.privateKey);
}

/**
 * POST /token as the child actor (private_key_jwt + child DPoP), with the
 * dpop-nonce retry. `makeProof` replaces the default fresh proof (the
 * freshness cases).
 */
async function childTokenRequest(
  params: Record<string, string>,
  makeProof?: (extra: Record<string, unknown>) => Promise<string>,
): Promise<Response> {
  const htu = `${ISSUER}/token`;
  const proof = makeProof ?? ((extra: Record<string, unknown>) => childDpopProof(htu, "POST", extra));
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await childClientAssertion(),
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

const parentAuthority = () => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read", "payments:remittance.send"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

/** A strict subset of the parent authority (narrowed by action; constraints restated). */
const childAuthority = () => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions: ["payments:invoice.read"],
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

/** Full PAR -> approval -> token dance yielding an ACTIVE parent Mission + its refresh token. */
async function issueParentMission(): Promise<{ missionId: string; refreshToken: string; accessToken: string }> {
  const jar = new Map<string, string>();
  const verifier = "child-endpoint-verifier-0123456789-0123456789-0123";
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
  ).toString("base64url");
  // @spec mission#submission-via-par — the wire value is the Submission envelope.
  const intent = JSON.stringify({
    intent: {
      goal: "Pay Acme invoices and send remittance",
      target_resources: [RESOURCE],
      expires_at: PARENT_EXP,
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
      authorization_details: JSON.stringify(parentAuthority()),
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

  const tok = await tokenRequest({
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
    resource: RESOURCE,
  });
  const body = (await tok.json()) as { access_token: string; refresh_token: string };
  const claims = decodeJwt(body.access_token) as { mission: { id: string } };
  return { missionId: claims.mission.id, refreshToken: body.refresh_token, accessToken: body.access_token };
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

/**
 * Create a Child Mission via the RFC 8693 token exchange. `subject_token` is the
 * parent's Mission-bound ACCESS token (bound to `dpopKeys`); possession is proven
 * by a DPoP proof over that SAME key (verifySubjectPossession: presenter jkt ===
 * subject_token cnf.jkt). The parent is resolved FROM `subject_token`; `parent` is
 * a non-authoritative cross-check. No refresh token is involved (#448).
 */
async function createChildViaExchange(fields: {
  subjectToken: string;
  childActor: Record<string, unknown>;
  parent?: string;
  intent?: unknown;
  actorToken?: string;
  sentProofs?: string[];
  /** Send once, with no dpop-nonce retry (a release-fence witness: its injection fires on the first request). */
  once?: boolean;
  /** The proposed child authority; by default `childAuthority()`. */
  authority?: unknown[];
}): Promise<Response> {
  const params: Record<string, string> = {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: fields.subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    // @spec child-delegation#creation-request-id — REQUIRED on every creation.
    creation_request_id: crypto.randomUUID(),
    login_hint: "alice",
    mission_intent: JSON.stringify({
      intent: fields.intent ?? {
        goal: "Extract Acme invoices",
        target_resources: [RESOURCE],
        expires_at: PARENT_EXP,
      },
    }),
    authorization_details: JSON.stringify(fields.authority ?? childAuthority()),
    child_actor: JSON.stringify(fields.childActor),
  };
  if (fields.parent !== undefined) params.parent = fields.parent;
  if (fields.actorToken !== undefined) params.actor_token = fields.actorToken;
  if (fields.once) {
    return tokenRequestOnce(ISSUER, params, await clientAssertion(), await dpopProof(`${ISSUER}/token`, "POST"));
  }
  return tokenRequest(params, fields.sentProofs);
}

let parent: { missionId: string; refreshToken: string };

/** The injected AS token signing key: the possession cases re-sign a real token's claims (#1210). */
let asSigningKey: CryptoKey;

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
  const asSigning = await asTokenSigningKeyPair();
  asSigningKey = asSigning.privateKey;
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true, serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: FLOOR_SESSIONS,
    // subagent-extractor / subagent-invoice-extractor are shipped in config;
    // these are the endpoint suite's additional child actors.
    actorProfiles: aiAgents("subagent-actor-ok", "subagent-other", "subagent-a", "subagent-b"),
    // The actors Child Missions are created for, registered as clients issued
    // refresh tokens, so each child receives the refresh form (D1411).
    testClients: actorClients("subagent-extractor", "subagent-actor-ok", "subagent-other", "subagent-a", "subagent-b"),
    testTokenSigningJwk: (await exportJWK(asSigning.privateKey)) as JWK,
  });
  asServer = as.provider.listen(PORT);
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  dpopKeys = await generateKeyPair("ES256", { extractable: true });
  childClientKey = (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey;
  childDpopKeys = await generateKeyPair("ES256", { extractable: true });
  parent = await issueParentMission();
});

afterAll(() => {
  asServer?.close();
  controlledClock.restore();
});

describe("child Mission creation on the AS surface (@spec child-delegation#child-creation)", () => {
  it("token exchange (subject_token = parent access token) creates a Child Mission and returns a child-bound grant", async () => {
    const res = await createChildViaExchange({
      subjectToken: parent.accessToken,
      parent: parent.missionId,
      childActor: { sub: "subagent-extractor", sub_profile: "ai_agent" },
    });
    const body = (await res.json()) as {
      access_token?: string;
      issued_token_type?: string;
      token_type?: string;
      mission_id?: string;
      mission_expires_at?: string;
      parent?: { id: string; depth: number };
    };
    expect(res.status, JSON.stringify(body)).toBe(200);
    // @spec #child-creation, RFC 8693 Section 2.2.1 — the response is a
    // token-exchange-shaped issuance: no `grant_type` (a token response never
    // carries one).
    expect(body).not.toHaveProperty("grant_type");
    expect(body.issued_token_type).toBe("urn:ietf:params:oauth:token-type:jwt");
    expect(body.token_type).toBe("N_A");
    expect(body.parent?.id).toBe(parent.missionId);

    // The Child Mission is committed, active, and lineage-linked.
    const child = as.kernel.get(body.mission_id as string);
    expect(child?.state).toBe("active");
    expect(child?.parent?.id).toBe(parent.missionId);
    // @spec mission#grant-binding (issue #647) — the child-creation body, the
    // response that first delivers the new Mission's credential, carries the
    // COMMITTED effective expiry verbatim off the child record.
    expect(body.mission_expires_at).toBe(child?.expires_at);
    // @spec child-delegation#attenuation — and that value is never later than
    // the parent's own expiry.
    expect(Date.parse(child!.expires_at)).toBeLessThanOrEqual(
      Date.parse(as.kernel.get(parent.missionId)!.expires_at),
    );
    // @spec #child-client-identity — client_id == the child actor's sub.
    expect(child?.client_id).toBe("subagent-extractor");

    // @spec #child-client-identity / #parent-member (#702) — the grant
    // reference carries the baseline {id, issuer} plus the child-delegation
    // profile's own `parent` lineage member; the child's authority commitment
    // (over the CHILD set, not the parent's) is record-resident, not a
    // top-level wire member.
    const a = decodeJwt(body.access_token as string) as {
      aud: string;
      sub: string;
      client_id: string;
      mission: { id: string; parent?: { id: string; depth: number } };
    };
    expect(a.aud).toBe(`${ISSUER}/token`);
    // sub = the Mission subject (inherited from the parent); client_id = the child actor.
    expect(a.sub).toBe("alice");
    expect(a.client_id).toBe("subagent-extractor");
    expect(a.mission.id).toBe(body.mission_id);
    expect(Object.keys(a.mission).sort()).toEqual(["id", "issuer", "parent"]);
    expect(a.mission.parent?.id).toBe(parent.missionId);
    expect(a.mission.parent?.depth).toBe(1);
    expect(child?.authority_hash).toMatch(/^sha-256:/);
    const parentRecord = as.kernel.get(parent.missionId);
    expect(child?.authority_hash).not.toBe(parentRecord?.authority_hash);
  });

  it("rejects an unauthenticated creation request at /token (client auth identifies the acting agent; @spec #request-processing step 1)", async () => {
    // No client_assertion: oidc-provider's client-auth middleware rejects BEFORE
    // the token-exchange handler runs (client auth precedes the grant dispatch).
    const res = await fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: parent.accessToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: JWT_TOKEN_TYPE,
      }).toString(),
    });
    const body = (await res.json()) as { error?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    // No client_id and no client_assertion: the client-auth layer rejects before
    // the grant handler (no authentication mechanism was provided).
    expect(body.error).toBe("invalid_request");
  });

  it("parent cross-check != the Mission resolved from subject_token -> parent_mismatch (invalid_grant)", async () => {
    const res = await createChildViaExchange({
      subjectToken: parent.accessToken,
      parent: "msn_not-the-resolved-parent",
      childActor: { sub: "subagent-extractor", sub_profile: "ai_agent" },
    });
    const body = (await res.json()) as { error?: string; mission_denial_reason?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
    // @spec #denial-reasons — the symbolic reason rides in mission_denial_reason.
    expect(body.mission_denial_reason).toBe("parent_mismatch");
  });

  it("a parent that is not active refuses the child-creation exchange with invalid_request and parent_not_active, creating no child (@spec child-delegation#denial-reasons, mission#issuance-gating, #1154)", async () => {
    const revoked = await issueParentMission();
    as.kernel.transition(revoked.missionId, "revoke");
    const missionCountBefore = as.kernel.allMissions().length;
    const res = await createChildViaExchange({
      subjectToken: revoked.accessToken,
      parent: revoked.missionId,
      childActor: { sub: "subagent-extractor", sub_profile: "ai_agent" },
    });
    const body = (await res.json()) as { error?: string; mission_denial_reason?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    // The exchange refuses invalid_request; the parent_mismatch cross-check above keeps invalid_grant.
    expect(body.error).toBe("invalid_request");
    expect(body.mission_denial_reason).toBe("parent_not_active");
    expect(body.access_token).toBeUndefined();
    expect(as.kernel.allMissions().length).toBe(missionCountBefore);
  });

  it("a refresh token as subject_token is rejected (#448: a reusable bearer refresh credential MUST NOT carry possession)", async () => {
    // The load-bearing possession invariant: only the parent's sender-constrained
    // Mission ACCESS token may carry possession. Presenting the parent's refresh
    // token as subject_token is refused at verification order step 1.
    const res = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: parent.refreshToken,
      subject_token_type: REFRESH_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: {
          goal: "Extract Acme invoices",
          target_resources: [RESOURCE],
          expires_at: PARENT_EXP,
        },
      }),
      authorization_details: JSON.stringify(childAuthority()),
      child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
    });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("refresh token");
  });

  it("records a child-creation exchange without its subject_token or DPoP proof in the clear (@spec child-delegation#possession-at-rest, #1619)", async () => {
    // Everything the exchange leaves behind: every row of every kernel table,
    // and whatever the process writes while it runs. A Buffer column is read
    // as text, so a credential stored as bytes is still found.
    const kernelText = (): string =>
      (as.kernel.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>)
        .flatMap(({ name }) => as.kernel.db.prepare(`SELECT * FROM "${name}"`).all() as Array<Record<string, unknown>>)
        .map((row) => Object.values(row).map((v) => (v instanceof Uint8Array ? Buffer.from(v).toString("utf8") : String(v))).join("\u0000"))
        .join("\n");
    const consoleSpies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const writeSpies = [vi.spyOn(process.stdout, "write"), vi.spyOn(process.stderr, "write")];
    const sentProofs: string[] = [];
    let res: Response;
    let output: string;
    try {
      res = await createChildViaExchange({
        subjectToken: parent.accessToken,
        childActor: { sub: "subagent-extractor", sub_profile: "ai_agent" },
        sentProofs,
      });
    } finally {
      // Read the calls before restoring: mockRestore also clears them. Console
      // arguments are rendered as Node logs them, at unlimited depth and length,
      // so a credential inside a logged object is still found; a written chunk
      // is read as text.
      const inspectAll = { depth: Infinity, maxArrayLength: Infinity, maxStringLength: Infinity, breakLength: Infinity };
      output = [
        ...consoleSpies.flatMap((spy) => spy.mock.calls.map((args) => formatWithOptions(inspectAll, ...args))),
        ...writeSpies.flatMap((spy) =>
          spy.mock.calls.map(([chunk]) => (chunk instanceof Uint8Array ? Buffer.from(chunk).toString("utf8") : String(chunk))),
        ),
      ].join("\n");
      for (const spy of [...consoleSpies, ...writeSpies]) spy.mockRestore();
    }
    const body = (await res.json()) as { mission_id?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const stored = kernelText();
    // The scan sees the exchange's own records: the Child Mission it created.
    expect(stored).toContain(body.mission_id as string);
    expect(sentProofs.length).toBeGreaterThan(0);
    // Each credential whole, and its signature segment, the part that makes it one.
    for (const secret of [parent.accessToken, ...sentProofs].flatMap((jws) => [jws, jws.split(".")[2] as string])) {
      expect(stored.includes(secret)).toBe(false);
      expect(output.includes(secret)).toBe(false);
    }
  });

  it("refuses the retired bare-Intent mission_intent shape (the exchange carries the Submission envelope)", async () => {
    const res = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: parent.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      creation_request_id: crypto.randomUUID(),
      login_hint: "alice",
      mission_intent: JSON.stringify({
        goal: "Extract Acme invoices",
        target_resources: [RESOURCE],
        expires_at: PARENT_EXP,
      }),
      authorization_details: JSON.stringify(childAuthority()),
      child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
    });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("bare Mission Intent shape");
  });

  it("refuses presented evidence of an unknown type on the exchange (no types registered)", async () => {
    const res = await tokenRequest({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: parent.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      creation_request_id: crypto.randomUUID(),
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: {
          goal: "Extract Acme invoices",
          target_resources: [RESOURCE],
          expires_at: PARENT_EXP,
        },
        evidence: [{ type: "urn:example:unregistered", assertion: "eyJ" }],
      }),
      authorization_details: JSON.stringify(childAuthority()),
      child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
    });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_mission_intent_evidence");
    expect(body.error_description).toContain("unknown evidence type");
  });

  it("the parent access token is not consumed: two child creations under the same subject_token both succeed, and neither derives the parent (NON-derivation)", async () => {
    // A dedicated parent so this suite's fan-out cannot disturb other tests.
    const p = await issueParentMission();
    const derivBefore = as.kernel.get(p.missionId)?.derivation_count;

    // Two child creations under the SAME parent access token both succeed: the
    // subject_token is a proof of possession, not a single-use credential.
    for (const sub of ["subagent-a", "subagent-b"]) {
      const res = await createChildViaExchange({
        subjectToken: p.accessToken,
        parent: p.missionId,
        childActor: { sub, sub_profile: "ai_agent" },
      });
      expect(res.status, await res.clone().text()).toBe(200);
    }

    // @spec #child-creation NON-derivation: child creation makes a NEW Mission and
    // MUST NOT consume the parent's derivation counter (createChildMission uses the
    // active-state check, not gateDerivation).
    expect(as.kernel.get(p.missionId)?.derivation_count).toBe(derivBefore);
  });

  it("possession: an exchange DPoP proof from a key other than the subject_token cnf is refused (invalid_request)", async () => {
    const wrongDpop = await generateKeyPair("ES256", { extractable: true });
    const res = await tokenRequestWithDpop(wrongDpop, {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: parent.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      // Otherwise valid (step 1's creation_request_id), so possession is what fails.
      creation_request_id: crypto.randomUUID(),
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: {
          goal: "Extract Acme invoices",
          target_resources: [RESOURCE],
          expires_at: PARENT_EXP,
        },
      }),
      authorization_details: JSON.stringify(childAuthority()),
      child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
    });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("confirmation key");
  });

  it("possession: an exchange with no DPoP proof is refused (invalid_dpop_proof)", async () => {
    const res = await fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: parent.accessToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: JWT_TOKEN_TYPE,
        // Otherwise valid (step 1's creation_request_id), so possession is what fails.
        creation_request_id: crypto.randomUUID(),
        login_hint: "alice",
        mission_intent: JSON.stringify({
          intent: {
            goal: "Extract Acme invoices",
            target_resources: [RESOURCE],
            expires_at: PARENT_EXP,
          },
        }),
        authorization_details: JSON.stringify(childAuthority()),
        child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    const body = (await res.json()) as { error?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_dpop_proof");
  });

  it("actor_token (verification step 4): a presenter-key-signed actor_token whose cnf matches the presenter key is carried and the child is created", async () => {
    // Phase 1 CARRIES actor_token; it does NOT restructure the act chain (#433).
    // The actor_token MUST be signed by the presenter's DPoP key and its cnf.jkt
    // MUST equal the presenter key. The acting agent itself is identified by client
    // auth (ap-agent); actor_token is an additional sender-constraint on the key.
    const p = await issueParentMission();
    const jkt = await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey));
    const actorToken = await new SignJWT({ cnf: { jkt } })
      .setProtectedHeader({ alg: "ES256" })
      .setIssuer("ap-agent")
      .setSubject("ap-agent")
      .setIssuedAt()
      .setExpirationTime("2m")
      .sign(dpopKeys.privateKey);
    const res = await createChildViaExchange({
      subjectToken: p.accessToken,
      parent: p.missionId,
      childActor: { sub: "subagent-actor-ok", sub_profile: "ai_agent" },
      actorToken,
    });
    const body = (await res.json()) as { mission_id?: string; error?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.mission_id).toBeTruthy();
  });

  it("actor_token (verification step 4): an actor_token whose cnf is NOT the presenter key is refused (invalid_request)", async () => {
    const otherKey = await generateKeyPair("ES256", { extractable: true });
    const otherJkt = await calculateJwkThumbprint(await exportJWK(otherKey.publicKey));
    // Signed with the PRESENTER key (so verification against the DPoP key succeeds),
    // but naming a DIFFERENT key in cnf -> the sender-constraint check fails.
    const actorToken = await new SignJWT({ cnf: { jkt: otherJkt } })
      .setProtectedHeader({ alg: "ES256" })
      .setIssuer("ap-agent")
      .setSubject("ap-agent")
      .setIssuedAt()
      .setExpirationTime("2m")
      .sign(dpopKeys.privateKey);
    const res = await createChildViaExchange({
      subjectToken: parent.accessToken,
      parent: parent.missionId,
      childActor: { sub: "subagent-extractor", sub_profile: "ai_agent" },
      actorToken,
    });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not sender-constrained to the presenter key");
  });

  it("discovery advertises mission_child_delegation_supported (@spec #discovery)", async () => {
    const res = await fetch(`${ISSUER}/.well-known/openid-configuration`);
    const meta = (await res.json()) as Record<string, unknown>;
    expect(res.status).toBe(200);
    expect(meta.mission_child_delegation_supported).toBe(true);
    // The sibling attenuation member is never advertised: the provider issues
    // no attenuation roots (#897).
    expect(meta).not.toHaveProperty("mission_attenuation_supported");
  });

});

/**
 * @spec child-delegation#child-client-identity, #worked-example — PR4b: the child
 * actor is now a registered OAuth client (subagent-invoice-extractor) and redeems
 * the child-bound RFC 7523 JWT authorization grant AS ITSELF at /token, receiving
 * a DPoP-bound child access token. A dedicated parent isolates these children
 * from the creation-suite's fan-out accounting.
 */
describe("PR4b: child redeems the child-bound grant AS ITSELF at /token (@spec #child-client-identity)", () => {
  let p: { missionId: string; refreshToken: string };
  const remoteJwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));

  /** Create a Child Mission under `p` and return its id + the child-bound assertion. */
  async function makeChild(actor: Record<string, unknown>): Promise<{ missionId: string; assertion: string }> {
    const res = await createChildViaExchange({
      subjectToken: p.accessToken,
      parent: p.missionId,
      childActor: actor,
    });
    const body = (await res.json()) as { mission_id?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    return { missionId: body.mission_id as string, assertion: body.access_token as string };
  }

  beforeAll(async () => {
    p = await issueParentMission();
  });

  it("a child ending inside the token lifetimes gets a child-bound assertion and an access token that expire no later than it (@spec mission#mission-bound-tokens)", async () => {
    const res = await createChildViaExchange({
      subjectToken: p.accessToken,
      parent: p.missionId,
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
      intent: {
        goal: "Extract Acme invoices",
        target_resources: [RESOURCE],
        expires_at: new Date(Date.now() + 60_000).toISOString(), // inside the 300 s lifetimes
      },
    });
    const created = (await res.json()) as { mission_id?: string; access_token?: string };
    expect(res.status, JSON.stringify(created)).toBe(200);
    const childExp = Math.floor(Date.parse(as.kernel.get(created.mission_id as string)?.expires_at as string) / 1000);
    const assertion = decodeJwt(created.access_token as string) as { iat: number; exp: number };
    expect(assertion.exp).toBeLessThanOrEqual(childExp);
    expect(assertion.exp - assertion.iat).toBeLessThan(300);

    const redeemed = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion: created.access_token as string });
    const body = (await redeemed.json()) as { access_token?: string };
    expect(redeemed.status, JSON.stringify(body)).toBe(200);
    const at = decodeJwt(body.access_token as string) as { iat: number; exp: number };
    expect(at.exp).toBeLessThanOrEqual(childExp);
    expect(at.exp - at.iat).toBeLessThan(300);
  });

  it("happy path: child redeems its assertion -> 200 DPoP-bound child token carrying the child mission", async () => {
    const parentGrant = as.kernel.get(p.missionId)?.grant_id as string;
    const { missionId, assertion } = await makeChild({ sub: "subagent-invoice-extractor", sub_profile: "ai_agent" });

    // ADVISOR CHECK 1 (single-gate): derivation_count is 0 pre-redemption.
    expect(as.kernel.get(missionId)?.derivation_count).toBe(0);
    expect(as.kernel.get(missionId)?.grant_id).toBeNull();

    const res = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    const body = (await res.json()) as {
      access_token?: string;
      token_type?: string;
      scope?: string;
      expires_in?: number;
      authorization_details?: unknown;
      error?: string;
      error_description?: string;
    };
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.token_type).toBe("DPoP");
    // @spec mission#scope-projection step 4 — the payments audience consumes
    // authorization_details, so the Mission-bound token carries no `scope`.
    expect(body.scope).toBeUndefined();
    expect(res.headers.get("cache-control")).toContain("no-store");

    // The token is a real, resource-bound JWT (verifies on the AS jwks_uri).
    const jwt = body.access_token as string;
    const { payload } = await jwtVerify(jwt, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    expect(payload.aud).toBe(RESOURCE);
    expect(payload.sub).toBe("alice"); // Mission subject, inherited from the parent
    expect(payload.client_id).toBe("subagent-invoice-extractor"); // the child actor, AS ITSELF

    // cnf.jkt is the CHILD's OWN DPoP key (independently derived, not the parent's).
    const childJkt = await calculateJwkThumbprint(await exportJWK(childDpopKeys.publicKey));
    expect((payload.cnf as { jkt?: string })?.jkt).toBe(childJkt);

    // authorization_details deep-equals the CHILD Authority Set (the record is authoritative).
    const child = as.kernel.get(missionId);
    expect(body.authorization_details).toEqual(child?.authority_set);
    expect(payload.authorization_details).toEqual(child?.authority_set);

    // ADVISOR CHECK 1 (mission-claim presence): the claim MUST be present. It is
    // absent (silently) if the Grant->findByGrant binding is keyed wrong, so this
    // is asserted BEFORE drilling into its members.
    const mission = payload.mission as
      | { id?: string; parent?: { id?: string; depth?: number } }
      | undefined;
    expect(mission, "child mission claim must be present on the token").toBeDefined();
    expect(mission?.id).toBe(missionId);
    // (#702) The claim's top level is exactly {id, issuer, parent}; the
    // child's authority commitment (over the CHILD set, differing from the
    // parent's) is record-resident, not a wire member.
    expect(Object.keys(mission as object).sort()).toEqual(["id", "issuer", "parent"]);
    expect(child?.authority_hash).not.toBe(as.kernel.get(p.missionId)?.authority_hash);
    // The child mission claim carries the parent lineage member.
    expect(mission?.parent?.id).toBe(p.missionId);
    expect(mission?.parent?.depth).toBe(1);

    // ADVISOR CHECK 1 (binding + single gate): findByGrant resolves to THIS child at
    // the moment extraTokenClaims fired (proven by the mission claim above), and the
    // derivation_count incremented EXACTLY ONCE (0 -> 1; no double-gate).
    const boundGrant = as.kernel.get(missionId)?.grant_id as string;
    expect(boundGrant).toBeTruthy();
    expect(as.kernel.findByGrant(boundGrant)?.id).toBe(missionId);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(1);

    // @spec mission#grant-binding-related (#1590): the child's internal grant is its own. It
    // differs from the parent's, the parent's still resolves to the parent, and the index entry
    // names the child. These witness isolation of the AS's records, not a protocol lineage.
    expect(parentGrant).toBeTruthy();
    expect(boundGrant).not.toBe(parentGrant);
    expect(as.kernel.get(p.missionId)?.grant_id).toBe(parentGrant);
    expect(as.kernel.findByGrant(parentGrant)?.id).toBe(p.missionId);
    expect(as.kernel.missionBoundGrants.resolve(boundGrant)?.missionId).toBe(missionId);
  });

  it("an issued child access token's parent member carries the Parent Mission's id, issuer, depth and cascade mode and no authority_hash, which the Child Mission's record keeps (@spec child-delegation#parent-member, commitments#disclosure, #2095)", async () => {
    // Dedicated parent: a child of the shared parent would count against its fan-out.
    const dedicated = await issueParentMission();
    const created = await createChildViaExchange({
      subjectToken: dedicated.accessToken,
      parent: dedicated.missionId,
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    });
    const createdBody = (await created.json()) as { mission_id?: string; access_token?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(200);
    const missionId = createdBody.mission_id as string;
    const assertion = createdBody.access_token as string;
    // The record keeps the Parent Mission's authority commitment.
    const parentRecord = as.kernel.get(dedicated.missionId);
    const recorded = as.kernel.get(missionId)?.parent;
    expect(parentRecord).toBeDefined();
    expect(recorded?.authority_hash).toBe(resolvedAnchors(parentRecord as NonNullable<typeof parentRecord>).authority_hash);

    const res = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    const body = (await res.json()) as { access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const { payload } = await jwtVerify(body.access_token as string, remoteJwks, { issuer: ISSUER, audience: RESOURCE });
    const mission = payload.mission as { parent?: Record<string, unknown> };
    expect(mission.parent?.id).toBe(dedicated.missionId);
    expect(mission.parent?.issuer).toBe(ISSUER);
    expect(mission.parent?.depth).toBe(1);
    expect(mission.parent?.cascade_mode).toBe(recorded?.cascade_mode);
    expect(mission.parent).not.toHaveProperty("authority_hash");
    // Every other recorded member, created_at and delegation_id included when set.
    const { authority_hash: _withheld, ...lineage } = recorded as NonNullable<typeof recorded>;
    expect(payload.mission).toEqual({ id: missionId, issuer: ISSUER, parent: lineage });
    // The record still holds it after the token is issued.
    expect(as.kernel.get(missionId)?.parent?.authority_hash).toBe(recorded?.authority_hash);
  });

  // @spec RFC 9449 Section 4.3 (#1173): the redemption's proof is complete and fresh.
  it("redemption refuses a proof with no iat, a non-numeric iat, or an iat outside the acceptance window; one inside the window is accepted once and its replay refused", async () => {
    const nowS = (): number => Math.floor(Date.now() / 1000);
    const outside = [
      { label: "no iat", claims: {}, description: "DPoP proof has no iat" },
      { label: "a non-numeric iat", claims: { iat: "now" }, description: "invalid DPoP proof" },
      { label: "a boolean iat", claims: { iat: true }, description: "invalid DPoP proof" },
      { label: "a day old", claims: { iat: nowS() - 86_400 }, description: "outside the acceptance window" },
      { label: "past the window", claims: { iat: nowS() - 260 }, description: "outside the acceptance window" },
      { label: "an hour ahead", claims: { iat: nowS() + 3_600 }, description: "outside the acceptance window" },
    ];
    // One child, under a dedicated parent so the block's fan-out is unchanged:
    // a refused proof consumes nothing, and an assertion redeems again through
    // grant reuse, so only the proof decides each case.
    const parent = await issueParentMission();
    const created = await createChildViaExchange({
      subjectToken: parent.accessToken,
      parent: parent.missionId,
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    });
    const createdBody = (await created.json()) as { access_token?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(200);
    const assertion = createdBody.access_token as string;
    for (const { label, claims, description } of outside) {
      const res = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion }, (extra) =>
        childRawProof({ ...claims, ...extra }),
      );
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, label).toBe(400);
      expect(body.error, label).toBe("invalid_dpop_proof");
      expect(body.error_description, label).toContain(description);
      expect(body.access_token, label).toBeUndefined();
    }
    for (const offset of [-230, 50]) {
      let sent = "";
      const ok = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion }, async (extra) => {
        sent = await childRawProof({ iat: nowS() + offset, ...extra });
        return sent;
      });
      expect(ok.status, `iat ${offset}: ${JSON.stringify(await ok.clone().json())}`).toBe(200);
      const replay = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion }, async () => sent);
      const replayBody = (await replay.json()) as { error?: string; error_description?: string };
      expect(replay.status, `iat ${offset}, replayed`).toBe(400);
      expect(replayBody.error, `iat ${offset}, replayed`).toBe("invalid_dpop_proof");
      expect(replayBody.error_description, `iat ${offset}, replayed`).toContain("replayed");
    }
  });

  it("ADVISOR CHECK 2 (reuse branch): the same assertion redeems again via grant reuse (no duplicate Grant)", async () => {
    const { missionId, assertion } = await makeChild({ sub: "subagent-invoice-extractor", sub_profile: "ai_agent" });

    const first = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    const firstBody = (await first.json()) as { access_token?: string };
    expect(first.status, JSON.stringify(firstBody)).toBe(200);
    const grantAfterFirst = as.kernel.get(missionId)?.grant_id as string;
    expect(grantAfterFirst).toBeTruthy();
    expect(as.kernel.get(missionId)?.derivation_count).toBe(1);

    // Redeem the SAME assertion a second time within its lifetime.
    const second = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    const secondBody = (await second.json()) as { access_token?: string };
    expect(second.status, JSON.stringify(secondBody)).toBe(200);

    // Same mission on both tokens; the second went through the record.grant_id REUSE
    // branch (grant_id unchanged -> no duplicate Grant was created).
    const m1 = decodeJwt(firstBody.access_token as string) as { mission: { id: string } };
    const m2 = decodeJwt(secondBody.access_token as string) as { mission: { id: string } };
    expect(m2.mission.id).toBe(m1.mission.id);
    expect(as.kernel.get(missionId)?.grant_id).toBe(grantAfterFirst);
    // Exactly one derivation increment per redemption (no unexpected extra jump).
    expect(as.kernel.get(missionId)?.derivation_count).toBe(2);
  });

  it("ADVISOR CHECK 3 (security gate): a non-named redeemer fails at the client_id-mismatch gate", async () => {
    // A child whose actor is NOT the authenticating client. Creation succeeds
    // (policy's allowed_child_actors matches sub_profile: ai_agent), so the
    // assertion names client_id = "subagent-other".
    const other = await makeChild({ sub: "subagent-other", sub_profile: "ai_agent" });

    // subagent-invoice-extractor (jwt-bearer-allowed -> reaches the handler)
    // presents subagent-other's assertion. This is the load-bearing gate: the
    // authenticated client != the assertion's client_id.
    const res = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion: other.assertion });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
    // Assert THIS gate specifically (several gates return invalid_grant).
    expect(body.error_description).toContain("does not match the authenticated client");
  });

  it("ADVISOR CHECK 3 (parent cannot redeem): the parent client is not even allowed the grant type", async () => {
    // The parent (ap-agent) conveys the child assertion but cannot redeem it. It
    // does not reach the client_id gate: oidc-provider rejects at the client
    // grant_types allowlist first (ap-agent has no jwt-bearer grant type). This is
    // the STRONGER real boundary, and it is why the parent can safely convey the
    // assertion (@spec #child-client-identity).
    const { assertion } = await makeChild({ sub: "subagent-invoice-extractor", sub_profile: "ai_agent" });
    const res = await tokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    const body = (await res.json()) as { error?: string; error_description?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toContain("not allowed for this client");
  });

  it("ancestor gate: a revoked parent cascades the child, so redemption fails invalid_grant", async () => {
    // Dedicated parent: revoke cascades to ITS children only (@spec #cascade).
    const dedicated = await issueParentMission();
    const created = await createChildViaExchange({
      subjectToken: dedicated.accessToken,
      parent: dedicated.missionId,
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    });
    const { access_token: assertion } = (await created.json()) as { access_token: string };
    expect(created.status).toBe(200);

    // Revoke the parent BEFORE redemption: the child is cascaded terminal and the
    // ancestor-active gate refuses the derivation.
    as.kernel.transition(dedicated.missionId, "revoke");

    const res = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    const body = (await res.json()) as { error?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
  });
});

describe("subject-token possession at the child-creation exchange (@spec child-delegation#child-creation, #request-processing, #1210)", () => {
  const childParams = (subjectToken: string, extra: Record<string, string> = {}): Record<string, string> => ({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    creation_request_id: crypto.randomUUID(),
    login_hint: "alice",
    mission_intent: JSON.stringify({
      intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: PARENT_EXP },
    }),
    authorization_details: JSON.stringify(childAuthority()),
    child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
    ...extra,
  });
  const send = async (params: Record<string, string>, proof: string | null): Promise<Response> =>
    tokenRequestOnce(ISSUER, params, await clientAssertion(), proof);
  const freshProof = (): Promise<string> => dpopProof(`${ISSUER}/token`, "POST");
  const refusal = async (res: Response) => ({
    status: res.status,
    ...((await res.json()) as { error?: string; error_description?: string; access_token?: string }),
  });

  it("refuses a subject_token that is not sender-constrained with invalid_request, creating and counting nothing", async () => {
    const p = await issueParentMission();
    const count = as.kernel.get(p.missionId)?.derivation_count;
    const children = as.kernel.findChildren(p.missionId).length;
    const res = await refusal(await send(childParams(await resignWithCnf(p.accessToken, asSigningKey, undefined)), await freshProof()));
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("not sender-constrained");
    expect(res.access_token).toBeUndefined();
    expect(as.kernel.get(p.missionId)?.derivation_count).toBe(count);
    expect(as.kernel.findChildren(p.missionId).length).toBe(children);
  });

  it("refuses an mTLS-bound subject_token as a sender constraint it cannot verify, never as unconstrained", async () => {
    const p = await issueParentMission();
    const res = await refusal(await send(childParams(await resignWithCnf(p.accessToken, asSigningKey, MTLS_CNF)), await freshProof()));
    expect(res.status, JSON.stringify(res)).toBe(400);
    // RFC 8693 Section 2.2.2 (#1178): an unacceptable subject_token.
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("sender constraint");
    expect(res.error_description).not.toContain("not sender-constrained");
  });

  it("refuses a replayed DPoP proof presented with fresh client authentication", async () => {
    const p = await issueParentMission();
    const proof = await freshProof();
    const first = await send(childParams(p.accessToken), proof);
    expect(first.status, JSON.stringify(await first.clone().json())).toBe(200);
    // A new operation and a new client assertion: only the proof repeats.
    const res = await refusal(await send(childParams(p.accessToken), proof));
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_dpop_proof");
    expect(res.error_description).toContain("replayed");
  });

  it("refuses a request missing both creation_request_id and its DPoP proof at step 1 (invalid_request), before possession", async () => {
    const { creation_request_id: _omitted, ...params } = childParams((await issueParentMission()).accessToken);
    const res = await refusal(await send(params, null));
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("creation_request_id");
  });

  it("refuses an exchange carrying both child_actor and predecessor with invalid_request", async () => {
    const p = await issueParentMission();
    const res = await refusal(await send(childParams(p.accessToken, { predecessor: p.missionId }), await freshProof()));
    expect(res.status, JSON.stringify(res)).toBe(400);
    expect(res.error).toBe("invalid_request");
    expect(res.error_description).toContain("predecessor");
    expect(as.kernel.findChildren(p.missionId)).toHaveLength(0);
  });

  for (const opensWithActorToken of [false, true]) {
    it(`the creation fingerprint's actor is the actor_token's iss and sub, absent without one: a retry of a creation opened ${opensWithActorToken ? "with" : "without"} an actor_token ${opensWithActorToken ? "omitting" : "adding"} one is a different request (@spec expansion#creation-fingerprint, #1177)`, async () => {
      const p = await issueParentMission();
      const actorToken = async (): Promise<Record<string, string>> => ({
        actor_token: await new SignJWT({ cnf: { jkt: await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey)) } })
          .setProtectedHeader({ alg: "ES256" })
          .setIssuer("ap-agent")
          .setSubject("ap-agent")
          .setIssuedAt()
          .setExpirationTime("2m")
          .sign(dpopKeys.privateKey),
        actor_token_type: JWT_TOKEN_TYPE,
      });
      const creationRequestId = crypto.randomUUID();
      const params = async (withActorToken: boolean) =>
        childParams(p.accessToken, { creation_request_id: creationRequestId, ...(withActorToken ? await actorToken() : {}) });

      const created = await refusal(await send(await params(opensWithActorToken), await freshProof()));
      expect(created.status, JSON.stringify(created)).toBe(200);
      const same = await refusal(await send(await params(opensWithActorToken), await freshProof()));
      expect(same.status, JSON.stringify(same)).toBe(200);

      const other = await refusal(await send(await params(!opensWithActorToken), await freshProof()));
      expect(other.status, JSON.stringify(other)).toBe(400);
      expect(other.error).toBe("invalid_request");
      expect(other.error_description).toContain("already used for a different creation request");
      expect(other.access_token).toBeUndefined();
      expect(as.kernel.findChildren(p.missionId)).toHaveLength(1);
    });
  }
});

describe("invalid or unacceptable subject and actor tokens at the child-creation exchange (@spec child-delegation#request-processing, RFC 8693 Section 2.2.2, #1178)", () => {
  /**
   * Send one child-creation exchange as ap-agent under `proof` (a fresh proof
   * of the parent token's key unless given) and report the response with what
   * the exchange left behind: the parent's count and children, and any
   * reservation of the operation's creation_request_id.
   */
  async function attempt(
    p: { missionId: string },
    subjectToken: string,
    extra: Record<string, string> = {},
    proof?: string,
  ) {
    const count = as.kernel.get(p.missionId)?.derivation_count;
    const children = as.kernel.findChildren(p.missionId).length;
    const creationRequestId = crypto.randomUUID();
    const res = await tokenRequestOnce(
      ISSUER,
      {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: subjectToken,
        subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
        requested_token_type: JWT_TOKEN_TYPE,
        creation_request_id: creationRequestId,
        mission_intent: JSON.stringify({
          intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: PARENT_EXP },
        }),
        authorization_details: JSON.stringify(childAuthority()),
        child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
        ...extra,
      },
      await clientAssertion(),
      proof ?? (await dpopProof(`${ISSUER}/token`, "POST")),
    );
    const body = (await res.json()) as Record<string, unknown>;
    return {
      status: res.status,
      body,
      countUnchanged: as.kernel.get(p.missionId)?.derivation_count === count,
      childrenUnchanged: as.kernel.findChildren(p.missionId).length === children,
      reserved: as.creationIdempotency.find("ap-agent", creationRequestId) !== undefined,
    };
  }

  /** The refusal is invalid_request, carries no diagnostic, and creates, reserves and counts nothing. */
  function expectRefused(r: Awaited<ReturnType<typeof attempt>>, description: string): void {
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe("invalid_request");
    expect(r.body.error_description).toContain(description);
    expect(Object.keys(r.body).sort()).toEqual([...BARE_REFUSAL_MEMBERS]);
    expect(r.countUnchanged).toBe(true);
    expect(r.childrenUnchanged).toBe(true);
    expect(r.reserved).toBe(false);
  }

  it.each(INVALID_SUBJECT_TOKENS)(
    "refuses %s with invalid_request, no Mission diagnostic, and no child, reservation or count",
    async (_name, make, description) => {
      const p = await issueParentMission();
      expectRefused(await attempt(p, await make(p.accessToken, asSigningKey)), description);
    },
  );

  it("refuses a subject_token without readable authorization_details with invalid_request, creating nothing", async () => {
    const p = await issueParentMission();
    const token = await resignWith(p.accessToken, asSigningKey, (c) => delete c.authorization_details);
    expectRefused(await attempt(p, token), "no readable authorization_details");
  });

  it.each(INVALID_ACTOR_TOKENS)(
    "refuses %s with invalid_request, no Mission diagnostic, and no child, reservation or count",
    async (_name, make, description) => {
      const p = await issueParentMission();
      expectRefused(await attempt(p, p.accessToken, { actor_token: await make(dpopKeys), actor_token_type: JWT_TOKEN_TYPE }), description);
    },
  );

  it("keeps invalid_dpop_proof for a proof that fails its own checks, distinct from a valid proof under another key", async () => {
    const p = await issueParentMission();
    // Signed by the token's own key, but for another endpoint: the proof is invalid.
    const r = await attempt(p, p.accessToken, {}, await dpopProof(`${ISSUER}/elsewhere`, "POST"));
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe("invalid_dpop_proof");
    expect(r.body.mission_error).toBeUndefined();
    expect(r.childrenUnchanged).toBe(true);
    expect(r.reserved).toBe(false);
  });
});

/**
 * @spec mission#issuance-gating (#250): each revocation commits inside the
 * issuing request, after its save-time gate passed, and the release fence
 * refuses the response. A dedicated parent per test: a revocation cascades
 * to that parent's children only.
 */
describe("the release fence on the child-creation exchange (@spec mission#issuance-gating, #250)", () => {
  it("child creation: a parent revoked after the save-time gate is refused invalid_request with mission_error parent_terminated, the released child's own reason, and no token member", async () => {
    const dedicated = await issueParentMission();
    // The child-bound grant is not provider-saved: the parent is revoked while
    // the request-path drain runs, after the child committed.
    const injected = commitDuringDrain(as, "revoke", () => dedicated.missionId);
    let res: Response;
    try {
      res = await createChildViaExchange({
        subjectToken: dedicated.accessToken,
        parent: dedicated.missionId,
        childActor: { sub: "subagent-extractor", sub_profile: "ai_agent" },
        once: true,
      });
    } finally {
      injected.disarm();
    }
    const body = (await res.json()) as Record<string, unknown>;
    expect(injected.missionId()).toBe(dedicated.missionId);
    expect(as.kernel.get(dedicated.missionId)?.termination?.reason).toBe("revoked");
    // The child committed (the gate passed), and the parent's revocation cascaded to it.
    const children = as.kernel.findChildren(dedicated.missionId);
    expect(children).toHaveLength(1);
    const child = as.kernel.get(children[0]!.id);
    expect(child?.state).toBe("terminated");
    expect(child?.termination?.reason).toBe("parent_terminated");
    // The released grant names the child, so the fence reports the child's own
    // recorded termination, which the cascade stamps parent_terminated.
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.mission_error).toBe("parent_terminated");
    expect(body.error_description).toContain("before its token was released");
    expect(Object.keys(body).sort()).toEqual([...FENCE_REFUSAL_MEMBERS]);
  });
});

describe("a child-bound grant redeemed without a DPoP proof is refused invalid_dpop_proof, taking nothing (@spec child-delegation#child-client-identity, RFC 9449 Section 4.3, D1419 (5), D1478)", () => {
  it("the child actor's redemption without a proof is refused invalid_dpop_proof with neither Mission member, binding no grant and counting no derivation; the same assertion with the child's proof then redeems", async () => {
    const parent = await issueParentMission();
    const created = await createChildViaExchange({
      subjectToken: parent.accessToken,
      parent: parent.missionId,
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    });
    const createdBody = (await created.json()) as { mission_id?: string; access_token?: string };
    expect(created.status, JSON.stringify(createdBody)).toBe(200);
    const missionId = createdBody.mission_id as string;
    const assertion = createdBody.access_token as string;
    const refused = await tokenRequestOnce(ISSUER, { grant_type: CHILD_GRANT_TYPE, assertion }, await childClientAssertion(), null);
    const body = (await refused.json()) as Record<string, unknown>;
    expect(refused.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_dpop_proof");
    expect(Object.keys(body).sort()).toEqual([...BARE_REFUSAL_MEMBERS]);
    expect(as.kernel.get(missionId)?.grant_id).toBeNull();
    expect(as.kernel.get(missionId)?.derivation_count).toBe(0);
    const redeemed = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    const redeemedBody = (await redeemed.json()) as { access_token?: string };
    expect(redeemed.status, JSON.stringify(redeemedBody)).toBe(200);
    expect((decodeJwt(redeemedBody.access_token as string) as { mission: { id: string } }).mission.id).toBe(missionId);
    expect(as.kernel.get(missionId)?.derivation_count).toBe(1);
  });
});

describe("the release fence on the child's JWT-bearer redemption (@spec mission#issuance-gating, #250)", () => {
  it("child redemption: a child Mission revoked after the save-time gate and the signature is refused invalid_grant with mission_error revoked and no token member", async () => {
    const dedicated = await issueParentMission();
    const created = await createChildViaExchange({
      subjectToken: dedicated.accessToken,
      parent: dedicated.missionId,
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    });
    const { mission_id: childId, access_token: assertion } = (await created.json()) as {
      mission_id: string;
      access_token: string;
    };
    expect(created.status).toBe(200);
    // The redemption mints through oidc-provider: the child is revoked from its AccessToken save.
    const injected = commitAtNextIssue(as, "revoke");
    let res: Response;
    try {
      res = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    } finally {
      injected.disarm();
    }
    const body = (await res.json()) as Record<string, unknown>;
    expect(injected.missionId()).toBe(childId);
    expect(as.kernel.get(childId)?.termination?.reason).toBe("revoked");
    expectFenceRefusal({ status: res.status, body }, "invalid_grant");
  });
});

/**
 * @spec resource-access#resource-contract, child-delegation#child-creation
 * (#249, D1104): a child created over the wire, and the token its actor
 * redeems, carry the parent entry's reference exactly; a child of a parent
 * approved before the payments resource required a reference gains none,
 * though the configuration now requires one, and a proposal cannot add it.
 */
describe("a child created and redeemed over the wire carries its parent entry's resource contract reference exactly, and one under a parent approved without a reference gains none (@spec resource-access#resource-contract, child-delegation#child-creation, #249, D1104)", () => {
  const SHIPPED = currentContractRef({ resource: RESOURCE, actions: ["payments:invoice.read"] });
  const ACTOR = { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" };
  type Entries = { authorization_details?: Array<{ resource_contract?: unknown }> };
  const referencesOf = (jwt: string) => ((decodeJwt(jwt) as Entries).authorization_details ?? []).map((e) => e.resource_contract);
  const recordReferences = (id: string) =>
    ((as.kernel.get(id) as { authority_set: Array<{ resource_contract?: unknown }> }).authority_set ?? []).map((e) => e.resource_contract);
  /** A parent approved under the configuration before the cutover, which required no reference. */
  async function preCutoverParent(): ReturnType<typeof issueParentMission> {
    const before = vi.spyOn(as.kernel, "resourceContracts").mockReturnValue(contractsRequiring([]));
    try {
      return await issueParentMission();
    } finally {
      before.mockRestore();
    }
  }
  /** Create a child of `parentOf` over the wire, and redeem its child-bound grant as the child actor. */
  async function createAndRedeem(parentOf: { missionId: string; accessToken: string }) {
    const res = await createChildViaExchange({ subjectToken: parentOf.accessToken, parent: parentOf.missionId, childActor: ACTOR });
    const created = (await res.json()) as { mission_id?: string; access_token?: string };
    expect(res.status, JSON.stringify(created)).toBe(200);
    const redeemed = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion: created.access_token as string });
    const body = (await redeemed.json()) as { access_token?: string };
    expect(redeemed.status, JSON.stringify(body)).toBe(200);
    return { childId: created.mission_id as string, grant: created.access_token as string, token: body.access_token as string };
  }

  it("a child of a parent approved against the contract carries the parent entry's reference unchanged in its record, its child-bound grant and its redeemed token", async () => {
    const pinnedParent = await issueParentMission();
    expect(SHIPPED).toBeDefined();
    const parentReferences = recordReferences(pinnedParent.missionId);
    expect(parentReferences.length).toBeGreaterThan(0);
    for (const r of parentReferences) expect(r).toEqual(SHIPPED);
    const child = await createAndRedeem(pinnedParent);
    expect(recordReferences(child.childId)).toEqual([SHIPPED]);
    expect(referencesOf(child.grant)).toEqual([SHIPPED]);
    expect(referencesOf(child.token)).toEqual([SHIPPED]);
  });

  it("a child of a parent approved before the cutover carries none, through creation and redemption, under the configuration now requiring one", async () => {
    const unpinnedParent = await preCutoverParent();
    expect(recordReferences(unpinnedParent.missionId).every((r) => r === undefined)).toBe(true);
    const child = await createAndRedeem(unpinnedParent);
    expect(recordReferences(child.childId)).toEqual([undefined]);
    expect(referencesOf(child.grant)).toEqual([undefined]);
    expect(referencesOf(child.token)).toEqual([undefined]);
  });

  it("refuses, creating no child, a proposal that restates the current reference under a parent approved without one: a proposal never adds it (invalid_request, not_strict_subset)", async () => {
    const unpinnedParent = await preCutoverParent();
    const before = as.kernel.allMissions().length;
    const res = await createChildViaExchange({
      subjectToken: unpinnedParent.accessToken,
      parent: unpinnedParent.missionId,
      childActor: ACTOR,
      authority: childAuthority().map((e) => pinnedToCurrentContract(e)),
    });
    const body = (await res.json()) as { error?: string; mission_denial_reason?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.mission_denial_reason).toBe("not_strict_subset");
    expect(body.access_token).toBeUndefined();
    expect(as.kernel.allMissions().length).toBe(before);
  });
});

describe("the child-creation response confirms the child's Intent and Subject, and its recovery repeats them (@spec mission-intent#confirming, mission-approval-ceremony#confirming, #2095)", () => {
  it("carries mission_intent_hash over the submitted child Intent and the child's Subject as mission_subject, never the parent's; a lost-response retry under the same creation_request_id carries the same members", async () => {
    const p = await issueParentMission();
    const intent = { goal: "Extract Acme invoices for the confirmation witness", target_resources: [RESOURCE], expires_at: PARENT_EXP };
    const params = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: p.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: JWT_TOKEN_TYPE,
      creation_request_id: crypto.randomUUID(),
      login_hint: "alice",
      mission_intent: JSON.stringify({ intent }),
      authorization_details: JSON.stringify(childAuthority()),
      child_actor: JSON.stringify({ sub: "subagent-extractor", sub_profile: "ai_agent" }),
      parent: p.missionId,
    };
    const res = await tokenRequest(params);
    const created = (await res.json()) as Record<string, unknown>;
    expect(res.status, JSON.stringify(created)).toBe(200);
    const child = as.kernel.get(created.mission_id as string);
    const parentRecord = as.kernel.get(p.missionId);
    expect(child?.parent?.id).toBe(p.missionId);
    expect(created.mission_intent_hash).toBe(intentHash(ISSUER, intent as unknown as JsonValue));
    expect(created.mission_intent_hash).not.toBe(intentHash(ISSUER, parentRecord?.intent as unknown as JsonValue));
    expect(created.mission_subject).toEqual({ iss: ISSUER, sub: child?.subject.sub });

    const retry = await tokenRequest(params);
    const recovered = (await retry.json()) as Record<string, unknown>;
    expect(retry.status, JSON.stringify(recovered)).toBe(200);
    expect(recovered.mission_id).toBe(created.mission_id);
    expect(recovered.mission_intent_hash).toBe(created.mission_intent_hash);
    expect(recovered.mission_subject).toEqual(created.mission_subject);
  });
});

describe("the child's JWT-bearer redemption answers a dependency refusal by its kind and keeps the child-bound grant (@spec runtime#input-authority-dependency, mission-base#gating, #2095, D1378)", () => {
  /** A Child Mission under a fresh parent, and its child-bound assertion. */
  async function freshChild(): Promise<{ missionId: string; assertion: string }> {
    const p = await issueParentMission();
    const res = await createChildViaExchange({
      subjectToken: p.accessToken,
      parent: p.missionId,
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    });
    const body = (await res.json()) as { mission_id?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(200);
    return { missionId: body.mission_id as string, assertion: body.access_token as string };
  }
  const lifecycleOf = (missionId: string) => {
    const r = as.kernel.get(missionId);
    return { state: r?.state, version: r?.version, count: r?.derivation_count };
  };
  const redeemChild = async (assertion: string) => {
    const res = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    return { status: res.status, retryAfter: res.headers.get("retry-after"), body: (await res.json()) as Record<string, unknown> };
  };
  const dependencyFailure = (failure: string) =>
    vi.spyOn(as.kernel, "gateDerivation").mockImplementationOnce((id: string) => {
      throw new GateError("authority_dependency", `mission ${id}: its declared authority dependency is not established`, failure);
    });

  it("a known withdrawal is refused invalid_grant with neither Mission member and the Child Mission unchanged; the same assertion redeems once the dependency holds again", async () => {
    const child = await freshChild();
    const lifecycle = lifecycleOf(child.missionId);
    const gate = dependencyFailure("withdrawn");
    try {
      const refused = await redeemChild(child.assertion);
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.error).toBe("invalid_grant");
      expect(refused.body).not.toHaveProperty("mission_error");
      expect(refused.body).not.toHaveProperty("mission_refusal");
      expect(refused.body).not.toHaveProperty("access_token");
    } finally {
      gate.mockRestore();
    }
    expect(lifecycleOf(child.missionId)).toEqual(lifecycle);
    const redeemed = await redeemChild(child.assertion);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(as.kernel.get(child.missionId)?.derivation_count).toBe(1);
  });

  it("a dependency the gate cannot establish is refused 503 temporarily_unavailable with Retry-After and neither Mission member, the Child Mission unchanged; the same assertion then redeems", async () => {
    const child = await freshChild();
    const lifecycle = lifecycleOf(child.missionId);
    const gate = dependencyFailure("stale");
    try {
      const refused = await redeemChild(child.assertion);
      expect(refused.status, JSON.stringify(refused.body)).toBe(503);
      expect(refused.body.error).toBe("temporarily_unavailable");
      expect(refused.retryAfter).toMatch(/^[1-9][0-9]*$/);
      expect(refused.body).not.toHaveProperty("mission_error");
      expect(refused.body).not.toHaveProperty("mission_refusal");
      expect(refused.body).not.toHaveProperty("access_token");
    } finally {
      gate.mockRestore();
    }
    expect(lifecycleOf(child.missionId)).toEqual(lifecycle);
    const redeemed = await redeemChild(child.assertion);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  });

  it("a Child Mission whose stored termination is unreadable is refused 503 temporarily_unavailable with neither Mission member; once the lifecycle reads again the same assertion redeems", async () => {
    const child = await freshChild();
    as.kernel.db.prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?").run("{not json", child.missionId);
    let refused: Awaited<ReturnType<typeof redeemChild>>;
    try {
      refused = await redeemChild(child.assertion);
    } finally {
      as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(child.missionId);
    }
    expect(refused.status, JSON.stringify(refused.body)).toBe(503);
    expect(refused.body.error).toBe("temporarily_unavailable");
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(refused.body).not.toHaveProperty("mission_refusal");
    expect(refused.body).not.toHaveProperty("access_token");
    expect(as.kernel.get(child.missionId)?.derivation_count).toBe(0);
    const redeemed = await redeemChild(child.assertion);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
  });
});

describe("every redemption that releases a token under a Child Mission confirms its Intent and Subject (@spec mission-intent#confirming, mission-approval-ceremony#confirming, child-delegation#child-client-identity, #2095, D1378, D1383 D)", () => {
  /** The child-creation exchange's parameters under `parentToken`, for one fixed creation_request_id. */
  const creation = (parentToken: string, parentId: string, intent: Record<string, unknown>, creationRequestId: string) => ({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: parentToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    creation_request_id: creationRequestId,
    login_hint: "alice",
    mission_intent: JSON.stringify({ intent }),
    authorization_details: JSON.stringify(childAuthority()),
    child_actor: JSON.stringify({ sub: "subagent-invoice-extractor", sub_profile: "ai_agent" }),
    parent: parentId,
  });
  const intentFor = (goal: string) => ({ goal, target_resources: [RESOURCE], expires_at: PARENT_EXP });
  async function createChild(goal: string) {
    const p = await issueParentMission();
    const intent = intentFor(goal);
    const params = creation(p.accessToken, p.missionId, intent, crypto.randomUUID());
    const res = await tokenRequest(params);
    const body = (await res.json()) as Record<string, unknown>;
    expect(res.status, JSON.stringify(body)).toBe(200);
    return { parent: p, intent, params, missionId: body.mission_id as string, assertion: body.access_token as string };
  }
  const redeemChild = async (assertion: string) => {
    const res = await childTokenRequest({ grant_type: CHILD_GRANT_TYPE, assertion });
    const text = await res.text();
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(text) as Record<string, unknown>;
    } catch {
      body = { text };
    }
    return { status: res.status, body };
  };
  const expectConfirmed = (body: Record<string, unknown>, missionId: string, intent: unknown, label: string) => {
    const child = as.kernel.get(missionId);
    expect(body.mission_intent_hash, label).toBe(intentHash(ISSUER, intent as JsonValue));
    expect(body.mission_subject, label).toEqual({ iss: ISSUER, sub: child?.subject.sub });
  };
  const expectUnconfirmed = (body: Record<string, unknown>, label: string) => {
    expect(body, label).not.toHaveProperty("mission_intent_hash");
    expect(body, label).not.toHaveProperty("mission_subject");
  };

  it("the first redemption carries mission_intent_hash over the submitted child Intent and the child's Subject as mission_subject, never the parent's; a later redemption of the same assertion carries both again", async () => {
    const c = await createChild("Extract Acme invoices for the redemption confirmation witness");
    const first = await redeemChild(c.assertion);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expectConfirmed(first.body, c.missionId, c.intent, "first");
    const parentIntent = as.kernel.get(c.parent.missionId)?.intent;
    expect(first.body.mission_intent_hash).not.toBe(intentHash(ISSUER, parentIntent as unknown as JsonValue));
    const later = await redeemChild(c.assertion);
    expect(later.status, JSON.stringify(later.body)).toBe(200);
    expectConfirmed(later.body, c.missionId, c.intent, "later");
  });

  it("a first redemption refused at the gate after binding the Child Mission's grant confirms nothing, and each later redemption that releases a token carries both members", async () => {
    const c = await createChild("Extract Acme invoices (suspended at the first redemption)");
    as.kernel.transition(c.missionId, "suspend");
    const refused = await redeemChild(c.assertion);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.mission_refusal).toBe("suspended");
    expectUnconfirmed(refused.body, "refused");
    expect(as.kernel.get(c.missionId)?.grant_id).toBeTruthy();
    as.kernel.transition(c.missionId, "resume");
    const first = await redeemChild(c.assertion);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expectConfirmed(first.body, c.missionId, c.intent, "first released");
    expectConfirmed((await redeemChild(c.assertion)).body, c.missionId, c.intent, "later");
  });

  it("a redemption that fails after its handler answered delivers no token, and the next redemption that releases a token carries both members", async () => {
    const c = await createChild("Extract Acme invoices (the first response fails late)");
    vi.spyOn(as.kernel, "drainLifecycleOutbox").mockImplementationOnce(async () => {
      throw new Error("the request-path drain failed");
    });
    let failed: Awaited<ReturnType<typeof redeemChild>>;
    try {
      failed = await redeemChild(c.assertion);
    } finally {
      vi.restoreAllMocks();
    }
    expect(failed.status, JSON.stringify(failed.body)).toBe(500);
    expect(failed.body).not.toHaveProperty("access_token");
    const first = await redeemChild(c.assertion);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expectConfirmed(first.body, c.missionId, c.intent, "first released");
  });

  // Last in the file: it moves the controlled clock past the child-bound grant's lifetime.
  it("a child-bound grant re-minted for the same Child Mission after its first redemption is a delivery: its redemption carries both members, as every redemption does", async () => {
    const c = await createChild("Extract Acme invoices (re-minted after the first redemption)");
    const first = await redeemChild(c.assertion);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expectConfirmed(first.body, c.missionId, c.intent, "first");
    // The original grant expires; the parent's access token is renewed by refresh.
    controlledClock.advance(301_000);
    const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: c.parent.refreshToken, resource: RESOURCE });
    const renewed = (await refreshed.json()) as Record<string, unknown>;
    expect(refreshed.status, JSON.stringify(renewed)).toBe(200);
    const retry = await tokenRequest({ ...c.params, subject_token: renewed.access_token as string });
    const reminted = (await retry.json()) as Record<string, unknown>;
    expect(retry.status, JSON.stringify(reminted)).toBe(200);
    expect(reminted.mission_id).toBe(c.missionId);
    expect(reminted.access_token).not.toBe(c.assertion);
    const later = await redeemChild(reminted.access_token as string);
    expect(later.status, JSON.stringify(later.body)).toBe(200);
    expectConfirmed(later.body, c.missionId, c.intent, "re-minted grant");
  });
});
