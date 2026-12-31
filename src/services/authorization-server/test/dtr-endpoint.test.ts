/**
 * AROP Deferred Token Response (DTR) over real HTTP: the deferred grant on the
 * REAL /token endpoint. The client authenticates (private_key_jwt + DPoP), then
 * either INITIATES a deferral (grant_type=deferred + deferred_authorization) ->
 * HTTP 400 authorization_pending + deferral_code, or POLLS it (grant_type=
 * deferred + deferral_code) -> RFC 8628-shaped errors until approval, then a
 * REAL resource-bound mission JWT carrying the ACTIVE Mission unchanged (D42).
 * The token MUST be a resource-bound JWT (not opaque): aud = the resource,
 * cnf.jkt = the DPoP key, a `mission` claim, exp <= approved_until.
 */

import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { ApprovalSessionStore } from "../src/index.js";
const FLOOR_SESSIONS = new ApprovalSessionStore();


import { type Server } from "node:http";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import {
  calculateJwkThumbprint,
  createRemoteJWKSet,
  decodeJwt,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SWITCHED_RETRY_AFTER_S, switchableDpopReplay } from "./dpop-replay-switch.helper.js";
import {
  delegationWithMatcher,
  MATCHER_LIST_CASES,
  MATCHER_REPRODUCTION,
  type MatcherList,
  WELL_FORMED_MATCHER,
} from "./malformed-matcher.helper.js";
import { commitAtNextIssue, expectFenceRefusal } from "./release-fence.helper.js";
import { withStoredUnsupportedMember } from "./unknown-member.helper.js";
import {
  buildAuthorizationServer,
  DEFERRED_GRANT_TYPE,
  type AuthorityEntry,
  type BuiltAs,
} from "../src/index.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";
import { nestedPastStrictReader, withRawBrackets } from "./nested-json.helper.js";
import { roundedIntegersByEntry } from "../src/kernel/intent.js";

const PORT = 14460;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;

type DpopKeys = { privateKey: CryptoKey; publicKey: CryptoKey };
/** A client's private_key_jwt identity: its client_id and signing key. */
type ClientAuth = { id: string; key: CryptoKey };

let as: BuiltAs;
let asServer: Server;
let clientKey: CryptoKey;
/** `ledger-reconciler`: registered for the deferred grant, and not the Mission's client (#1348). */
let reconciler: ClientAuth;
let dpopKeys: DpopKeys;
let dpopJkt: string;
let missionId = "";

const cookies = new Map<string, string>();
function cookieHeader(jar: Map<string, string> = cookies): string {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
}
function storeCookies(res: Response, jar: Map<string, string> = cookies): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}

async function clientAssertion(client: ClientAuth = { id: "ap-agent", key: clientKey }): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client.id}-auth` })
    .setIssuer(client.id)
    .setSubject(client.id)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(client.key);
}

async function dpopProof(
  htu: string,
  htm: string,
  keys: DpopKeys = dpopKeys,
  extra: Record<string, unknown> = {},
): Promise<string> {
  return new SignJWT({ htu, htm, ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

/** POST /token with private_key_jwt + DPoP, with the mandatory dpop-nonce retry. */
/** A DPoP proof with exactly the given claims beside htu, htm and jti: no `iat` unless `claims` sets one. */
async function rawProof(claims: Record<string, unknown>, keys: DpopKeys = dpopKeys): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .sign(keys.privateKey);
}

/**
 * POST /token with private_key_jwt + DPoP; `makeProof` replaces the default
 * fresh proof (the freshness cases), and `client` authenticates as another
 * client than ap-agent.
 */
async function tokenRequest(
  params: Record<string, string>,
  keys: DpopKeys = dpopKeys,
  makeProof?: (extra: Record<string, unknown>) => Promise<string>,
  client?: ClientAuth,
): Promise<Response> {
  const htu = `${ISSUER}/token`;
  const proof = makeProof ?? ((extra: Record<string, unknown>) => dpopProof(htu, "POST", keys, extra));
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await clientAssertion(client),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}

/** Full PAR -> approval -> token dance yielding an ACTIVE mission (grant-bound). */
async function issueBaseMissionToken(
  expiresAt = FIXTURE_EXPIRES_AT,
  extraEntries: AuthorityEntry[] = [],
  extraTargets: string[] = [],
): Promise<{ token: string; missionId: string }> {
  const verifier = "dtr-endpoint-verifier-0123456789-0123456789-01234";
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
  ).toString("base64url");
  // @spec mission#submission-via-par — the wire value is the Submission envelope.
  const intent = JSON.stringify({
    intent: {
      goal: "Pay Acme invoices and send remittance",
      target_resources: [RESOURCE, ...extraTargets],
      expires_at: expiresAt,
    },
  });
  const authorizationDetails = JSON.stringify([
    {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions: ["payments:invoice.read", "payments:remittance.send"],
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
    ...extraEntries,
  ]);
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
      authorization_details: authorizationDetails,
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const { request_uri } = (await par.json()) as { request_uri: string };

  const authUrl = `${ISSUER}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri })}`;
  let res = await fetch(authUrl, { redirect: "manual" });
  storeCookies(res);
  let location = res.headers.get("location") as string;
  const uid = location.split("/interaction/")[1] as string;

  const decideHeaders = { ...floorApprovalHeaders(FLOOR_SESSIONS, uid, cookieHeader()), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, decideHeaders);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  storeCookies(res);
  location = res.headers.get("location") as string;
  while (location?.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader() } });
    storeCookies(res);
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
  const body = (await tok.json()) as { access_token: string };
  const claims = JSON.parse(Buffer.from(body.access_token.split(".")[1] as string, "base64url").toString()) as {
    mission: { id: string };
  };
  return { token: body.access_token, missionId: claims.mission.id };
}

/** Initiate a deferral for a mission subset (grant_type=deferred, no code). */
async function initiate(requested: AuthorityEntry[]): Promise<Response> {
  return tokenRequest({
    grant_type: DEFERRED_GRANT_TYPE,
    deferred_authorization: JSON.stringify({ mission_id: missionId, requested }),
  });
}
/** Poll/redeem a deferral by its deferral_code (grant_type=deferred). */
async function poll(
  deferralCode: string,
  makeProof?: (extra: Record<string, unknown>) => Promise<string>,
): Promise<Response> {
  return tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: deferralCode }, dpopKeys, makeProof);
}

/**
 * A genuine subset of the base Mission's authority, narrowed by action. Each
 * base authority_set entry contributes its own narrowed copy (selected by
 * which requested actions it actually contains, @spec
 * mission#authorization-derivation #743's split), not `authority_set[0]`
 * alone: the payments ceiling is two entries (a money-carrying group and a
 * read-only group) as of #743, so a requested action list spanning both
 * groups derives two entries, each keeping its own group's constraints.
 */
function subset(actions: string[]): AuthorityEntry[] {
  const authoritySet = (as.kernel.get(missionId) as { authority_set: AuthorityEntry[] }).authority_set;
  const out: AuthorityEntry[] = [];
  for (const base of authoritySet) {
    const kept = actions.filter((a) => base.actions.includes(a));
    if (kept.length > 0) out.push({ ...base, actions: kept });
  }
  return out;
}

/** The token endpoint's DPoP replay cache, switchable to full (#1173). */
const replay = switchableDpopReplay();

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: FLOOR_SESSIONS,
    // @spec #1173 (D375): switchable to full for the cache-bound case.
    dpopProofReplay: replay,
  });
  asServer = as.provider.listen(PORT);
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  reconciler = {
    id: "ledger-reconciler",
    key: (await importJWK(as.ledgerReconcilerClientJwk as never, "ES256")) as CryptoKey,
  };
  dpopKeys = await generateKeyPair("ES256", { extractable: true });
  dpopJkt = await calculateJwkThumbprint(await exportJWK(dpopKeys.publicKey));

  const base = await issueBaseMissionToken();
  missionId = base.missionId;
});

afterAll(() => {
  asServer?.close();
});

describe("AS deferred grant on /token (AROP Deferred Token Response, DTR -00, D42)", () => {
  it("refuses a deferral whose requested entries are not all approved for the first requested entry's audience, before any deferral opens (@spec mission#token-response, mission#error-mapping, #1503 finding 7, D733)", async () => {
    const LEDGER = "http://localhost:4406/mcp";
    const ledger = { type: "mission_resource_access", resource: LEDGER, actions: ["ledger:vendor.read"], constraints: { vendors: ["acme"] } } as AuthorityEntry;
    const both = await issueBaseMissionToken(undefined, [ledger], [LEDGER]);
    const authoritySet = (as.kernel.get(both.missionId) as { authority_set: AuthorityEntry[] }).authority_set;
    const payments = authoritySet.filter((e) => e.resource === RESOURCE);
    const approvedLedger = authoritySet.filter((e) => e.resource === LEDGER);
    expect(payments.length).toBeGreaterThan(0);
    expect(approvedLedger.length).toBe(1);
    const open = (requested: AuthorityEntry[]) =>
      tokenRequest({
        grant_type: DEFERRED_GRANT_TYPE,
        deferred_authorization: JSON.stringify({ mission_id: both.missionId, requested }),
      });
    const refused = await open([...payments, ...approvedLedger]);
    const rb = (await refused.json()) as { error?: string; error_description?: string; deferral_code?: string };
    expect(refused.status, JSON.stringify(rb)).toBe(400);
    expect(rb.error).toBe("invalid_target");
    expect(rb.error_description).toMatch(
      new RegExp(`audience ${RESOURCE} is not an original approved audience of the requested entry for ${LEDGER}`),
    );
    expect(rb.deferral_code).toBeUndefined();
    const pending = await open(payments);
    const pb = (await pending.json()) as { error?: string; deferral_code?: string };
    expect(pending.status, JSON.stringify(pb)).toBe(400);
    expect(pb.error).toBe("authorization_pending");
    expect(pb.deferral_code).toMatch(/^dfr_/);
  });


  it("initiates, pends, slow_downs, then on approval issues a REAL resource-bound mission token (single-use)", async () => {
    const requested = subset(["payments:remittance.send"]);

    // 1. Initiation -> 400 authorization_pending + deferral_code, no access_token.
    const initRes = await initiate(requested);
    const initBody = (await initRes.json()) as {
      error?: string;
      deferral_code?: string;
      expires_in?: number;
      interval?: number;
      access_token?: string;
    };
    expect(initRes.status, JSON.stringify(initBody)).toBe(400);
    expect(initBody.error).toBe("authorization_pending");
    expect(initBody.deferral_code).toMatch(/^dfr_/);
    expect(initBody.expires_in).toBe(600);
    expect(initBody.interval).toBe(5);
    expect(initBody.access_token).toBeUndefined();
    expect(initRes.headers.get("cache-control")).toContain("no-store");
    const code = initBody.deferral_code as string;

    // 2. Poll before approval -> 400 authorization_pending.
    const p1 = await poll(code);
    const p1Body = (await p1.json()) as { error?: string };
    expect(p1.status).toBe(400);
    expect(p1Body.error).toBe("authorization_pending");

    // 3. Poll again immediately (too fast) -> 400 slow_down (RFC 8628). Pin
    // last_polled_at to now so the too-fast condition is deterministic: on a
    // loaded CI the two round-trips above could otherwise exceed the 5s
    // interval and flip this to authorization_pending.
    as.deferrals.db
      .prepare("UPDATE deferrals SET last_polled_at = ? WHERE deferral_code = ?")
      .run(Date.now(), code);
    const p2 = await poll(code);
    const p2Body = (await p2.json()) as { error?: string };
    expect(p2.status).toBe(400);
    expect(p2Body.error).toBe("slow_down");

    // 4. Approve (headless) with a second-aligned approval expiry that bounds the credential.
    const approvedUntil = new Date((Math.floor(Date.now() / 1000) + 120) * 1000).toISOString();
    as.deferrals.approve(code, approvedUntil);
    const okRes = await poll(code);
    const okBody = (await okRes.json()) as {
      access_token?: string;
      token_type?: string;
      expires_in?: number;
      scope?: string;
      authorization_details?: AuthorityEntry[];
    };
    expect(okRes.status, JSON.stringify(okBody)).toBe(200);
    expect(okBody.token_type).toBe("DPoP");
    // @spec mission#scope-projection step 4 — the payments audience consumes
    // authorization_details, so the Mission-bound token carries no `scope`.
    expect(okBody.scope).toBeUndefined();
    expect(okBody.access_token).toBeTruthy();
    expect(okRes.headers.get("cache-control")).toContain("no-store");
    // TTL clamped below the default RS TTL (300) by approved_until.
    expect(okBody.expires_in as number).toBeGreaterThan(0);
    expect(okBody.expires_in as number).toBeLessThan(300);

    // 5. Assert the token is REAL (JWT, resource-bound), not opaque.
    const jwt = okBody.access_token as string;
    expect(jwt.split(".")).toHaveLength(3);
    const jwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks`));
    const { payload } = await jwtVerify(jwt, jwks, { issuer: ISSUER, audience: RESOURCE });
    expect(payload.aud).toBe(RESOURCE);
    expect((payload.mission as { id: string }).id).toBe(missionId);
    expect((payload.mission as { predecessor?: string }).predecessor).toBeUndefined();
    expect((payload.cnf as { jkt: string }).jkt).toBe(dpopJkt);
    expect(payload.exp as number).toBeLessThanOrEqual(Math.floor(Date.parse(approvedUntil) / 1000));
    // The issuer-derived RAR subset is echoed on the token.
    expect((payload.authorization_details as AuthorityEntry[])[0]?.actions).toEqual(["payments:remittance.send"]);

    // 6. Re-redeem the same code -> 400 invalid_grant (single-use, draft §5.6).
    const reRes = await poll(code);
    const reBody = (await reRes.json()) as { error?: string; access_token?: string };
    expect(reRes.status).toBe(400);
    expect(reBody.error).toBe("invalid_grant");
    expect(reBody.access_token).toBeUndefined();
  });

  it("7. an unknown deferral_code -> 400 invalid_grant", async () => {
    const res = await poll("dfr_does-not-exist");
    const body = (await res.json()) as { error?: string };
    expect(res.status).toBe(400);
    expect(body.error).toBe("invalid_grant");
  });

  it("8. an approver denial -> 400 access_denied (distinct from invalid_grant)", async () => {
    const initBody = (await (await initiate(subset(["payments:invoice.read"]))).json()) as { deferral_code: string };
    as.deferrals.deny(initBody.deferral_code);
    const res = await poll(initBody.deferral_code);
    const body = (await res.json()) as { error?: string; access_token?: string };
    expect(res.status).toBe(400);
    expect(body.error).toBe("access_denied");
    expect(body.access_token).toBeUndefined();
  });

  it("9. a deferral polled after its lifetime -> 400 expired_token", async () => {
    const initBody = (await (await initiate(subset(["payments:invoice.read", "payments:remittance.send"]))).json()) as {
      deferral_code: string;
    };
    // Backdate created_at past the advertised 600s lifetime (real endpoint, injected clock).
    as.deferrals.db
      .prepare("UPDATE deferrals SET created_at = ? WHERE deferral_code = ?")
      .run(Date.now() - 700_000, initBody.deferral_code);
    const res = await poll(initBody.deferral_code);
    const body = (await res.json()) as { error?: string };
    expect(res.status).toBe(400);
    expect(body.error).toBe("expired_token");
  });

  it("10. increments derivation_count exactly ONCE per redemption (O-36: no double-gate)", async () => {
    const count = () => (as.kernel.get(missionId) as { derivation_count: number }).derivation_count;
    const before = count();
    const initBody = (await (await initiate(subset(["payments:invoice.read"]))).json()) as { deferral_code: string };
    // open() is read-only; it must not have moved the counter.
    expect(count()).toBe(before);
    as.deferrals.approve(initBody.deferral_code, new Date((Math.floor(Date.now() / 1000) + 120) * 1000).toISOString());
    const ok = await poll(initBody.deferral_code);
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
    // The authoritative gate runs once (extraTokenClaims at mint); redeem() no
    // longer gates. Before O-36 this delta was 2.
    expect(count() - before).toBe(1);
  });
});

describe("requested scope on the deferred grant (@spec mission#scope-projection)", () => {
  it("refuses a scope on the deferral initiation with invalid_request, and a resource scope for the authorization_details target on the redemption with invalid_scope", async () => {
    const requested = subset(["payments:invoice.read"]);
    const early = await tokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferred_authorization: JSON.stringify({ mission_id: missionId, requested }),
      scope: "payments",
    });
    const earlyBody = (await early.json()) as { error?: string; error_description?: string };
    expect(early.status).toBe(400);
    expect(earlyBody.error).toBe("invalid_request");
    expect(earlyBody.error_description).toMatch(/deferral_code redemption/);

    const initBody = (await (await initiate(requested)).json()) as { deferral_code?: string };
    const code = initBody.deferral_code as string;
    as.deferrals.approve(code, new Date(Date.now() + 120_000).toISOString());
    const res = await tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code, scope: "payments" });
    const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_scope");
    expect(body.error_description).toMatch(/consumes authorization_details/);
    expect(body.access_token).toBeUndefined();
  });
});

describe("requested entries on the deferral initiation (@spec resource-access#entry-validation, #1278)", () => {
  // The deferred token carries the requested entries as submitted, and the
  // subset check reads no `locations`, so without this refusal the token would
  // carry an entry with the member this type does not use.
  it("refuses a requested entry carrying locations with invalid_authorization_details, opening no deferral", async () => {
    const count = () =>
      (as.deferrals.db.prepare("SELECT COUNT(*) AS n FROM deferrals").get() as { n: number }).n;
    for (const locations of [[], [RESOURCE]]) {
      const before = count();
      const requested = subset(["payments:remittance.send"]).map((e) => ({ ...e, locations }));
      const res = await initiate(requested as AuthorityEntry[]);
      const body = (await res.json()) as {
        error?: string;
        error_description?: string;
        deferral_code?: string;
        access_token?: string;
      };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toMatch(/locations must be absent/);
      expect(body.deferral_code).toBeUndefined();
      expect(body.access_token).toBeUndefined();
      expect(count()).toBe(before);
    }
  });
});

describe("requested entries carrying an unsupported member on the deferral initiation (@spec mission#subset, #1399)", () => {
  // The deferred token carries the requested entries as submitted, and the
  // subset check reads no member outside the supported set, so without this
  // refusal the token would carry a member no enforcement point reads.
  it("refuses a requested entry carrying an unsupported member with invalid_authorization_details, opening no deferral", async () => {
    const count = () =>
      (as.deferrals.db.prepare("SELECT COUNT(*) AS n FROM deferrals").get() as { n: number }).n;
    for (const invoice_ids of [["INV-7"], []]) {
      const before = count();
      const requested = subset(["payments:remittance.send"]).map((e) => ({ ...e, invoice_ids }));
      const res = await initiate(requested as AuthorityEntry[]);
      const body = (await res.json()) as {
        error?: string;
        error_description?: string;
        deferral_code?: string;
        access_token?: string;
      };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toMatch(/invoice_ids is not a supported member/);
      expect(body.deferral_code).toBeUndefined();
      expect(body.access_token).toBeUndefined();
      expect(count()).toBe(before);
    }
  });

  // The ceiling side: the deferred token carries the requested entries as
  // submitted, without projection, so the subset check alone stands between a
  // clean request and a token without the approved entry's restriction. The
  // comparison cannot decide, so the initiation refuses it with
  // invalid_authorization_details, as for an excess (@spec mission#subset,
  // #1720 item 3, D859).
  it("refuses a clean request against a Mission whose approved entry carries an unsupported member with invalid_authorization_details, opening no deferral", async () => {
    const count = () =>
      (as.deferrals.db.prepare("SELECT COUNT(*) AS n FROM deferrals").get() as { n: number }).n;
    const before = count();
    const derivations = (): number => (as.kernel.get(missionId) as { derivation_count: number }).derivation_count;
    const derivedBefore = derivations();
    const requested = subset(["payments:remittance.send"]);
    const res = await withStoredUnsupportedMember(as.kernel.db, missionId, () => initiate(requested));
    const body = (await res.json()) as {
      error?: string;
      error_description?: string;
      deferral_code?: string;
      access_token?: string;
    };
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_authorization_details");
    expect(body.error_description).toMatch(/not within the active Mission/);
    expect(body.deferral_code).toBeUndefined();
    expect(body.access_token).toBeUndefined();
    expect(count()).toBe(before);
    expect(derivations()).toBe(derivedBefore);
  });
});

describe("requested authority the deferral initiation cannot establish as a subset of the active Mission (@spec mission#subset, mission#error-mapping, #1720 item 3, D859)", () => {
  // AROP never widens: requested authority the comparison cannot establish as
  // a subset of the active Mission is refused with invalid_authorization_details,
  // whether it exceeds the Mission or the comparison cannot decide. A Mission
  // that is not active is a different refusal: invalid_grant, with no
  // mission_error (#1740, D862, D863).
  type Body = { error?: string; error_description?: string; deferral_code?: string; access_token?: string };
  const deferralRows = (): number =>
    (as.deferrals.db.prepare("SELECT COUNT(*) AS n FROM deferrals").get() as { n: number }).n;
  const derivations = (id: string): number => (as.kernel.get(id) as { derivation_count: number }).derivation_count;

  /** Initiate `requested` on `mission` and assert the subset refusal, opening no deferral and counting nothing. */
  async function expectSubsetRefusal(requested: AuthorityEntry[], mission = missionId): Promise<void> {
    const rows = deferralRows();
    const before = derivations(mission);
    const res = await tokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferred_authorization: JSON.stringify({ mission_id: mission, requested }),
    });
    const body = (await res.json()) as Body;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_authorization_details");
    expect(body.error_description).toMatch(/not within the active Mission/);
    expect(body.deferral_code).toBeUndefined();
    expect(body.access_token).toBeUndefined();
    expect(deferralRows()).toBe(rows);
    expect(derivations(mission)).toBe(before);
  }

  it("refuses requested authority that exceeds the active Mission (an action outside it, a larger max_amount) with invalid_authorization_details, opening no deferral", async () => {
    const action = subset(["payments:invoice.read"]).map((e) => ({ ...e, actions: ["payments:payment.execute"] }));
    await expectSubsetRefusal(action);
    const amount = subset(["payments:remittance.send"]).map((e) => ({
      ...e,
      constraints: { ...e.constraints, max_amount: { amount: "900.00", currency: "USD" } },
    }));
    await expectSubsetRefusal(amount as AuthorityEntry[]);
    // The same entry within the Mission opens a deferral, denied here so no
    // later initiation resumes it.
    const within = (await (await initiate(subset(["payments:remittance.send"]))).json()) as Body;
    expect(within.error).toBe("authorization_pending");
    expect(within.deferral_code).toMatch(/^dfr_/);
    as.deferrals.deny(within.deferral_code as string);
  });

  it("refuses requested authority the comparison cannot decide (a max_amount in a currency the Mission's cap does not use) with invalid_authorization_details, opening no deferral", async () => {
    const incomparable = subset(["payments:remittance.send"]).map((e) => ({
      ...e,
      constraints: { ...e.constraints, max_amount: { amount: "100.00", currency: "EUR" } },
    }));
    await expectSubsetRefusal(incomparable as AuthorityEntry[]);
  });

  it("an initiation by the Mission's own client on its Mission that is not active is refused invalid_grant, not the subset refusal, opening no deferral (#1740, D862)", async () => {
    const own = await issueBaseMissionToken();
    const requested = (as.kernel.get(own.missionId) as { authority_set: AuthorityEntry[] }).authority_set
      .filter((e) => e.actions.includes("payments:invoice.read"))
      .map((e) => ({ ...e, actions: ["payments:invoice.read"] }));
    as.kernel.transition(own.missionId, "suspend");
    const rows = deferralRows();
    for (const req of [requested, requested.map((e) => ({ ...e, actions: ["payments:payment.execute"] }))]) {
      const res = await tokenRequest({
        grant_type: DEFERRED_GRANT_TYPE,
        deferred_authorization: JSON.stringify({ mission_id: own.missionId, requested: req }),
      });
      const body = (await res.json()) as Body;
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_grant");
      expect(body).not.toHaveProperty("mission_error");
      expect(body.deferral_code).toBeUndefined();
      expect(body.access_token).toBeUndefined();
    }
    expect(deferralRows()).toBe(rows);
  });
});

describe("a delegation limit requested on the deferral initiation is read as at creation (@spec resource-access#entry-validation, child-delegation#fanout, #2096, D1404)", () => {
  // The deferred token carries the requested entries as submitted, so a
  // requested delegation limit is the client's, refused as at creation.
  type Body = { error?: string; error_description?: string; deferral_code?: string; access_token?: string };
  type Limit = "max_depth" | "max_children" | "max_child_depth";
  const REFUSAL: Record<Limit, string> = {
    max_depth: "delegation.max_depth must be a non-negative integer",
    max_children: "delegation.children.max_children must be a positive integer",
    max_child_depth: "delegation.children.max_child_depth must be a positive integer",
  };
  const ROUNDED = ["1.0000000000000001", "0.99999999999999999"];
  const REFUSED: Record<Limit, string[]> = {
    max_depth: ["-1", "1.5", "9007199254740992", ...ROUNDED],
    max_children: ["0", "-0", "0.0", "-1", "1.5", "9007199254740992", ...ROUNDED],
    max_child_depth: ["0", "-1", "1.5", "9007199254740992", ...ROUNDED],
  };
  const deferralRows = (): number =>
    (as.deferrals.db.prepare("SELECT COUNT(*) AS n FROM deferrals").get() as { n: number }).n;
  /** The `requested` array for `mission`'s invoice read, with `member` written as `text`. */
  const requestedWith = (mission: string, member: Limit, text: string): string => {
    const entries = (as.kernel.get(mission) as { authority_set: AuthorityEntry[] }).authority_set
      .filter((e) => e.actions.includes("payments:invoice.read"))
      .map((e) => {
        const d = structuredClone(e.delegation) as Record<string, unknown>;
        (member === "max_depth" ? d : (d.children as Record<string, unknown>))[member] = 7777777;
        return { ...e, actions: ["payments:invoice.read"], delegation: d };
      });
    const out = JSON.stringify(entries);
    expect(out.split("7777777"), "one entry carries the delegation").toHaveLength(2);
    return out.replace("7777777", text);
  };
  const initiateText = (mission: string, requested: string): Promise<Response> =>
    tokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferred_authorization: `{"mission_id":${JSON.stringify(mission)},"requested":${requested}}`,
    });

  it("refuses a requested max_depth, max_children or max_child_depth that is not a safe integer written as an integer at its floor, client-supplied zeros included, with invalid_authorization_details naming it (2^53 by the subset check), opening no deferral; 1.0 and 1e0 open one", async () => {
    for (const member of Object.keys(REFUSAL) as Limit[]) {
      for (const text of REFUSED[member]) {
        const label = `${member} ${text}`;
        const rows = deferralRows();
        const res = await initiateText(missionId, requestedWith(missionId, member, text));
        const body = (await res.json()) as Body;
        expect(res.status, `${label} ${JSON.stringify(body)}`).toBe(400);
        expect(body.error, label).toBe("invalid_authorization_details");
        // 2^53 exceeds the Mission's own limit, so the store's subset check,
        // which runs before the limits are read, refuses it first.
        expect(body.error_description, label).toBe(
          text === "9007199254740992" ? "requested authority is not within the active Mission; use Expansion to widen" : REFUSAL[member],
        );
        expect(body.deferral_code, label).toBeUndefined();
        expect(deferralRows(), label).toBe(rows);
      }
      for (const text of ["1.0", "1e0"]) {
        const res = await initiateText(missionId, requestedWith(missionId, member, text));
        const body = (await res.json()) as Body;
        expect(res.status, `${member} ${text} ${JSON.stringify(body)}`).toBe(400);
        expect(body.error, `${member} ${text}`).toBe("authorization_pending");
        expect(body.deferral_code, `${member} ${text}`).toBeDefined();
      }
    }
  });

  it("a Mission that is not active answers invalid_grant before a requested limit is read, opening no deferral", async () => {
    const own = await issueBaseMissionToken();
    const requested = requestedWith(own.missionId, "max_children", "0");
    as.kernel.transition(own.missionId, "suspend");
    const rows = deferralRows();
    const res = await initiateText(own.missionId, requested);
    const body = (await res.json()) as Body;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_grant");
    expect(body.deferral_code).toBeUndefined();
    expect(deferralRows()).toBe(rows);
  });

  it("text the strict reader cannot read, an entry nested past its stack, is refused invalid_request as text that does not parse, opening no deferral", async () => {
    const nested = `{"mission_id":${JSON.stringify(missionId)},"requested":${nestedPastStrictReader(requestedWith(missionId, "max_depth", ROUNDED[0]))}}`;
    expect(() => JSON.parse(nested), "JSON.parse reads it").not.toThrow();
    expect(roundedIntegersByEntry(nested, ["requested"]), "the strict reader does not").toBeUndefined();
    const rows = deferralRows();
    const res = await withRawBrackets(() => tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferred_authorization: nested }));
    const body = (await res.json()) as Body;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_request");
    expect(body.error_description).toBe("deferred_authorization must be a JSON object");
    expect(body.deferral_code).toBeUndefined();
    expect(deferralRows()).toBe(rows);
  });
});

describe("requested delegate matchers on the deferral initiation (@spec resource-access#matching-allowed-delegates, #1373)", () => {
  // The deferred token carries the requested entries as submitted, and the
  // subset check reads a delegate matcher's `sub` and `sub_profile` only, so a
  // matcher carrying another member is refused before any deferral opens.
  it("refuses a requested entry whose delegate matcher carries an unrecognized member with invalid_authorization_details, opening no deferral", async () => {
    const count = () =>
      (as.deferrals.db.prepare("SELECT COUNT(*) AS n FROM deferrals").get() as { n: number }).n;
    const requestWith = (matcher: Readonly<Record<string, string>>, list: MatcherList) =>
      subset(["payments:remittance.send"]).map((e) => ({
        ...e,
        delegation: delegationWithMatcher(matcher, list),
      })) as AuthorityEntry[];
    for (const [list, description] of MATCHER_LIST_CASES) {
      const before = count();
      const res = await initiate(requestWith(MATCHER_REPRODUCTION, list));
      const body = (await res.json()) as {
        error?: string;
        error_description?: string;
        deferral_code?: string;
        access_token?: string;
      };
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_authorization_details");
      expect(body.error_description).toBe(description);
      expect(body.deferral_code).toBeUndefined();
      expect(body.access_token).toBeUndefined();
      expect(count()).toBe(before);
    }
    // Positive control: with a well-formed matcher, the same request opens a deferral.
    for (const [list] of MATCHER_LIST_CASES) {
      const res = await initiate(requestWith(WELL_FORMED_MATCHER, list));
      const body = (await res.json()) as { error?: string; deferral_code?: string };
      expect(body.error, JSON.stringify(body)).toBe("authorization_pending");
      expect(body.deferral_code).toBeDefined();
    }
  });
});

describe("the deferred grant and the Mission's expires_at (@spec mission#mission-bound-tokens)", () => {
  it("an approval expiry later than the Mission's expires_at does not let the deferred access token outlive the Mission", async () => {
    // The deferred mint clamps to approved_until, which the approver sets; the
    // Mission's own expires_at bounds it too (ttl.AccessToken).
    const short = await issueBaseMissionToken(new Date(Date.now() + 60_000).toISOString());
    const record = as.kernel.get(short.missionId) as { authority_set: AuthorityEntry[]; expires_at: string };
    const requested = record.authority_set
      .filter((e) => e.actions.includes("payments:invoice.read"))
      .map((e) => ({ ...e, actions: ["payments:invoice.read"] }));
    const init = await tokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferred_authorization: JSON.stringify({ mission_id: short.missionId, requested }),
    });
    const { deferral_code } = (await init.json()) as { deferral_code: string };
    as.deferrals.approve(deferral_code, new Date(Date.now() + 3_600_000).toISOString());
    const res = await poll(deferral_code);
    const body = (await res.json()) as { access_token?: string; expires_in?: number };
    expect(res.status, JSON.stringify(body)).toBe(200);
    const missionExp = Math.floor(Date.parse(record.expires_at) / 1000);
    const at = decodeJwt(body.access_token as string) as { iat: number; exp: number };
    expect(at.exp).toBeLessThanOrEqual(missionExp);
    expect(at.exp - at.iat).toBeLessThan(300);
  });
});

describe("DPoP proof freshness at the deferred grant's mint (@spec RFC 9449 Section 4.3, #1173)", () => {
  const nowS = (): number => Math.floor(Date.now() / 1000);

  /** An approved deferral, ready to redeem (each redemption uses one up). */
  async function approvedDeferral(): Promise<string> {
    const res = await initiate(subset(["payments:remittance.send"]));
    const body = (await res.json()) as { deferral_code?: string };
    expect(res.status, JSON.stringify(body)).toBe(400);
    const code = body.deferral_code as string;
    as.deferrals.approve(code, new Date((nowS() + 120) * 1000).toISOString());
    return code;
  }

  it("refuses a proof with no iat, a non-numeric iat, or an iat outside the acceptance window; one inside the window is accepted once and its replay refused", async () => {
    const outside = [
      { label: "no iat", claims: {}, description: "DPoP proof has no iat" },
      { label: "a non-numeric iat", claims: { iat: "now" }, description: "invalid DPoP proof" },
      { label: "a boolean iat", claims: { iat: true }, description: "invalid DPoP proof" },
      { label: "a day old", claims: { iat: nowS() - 86_400 }, description: "outside the acceptance window" },
      { label: "past the window", claims: { iat: nowS() - 260 }, description: "outside the acceptance window" },
      { label: "an hour ahead", claims: { iat: nowS() + 3_600 }, description: "outside the acceptance window" },
    ];
    for (const { label, claims, description } of outside) {
      const res = await poll(await approvedDeferral(), (extra) => rawProof({ ...claims, ...extra }));
      const body = (await res.json()) as { error?: string; error_description?: string; access_token?: string };
      expect(res.status, label).toBe(400);
      expect(body.error, label).toBe("invalid_dpop_proof");
      expect(body.error_description, label).toContain(description);
      expect(body.access_token, label).toBeUndefined();
    }
    for (const offset of [-230, 50]) {
      let sent = "";
      const ok = await poll(await approvedDeferral(), async (extra) => {
        sent = await rawProof({ iat: nowS() + offset, ...extra });
        return sent;
      });
      expect(ok.status, `iat ${offset}: ${JSON.stringify(await ok.clone().json())}`).toBe(200);
      // A second approved deferral, so only the replayed proof can refuse it.
      const replay = await poll(await approvedDeferral(), async () => sent);
      const replayBody = (await replay.json()) as { error?: string; error_description?: string };
      expect(replay.status, `iat ${offset}, replayed`).toBe(400);
      expect(replayBody.error, `iat ${offset}, replayed`).toBe("invalid_dpop_proof");
      expect(replayBody.error_description, `iat ${offset}, replayed`).toContain("replayed");
    }
  });
});

describe("the deferred grant at the DPoP replay cache's bound (@spec RFC 9449 Section 11.1, #1173, #1199 review)", () => {
  it("refuses the poll temporarily_unavailable without consuming the approved deferral, which then redeems with a fresh proof", async () => {
    const res = await initiate(subset(["payments:remittance.send"]));
    const { deferral_code: code } = (await res.json()) as { deferral_code: string };
    as.deferrals.approve(code, new Date(Date.now() + 120_000).toISOString());
    replay.full = true;
    try {
      const busy = await poll(code);
      const body = (await busy.json()) as { error?: string; access_token?: string };
      expect(busy.status, JSON.stringify(body)).toBe(503);
      expect(body.error).toBe("temporarily_unavailable");
      expect(busy.headers.get("retry-after")).toBe(String(SWITCHED_RETRY_AFTER_S));
      expect(body.access_token).toBeUndefined();
    } finally {
      replay.full = false;
    }
    // The same deferral, a fresh proof: the refusal took nothing.
    const retry = await poll(code);
    const retryBody = (await retry.json()) as { access_token?: string };
    expect(retry.status, JSON.stringify(retryBody)).toBe(200);
    expect(retryBody.access_token).toBeTruthy();
  });
});

describe("the AROP deferral is bound to the Mission's client and the opening key (#1348, DTR -00 Sections 5.5.1, 5.6 and 10.1)", () => {
  type Body = { error?: string; error_description?: string; deferral_code?: string; access_token?: string };
  const derivations = (): number => (as.kernel.get(missionId) as { derivation_count: number }).derivation_count;
  const deferralRows = (): number =>
    (as.deferrals.db.prepare("SELECT COUNT(*) AS n FROM deferrals").get() as { n: number }).n;
  const approvedUntil = (): string => new Date((Math.floor(Date.now() / 1000) + 120) * 1000).toISOString();

  /** The Mission's own client opens a deferral under its key, and the approver approves it. */
  async function approvedOwnDeferral(): Promise<string> {
    const res = await initiate(subset(["payments:invoice.read"]));
    const body = (await res.json()) as Body;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("authorization_pending");
    const code = body.deferral_code as string;
    as.deferrals.approve(code, approvedUntil());
    return code;
  }

  /** Poll `code` as `client` under `keys`. */
  async function pollAs(code: string, keys: DpopKeys, client?: ClientAuth): Promise<Response> {
    return tokenRequest({ grant_type: DEFERRED_GRANT_TYPE, deferral_code: code }, keys, undefined, client);
  }

  it("another client cannot open a deferral on the Mission: refused invalid_request as an unknown Mission is, even for authority beyond the Mission, opening no deferral; the Mission's own client still opens one", async () => {
    const initiateAsReconciler = (ref: string, requested: AuthorityEntry[]) =>
      tokenRequest(
        { grant_type: DEFERRED_GRANT_TYPE, deferred_authorization: JSON.stringify({ mission_id: ref, requested }) },
        dpopKeys,
        undefined,
        reconciler,
      );
    const inside = subset(["payments:invoice.read"]);
    const beyond = inside.map((e) => ({ ...e, actions: ["payments:payment.execute"] }));
    const unknown = (await (await initiateAsReconciler("msn_does-not-exist", inside)).json()) as Body;
    expect(unknown.error).toBe("invalid_request");

    const rows = deferralRows();
    const before = derivations();
    for (const requested of [inside, beyond]) {
      const res = await initiateAsReconciler(missionId, requested);
      const body = (await res.json()) as Body;
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(body.error).toBe("invalid_request");
      // Neither the Mission's state nor its authority is disclosed.
      expect(body.error_description).toBe(unknown.error_description);
      expect(body.deferral_code).toBeUndefined();
      expect(body.access_token).toBeUndefined();
    }
    expect(deferralRows()).toBe(rows);
    expect(derivations()).toBe(before);

    // The Mission's own client: the same request opens a deferral, and the
    // request beyond the Mission gets the subset refusal the other client did not see.
    const own = (await (await initiate(inside)).json()) as Body;
    expect(own.error).toBe("authorization_pending");
    expect(own.deferral_code).toMatch(/^dfr_/);
    const ownBeyond = (await (await initiate(beyond)).json()) as Body;
    expect(ownBeyond.error).toBe("invalid_authorization_details");
    expect(ownBeyond.error_description).toMatch(/not within the active Mission/);
  });

  it("a poll by another client, under the opening key or another, is refused invalid_grant as an unknown code is, with no token and no derivation; the Mission's own client then redeems the deferral", async () => {
    const code = await approvedOwnDeferral();
    const otherKeys = await generateKeyPair("ES256", { extractable: true });
    const unknown = (await (await pollAs("dfr_does-not-exist", dpopKeys, reconciler)).json()) as Body;
    const before = derivations();

    // Under another key too: the client check comes first, so the key
    // refusal (DTR Section 10.1) never tells another client the code exists.
    for (const [label, keys] of [["the opening key", dpopKeys], ["another key", otherKeys]] as const) {
      const res = await pollAs(code, keys, reconciler);
      const body = (await res.json()) as Body;
      expect(res.status, `${label}: ${JSON.stringify(body)}`).toBe(400);
      expect(body.error, label).toBe("invalid_grant");
      expect(body.error_description, label).toBe(unknown.error_description);
      expect(body.access_token, label).toBeUndefined();
    }
    expect(derivations()).toBe(before);

    // The refusal took nothing from the deferral.
    const ok = await poll(code);
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
    expect(derivations()).toBe(before + 1);
  });

  it("a poll by the Mission's own client under another key is refused invalid_dpop_proof (DTR Section 10.1), with no token and no derivation; the opening key then redeems the deferral", async () => {
    const code = await approvedOwnDeferral();
    const otherKeys = await generateKeyPair("ES256", { extractable: true });
    const before = derivations();

    const res = await pollAs(code, otherKeys);
    const body = (await res.json()) as Body;
    expect(res.status, JSON.stringify(body)).toBe(400);
    expect(body.error).toBe("invalid_dpop_proof");
    expect(body.error_description).toMatch(/not the key bound to this deferral_code/);
    expect(body.access_token).toBeUndefined();
    expect(derivations()).toBe(before);

    const ok = await poll(code);
    const okBody = (await ok.json()) as Body;
    expect(ok.status, JSON.stringify(okBody)).toBe(200);
    expect((decodeJwt(okBody.access_token as string).cnf as { jkt: string }).jkt).toBe(dpopJkt);
    expect(derivations()).toBe(before + 1);
  });

  it("a retained deferral another client opened on the Mission is refused invalid_grant at the poll, by that client under its key and by the Mission's own client, with no token and no derivation", async () => {
    // Seeded through the store, which records the client the handler passes,
    // as initiation did before #1348; this store is in-memory, so such a row
    // exists only when seeded.
    const seeded = as.deferrals.open({
      missionId,
      requested: subset(["payments:invoice.read"]),
      clientId: reconciler.id,
      jkt: dpopJkt,
    });
    as.deferrals.approve(seeded.deferral_code, approvedUntil());
    const before = derivations();

    for (const [label, client] of [["the opening client", reconciler], ["the Mission's own client", undefined]] as const) {
      const res = await pollAs(seeded.deferral_code, dpopKeys, client);
      const body = (await res.json()) as Body;
      expect(res.status, `${label}: ${JSON.stringify(body)}`).toBe(400);
      expect(body.error, label).toBe("invalid_grant");
      expect(body.access_token, label).toBeUndefined();
    }
    expect(derivations()).toBe(before);
  });
});

describe("the release fence on the AROP deferral's deferred grant (@spec mission#issuance-gating, #250)", () => {
  it("AROP deferral: a poll whose Mission is revoked after the save-time gate and the signature is refused access_denied with mission_error revoked and no token member, and the redeemed deferral_code is spent", async () => {
    // A Mission of its own: the file's shared base Mission stays active.
    const own = await issueBaseMissionToken();
    const base = (as.kernel.get(own.missionId) as { authority_set: AuthorityEntry[] }).authority_set;
    const requested = base
      .filter((e) => e.actions.includes("payments:invoice.read"))
      .map((e) => ({ ...e, actions: ["payments:invoice.read"] }));
    const init = await tokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferred_authorization: JSON.stringify({ mission_id: own.missionId, requested }),
    });
    const { deferral_code: code } = (await init.json()) as { deferral_code: string };
    expect(code).toMatch(/^dfr_/);
    as.deferrals.approve(code, new Date((Math.floor(Date.now() / 1000) + 120) * 1000).toISOString());

    // Commits from inside mintDeferredToken's AccessToken#save(), after its gate.
    const committed = commitAtNextIssue(as, "revoke");
    let res: Response;
    try {
      res = await poll(code);
    } finally {
      committed.disarm();
    }
    expect(committed.missionId()).toBe(own.missionId);
    expect(as.kernel.get(own.missionId)?.termination?.reason).toBe("revoked");
    expectFenceRefusal({ status: res.status, body: (await res.json()) as Record<string, unknown> }, "access_denied");

    // The deferral was redeemed before the mint, so the refused poll spent it.
    const again = await poll(code);
    const againBody = (await again.json()) as { error?: string; access_token?: string };
    expect(again.status).toBe(400);
    expect(againBody.error).toBe("access_denied");
    expect(againBody.access_token).toBeUndefined();
  });
});

describe("the AROP deferred grant against a Mission that is not active (@spec mission#issuance-gating, #250)", () => {
  type PollBody = { error?: string; mission_error?: string; mission_refusal?: string; access_token?: string };
  /** A deferral for invoice.read on a Mission of its own (the shared base Mission stays active); approved when `approve` is set. */
  const openOn = async (approve: boolean): Promise<{ id: string; code: string }> => {
    const own = await issueBaseMissionToken();
    const base = (as.kernel.get(own.missionId) as { authority_set: AuthorityEntry[] }).authority_set;
    const requested = base
      .filter((e) => e.actions.includes("payments:invoice.read"))
      .map((e) => ({ ...e, actions: ["payments:invoice.read"] }));
    const init = await tokenRequest({
      grant_type: DEFERRED_GRANT_TYPE,
      deferred_authorization: JSON.stringify({ mission_id: own.missionId, requested }),
    });
    const { deferral_code: code } = (await init.json()) as { deferral_code: string };
    expect(code).toMatch(/^dfr_/);
    if (approve) as.deferrals.approve(code, new Date((Math.floor(Date.now() / 1000) + 120) * 1000).toISOString());
    return { id: own.missionId, code };
  };
  const count = (id: string): number => (as.kernel.get(id) as { derivation_count: number }).derivation_count;
  const pollBody = async (code: string): Promise<{ status: number; body: PollBody }> => {
    const res = await poll(code);
    return { status: res.status, body: (await res.json()) as PollBody };
  };

  it.each([
    ["revoked", "revoke"],
    ["suspended", "suspend"],
  ] as const)("an approved deferral whose Mission is %s before the poll is refused, access_denied with mission_error once revoked and authorization_pending with mission_refusal while suspended, issuing nothing and counting nothing", async (state, op) => {
    const { id, code } = await openOn(true);
    const before = count(id);
    as.kernel.transition(id, op);
    const r = await pollBody(code);
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe(state === "suspended" ? "authorization_pending" : "access_denied");
    expect(r.body.mission_error).toBe(state === "suspended" ? undefined : state);
    expect(r.body.mission_refusal).toBe(state === "suspended" ? state : undefined);
    expect(r.body.access_token).toBeUndefined();
    expect(count(id)).toBe(before);
  });

  it("an approved deferral refused under a suspended Mission stays redeemable: after resume the poll delivers, counted once", async () => {
    const { id, code } = await openOn(true);
    const before = count(id);
    as.kernel.transition(id, "suspend");
    expect((await pollBody(code)).body.error).toBe("authorization_pending");
    as.kernel.transition(id, "resume");
    const r = await pollBody(code);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(r.body.access_token).toBeTruthy();
    expect(count(id)).toBe(before + 1);
  });

  it.each([
    ["revoked", "revoke"],
    ["suspended", "suspend"],
  ] as const)("a pending deferral whose Mission is %s is refused invalid_grant with that mission_error, not authorization_pending", async (state, op) => {
    const { id, code } = await openOn(false);
    as.kernel.transition(id, op);
    const r = await pollBody(code);
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe(state === "suspended" ? "authorization_pending" : "access_denied");
    expect(r.body.mission_error).toBe(state === "suspended" ? undefined : state);
    expect(r.body.mission_refusal).toBe(state === "suspended" ? state : undefined);
    expect(r.body.access_token).toBeUndefined();
  });

  it("a pending deferral refused under a suspended Mission pends again after resume", async () => {
    const { id, code } = await openOn(false);
    as.kernel.transition(id, "suspend");
    expect((await pollBody(code)).body.error).toBe("authorization_pending");
    as.kernel.transition(id, "resume");
    const r = await pollBody(code);
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe("authorization_pending");
  });
});

describe("the AROP deferral initiation on a Mission that is not active (@spec mission#issuance-gating, mission#error-mapping, #1740, D862, D863)", () => {
  // Only the Mission's own client learns that the Mission is not active: it is
  // refused invalid_grant, as any grant other than a Token Exchange is, with no
  // mission_error, since the initiation presents no Mission grant (D863).
  // Another client, and any client naming an unknown Mission, gets one
  // indistinguishable invalid_request, and client authentication is checked
  // before either. No refusal opens a deferral, issues a token or counts a
  // derivation.
  type Body = {
    error?: string;
    error_description?: string;
    mission_error?: string; mission_refusal?: string;
    deferral_code?: string;
    access_token?: string;
  };
  const deferralRows = (): number =>
    (as.deferrals.db.prepare("SELECT COUNT(*) AS n FROM deferrals").get() as { n: number }).n;
  const count = (id: string): number => (as.kernel.get(id) as { derivation_count: number }).derivation_count;

  /** A Mission of its own (the shared base Mission stays active) and an invoice.read subset of it. */
  async function ownMission(): Promise<{ id: string; requested: AuthorityEntry[] }> {
    const own = await issueBaseMissionToken();
    const requested = (as.kernel.get(own.missionId) as { authority_set: AuthorityEntry[] }).authority_set
      .filter((e) => e.actions.includes("payments:invoice.read"))
      .map((e) => ({ ...e, actions: ["payments:invoice.read"] }));
    return { id: own.missionId, requested };
  }

  /** Revoke or suspend the Mission, or move its expires_at into the past. */
  function makeInactive(id: string, state: "revoked" | "expired" | "suspended"): void {
    if (state === "expired") {
      as.kernel.db
        .prepare("UPDATE missions SET expires_at = ? WHERE id = ?")
        .run(new Date(Date.now() - 1000).toISOString(), id);
      return;
    }
    as.kernel.transition(id, state === "revoked" ? "revoke" : "suspend");
  }

  /** Initiate a deferral of `requested` on `id`, as `client` (default: the Mission's own client). */
  async function initiateOn(
    id: string,
    requested: AuthorityEntry[],
    client?: ClientAuth,
  ): Promise<{ status: number; body: Body }> {
    const res = await tokenRequest(
      { grant_type: DEFERRED_GRANT_TYPE, deferred_authorization: JSON.stringify({ mission_id: id, requested }) },
      dpopKeys,
      undefined,
      client,
    );
    return { status: res.status, body: (await res.json()) as Body };
  }

  /** The refusal carries no mission_error member, no deferral_code and no access_token. */
  function expectBareRefusal(r: { body: Body }, label = ""): void {
    expect(r.body, label).not.toHaveProperty("mission_error");
    expect(r.body.deferral_code, label).toBeUndefined();
    expect(r.body.access_token, label).toBeUndefined();
  }

  it.each([["revoked"], ["expired"], ["suspended"]] as const)(
    "the Mission's own client initiating on its Mission that is %s is refused invalid_grant with no mission_error, opening no deferral, issuing no token and counting no derivation",
    async (state) => {
      const { id, requested } = await ownMission();
      makeInactive(id, state);
      const rows = deferralRows();
      const before = count(id);
      const r = await initiateOn(id, requested);
      expect(r.status, JSON.stringify(r.body)).toBe(400);
      expect(r.body.error).toBe("invalid_grant");
      expectBareRefusal(r);
      expect(deferralRows()).toBe(rows);
      expect(count(id)).toBe(before);
      if (state === "suspended") expect(as.kernel.get(id)?.state).toBe("suspended");
    },
  );

  it("an initiation refused under a suspended Mission succeeds after resume: the same request opens a deferral", async () => {
    const { id, requested } = await ownMission();
    const rows = deferralRows();
    const before = count(id);
    makeInactive(id, "suspended");
    const refused = await initiateOn(id, requested);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expectBareRefusal(refused);
    expect(deferralRows()).toBe(rows);
    expect(count(id)).toBe(before);
    as.kernel.transition(id, "resume");
    const r = await initiateOn(id, requested);
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe("authorization_pending");
    expect(r.body.deferral_code).toMatch(/^dfr_/);
    expect(r.body.mission_error).toBeUndefined();
    expect(deferralRows()).toBe(rows + 1);
  });

  it.each([["revoked"], ["expired"], ["suspended"]] as const)(
    "another client initiating on a Mission that is %s is refused invalid_request exactly as an unknown Mission is, with no mission_error, opening no deferral, issuing no token and counting no derivation",
    async (state) => {
      const { id, requested } = await ownMission();
      makeInactive(id, state);
      const rows = deferralRows();
      const before = count(id);
      const unknownToOther = await initiateOn("msn_does-not-exist", requested, reconciler);
      const unknownToOwner = await initiateOn("msn_does-not-exist", requested);
      for (const [label, unknown] of [
        ["unknown to another client", unknownToOther],
        ["unknown to the owner", unknownToOwner],
      ] as const) {
        expect(unknown.status, `${label}: ${JSON.stringify(unknown.body)}`).toBe(400);
        expect(unknown.body.error, label).toBe("invalid_request");
        expectBareRefusal(unknown, label);
      }
      expect(unknownToOwner.body).toEqual(unknownToOther.body);
      const r = await initiateOn(id, requested, reconciler);
      expect(r.status, JSON.stringify(r.body)).toBe(400);
      // The whole body: neither the code, the description nor a diagnostic
      // tells another client the Mission exists or what state it is in.
      expect(r.body).toEqual(unknownToOther.body);
      expectBareRefusal(r);
      expect(deferralRows()).toBe(rows);
      expect(count(id)).toBe(before);
    },
  );

  it("a client that fails authentication is refused invalid_client before any Mission check, with no mission_error, opening no deferral, issuing no token and counting no derivation", async () => {
    const { id, requested } = await ownMission();
    makeInactive(id, "revoked");
    // ap-agent's client_id under a key it never registered.
    const forged: ClientAuth = { id: "ap-agent", key: (await generateKeyPair("ES256")).privateKey };
    const rows = deferralRows();
    const before = count(id);
    for (const ref of [id, "msn_does-not-exist"]) {
      const r = await initiateOn(ref, requested, forged);
      expect(r.status, `${ref}: ${JSON.stringify(r.body)}`).toBe(401);
      expect(r.body.error, ref).toBe("invalid_client");
      expectBareRefusal(r, ref);
    }
    expect(deferralRows()).toBe(rows);
    expect(count(id)).toBe(before);
  });
});
