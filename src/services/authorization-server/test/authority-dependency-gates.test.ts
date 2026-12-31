/**
 * @spec runtime#input-authority-dependency (#830, D798): the issuance gates
 * consult the declared authority dependency beside the `active` check.
 *
 * The authorization server is assembled with the deployment's declaration
 * (config/authority-dependencies.json: the Mission Subject's continuing
 * delegation to the Mission's client, governing user-delegated Missions) and
 * an identity-state resolver over a controlled source and clock. A disabled
 * Subject's approval is refused `access_denied`; a derivation under a
 * Mission whose dependency is known to have failed (a withdrawn delegation, a
 * disabled Subject) is refused `invalid_grant` with neither Mission member
 * and the Mission unchanged: a code redemption keeps the code for a retry
 * once the dependency is established again (#2095, D1378), and a refresh is
 * refused before its refresh token is consumed, as is a token exchange, which
 * answers `invalid_request` (D1378 ruling 5). An
 * approver's departure leaves the Subject's Missions alone, a stale
 * observation fails closed, and an outage with a still-valid cached
 * observation keeps issuing.
 */

import type { Server } from "node:http";
import {
  type AuthorityDependencyDeclaration,
  AuthorityDependencyEvidence,
  AuthorityDependencyResolver,
} from "@mission/core";
import { AUTHORITY_DEPENDENCIES, parseIdentityState, TOPOLOGY } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, IntentError, validateMissionIntent } from "../src/index.js";
import { browserApprovalHeaders, renderedRevision, REPORTS_READ_ONLY_POLICY, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 15321;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "authority-dependency-gates-verifier-0123456789-0123456789";
const PLAIN = TOPOLOGY.resources.plainRs;
const SESSIONS = new ApprovalSessionStore();
const ALICE = { sub: "alice", acr: "mfa" };
const SHIPPED: readonly { sub: string; status?: string; withdrawn_delegations?: string[] }[] = [
  { sub: "alice" },
  { sub: "bob" },
  { sub: "dana" },
];

let source: unknown = SHIPPED;
let nowMs = Date.now();
/** While set, each read waits for the test to complete it (`held[i](records)`), as a slow scheduled read does. */
let held: Array<(records: unknown) => void> | undefined;
const evidence = new AuthorityDependencyEvidence();
const resolver = new AuthorityDependencyResolver({
  issuer: ISSUER,
  read: async () => {
    if (held) {
      const waiting = held;
      return new Promise((resolve) => waiting.push(resolve));
    }
    if (source instanceof Error) throw source;
    return source;
  },
  parse: (raw) => parseIdentityState(raw),
  now: () => nowMs,
});

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    // Alice approves her own reports Mission with `openid`, so the reports
    // ceiling holds the read alone (D37, D1498; REPORTS_READ_ONLY_POLICY).
    derivationPolicy: REPORTS_READ_ONLY_POLICY,
    authorityDependency: {
      declaration: AUTHORITY_DEPENDENCIES[0] as AuthorityDependencyDeclaration,
      resolver,
      evidence,
      now: () => nowMs,
    },
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server?.close();
});

/** Point the identity source at `records` (an Error for an outage) and read it. */
async function observe(records: unknown): Promise<boolean> {
  source = records;
  return resolver.refresh();
}

const clientAuth = async (): Promise<[string, string][]> => [
  [
    "client_assertion",
    await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
      .setIssuer("ap-agent")
      .setSubject("ap-agent")
      .setAudience(ISSUER)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(agentKey),
  ],
  ["client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"],
];

type Keys = { privateKey: CryptoKey; jwk: JWK };
const newKeys = async (): Promise<Keys> => {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
};

/** A token request as `ap-agent`, DPoP-bound under `keys` (one nonce retry). */
async function tokenRequest(params: Record<string, string>, keys: Keys): Promise<{ status: number; body: Record<string, unknown> }> {
  const htu = `${ISSUER}/token`;
  const proof = (nonce?: string) =>
    new SignJWT({ htu, htm: "POST", ...(nonce ? { nonce } : {}) })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: keys.jwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(keys.privateKey);
  const send = async (nonce?: string) =>
    fetch(htu, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(nonce) },
      body: new URLSearchParams([...Object.entries(params), ...(await clientAuth())]).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

const CHALLENGE = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");

type Jar = Map<string, string>;
const cookieOf = (jar: Jar) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
const keep = (jar: Jar, res: Response) => {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
};

/** A user-delegated Mission on the reports resource for Alice, approved by her: its id and the code the approval returned. */
async function approvedCode(goal: string): Promise<{ missionId: string; code: string }> {
  const pushed = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams([
      ["client_id", "ap-agent"],
      ["response_type", "code"],
      ["redirect_uri", REDIRECT_URI],
      ["resource", PLAIN],
      ["scope", "openid"],
      ["code_challenge", CHALLENGE],
      ["code_challenge_method", "S256"],
      ["mission_intent", JSON.stringify({ intent: { goal, target_resources: [PLAIN], expires_at: FIXTURE_EXPIRES_AT } })],
      ...(await clientAuth()),
    ]).toString(),
  });
  expect(pushed.status).toBe(201);
  const requestUri = ((await pushed.json()) as { request_uri: string }).request_uri;
  const jar: Jar = new Map();
  const opened = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: requestUri })}`, { redirect: "manual" });
  keep(jar, opened);
  const uid = (opened.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = { ...browserApprovalHeaders(SESSIONS, uid, ALICE, cookieOf(jar)), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  let res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBeLessThan(400);
  keep(jar, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  const stored = (await as.provider.AuthorizationCode.find(code)) as { grantId?: string } | undefined;
  return { missionId: as.kernel.findByGrant(stored?.grantId as string)?.id as string, code };
}

const redeem = (code: string, keys: Keys) =>
  tokenRequest({ grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: PLAIN }, keys);

/** A user-delegated Mission for Alice approved at the kernel by `approver`. */
function approveAtKernel(approver: string) {
  return as.kernel.approve({
    intent: validateMissionIntent(JSON.stringify({ goal: `gate fixture approved by ${approver}`, target_resources: [PLAIN], expires_at: FIXTURE_EXPIRES_AT })),
    proposedAuthority: [{ type: "mission_resource_access", resource: PLAIN, actions: ["reports:report.read"] }],
    subject: { iss: ISSUER, sub: "alice" },
    approver: { iss: ISSUER, sub: approver },
    clientId: "ap-agent",
    approvalEventId: `apev-dep-${crypto.randomUUID()}`,
  });
}

/** The gate refusal a derivation under a Mission whose dependency is not established receives. */
/**
 * A known dependency failure's refusal, `error` named by the caller: `invalid_grant` at every grant but a Token
 * Exchange, which answers `invalid_request` (@spec mission-base#gating, RFC 8693 Section 2.2.2, #2095, D1378 ruling 5).
 */
function expectDependencyRefusal(
  res: { status: number; body: Record<string, unknown> },
  label: string,
  error: "invalid_grant" | "invalid_request",
): void {
  expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(400);
  expect(res.body.error, label).toBe(error);
  expect(res.body, label).not.toHaveProperty("mission_error");
  expect(res.body, label).not.toHaveProperty("access_token");
}

describe("the issuance gates consult the declared authority dependency beside the active check (@spec runtime#input-authority-dependency, #830)", () => {
  it("refuses the approval of a user-delegated Mission for a disabled Subject access_denied, and retains it at the AS", async () => {
    nowMs = Date.now();
    await observe([{ sub: "alice", status: "disabled" }, { sub: "bob" }]);
    expect(() => approveAtKernel("bob")).toThrow(IntentError);
    try {
      approveAtKernel("bob");
    } catch (e) {
      expect((e as IntentError).code).toBe("access_denied");
    }
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "invalidated", action: "approval", subject: { sub: "alice" } });
    await observe(SHIPPED);
    expect(approveAtKernel("bob").state).toBe("active");
  });

  it("refuses a code redemption invalid_grant with neither Mission member once the Subject withdraws the delegation from the client, keeping the code unconsumed and the Mission unchanged; restored, the same code redeems", async () => {
    nowMs = Date.now();
    await observe(SHIPPED);
    const { missionId, code } = await approvedCode("Read the quarterly reports (withdrawn before redemption)");
    await observe([{ sub: "alice", withdrawn_delegations: ["ap-agent"] }, { sub: "bob" }, { sub: "dana" }]);
    // @spec runtime#input-authority-dependency, mission-base#gating (#2095,
    // D1378 ruling 5): a known withdrawal refuses invalid_grant, and the
    // first code redemption keeps the code.
    const before = as.kernel.get(missionId);
    const stored = (await as.provider.AuthorizationCode.find(code)) as { consumed?: unknown; exp?: unknown } | undefined;
    const withdrawn = await redeem(code, await newKeys());
    expect(withdrawn.status, JSON.stringify(withdrawn.body)).toBe(400);
    expect(withdrawn.body.error).toBe("invalid_grant");
    expect(withdrawn.body).not.toHaveProperty("mission_error");
    expect(withdrawn.body).not.toHaveProperty("mission_refusal");
    expect(withdrawn.body).not.toHaveProperty("access_token");
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "withdrawn", mission: { id: missionId }, action: "derivation" });
    const kept = (await as.provider.AuthorizationCode.find(code)) as { consumed?: unknown; exp?: unknown } | undefined;
    expect({ consumed: kept?.consumed, exp: kept?.exp }).toEqual({ consumed: undefined, exp: stored?.exp });
    const after = as.kernel.get(missionId);
    expect([after?.state, after?.version, after?.derivation_count]).toEqual([before?.state, before?.version, before?.derivation_count]);
    await observe(SHIPPED);
    const recovered = await redeem(code, await newKeys());
    expect(recovered.status, JSON.stringify(recovered.body)).toBe(200);
    expect(as.kernel.get(missionId)?.state).toBe("active");
  });

  it("refuses a refresh invalid_grant once the Subject is disabled, before the refresh token is spent; re-enabled, the same refresh token redeems", async () => {
    nowMs = Date.now();
    await observe(SHIPPED);
    const { missionId, code } = await approvedCode("Read the quarterly reports (disabled before refresh)");
    const keys = await newKeys();
    const redeemed = await redeem(code, keys);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const refreshToken = redeemed.body.refresh_token as string;
    await observe([{ sub: "alice", status: "disabled" }, { sub: "bob" }, { sub: "dana" }]);
    expectDependencyRefusal(await tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken, resource: PLAIN }, keys), "disabled", "invalid_grant");
    // So is the narrowing exchange of the Mission's access token (@spec mission-base#gating, #2095), with neither
    // Mission member: invalid_request, a Token Exchange (D1378 ruling 5).
    const narrowing = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: redeemed.body.access_token as string,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: PLAIN,
    };
    const narrowed = await tokenRequest(narrowing, keys);
    expectDependencyRefusal(narrowed, "narrowing exchange", "invalid_request");
    expect(narrowed.body).not.toHaveProperty("mission_refusal");
    await observe(SHIPPED);
    const again = await tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken, resource: PLAIN }, keys);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    const narrowedAgain = await tokenRequest(narrowing, keys);
    expect(narrowedAgain.status, JSON.stringify(narrowedAgain.body)).toBe(200);
    expect(as.kernel.get(missionId)?.state).toBe("active");
  });

  it("leaves the Subject's Mission alone when its approver departs: only the Subject's own state and delegation govern it", async () => {
    nowMs = Date.now();
    await observe(SHIPPED);
    const record = approveAtKernel("bob");
    await observe([{ sub: "alice" }, { sub: "bob", status: "deprovisioned" }, { sub: "dana" }]);
    expect(() => as.kernel.checkDerivation(record.id)).not.toThrow();
    await observe([{ sub: "alice", status: "disabled" }, { sub: "bob" }, { sub: "dana" }]);
    expect(() => as.kernel.checkDerivation(record.id)).toThrow(/declared authority dependency is not established/);
    await observe(SHIPPED);
  });

  it("fails closed at the gate once the observation is older than its bound, and keeps issuing through an outage while the cached observation is within its validity", async () => {
    nowMs = Date.now();
    await observe(SHIPPED);
    const record = approveAtKernel("alice");
    const base = nowMs;
    expect(await observe(new Error("identity source unreachable"))).toBe(false);
    nowMs = base + 200_000;
    expect(() => as.kernel.checkDerivation(record.id)).not.toThrow();
    nowMs = base + 300_000;
    expect(() => as.kernel.checkDerivation(record.id)).toThrow(/declared authority dependency is not established/);
    expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "unavailable" });
    nowMs = Date.now();
    await observe(SHIPPED);
  });

  it("keeps refusing after an older scheduled read completes late with the Subject still delegating: a read never replaces a newer one's known withdrawal", async () => {
    nowMs = Date.now();
    await observe(SHIPPED);
    const record = approveAtKernel("alice");
    held = [];
    const pending = held;
    try {
      const older = resolver.refresh();
      nowMs += 1000;
      const newer = resolver.refresh();
      pending[1]?.([{ sub: "alice", withdrawn_delegations: ["ap-agent"] }, { sub: "bob" }, { sub: "dana" }]);
      await newer;
      expect(() => as.kernel.checkDerivation(record.id)).toThrow(/declared authority dependency is not established/);
      pending[0]?.(SHIPPED);
      await older;
      expect(() => as.kernel.checkDerivation(record.id)).toThrow(/declared authority dependency is not established/);
      expect(evidence.entries().at(-1)).toMatchObject({ enforcer: "as", failure: "withdrawn", mission: { id: record.id } });
    } finally {
      held = undefined;
      nowMs = Date.now();
      await observe(SHIPPED);
    }
  });
});
