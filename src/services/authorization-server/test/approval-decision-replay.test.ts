/**
 * @spec mission-base#approval, commitments#approval-event (#2095): "A retried
 * or duplicate delivery of one approval decision MUST receive the outcome of
 * the first, the same response or the same refusal, and MUST NOT create a
 * second Mission or yield a second grant."
 *
 * Before the authorization response, a repeated decision is answered the 303
 * to the authorization endpoint's resume that the first delivery received.
 * These tests cover the deliveries after it, once the resume has answered and
 * consumed the interaction:
 *
 * - The same decision by the same Approver, on the same channel (his browser
 *   approval session or the trusted approval service), receives the
 *   identical response the client received: the Location with the same code,
 *   `state`, `iss` and `redirect_uri`, or the same `form_post` page, or the
 *   same refusal, including a refusal at the commit. Nothing is stored: no
 *   Mission, grant or code, and the code's stored `exp` and consumption are
 *   left as they are, so a redeemed or expired code fails at the token
 *   endpoint.
 * - A contrary decision, another Approver, the same Approver on the other
 *   channel, another interaction's session, a request without the
 *   interaction's cookie, and an outcome past the interaction's lifetime are
 *   refused as an unknown interaction is. A request carrying only the
 *   interaction uid is refused 401. An approval racing a completed decline
 *   is refused at its reservation: the decline's outcome row names no grant.
 * - A delivery racing the resume receives the resume's Location, never a 400
 *   window or a second code.
 * - A store whose approval reservations predate the recorded outcome gains
 *   its columns when the kernel opens it.
 *
 * The Mission Record configuration with the issuance-only capability set.
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { openStore } from "@mission/store";
import { exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey } from "jose";
import MemoryAdapter from "oidc-provider/lib/adapters/memory_adapter.js";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, MissionKernel, type ProviderCapability } from "../src/index.js";
import { DECISION_RESULT, resumeTrackerOf } from "../src/adapters/decision-outcome.js";
import type { AuthoritySourceResolver } from "../src/kernel/authority-source.js";
import { IntentError } from "../src/kernel/intent.js";
import { browserApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";

const PORT = 15043;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SESSIONS = new ApprovalSessionStore();
const ISSUANCE_ONLY = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);
const PKCE_VERIFIER = "approval-decision-replay-verifier-0123456789-abcdefghij";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const STATE = "client-state-for-the-replayed-decision";
const INTENT = {
  goal: "Reconcile the Q3 invoices",
  target_resources: [RESOURCE],
  expires_at: "2027-01-01T00:00:00Z", // date-literal: controlled-clock
};
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;
/** A Content-Security-Policy the resume is sent with, while a test sets one. */
let resumePolicy: string | undefined;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    capabilities: ISSUANCE_ONLY,
  });
  // A deployment's Content-Security-Policy on the resume, which a form_post
  // page extends with its inline script's hash.
  as.provider.use(async (ctx, next) => {
    if (resumePolicy && ctx.path.startsWith("/auth/")) ctx.set("content-security-policy", resumePolicy);
    await next();
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server?.close();
  controlledClock.restore();
});

async function clientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
}

/**
 * Push a signed Request Object carrying the Intent and `state`, the proposal
 * unless `intentOnly`, and any `extra` request parameters; returns its
 * `request_uri`.
 */
async function push(intentOnly = false, extra: Record<string, unknown> = {}): Promise<string> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(PKCE_VERIFIER))).toString("base64url");
  const request = await new SignJWT({
    client_id: CLIENT,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: RESOURCE,
    state: STATE,
    code_challenge: challenge,
    code_challenge_method: "S256",
    mission_expires_in: 600,
    mission_intent: { intent: INTENT },
    ...(intentOnly ? {} : { authorization_details: READ }),
    ...extra,
  })
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("1m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
  const res = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      request,
      client_assertion: await clientAssertion(),
      client_assertion_type: JWT_BEARER,
    }).toString(),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(201);
  return String(body.request_uri);
}

type Decision = "approve" | "deny";

/**
 * Open a pushed request in a user agent of its own (or the one `jar` holds
 * the cookies of), where Bob (or `approver`) is logged in on
 * the browser approval surface to approve for `subject`, or, with `service`,
 * where the trusted approval service acts as Bob for `subject`. An approval
 * submits the page rendered to him once, before anything completes. `request`
 * adds request parameters (`response_mode`, `max_age`).
 */
async function open(
  options: {
    intentOnly?: boolean;
    subject?: string;
    approver?: string;
    service?: boolean;
    request?: Record<string, unknown>;
    jar?: Map<string, string>;
  } = {},
) {
  const cookies = options.jar ?? new Map<string, string>();
  const cookieHeader = () => [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const requestUri = await push(options.intentOnly, options.request);
  const res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri })}`, {
    redirect: "manual",
    ...(cookies.size ? { headers: { cookie: cookieHeader() } } : {}),
  });
  keep(res);
  const location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  /** The interaction's own cookies, as the authorization endpoint set them. */
  const interactionCookies = cookieHeader();
  const login = (sub: string, subject: string) => ({ sub, acr: "mfa", auth_time: Math.floor(Date.now() / 1000) - 10, subject });
  /** A browser approval session for `sub` on this interaction, with the interaction's cookies. */
  const session = (sub = options.approver ?? "bob", subject = options.subject ?? "alice", withInteractionCookies = true) => ({
    ...browserApprovalHeaders(SESSIONS, uid, login(sub, subject), withInteractionCookies ? interactionCookies : ""),
    "content-type": "application/json",
  });
  /** The trusted approval service acting as `sub` for `subject`, with the interaction's cookies. */
  const service = (sub = "bob", subject = options.subject ?? "alice") => ({
    ...trustedApprovalHeaders(sub, {}, subject),
    cookie: interactionCookies,
    "content-type": "application/json",
  });
  const bob = options.service ? service() : session();
  const rendering = renderedRevision(ISSUER, uid, bob).catch(() => undefined);
  /** Deliver `decision` on this interaction, as Bob unless other headers are given. */
  const decide = async (decision: Decision, headers: Record<string, string> = bob) => {
    const res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify(decision === "approve" ? { decision, render_revision: await rendering } : { decision }),
    });
    keep(res);
    return res;
  };
  /** Follow a decision's redirect through the resume: the response the client's user agent receives. */
  const answer = async (decided: Response): Promise<Response> => {
    let res = decided;
    while ((res.headers.get("location") ?? "").startsWith(ISSUER)) {
      res = await fetch(res.headers.get("location") as string, { redirect: "manual", headers: { cookie: cookieHeader() } });
      keep(res);
    }
    return res;
  };
  /** Follow a decision's redirect through the resume: the Location the client receives. */
  const resume = async (decided: Response): Promise<string> => (await answer(decided)).headers.get("location") ?? "";
  return { uid, approvalEventId: `apev_${uid}`, interactionCookies, session, service, decide, answer, resume, rendering, jar: cookies };
}

/** Redeem a code at the token endpoint: its status and body. */
async function redeem(code: string): Promise<{ status: number; body: Record<string, unknown> }> {
  const keys = await generateKeyPair("ES256", { extractable: true });
  const jwk = await exportJWK(keys.publicKey);
  const htu = `${ISSUER}/token`;
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu, htm: "POST", ...extra })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(keys.privateKey),
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: PKCE_VERIFIER,
        resource: RESOURCE,
        client_assertion: await clientAssertion(),
        client_assertion_type: JWT_BEARER,
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** Every write the provider's storage receives for authorization codes from now on (staging, release or re-save). */
function codeWrites() {
  const upsert = MemoryAdapter.prototype.upsert;
  let count = 0;
  const spy = vi.spyOn(MemoryAdapter.prototype, "upsert").mockImplementation(function (this: { model: string }, ...args: Parameters<typeof upsert>) {
    if (this.model === "AuthorizationCode") count += 1;
    return upsert.apply(this as never, args);
  });
  return { count: () => count, restore: () => spy.mockRestore() };
}

/** Every provider grant save from now on. */
function grantSaves() {
  const save = as.provider.Grant.prototype.save;
  let count = 0;
  const spy = vi.spyOn(as.provider.Grant.prototype, "save").mockImplementation(async function (this: object, ...args: unknown[]) {
    count += 1;
    return (save as (...a: unknown[]) => Promise<string>).apply(this, args);
  });
  return { count: () => count, restore: () => spy.mockRestore() };
}

const missionCount = (): number => (as.kernel.db.prepare("SELECT COUNT(*) AS n FROM missions").get() as { n: number }).n;
const missionsFor = (approvalEventId: string): string[] =>
  (as.kernel.db.prepare("SELECT id FROM missions WHERE approval_event_id = ?").all(approvalEventId) as Array<{ id: string }>).map((r) => r.id);
const codeOf = (location: string): string | null => new URL(location).searchParams.get("code");
/** The stored authorization code, read from the provider's storage. */
const storedCode = async (code: string) =>
  (await as.provider.AuthorizationCode.find(code, { ignoreExpiration: true })) as unknown as { exp?: number; consumed?: number } | undefined;

/** The provider grant an approval on interaction `uid` saves. */
const approvalGrantOf = (uid: string): string => createHash("sha256").update(`mission-approval-grant:${uid}`).digest("base64url");
const reservationCount = (): number =>
  (as.kernel.db.prepare("SELECT COUNT(*) AS n FROM approval_reservations").get() as { n: number }).n;

/** The grant an approval event's reservation names, read from the table itself; undefined when it has no row. */
const reservationOf = (approvalEventId: string): string | undefined =>
  (
    as.kernel.db.prepare("SELECT grant_id FROM approval_reservations WHERE approval_event_id = ?").get(approvalEventId) as
      | { grant_id: string }
      | undefined
  )?.grant_id;

/**
 * Pause the next decision at its submission-evidence check, after it read its
 * interaction and before it writes anything. The approval page renders
 * through the same check, so a flow's rendering completes first.
 */
function pauseAtEvidence() {
  let reached = false;
  let release!: () => void;
  const gate = new Promise<void>((r) => {
    release = r;
  });
  const verify = as.kernel.verifySubmissionEvidence.bind(as.kernel);
  const spy = vi.spyOn(as.kernel, "verifySubmissionEvidence").mockImplementationOnce(async (...args: Parameters<typeof verify>) => {
    reached = true;
    await gate;
    return verify(...args);
  });
  return {
    isReached: () => reached,
    reached: async () => {
      for (let i = 0; i < 400 && !reached; i++) await new Promise((r) => setTimeout(r, 5));
      expect(reached, "the decision did not reach its evidence check").toBe(true);
    },
    release: () => release(),
    restore: () => {
      release();
      spy.mockRestore();
    },
  };
}

/** The interaction as the provider's storage holds it. */
const storedInteraction = (uid: string): Promise<unknown> =>
  (as.provider.Interaction as unknown as { adapter: { find(id: string): Promise<unknown> } }).adapter.find(uid);

const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** A form_post page's form action and the hidden fields it posts. */
function formPost(html: string): Record<string, string> {
  const fields: Record<string, string> = { action: /<form method="post" action="([^"]*)">/.exec(html)?.[1] ?? "" };
  for (const [, name, value] of html.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)"\/>/g)) {
    fields[name as string] = value as string;
  }
  return fields;
}

/** A 400 `invalid_request`, as oidc-provider answers a decision on an interaction it does not find. */
async function expectUnknownInteraction(res: Response): Promise<void> {
  expect(res.status, await res.clone().text()).toBe(400);
  expect(await res.text()).toBe("invalid_request");
}

describe("a repeated delivery of an approval decision after its interaction completed receives the first authorization response on the Mission Record configuration (@spec mission-base#approval, #2095)", () => {
  it("a repeated approval by the same Approver receives the identical Location, with the same code, state, iss and redirect_uri, and stores no second Mission, grant or code", async () => {
    const flow = await open();
    const missions = missionCount();
    const location = await flow.resume(await flow.decide("approve"));
    expect(location.startsWith(`${REDIRECT_URI}?`), location).toBe(true);
    const params = new URL(location).searchParams;
    expect(params.get("code")).toEqual(expect.any(String));
    expect(params.get("state")).toBe(STATE);
    expect(params.get("iss")).toBe(ISSUER);
    expect(missionCount()).toBe(missions + 1);
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      for (let i = 0; i < 2; i++) {
        const repeated = await flow.decide("approve");
        expect(repeated.status, await repeated.clone().text()).toBe(303);
        expect(repeated.headers.get("location")).toBe(location);
      }
      expect(codes.count(), "the repeat stored an authorization code").toBe(0);
      expect(grants.count(), "the repeat saved a grant").toBe(0);
    } finally {
      codes.restore();
      grants.restore();
    }
    expect(missionCount()).toBe(missions + 1);
    expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
  });

  it("after the code was redeemed, the repeated approval receives the same code, which the token endpoint refuses, and the Mission count is unchanged", async () => {
    const flow = await open();
    const location = await flow.resume(await flow.decide("approve"));
    const code = codeOf(location) as string;
    const first = await redeem(code);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const missions = missionCount();
    expect((await storedCode(code))?.consumed).toEqual(expect.any(Number));

    const repeated = await flow.decide("approve");
    expect(repeated.status).toBe(303);
    expect(repeated.headers.get("location")).toBe(location);
    // The recovery restored nothing: the stored code is still consumed.
    expect((await storedCode(code))?.consumed).toEqual(expect.any(Number));
    const again = await redeem(codeOf(repeated.headers.get("location") as string) as string);
    expect(again.status, JSON.stringify(again.body)).toBe(400);
    expect(again.body.error).toBe("invalid_grant");
    expect(missionCount()).toBe(missions);
  });

  it("a declined first decision: the repeated decline receives the identical refusal Location, with error, state and iss, and nothing is created", async () => {
    const flow = await open();
    const missions = missionCount();
    const location = await flow.resume(await flow.decide("deny"));
    const params = new URL(location).searchParams;
    expect(params.get("error")).toBe("access_denied");
    expect(params.get("state")).toBe(STATE);
    expect(params.get("iss")).toBe(ISSUER);
    expect(params.get("code")).toBeNull();
    const codes = codeWrites();
    try {
      const repeated = await flow.decide("deny");
      expect(repeated.status, await repeated.clone().text()).toBe(303);
      expect(repeated.headers.get("location")).toBe(location);
      expect(codes.count()).toBe(0);
    } finally {
      codes.restore();
    }
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
  });

  it("an approval refused at the decision: the repeated approval receives the identical refusal Location, and nothing is created", async () => {
    // Bob does not approve for Dana: the decision is refused access_denied.
    const flow = await open({ subject: "dana" });
    const missions = missionCount();
    const location = await flow.resume(await flow.decide("approve"));
    expect(new URL(location).searchParams.get("error")).toBe("access_denied");
    expect(new URL(location).searchParams.get("state")).toBe(STATE);
    const repeated = await flow.decide("approve");
    expect(repeated.status, await repeated.clone().text()).toBe(303);
    expect(repeated.headers.get("location")).toBe(location);
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
  });

  it("an approval through the trusted approval service, repeated by the same service as the same Approver, receives the identical Location and stores no Mission, grant, code or outcome", async () => {
    const flow = await open({ service: true });
    const missions = missionCount();
    const location = await flow.resume(await flow.decide("approve"));
    expect(codeOf(location), location).toEqual(expect.any(String));
    expect(new URL(location).searchParams.get("state")).toBe(STATE);
    expect(missionCount()).toBe(missions + 1);
    const reservations = reservationCount();
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      const repeated = await flow.decide("approve", flow.service());
      expect(repeated.status, await repeated.clone().text()).toBe(303);
      expect(repeated.headers.get("location")).toBe(location);
      expect(codes.count(), "the repeat stored an authorization code").toBe(0);
      expect(grants.count(), "the repeat saved a grant").toBe(0);
    } finally {
      codes.restore();
      grants.restore();
    }
    expect(reservationCount()).toBe(reservations);
    expect(missionCount()).toBe(missions + 1);
    expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
  });

  it("an approval refused at its commit when the authorization code is saved: the repeated approval receives the identical refusal Location, and no Mission, grant or code is created", async () => {
    const flow = await open();
    const missions = missionCount();
    const decided = await flow.decide("approve");
    expect(decided.status, await decided.clone().text()).toBe(303);
    expect(await as.provider.Grant.find(approvalGrantOf(flow.uid)), "the decision saved no grant").toBeDefined();
    // The authority source is withdrawn after the decision: the commit at the
    // code save refuses the approval.
    const resolver = (as.kernel as unknown as { sourceResolver: AuthoritySourceResolver }).sourceResolver;
    const withdrawn = vi.spyOn(resolver, "resolveForApproval").mockImplementation(() => {
      throw new IntentError("access_denied", "the authority source was withdrawn");
    });
    let location: string;
    try {
      location = await flow.resume(decided);
    } finally {
      withdrawn.mockRestore();
    }
    const params = new URL(location).searchParams;
    expect(params.get("error"), location).toBe("access_denied");
    expect(params.get("state")).toBe(STATE);
    expect(params.get("iss")).toBe(ISSUER);
    expect(params.get("code")).toBeNull();
    expect(missionCount()).toBe(missions);
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      const repeated = await flow.decide("approve");
      expect(repeated.status, await repeated.clone().text()).toBe(303);
      expect(repeated.headers.get("location")).toBe(location);
      expect(codes.count(), "the repeat stored an authorization code").toBe(0);
      expect(grants.count(), "the repeat saved a grant").toBe(0);
    } finally {
      codes.restore();
      grants.restore();
    }
    expect(await as.provider.Grant.find(approvalGrantOf(flow.uid)), "the approval's grant was kept").toBeUndefined();
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
  });
});

describe("a repeated delivery of an approval decision receives the first form_post response on the Mission Record configuration (@spec mission-base#approval, #2095)", () => {
  it("a form_post approval repeated by the same Approver receives the identical page, with the same code, state, iss and form action and the same Content-Security-Policy, and stores no second Mission, grant or code", async () => {
    const flow = await open({ request: { response_mode: "form_post" } });
    const missions = missionCount();
    let first: Response;
    resumePolicy = "default-src 'none'; script-src 'self'";
    try {
      first = await flow.answer(await flow.decide("approve"));
    } finally {
      resumePolicy = undefined;
    }
    const html = await first.text();
    expect(first.status, html).toBe(200);
    expect(first.headers.get("content-type")).toMatch(/^text\/html/);
    const fields = formPost(html);
    expect(fields.action).toBe(REDIRECT_URI);
    expect(fields.code).toEqual(expect.any(String));
    expect(fields.state).toBe(STATE);
    expect(fields.iss).toBe(ISSUER);
    const policy = first.headers.get("content-security-policy");
    expect(policy).toMatch(/script-src 'self' 'sha256-/);
    expect(missionCount()).toBe(missions + 1);
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      const repeated = await flow.decide("approve");
      const body = await repeated.text();
      expect(repeated.status, body).toBe(200);
      expect(repeated.headers.get("content-type")).toBe(first.headers.get("content-type"));
      expect(repeated.headers.get("cache-control")).toBe("no-store");
      expect(repeated.headers.get("content-security-policy")).toBe(policy);
      expect(body).toBe(html);
      expect(formPost(body)).toEqual(fields);
      expect(codes.count(), "the repeat stored an authorization code").toBe(0);
      expect(grants.count(), "the repeat saved a grant").toBe(0);
    } finally {
      codes.restore();
      grants.restore();
    }
    expect(missionCount()).toBe(missions + 1);
    expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
  });

  it("a form_post decline repeated by the same Approver receives the identical refusal page, posting error, state and iss to the redirect_uri, and nothing is created", async () => {
    const flow = await open({ request: { response_mode: "form_post" } });
    const missions = missionCount();
    const first = await flow.answer(await flow.decide("deny"));
    const html = await first.text();
    expect(first.status, html).toBe(400);
    const fields = formPost(html);
    expect(fields).toMatchObject({ action: REDIRECT_URI, error: "access_denied", state: STATE, iss: ISSUER });
    expect(fields.code).toBeUndefined();
    const codes = codeWrites();
    try {
      const repeated = await flow.decide("deny");
      const body = await repeated.text();
      expect(repeated.status, body).toBe(400);
      expect(repeated.headers.get("content-type")).toBe(first.headers.get("content-type"));
      expect(repeated.headers.get("cache-control")).toBe("no-store");
      expect(body).toBe(html);
      expect(codes.count()).toBe(0);
    } finally {
      codes.restore();
    }
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
  });
});

describe("the recovered authorization response is bound to the first decision, its Approver and its interaction on the Mission Record configuration (@spec mission-base#approval, #2095)", () => {
  it("a decline after a completed approval is refused 400 invalid_request as an unknown interaction and changes nothing", async () => {
    const flow = await open();
    const location = await flow.resume(await flow.decide("approve"));
    const missions = missionCount();
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      await expectUnknownInteraction(await flow.decide("deny"));
      expect(codes.count()).toBe(0);
      expect(grants.count()).toBe(0);
    } finally {
      codes.restore();
      grants.restore();
    }
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
    // The first outcome stands.
    expect((await flow.decide("approve")).headers.get("location")).toBe(location);
  });

  it("an approval after a completed decline is refused 400 invalid_request as an unknown interaction and changes nothing", async () => {
    const flow = await open();
    const location = await flow.resume(await flow.decide("deny"));
    const missions = missionCount();
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      await expectUnknownInteraction(await flow.decide("approve"));
      expect(codes.count()).toBe(0);
      expect(grants.count()).toBe(0);
    } finally {
      codes.restore();
      grants.restore();
    }
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
    // The first outcome stands.
    expect((await flow.decide("deny")).headers.get("location")).toBe(location);
  });

  it("the same Approver selecting another Subject on the same interaction is refused 400 invalid_request as an unknown interaction", async () => {
    const flow = await open();
    const location = await flow.resume(await flow.decide("approve"));
    const missions = missionCount();
    await expectUnknownInteraction(await flow.decide("approve", flow.session("bob", "acme-accounts-payable")));
    expect(missionCount()).toBe(missions);
    expect((await flow.decide("approve")).headers.get("location")).toBe(location);
  });

  it("another Approver's session on the same interaction, a trusted approval service acting as another Approver, and the service acting as the first Approver after his browser approval are refused 400 invalid_request as an unknown interaction", async () => {
    const flow = await open();
    const location = await flow.resume(await flow.decide("approve"));
    const missions = missionCount();
    await expectUnknownInteraction(await flow.decide("approve", flow.session("dana", "alice")));
    await expectUnknownInteraction(await flow.decide("approve", flow.service("dana")));
    await expectUnknownInteraction(await flow.decide("approve", flow.service("bob")));
    expect(missionCount()).toBe(missions);
    // The first Approver on his own channel still receives the Location.
    expect((await flow.decide("approve")).headers.get("location")).toBe(location);
  });

  it("after an approval through the trusted approval service, the same Approver's browser session on the same interaction is refused 400 invalid_request as an unknown interaction", async () => {
    const flow = await open({ service: true });
    const location = await flow.resume(await flow.decide("approve"));
    const missions = missionCount();
    await expectUnknownInteraction(await flow.decide("approve", flow.session()));
    expect(missionCount()).toBe(missions);
    expect((await flow.decide("approve", flow.service())).headers.get("location")).toBe(location);
  });

  it("an approval that read the decline its interaction records is refused 400 invalid_request and writes nothing, even when the decline's resume consumes the interaction before the approval would reserve", async () => {
    const flow = await open();
    const missions = missionCount();
    await flow.rendering;
    const declined = await flow.decide("deny");
    expect(declined.status).toBe(303);
    const paused = pauseAtEvidence();
    let location: string;
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      let answered = false;
      const late = flow.decide("approve").then((res) => {
        answered = true;
        return res;
      });
      // Were the approval to go on past the decline it read, the decline's
      // resume consumes the interaction before the approval reserves.
      for (let i = 0; i < 400 && !answered && !paused.isReached(); i++) await new Promise((r) => setTimeout(r, 5));
      location = await flow.resume(declined);
      expect(new URL(location).searchParams.get("error")).toBe("access_denied");
      paused.release();
      await expectUnknownInteraction(await late);
      expect(grants.count(), "the approval saved a grant").toBe(0);
      expect(codes.count(), "the approval stored an authorization code").toBe(0);
    } finally {
      paused.restore();
      codes.restore();
      grants.restore();
    }
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
    // The decline stands.
    expect((await flow.decide("deny")).headers.get("location")).toBe(location);
  });

  it("an approval that read the interaction before a decline was decided, reaching its reservation after the decline's resume consumed the interaction, is refused 403 approval_forbidden at its reservation, the decline's outcome row is never taken for one, and no grant, code or Mission is stored", async () => {
    const flow = await open();
    const missions = missionCount();
    await flow.rendering;
    const paused = pauseAtEvidence();
    let location: string;
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      const late = flow.decide("approve");
      await paused.reached();
      const declined = await flow.decide("deny");
      expect(declined.status, await declined.clone().text()).toBe(303);
      location = await flow.resume(declined);
      expect(new URL(location).searchParams.get("error")).toBe("access_denied");
      paused.release();
      const res = await late;
      expect(grants.count(), "the approval saved a grant").toBe(0);
      expect(codes.count(), "the approval stored an authorization code").toBe(0);
      expect(res.status, await res.clone().text()).toBe(403);
      expect(await res.json()).toEqual({
        error: "approval_forbidden",
        error_description: "this interaction's approval is reserved for another Approver, Subject or client",
      });
    } finally {
      paused.restore();
      codes.restore();
      grants.restore();
    }
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
    // The decline stands.
    expect((await flow.decide("deny")).headers.get("location")).toBe(location);
  });

  it("a request carrying only the interaction uid, and the Approver's session for another interaction, are refused 401; the Approver's session without the interaction's cookie is refused 400 invalid_request", async () => {
    const flow = await open();
    const location = await flow.resume(await flow.decide("approve"));
    const other = await open();
    const missions = missionCount();
    const uidOnly = await flow.decide("approve", { "content-type": "application/json" });
    expect(uidOnly.status, await uidOnly.clone().text()).toBe(401);
    expect(uidOnly.headers.get("location")).toBeNull();
    // Bob's session for the other interaction, with this interaction's cookies.
    const otherLogin = other.session();
    const elsewhere = { ...otherLogin, cookie: `${flow.interactionCookies}; ${otherLogin.cookie.split("; ").pop() as string}` };
    const otherSession = await flow.decide("approve", elsewhere);
    expect(otherSession.status, await otherSession.clone().text()).toBe(401);
    await expectUnknownInteraction(await flow.decide("approve", flow.session("bob", "alice", false)));
    expect(missionCount()).toBe(missions);
    // The first Approver on this interaction still receives the Location.
    expect((await flow.decide("approve")).headers.get("location")).toBe(location);
  });
});

describe("the first decision on an interaction is final: a contrary decision before the resume is refused as an unknown interaction on the Mission Record configuration (@spec mission-base#approval, #2095)", () => {
  it("a decline, then an approval by the same Approver before the resume: the approval is refused 400 invalid_request and writes nothing, and the client receives the decline's refusal Location", async () => {
    const flow = await open();
    const missions = missionCount();
    const declined = await flow.decide("deny");
    expect(declined.status).toBe(303);
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      await expectUnknownInteraction(await flow.decide("approve"));
      expect(grants.count(), "the approval saved a grant").toBe(0);
      expect(codes.count(), "the approval stored an authorization code").toBe(0);
      expect(reservationOf(flow.approvalEventId), "the approval reserved the approval event").toBeUndefined();
    } finally {
      codes.restore();
      grants.restore();
    }
    const location = await flow.resume(declined);
    const params = new URL(location).searchParams;
    expect(params.get("error"), location).toBe("access_denied");
    expect(params.get("state")).toBe(STATE);
    expect(params.get("code")).toBeNull();
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
    // The decline's repeat receives its refusal.
    const repeated = await flow.decide("deny");
    expect(repeated.status, await repeated.clone().text()).toBe(303);
    expect(repeated.headers.get("location")).toBe(location);
  });

  it("an approval, then a decline by the same Approver before the resume: the decline is refused 400 invalid_request, and the client receives the approval's code under one Mission", async () => {
    const flow = await open();
    const missions = missionCount();
    const approved = await flow.decide("approve");
    expect(approved.status).toBe(303);
    await expectUnknownInteraction(await flow.decide("deny"));
    const location = await flow.resume(approved);
    expect(codeOf(location), location).toEqual(expect.any(String));
    expect(new URL(location).searchParams.get("state")).toBe(STATE);
    expect(missionCount()).toBe(missions + 1);
    expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
    const redeemed = await redeem(codeOf(location) as string);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    // The approval's repeat receives its Location.
    const repeated = await flow.decide("approve");
    expect(repeated.status, await repeated.clone().text()).toBe(303);
    expect(repeated.headers.get("location")).toBe(location);
  });

  it("an approval that read the interaction before a decline was decided, reaching its reservation after it, is refused 400 invalid_request and writes nothing, and the client receives the decline's refusal Location", async () => {
    const flow = await open();
    const missions = missionCount();
    await flow.rendering;
    const paused = pauseAtEvidence();
    const codes = codeWrites();
    const grants = grantSaves();
    let declined: Response;
    try {
      const late = flow.decide("approve");
      await paused.reached();
      declined = await flow.decide("deny");
      expect(declined.status, await declined.clone().text()).toBe(303);
      paused.release();
      await expectUnknownInteraction(await late);
      expect(grants.count(), "the approval saved a grant").toBe(0);
      expect(codes.count(), "the approval stored an authorization code").toBe(0);
      expect(reservationOf(flow.approvalEventId), "the approval reserved the approval event").toBeUndefined();
    } finally {
      paused.restore();
      codes.restore();
      grants.restore();
    }
    const location = await flow.resume(declined);
    expect(new URL(location).searchParams.get("error"), location).toBe("access_denied");
    expect(new URL(location).searchParams.get("code")).toBeNull();
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
  });

  it("a decline that read the interaction before an approval was decided, completing after it, is refused 400 invalid_request, and the client receives the approval's code under one Mission", async () => {
    const flow = await open();
    const missions = missionCount();
    await flow.rendering;
    const paused = pauseAtEvidence();
    let approved: Response;
    try {
      const late = flow.decide("deny");
      await paused.reached();
      approved = await flow.decide("approve");
      expect(approved.status, await approved.clone().text()).toBe(303);
      paused.release();
      await expectUnknownInteraction(await late);
    } finally {
      paused.restore();
    }
    const location = await flow.resume(approved);
    expect(codeOf(location), location).toEqual(expect.any(String));
    expect(missionCount()).toBe(missions + 1);
    expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
  });

  it("a contrary decision whose refusal waits for a resume that lands meanwhile is still refused 400 invalid_request and writes nothing, and the client receives the first decision's refusal Location", async () => {
    const flow = await open();
    const missions = missionCount();
    const declined = await flow.decide("deny");
    expect(declined.status).toBe(303);
    const tracker = resumeTrackerOf(as.provider);
    const settled = tracker.settled.bind(tracker);
    let waiting = false;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const held = vi.spyOn(tracker, "settled").mockImplementationOnce(async (uid: string) => {
      waiting = true;
      await gate;
      return settled(uid);
    });
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      const late = flow.decide("approve");
      for (let i = 0; i < 400 && !waiting; i++) await new Promise((r) => setTimeout(r, 5));
      expect(waiting, "the contrary decision did not wait for the interaction's resumes").toBe(true);
      const location = await flow.resume(declined);
      expect(new URL(location).searchParams.get("error"), location).toBe("access_denied");
      release();
      await expectUnknownInteraction(await late);
      expect(grants.count(), "the approval saved a grant").toBe(0);
      expect(codes.count(), "the approval stored an authorization code").toBe(0);
      expect((await flow.decide("deny")).headers.get("location")).toBe(location);
    } finally {
      release();
      held.mockRestore();
      codes.restore();
      grants.restore();
    }
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
  });
});

describe("a decision completed as a refusal is final, and a decision writes its interaction alone, on the Mission Record configuration (@spec mission-base#approval, #2095)", () => {
  it("an approval refused at the decision, repeated by the same Approver before the resume, decides nothing again: it receives the same redirect to the resume, the authority source is not consulted again, nothing is written, and the client receives the refusal Location", async () => {
    const flow = await open();
    const missions = missionCount();
    await flow.rendering;
    const resolver = (as.kernel as unknown as { sourceResolver: AuthoritySourceResolver }).sourceResolver;
    const withdrawn = vi.spyOn(resolver, "resolveForApproval").mockImplementationOnce(() => {
      throw new IntentError("access_denied", "the authority source was withdrawn");
    });
    let refused: Response;
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      refused = await flow.decide("approve");
      expect(refused.status, await refused.clone().text()).toBe(303);
      const consulted = withdrawn.mock.calls.length;
      expect(consulted).toBeGreaterThan(0);
      const stored = await storedInteraction(flow.uid);
      expect((stored as { result?: { error?: string } }).result?.error).toBe("access_denied");
      const repeated = await flow.decide("approve");
      expect(repeated.status, await repeated.clone().text()).toBe(303);
      expect(repeated.headers.get("location")).toBe(refused.headers.get("location"));
      expect(withdrawn.mock.calls.length, "the repeat consulted the authority source again").toBe(consulted);
      expect(await storedInteraction(flow.uid), "the repeat wrote the interaction").toEqual(stored);
      expect(grants.count(), "a grant was saved").toBe(0);
      expect(codes.count(), "an authorization code was stored").toBe(0);
      expect(reservationOf(flow.approvalEventId), "the repeat reserved the approval event").toBeUndefined();
    } finally {
      withdrawn.mockRestore();
      codes.restore();
      grants.restore();
    }
    const location = await flow.resume(refused);
    const params = new URL(location).searchParams;
    expect(params.get("error"), location).toBe("access_denied");
    expect(params.get("error_description")).toBe("the authority source was withdrawn");
    expect(params.get("code")).toBeNull();
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
    // After the resume, the refusal replays.
    expect((await flow.decide("approve")).headers.get("location")).toBe(location);
  });

  it("after an approval refused at the decision, another Approver's approval on the same interaction is refused 400 invalid_request and writes nothing, and the client receives the refusal Location", async () => {
    const flow = await open();
    const missions = missionCount();
    await flow.rendering;
    const resolver = (as.kernel as unknown as { sourceResolver: AuthoritySourceResolver }).sourceResolver;
    const withdrawn = vi.spyOn(resolver, "resolveForApproval").mockImplementationOnce(() => {
      throw new IntentError("access_denied", "the authority source was withdrawn");
    });
    let refused: Response;
    try {
      refused = await flow.decide("approve");
      expect(refused.status, await refused.clone().text()).toBe(303);
    } finally {
      withdrawn.mockRestore();
    }
    const stored = await storedInteraction(flow.uid);
    const codes = codeWrites();
    const grants = grantSaves();
    try {
      await expectUnknownInteraction(await flow.decide("approve", flow.session("dana", "alice")));
      expect(await storedInteraction(flow.uid), "the other Approver wrote the interaction").toEqual(stored);
      expect(grants.count(), "a grant was saved").toBe(0);
      expect(codes.count(), "an authorization code was stored").toBe(0);
    } finally {
      codes.restore();
      grants.restore();
    }
    const location = await flow.resume(refused);
    expect(new URL(location).searchParams.get("error"), location).toBe("access_denied");
    expect(new URL(location).searchParams.get("code")).toBeNull();
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
  });

  it("an Intent-only approval paused after its reservation, before its marked authorization_details are saved, while the same Approver's decline is decided, is refused 400 invalid_request: no code or Mission results, and the client receives the decline's refusal Location", async () => {
    const flow = await open({ intentOnly: true });
    const missions = missionCount();
    await flow.rendering;
    const save = as.provider.Grant.prototype.save;
    let saving = false;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const held = vi.spyOn(as.provider.Grant.prototype, "save").mockImplementationOnce(async function (this: object, ...args: unknown[]) {
      saving = true;
      await gate;
      return (save as (...a: unknown[]) => Promise<string>).apply(this, args);
    });
    const codes = codeWrites();
    let declined: Response;
    try {
      const approving = flow.decide("approve");
      for (let i = 0; i < 400 && !saving; i++) await pause(5);
      expect(saving, "the approval did not reach its grant save").toBe(true);
      expect(reservationOf(flow.approvalEventId), "the approval did not reserve the approval event").toEqual(expect.any(String));
      declined = await flow.decide("deny");
      expect(declined.status, await declined.clone().text()).toBe(303);
      release();
      await expectUnknownInteraction(await approving);
      expect(codes.count(), "an authorization code was stored").toBe(0);
    } finally {
      release();
      held.mockRestore();
      codes.restore();
    }
    const location = await flow.resume(declined);
    expect(new URL(location).searchParams.get("error"), location).toBe("access_denied");
    expect(new URL(location).searchParams.get("code")).toBeNull();
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
    // The decline stands.
    expect((await flow.decide("deny")).headers.get("location")).toBe(location);
  });

  it("an Intent-only approval in a user agent holding another account's provider session completes isolated, with its marked authorization_details saved in the section: the client receives a code that redeems under one Mission", async () => {
    // Alice's own approval leaves this user agent her provider session.
    const earlier = await open({ approver: "alice", subject: "alice" });
    const earlierLocation = await earlier.resume(await earlier.decide("approve"));
    expect(codeOf(earlierLocation), earlierLocation).toEqual(expect.any(String));
    expect(earlier.jar.get("_session"), "the user agent holds no provider session").toEqual(expect.any(String));
    // Bob approves for Alice in her user agent.
    const flow = await open({ intentOnly: true, jar: earlier.jar });
    const stored = (await as.provider.Interaction.find(flow.uid)) as unknown as { session?: { uid?: string } } | undefined;
    expect(stored?.session?.uid, "the interaction names no provider session").toEqual(expect.any(String));
    const missions = missionCount();
    const location = await flow.resume(await flow.decide("approve"));
    const code = codeOf(location);
    expect(code, location).toEqual(expect.any(String));
    const redeemed = await redeem(code as string);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(missionCount()).toBe(missions + 1);
    expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
  });

  it("a repeated approval whose result is being stored when the resume consumes the interaction receives the resume's Location, and the consumed interaction is not stored again", async () => {
    const flow = await open();
    const missions = missionCount();
    await flow.rendering;
    const decided = await flow.decide("approve");
    expect(decided.status, await decided.clone().text()).toBe(303);
    const save = as.provider.Interaction.prototype.save;
    let storing: string | undefined;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const held = vi
      .spyOn(as.provider.Interaction.prototype, "save")
      .mockImplementationOnce(async function (this: { result?: Record<string, unknown> }, ...args: unknown[]) {
        storing = (this.result?.[DECISION_RESULT] as { decision?: string } | undefined)?.decision ?? "none";
        await gate;
        return (save as (...a: unknown[]) => Promise<string>).apply(this, args);
      });
    try {
      const late = flow.decide("approve");
      for (let i = 0; i < 400 && storing === undefined; i++) await pause(5);
      expect(storing, "the repeat did not reach the save of its result").toBe("approve");
      // The resume consumes the interaction while the repeat's save waits.
      const location = await flow.resume(decided);
      expect(codeOf(location), location).toEqual(expect.any(String));
      release();
      const res = await late;
      expect(res.status, await res.clone().text()).toBe(303);
      expect(res.headers.get("location")).toBe(location);
      expect(await as.provider.Interaction.find(flow.uid), "the consumed interaction was stored again").toBeUndefined();
    } finally {
      release();
      held.mockRestore();
    }
    expect(missionCount()).toBe(missions + 1);
    expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
  });

  it("a decline paused in its interaction's section, before its result is stored, while the same Approver's approval is decided: the approval waits for the section and is refused 400 invalid_request before it reserves, and the client receives the decline's refusal Location", async () => {
    const flow = await open();
    const missions = missionCount();
    await flow.rendering;
    const save = as.provider.Interaction.prototype.save;
    let storing: string | undefined;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const held = vi
      .spyOn(as.provider.Interaction.prototype, "save")
      .mockImplementationOnce(async function (this: { result?: Record<string, unknown> }, ...args: unknown[]) {
        storing = (this.result?.[DECISION_RESULT] as { decision?: string } | undefined)?.decision ?? "none";
        await gate;
        return (save as (...a: unknown[]) => Promise<string>).apply(this, args);
      });
    const codes = codeWrites();
    const grants = grantSaves();
    let declined: Response;
    try {
      const declining = flow.decide("deny");
      for (let i = 0; i < 400 && storing === undefined; i++) await pause(5);
      expect(storing, "the decline did not reach the save of its result").toBe("deny");
      let answered = false;
      const approving = flow.decide("approve").then((res) => {
        answered = true;
        return res;
      });
      await pause(150);
      expect(answered, "the approval did not wait for the decline's section").toBe(false);
      release();
      declined = await declining;
      expect(declined.status, await declined.clone().text()).toBe(303);
      await expectUnknownInteraction(await approving);
      expect(grants.count(), "the approval saved a grant").toBe(0);
      expect(codes.count(), "an authorization code was stored").toBe(0);
      expect(reservationOf(flow.approvalEventId), "the approval reserved the approval event").toBeUndefined();
    } finally {
      release();
      held.mockRestore();
      codes.restore();
      grants.restore();
    }
    const location = await flow.resume(declined);
    expect(new URL(location).searchParams.get("error"), location).toBe("access_denied");
    expect(missionCount()).toBe(missions);
    expect(missionsFor(flow.approvalEventId)).toEqual([]);
  });
});

describe("deliveries racing the completion receive the first authorization response on the Mission Record configuration (@spec mission-base#approval, #2095)", () => {
  it("two deliveries arriving after the resume consumed the interaction and before it answered wait for it and receive its Location: no 400, one code, one Mission", async () => {
    const flow = await open();
    const missions = missionCount();
    const decided = await flow.decide("approve");
    expect(decided.status).toBe(303);
    let consumed!: () => void;
    const reached = new Promise<void>((r) => {
      consumed = r;
    });
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const destroy = as.provider.Interaction.prototype.destroy;
    const held = vi.spyOn(as.provider.Interaction.prototype, "destroy").mockImplementation(async function (this: object, ...args: unknown[]) {
      await (destroy as (...a: unknown[]) => Promise<void>).apply(this, args);
      consumed();
      await gate;
    });
    const codes = codeWrites();
    try {
      const resumed = flow.resume(decided);
      await reached;
      let settled = 0;
      const deliveries = [flow.decide("approve"), flow.decide("approve")].map((d) =>
        d.then((res) => {
          settled += 1;
          return res;
        }),
      );
      await new Promise((r) => setTimeout(r, 150));
      // The interaction is consumed and the resume has not answered: the deliveries wait for it.
      expect(settled).toBe(0);
      release();
      const location = await resumed;
      expect(codeOf(location)).toEqual(expect.any(String));
      for (const res of await Promise.all(deliveries)) {
        expect(res.status, await res.clone().text()).toBe(303);
        expect(res.headers.get("location")).toBe(location);
      }
      expect(codes.count(), "more than one authorization code was stored").toBe(1);
    } finally {
      release();
      held.mockRestore();
      codes.restore();
    }
    expect(missionCount()).toBe(missions + 1);
    expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
  });

  it("a delivery that read the interaction before the resume consumed it, completing after the resume answered, receives its Location, and the consumed interaction is not stored again", async () => {
    for (const intentOnly of [true, false]) {
      const flow = await open({ intentOnly });
      const missions = missionCount();
      const decided = await flow.decide("approve");
      expect(decided.status).toBe(303);
      let reached = false;
      let release!: () => void;
      const gate = new Promise<void>((r) => {
        release = r;
      });
      const verify = as.kernel.verifySubmissionEvidence.bind(as.kernel);
      const paused = vi.spyOn(as.kernel, "verifySubmissionEvidence").mockImplementationOnce(async (...args: Parameters<typeof verify>) => {
        reached = true;
        await gate;
        return verify(...args);
      });
      try {
        const late = flow.decide("approve");
        for (let i = 0; i < 400 && !reached; i++) await new Promise((r) => setTimeout(r, 5));
        expect(reached, "the delivery did not read the interaction").toBe(true);
        const location = await flow.resume(decided);
        expect(codeOf(location), `intentOnly=${intentOnly}`).toEqual(expect.any(String));
        release();
        const res = await late;
        expect(res.status, `intentOnly=${intentOnly}: ${await res.clone().text()}`).toBe(303);
        expect(res.headers.get("location"), `intentOnly=${intentOnly}`).toBe(location);
        expect(await as.provider.Interaction.find(flow.uid), "the consumed interaction was stored again").toBeUndefined();
      } finally {
        release();
        paused.mockRestore();
      }
      expect(missionCount()).toBe(missions + 1);
      expect(missionsFor(flow.approvalEventId)).toHaveLength(1);
    }
  });
});

describe("the recovered authorization response never outlives its code or its interaction on the Mission Record configuration (@spec mission-base#approval, #2095)", () => {
  it("the recovered code expires when the original does: the recovery leaves its stored exp unchanged, and past it the token endpoint refuses the code", async () => {
    const flow = await open();
    const location = await flow.resume(await flow.decide("approve"));
    const code = codeOf(location) as string;
    const exp = (await storedCode(code))?.exp as number;
    expect(exp).toEqual(expect.any(Number));
    controlledClock.advance(30_000);
    const repeated = await flow.decide("approve");
    expect(repeated.status).toBe(303);
    expect(repeated.headers.get("location")).toBe(location);
    const stored = await storedCode(code);
    expect(stored?.exp, "the recovery extended the code's lifetime").toBe(exp);
    expect(stored?.consumed).toBeUndefined();
    // Past the original code's expiry.
    controlledClock.advance(exp * 1000 - Date.now() + 1000);
    const late = await redeem(code);
    expect(late.status, JSON.stringify(late.body)).toBe(400);
    expect(late.body.error).toBe("invalid_grant");
  });

  it("the outcome is kept no longer than the interaction: before its expiry the repeated approval receives the Location, and at it the repeat is refused 400 invalid_request as an unknown interaction", async () => {
    const flow = await open();
    const exp = ((await as.provider.Interaction.find(flow.uid)) as unknown as { exp: number }).exp;
    const location = await flow.resume(await flow.decide("approve"));
    controlledClock.advance(exp * 1000 - Date.now() - 5_000);
    // Bob's earlier session has lapsed by now; he logs in again for the interaction.
    const before = await flow.decide("approve", flow.session());
    expect(before.status, await before.clone().text()).toBe(303);
    expect(before.headers.get("location")).toBe(location);
    controlledClock.advance(5_000);
    await expectUnknownInteraction(await flow.decide("approve", flow.session()));
  });
});

/** The approval_reservations table as stores created before the outcome columns hold it. */
const LEGACY_APPROVAL_RESERVATIONS = `
CREATE TABLE IF NOT EXISTS approval_reservations (
  approval_event_id TEXT PRIMARY KEY,
  approver_iss TEXT NOT NULL,
  approver_sub TEXT NOT NULL,
  subject_iss TEXT NOT NULL,
  subject_sub TEXT NOT NULL,
  client_id TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  created_at TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS approval_reservations_created_at ON approval_reservations (created_at);
`;

describe("a store whose approval reservations predate the recorded outcome opens with the outcome columns (@spec mission-base#approval, #2095)", () => {
  it("a kernel opening a store whose approval_reservations has the earlier columns and a reservation adds the outcome columns; the earlier reservation reports no outcome, and an outcome records and reads back, again after a second open", async () => {
    const dir = mkdtempSync(join(tmpdir(), "approval-outcome-migration-"));
    const file = join(dir, "kernel.sqlite");
    const statusKey = (await generateKeyPair("ES256")).privateKey;
    const kernelOn = () =>
      new MissionKernel({
        issuer: ISSUER,
        policy: DERIVATION_POLICY as never,
        authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, [CLIENT], ["bob"]),
        statusKey,
        statusKid: "as-status",
        store: { file },
      });
    const columnsOf = (k: MissionKernel) =>
      new Set((k.db.prepare("PRAGMA table_info(approval_reservations)").all() as Array<{ name: string }>).map((c) => c.name));
    const approver = { iss: ISSUER, sub: "bob" };
    const subject = { iss: ISSUER, sub: "alice" };
    const response = { status: 303, location: `${REDIRECT_URI}?code=legacy-code&state=${STATE}&iss=${encodeURIComponent(ISSUER)}` };
    const expiresAt = new Date(Date.now() + 600_000).toISOString();
    // A store the kernel created, which records its issuer, whose
    // approval_reservations is then put back to the earlier columns.
    kernelOn().db.close();
    const legacy = openStore(`DROP TABLE approval_reservations;${LEGACY_APPROVAL_RESERVATIONS}`, { file });
    try {
      expect([...columnsOf({ db: legacy } as MissionKernel)].sort()).toEqual(
        ["approval_event_id", "approver_iss", "approver_sub", "client_id", "created_at", "grant_id", "subject_iss", "subject_sub"],
      );
      legacy
        .prepare("INSERT INTO approval_reservations VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .run("apev_legacy", ISSUER, "bob", ISSUER, "alice", CLIENT, "grant-legacy", new Date().toISOString());
    } finally {
      legacy.close();
    }
    try {
      const upgraded = kernelOn();
      let columns: Set<string>;
      try {
        columns = columnsOf(upgraded);
        for (const column of ["decision", "channel", "outcome_json", "outcome_expires_at"]) {
          expect(columns.has(column), `no ${column} column`).toBe(true);
        }
        expect(upgraded.approvalOutcome("apev_legacy")).toBeUndefined();
        // The earlier reservation still reserves its approval event.
        expect(
          upgraded.reserveApproval({ approvalEventId: "apev_legacy", approver, subject, clientId: CLIENT, grantId: "grant-legacy" }),
        ).toBe(true);
        expect(
          upgraded.recordApprovalOutcome({
            approvalEventId: "apev_legacy",
            approver,
            subject,
            clientId: CLIENT,
            decision: "approve",
            channel: "interactive",
            response,
            expiresAt,
          }),
        ).toBe(true);
        expect(upgraded.approvalOutcome("apev_legacy")).toEqual({
          decision: "approve",
          channel: "interactive",
          approver,
          subject,
          clientId: CLIENT,
          response,
          expiresAt,
        });
      } finally {
        upgraded.db.close();
      }
      // A second open finds the columns and adds none.
      const reopened = kernelOn();
      try {
        expect(columnsOf(reopened)).toEqual(columns);
        expect(reopened.approvalOutcome("apev_legacy")?.response).toEqual(response);
      } finally {
        reopened.db.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
