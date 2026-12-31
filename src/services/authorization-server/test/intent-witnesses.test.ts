/**
 * @spec mission-intent#request, mission-intent#ceiling, mission-intent#record
 * (round 8): the Mission Intent requirements on the Mission Record
 * configuration with the issuance-only capability set. A front-channel
 * `mission_intent` is refused unless the request redeems a pushed
 * `request_uri`, and that redemption ignores one. A `mission_intent` outside
 * a Mission request is refused. An approval decision at or after the Intent's
 * `expires_at` creates nothing. The recorded Intent outlives every ending this
 * configuration offers, and `submission_evidence` is recorded only with
 * evidence.
 */

import { type Server } from "node:http";
import { intentHash } from "@mission/core";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const OPERATOR_SECRET = crypto.randomUUID();
const PORT = 14969;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SESSIONS = new ApprovalSessionStore();
/** The issuance-only deployment's set (`ISSUANCE_ONLY_CAPABILITIES`, demo/src/issuance-only.ts). */
const CAPABILITIES = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);

/** A fixed Intent ceiling past every instant these tests run at, so the requested lifetime bounds the Mission. */
const INTENT = {
  goal: "Reconcile Q3 invoices",
  target_resources: [RESOURCE],
  expires_at: "2027-01-01T00:00:00Z", // date-literal: controlled-clock
};
const ENVELOPE = { intent: INTENT };
const INTENT_HASH = () => intentHash(ISSUER, INTENT as never);

const PKCE_VERIFIER = "intent-witnesses-verifier-0123456789-0123456789-0123456789";
async function pkceChallenge(): Promise<string> {
  return Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(PKCE_VERIFIER)),
  ).toString("base64url");
}

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: OPERATOR_SECRET, owners: [CLIENT] }],
    },
    capabilities: CAPABILITIES,
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server?.close();
  controlledClock.restore();
});

/** The authorization request parameters, in the form or inside a Request Object. */
async function authorizationParams(): Promise<Record<string, string>> {
  return {
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: RESOURCE,
    code_challenge: await pkceChallenge(),
    code_challenge_method: "S256",
    login_hint: "alice",
  };
}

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

/** A Request Object signed with the client's registered key, with the given extra claims. */
async function signedRequestObject(claims: Record<string, unknown>): Promise<string> {
  return new SignJWT({ client_id: CLIENT, ...(await authorizationParams()), mission_expires_in: 600, ...claims })
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("1m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
}

/** One pushed authorization request, authenticated by the client's assertion. */
async function push(form: Record<string, string>): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      ...form,
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** A push carrying the form parameter `mission_intent` with this exact value and this lifetime. */
async function pushForm(missionIntent: string, lifetime = "600") {
  return push({ ...(await authorizationParams()), mission_intent: missionIntent, mission_expires_in: lifetime });
}

const missionCount = () => (as.kernel.db.prepare("SELECT COUNT(*) AS n FROM missions").get() as { n: number }).n;

interface OpenApproval {
  uid: string;
  cookies: Map<string, string>;
  headers: Record<string, string>;
  html: string;
  renderRevision: string;
}

const cookieHeader = (cookies: Map<string, string>) => [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
function keep(cookies: Map<string, string>, res: Response): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}

/** Render the approval an authorization response's interaction redirect opens, and take its revision. */
async function openInteraction(res: Response, cookies = new Map<string, string>()): Promise<OpenApproval> {
  keep(cookies, res);
  const location = res.headers.get("location") ?? "";
  expect(location, await res.clone().text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(SESSIONS, uid, cookieHeader(cookies)), "content-type": "application/json" };
  const { "content-type": _type, ...rendering } = headers;
  const page = await fetch(`${ISSUER}/interaction/${uid}`, { headers: rendering });
  const html = await page.text();
  expect(page.status, html.slice(0, 400)).toBe(200);
  return { uid, cookies, headers, html, renderRevision: await renderedRevision(ISSUER, uid, headers) };
}

/** Redeem a pushed request_uri at the authorization endpoint, with any extra query parameters, and open its approval. */
async function openApproval(requestUri: string, extra: Record<string, string> = {}): Promise<OpenApproval> {
  const res = await fetch(
    `${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri, ...extra })}`,
    { redirect: "manual" },
  );
  return openInteraction(res);
}

/** Approve the rendered revision and follow to the client's redirect. */
async function decide(page: OpenApproval): Promise<URL> {
  let res = await fetch(`${ISSUER}/interaction/${page.uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: page.headers,
    body: JSON.stringify({ decision: "approve", render_revision: page.renderRevision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(page.cookies, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader(page.cookies) } });
    keep(page.cookies, res);
    location = res.headers.get("location") ?? "";
  }
  return new URL(location);
}

/** Approve a pushed request: the Mission Record, the code and the approval page. */
async function approve(requestUri: string, extra: Record<string, string> = {}) {
  const page = await openApproval(requestUri, extra);
  const redirect = await decide(page);
  // The record commits when the code is saved (#1863).
  const record = as.kernel.findByApprovalEvent(`apev_${page.uid}`);
  expect(record, redirect.toString()).toBeDefined();
  return { record: record!, code: redirect.searchParams.get("code"), html: page.html };
}

/** Redeem an authorization code under a DPoP proof; returns the token response body. */
async function redeem(code: string): Promise<Record<string, unknown>> {
  const dpopKeys = await generateKeyPair("ES256", { extractable: true });
  const dpopPub = await exportJWK(dpopKeys.publicKey);
  const htu = `${ISSUER}/token`;
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(htu, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu, htm: "POST", ...extra })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: dpopPub })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(dpopKeys.privateKey),
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: PKCE_VERIFIER,
        resource: RESOURCE,
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return body;
}

/** The stored Mission Record holds the submitted Intent and its intent_hash. */
function expectRecordedIntent(id: string): void {
  const stored = as.kernel.get(id);
  expect(stored?.intent).toEqual(INTENT);
  expect(stored?.intent_hash).toBe(INTENT_HASH());
}

describe("mission_intent on the front channel (@spec mission-intent#request)", () => {
  it("refuses invalid_request, creating no Mission, an authorization request carrying mission_intent without a pushed request_uri", async () => {
    const params = {
      ...(await authorizationParams()),
      mission_intent: JSON.stringify(ENVELOPE),
      mission_expires_in: "600",
    };
    // Control: the same parameters pushed through PAR are a valid Mission request.
    expect((await push(params)).status).toBe(201);
    const before = missionCount();
    const res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, ...params })}`, {
      redirect: "manual",
    });
    const location = res.headers.get("location") ?? "";
    // A request the server admits opens an approval; it is driven to a decision.
    const redirect = location.includes("/interaction/") ? await decide(await openInteraction(res)) : new URL(location);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(REDIRECT_URI);
    expect(redirect.searchParams.get("error")).toBe("invalid_request");
    expect(redirect.searchParams.get("code")).toBeNull();
    expect(missionCount()).toBe(before);
  });

  it("ignores a mission_intent on the request that redeems a pushed request_uri: the approval page and the Mission carry the pushed Intent and its intent_hash", async () => {
    const other = JSON.stringify({ intent: { ...INTENT, goal: "Pay every open invoice and close the books" } });
    for (const pushed of [
      await pushForm(JSON.stringify(ENVELOPE)),
      await push({ request: await signedRequestObject({ mission_intent: ENVELOPE }) }),
    ]) {
      expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
      const { record, html } = await approve(String(pushed.body.request_uri), { mission_intent: other });
      expect(html).toContain(INTENT.goal);
      expect(html).not.toContain("Pay every open invoice");
      expect(record.intent).toEqual(INTENT);
      expect(record.intent_hash).toBe(INTENT_HASH());
    }
  });
});

describe("mission_intent outside a Mission request (@spec mission-intent#request, mission-base#requesting)", () => {
  it("refuses invalid_request, creating no Mission, a push that carries mission_intent without mission_expires_in, in the form and in a Request Object", async () => {
    const before = missionCount();
    const form = await push({ ...(await authorizationParams()), mission_intent: JSON.stringify(ENVELOPE) });
    const object = await push({
      request: await signedRequestObject({ mission_intent: ENVELOPE, mission_expires_in: undefined }),
    });
    for (const res of [form, object]) {
      expect(res.status, JSON.stringify(res.body)).toBe(400);
      expect(res.body.error).toBe("invalid_request");
      expect(res.body.request_uri).toBeUndefined();
    }
    expect(missionCount()).toBe(before);
  });
});

describe("an approval decision at the Intent's expires_at (@spec mission-intent#ceiling)", () => {
  it("refuses access_denied, with no code and no Mission, a decision at expires_at and one a second later, and admits one a second earlier", async () => {
    // D1091: Date is fixed. Each request is pushed and rendered at `pushedAt`;
    // `ceiling` is the Intent's expires_at, inside the requested lifetime.
    const pushedAt = Math.floor(Date.now() / 1000) * 1000;
    const ceiling = pushedAt + 60_000;
    const intent = { ...INTENT, expires_at: new Date(ceiling).toISOString().replace(/\.\d{3}Z$/, "Z") };
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(pushedAt);
      const pages: OpenApproval[] = [];
      for (let i = 0; i < 3; i++) {
        const par = await pushForm(JSON.stringify({ intent }));
        expect(par.status, JSON.stringify(par.body)).toBe(201);
        pages.push(await openApproval(String(par.body.request_uri)));
      }
      const [early, at, late] = pages as [OpenApproval, OpenApproval, OpenApproval];
      vi.setSystemTime(ceiling - 1000);
      const admitted = await decide(early);
      expect(admitted.searchParams.get("code"), admitted.toString()).toBeTruthy();
      const record = as.kernel.findByApprovalEvent(`apev_${early.uid}`);
      expect(Date.parse(record!.expires_at)).toBe(ceiling);
      const before = missionCount();
      for (const [page, instant] of [[at, ceiling], [late, ceiling + 1000]] as const) {
        vi.setSystemTime(instant);
        const refused = await decide(page);
        expect(`${refused.origin}${refused.pathname}`).toBe(REDIRECT_URI);
        expect(refused.searchParams.get("error"), refused.toString()).toBe("access_denied");
        expect(refused.searchParams.get("code")).toBeNull();
        expect(as.kernel.findByApprovalEvent(`apev_${page.uid}`)).toBeUndefined();
      }
      expect(missionCount()).toBe(before);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("the recorded Intent after the Mission ends (@spec mission-intent#record)", () => {
  const stop = "Basic " + Buffer.from(`stop:${OPERATOR_SECRET}`).toString("base64");

  it("keeps intent and intent_hash unchanged after an operator DELETE ends the Mission", async () => {
    const { record } = await approve(String((await pushForm(JSON.stringify(ENVELOPE))).body.request_uri));
    expectRecordedIntent(record.id);
    const ended = await fetch(`${ISSUER}/missions/${record.id}`, { method: "DELETE", headers: { authorization: stop } });
    expect(ended.status).toBe(204);
    expect(as.kernel.get(record.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    expectRecordedIntent(record.id);
  });

  it("keeps intent and intent_hash unchanged after RFC 7009 revocation of the Mission's refresh token ends the Mission", async () => {
    const { record, code } = await approve(String((await pushForm(JSON.stringify(ENVELOPE))).body.request_uri));
    const tokens = await redeem(code!);
    expect(tokens.refresh_token).toBeTruthy();
    expectRecordedIntent(record.id);
    const meta = (await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;
    const revoked = await fetch(String(meta.revocation_endpoint), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: String(tokens.refresh_token),
        token_type_hint: "refresh_token",
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    expect(revoked.status).toBe(200);
    expect(as.kernel.get(record.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    expectRecordedIntent(record.id);
  });

  it("keeps intent and intent_hash unchanged after the Mission expires and the expiry clock records it", async () => {
    // D1091: Date is fixed; the Mission is approved at `approvedAt` for 120 seconds.
    const approvedAt = Math.floor(Date.now() / 1000) * 1000;
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(approvedAt);
      const { record } = await approve(String((await pushForm(JSON.stringify(ENVELOPE), "120")).body.request_uri));
      expect(Date.parse(record.expires_at)).toBe(approvedAt + 120_000);
      expectRecordedIntent(record.id);
      vi.setSystemTime(approvedAt + 121_000);
      // The kernel's expiry clock, which every issuance gate runs, commits the ending.
      as.kernel.applyExpiry(as.kernel.get(record.id)!);
      expect(as.kernel.get(record.id)).toMatchObject({ state: "terminated", termination: { reason: "expired" } });
      expectRecordedIntent(record.id);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("submission_evidence (@spec mission-intent#record)", () => {
  it("records no submission_evidence for a Mission created from an envelope that carried no evidence", async () => {
    const { record } = await approve(String((await pushForm(JSON.stringify(ENVELOPE))).body.request_uri));
    expect(as.kernel.get(record.id)).not.toHaveProperty("submission_evidence");
    const row = as.kernel.db.prepare("SELECT submission_evidence_json FROM missions WHERE id = ?").get(record.id) as {
      submission_evidence_json: unknown;
    };
    expect(row.submission_evidence_json).toBeNull();
  });
});
