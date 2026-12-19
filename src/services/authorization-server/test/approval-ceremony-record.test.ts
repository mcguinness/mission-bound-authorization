/**
 * @spec approval-ceremony#record, approval-ceremony#principals,
 * approval-ceremony#authentication, approval-ceremony#disclosure (#2095): a
 * Mission Record carries one accountable Approver as `approver`, and the
 * Approver's achieved authentication as `approver_authentication`, both from
 * the approval surface that resolved the approval and never from client
 * input; neither is carried in the `mission` claim of an access token.
 * Retention is read from the kernel store, never through the Mission Record
 * endpoint's optional disclosure.
 *
 * The Mission Record configuration with the issuance-only capability set.
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { type Server } from "node:http";
import { DERIVATION_POLICY, INTROSPECTION_PRINCIPALS, type IntrospectionPrincipal } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { browserApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const OPERATOR_SECRET = crypto.randomUUID();
const PORT = 15004;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SESSIONS = new ApprovalSessionStore();
const ISSUANCE_ONLY = new Set<ProviderCapability>(["introspection", "revocation-propagation", "derivation-limits"]);
const PKCE_VERIFIER = "approval-ceremony-record-verifier-0123456789-0123456789";
/** The resource's introspecting principal, with the widest disclosure the shipped registry grants. */
const RS_PAYMENTS = INTROSPECTION_PRINCIPALS.find((p) => p.principal_id === "rs-payments") as IntrospectionPrincipal;
const INTENT = {
  goal: "Reconcile the Q3 invoices",
  target_resources: [RESOURCE],
  expires_at: "2027-01-01T00:00:00Z", // date-literal: controlled-clock
};
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];

let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: OPERATOR_SECRET, owners: [CLIENT] }],
    },
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    capabilities: ISSUANCE_ONLY,
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server?.close();
  controlledClock.restore();
});

/** The current instant in seconds since the epoch, on the controlled clock. */
const nowS = () => Math.floor(Date.now() / 1000);

async function pkceChallenge(): Promise<string> {
  return Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(PKCE_VERIFIER))).toString("base64url");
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

/** Push a Request Object carrying the Intent and proposal above, with these extra claims. */
async function push(claims: Record<string, unknown> = {}): Promise<string> {
  const request = await new SignJWT({
    client_id: CLIENT,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: RESOURCE,
    code_challenge: await pkceChallenge(),
    code_challenge_method: "S256",
    mission_expires_in: 600,
    mission_intent: { intent: INTENT },
    authorization_details: READ,
    ...claims,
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
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(201);
  return String(body.request_uri);
}

/**
 * Open the pushed request and approve it as this Approver, logged in on the
 * browser approval surface with this achieved context; returns the Mission
 * Record as the kernel store holds it and the authorization code.
 */
async function approve(requestUri: string, login: { sub: string; acr: string; auth_time: number; subject?: string }) {
  const cookies = new Map<string, string>();
  const cookieHeader = () => [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri })}`, { redirect: "manual" });
  keep(res);
  let location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  const headers = { ...browserApprovalHeaders(SESSIONS, uid, login, cookieHeader()), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, headers);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const created = as.kernel.findByApprovalEvent(`apev_${uid}`);
  expect(created).toBeDefined();
  const record = as.kernel.get(created?.id as string);
  expect(record).toBeDefined();
  return { record: record as NonNullable<typeof record>, code: new URL(location).searchParams.get("code") as string };
}

async function redeem(code: string): Promise<{ status: number; body: Record<string, unknown> }> {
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
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

describe("the Mission Record carries the Approver and the Approver's achieved authentication on the Mission Record configuration (@spec approval-ceremony#record, approval-ceremony#principals, #2095)", () => {
  it("records one Approver, distinct from the Subject, and the acr and auth_time the approval surface verified, for an approval for another principal", async () => {
    const loggedIn = nowS() - 30;
    const { record } = await approve(await push(), { sub: "bob", acr: "mfa", auth_time: loggedIn, subject: "alice" });
    expect(record.approver).toStrictEqual({ iss: ISSUER, sub: "bob" });
    expect(record.subject).toStrictEqual({ iss: ISSUER, sub: "alice" });
    expect(record.approver).toStrictEqual(record.approval_basis.consent_principal);
    expect(record.approver_authentication).toStrictEqual({ acr: "mfa", auth_time: loggedIn });
  });

  it("records the Subject as the Approver for a self-approval", async () => {
    const loggedIn = nowS() - 5;
    const { record } = await approve(await push(), { sub: "alice", acr: "password", auth_time: loggedIn });
    expect(record.approver).toStrictEqual({ iss: ISSUER, sub: "alice" });
    expect(record.approver).toStrictEqual(record.subject);
    expect(record.approver_authentication).toStrictEqual({ acr: "password", auth_time: loggedIn });
  });
});

describe("the recorded Approver and authentication come from the approval surface, never from client input (@spec approval-ceremony#authentication, #2095)", () => {
  // On this configuration a request carries neither acr_values nor max_age:
  // both need openid (D305), which this configuration does not serve. The
  // client's inputs left are login_hint, which concerns the Approver, and
  // members it invents, which the server ignores.
  it("records the surface's Approver, acr and auth_time whatever login_hint and Approver-like members the client sends", async () => {
    const loggedIn = nowS() - 120;
    const { record } = await approve(
      await push({ login_hint: "carol", approver: { iss: ISSUER, sub: "carol" }, acr: "urn:example:acr:client", auth_time: 1 }),
      { sub: "bob", acr: "mfa", auth_time: loggedIn, subject: "alice" },
    );
    expect(record.approver).toStrictEqual({ iss: ISSUER, sub: "bob" });
    expect(record.approver_authentication).toStrictEqual({ acr: "mfa", auth_time: loggedIn });
  });
});

describe("the Mission Record endpoint authorizes no resource owner to end a Mission on the Mission Record configuration (@spec approval-ceremony#reading, #2095)", () => {
  it("refuses the resource owner's Mission-bound access token at the Mission Record endpoint's DELETE and GET, and the Mission stays active", async () => {
    const { record, code } = await approve(await push(), { sub: "alice", acr: "mfa", auth_time: nowS() - 10 });
    const res = await redeem(code);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(decodeJwt(String(res.body.access_token)).sub).toBe("alice");
    const url = `${ISSUER}/missions/${record.id}`;
    for (const scheme of ["Bearer", "DPoP"]) {
      const authorization = `${scheme} ${String(res.body.access_token)}`;
      const ended = await fetch(url, { method: "DELETE", headers: { authorization } });
      expect(ended.status).toBe(401);
      expect((await fetch(url, { headers: { authorization } })).status).toBe(401);
    }
    expect(as.kernel.get(record.id)?.state).toBe("active");
  });
});

describe("the recorded approval facts are not carried on tokens (@spec approval-ceremony#disclosure, #2095)", () => {
  it("discloses neither approver nor approver_authentication in the Mission Record endpoint's GET representation", async () => {
    const { record } = await approve(await push(), { sub: "bob", acr: "mfa", auth_time: nowS() - 10, subject: "alice" });
    expect(record.approver).toEqual({ iss: ISSUER, sub: "bob" });
    expect(record.approver_authentication).toBeDefined();
    const records = `${ISSUER}/missions`;
    const issued = await fetch(`${ISSUER}/token`, {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "client_credentials",
        resource: records,
        scope: "mission:read",
        client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }),
    });
    const token = (await issued.json()) as Record<string, unknown>;
    expect(issued.status, JSON.stringify(token)).toBe(200);
    const authorization = `Bearer ${String(token.access_token)}`;
    const plain = await fetch(`${records}/${record.id}`, { headers: { authorization } });
    const view = (await plain.json()) as Record<string, unknown>;
    expect(plain.status, JSON.stringify(view)).toBe(200);
    expect(view).toMatchObject({ id: record.id, state: "active" });
    for (const name of ["approver", "approver_authentication"]) expect(view).not.toHaveProperty(name);
    expect(JSON.stringify(view)).not.toContain('"auth_time"');
  });

  it("carries neither approver nor approver_authentication in the access token's mission claim, the token response or the introspection response", async () => {
    const { record, code } = await approve(await push(), { sub: "bob", acr: "mfa", auth_time: nowS() - 10, subject: "alice" });
    expect(record.approver_authentication).toBeDefined();
    const res = await redeem(code);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    const mission = decodeJwt(String(res.body.access_token)).mission as Record<string, unknown>;
    expect(mission).toBeDefined();
    for (const name of ["approver", "approver_authentication"]) {
      expect(mission).not.toHaveProperty(name);
      expect(res.body).not.toHaveProperty(name);
    }
    expect(JSON.stringify(res.body)).not.toContain('"auth_time"');
    // This server discloses neither member through introspection, which the
    // document permits but does not require.
    const introspected = await fetch(`${ISSUER}/introspect`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${Buffer.from(`${RS_PAYMENTS.principal_id}:${RS_PAYMENTS.secret}`).toString("base64")}`,
      },
      body: new URLSearchParams({ token: String(res.body.access_token) }).toString(),
    });
    const body = (await introspected.json()) as Record<string, unknown>;
    expect(introspected.status, JSON.stringify(body)).toBe(200);
    expect(body.active, JSON.stringify(body)).toBe(true);
    const member = body.mission as Record<string, unknown>;
    expect(member).toMatchObject({ id: record.id });
    for (const name of ["approver", "approver_authentication"]) {
      expect(member).not.toHaveProperty(name);
      expect(body).not.toHaveProperty(name);
    }
  });
});
