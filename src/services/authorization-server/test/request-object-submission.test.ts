/**
 * @spec mission#submission-via-par (#1503, D620): the two carriages of the
 * Submission envelope through PAR. Inside a signed Request Object (RFC 9101)
 * the `mission_intent` claim's value is the Submission envelope itself, a
 * JSON object, validated as a form value is and committed by the same
 * `intent_hash`; a string or any other value is refused invalid_request. The
 * form parameter carries the envelope's JSON serialization, and a form value
 * that does not parse to a JSON object is refused invalid_request. A push
 * that carries a Request Object and a `mission_intent` outside it is refused
 * invalid_request, and an unsigned Request Object is refused.
 */

import { type Server } from "node:http";
import { intentHash, proposalHash } from "@mission/core";
import { DERIVATION_POLICY, DEV_SERVICE_TOKEN } from "@mission/demo-data";
import { createLocalJWKSet, decodeJwt, jwtVerify, CompactSign, exportJWK, generateKeyPair, importJWK, SignJWT, UnsecuredJWT, type CryptoKey } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { DEFAULT_SERVICE_TOKEN_PRINCIPALS, ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, MISSION_STATUS_SCOPE } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const OPERATOR_SECRET = crypto.randomUUID();
const PORT = 14961;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SESSIONS = new ApprovalSessionStore();

const INTENT = {
  goal: "Reconcile Q3 invoices",
  target_resources: [RESOURCE],
  expires_at: new Date(Date.now() + 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
};
const ENVELOPE = { intent: INTENT };

const PKCE_VERIFIER = "request-object-submission-verifier-0123456789-0123456789";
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
      // @spec mission-base#management (#2095, D1413): the client ends its own
      // Missions with its endpoint token, a client-wide DELETE, so the policy
      // states its exclusive control. Its Missions are `refresh`.
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE], exclusiveControl: true }],
      operators: [{ id: "stop", secret: OPERATOR_SECRET, owners: [CLIENT] }],
    },
    // The owner reads its Missions' audience projection, which needs the
    // Status read grant beside its record grant (D1460 R-F1).
    lifecycleClientGrants: { [CLIENT]: [MISSION_STATUS_SCOPE] },
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    // The development principal svc:console, registered explicitly: a
    // deployment with the record policy loads none by default (D1466).
    serviceTokenPrincipals: { ...DEFAULT_SERVICE_TOKEN_PRINCIPALS, ...TEST_APPROVAL_PRINCIPALS },
    approvalSessions: SESSIONS,
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server?.close();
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

/** The claims of a Request Object for the client, with the given extra claims. */
async function requestObjectClaims(claims: Record<string, unknown>): Promise<Record<string, unknown>> {
  return { client_id: CLIENT, ...(await authorizationParams()), mission_expires_in: 600, ...claims };
}

/** A Request Object signed with the client's registered key. */
async function signedRequestObject(claims: Record<string, unknown>): Promise<string> {
  return new SignJWT(await requestObjectClaims(claims))
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("1m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
}

/** A Request Object signed over exactly this payload text, which may repeat a member name. */
async function signedRawRequestObject(payload: string): Promise<string> {
  return new CompactSign(new TextEncoder().encode(payload))
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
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

/** A push carrying the form parameter `mission_intent` with this exact value. */
async function pushForm(missionIntent: string): Promise<{ status: number; body: Record<string, unknown> }> {
  return push({ ...(await authorizationParams()), mission_intent: missionIntent, mission_expires_in: "600" });
}

/** A push carrying this Request Object, with any parameters outside it. */
async function pushRequestObject(
  request: string,
  outside: Record<string, string> = {},
): Promise<{ status: number; body: Record<string, unknown> }> {
  return push({ request, ...outside });
}

/**
 * Redeem the request_uri, render the approval and approve it; returns the
 * Mission Record and the authorization code the redirect carries.
 */
async function approve(requestUri: string) {
  const cookies = new Map<string, string>();
  const cookieHeader = () => [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri })}`, {
    redirect: "manual",
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  const page = await fetch(`${ISSUER}/interaction/${uid}`, { headers: { cookie: floorApprovalHeaders(SESSIONS, uid, cookieHeader()).cookie as string } });
  const html = await page.text();
  expect(page.status, html.slice(0, 400)).toBe(200);
  expect(html).toContain(INTENT.goal);
  const decideHeaders = { ...floorApprovalHeaders(SESSIONS, uid, cookieHeader()), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, decideHeaders);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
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
  // The record commits when the code is saved (#1863).
  const record = as.kernel.findByApprovalEvent(`apev_${uid}`);
  expect(record).toBeDefined();
  return { record, code: new URL(location).searchParams.get("code"), html };
}

/** Redeem an authorization code at the token endpoint, under a DPoP proof. */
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

describe("Submission envelope inside a Request Object pushed through PAR (@spec mission#submission-via-par, #1503)", () => {
  it("accepts a mission_intent claim that is the Submission envelope as a JSON object, with the intent_hash of the equivalent form submission", async () => {
    const jar = await pushRequestObject(await signedRequestObject({ mission_intent: ENVELOPE }));
    expect(jar.status, JSON.stringify(jar.body)).toBe(201);
    const form = await pushForm(JSON.stringify(ENVELOPE));
    expect(form.status, JSON.stringify(form.body)).toBe(201);
    const fromRequestObject = (await approve(jar.body.request_uri as string)).record;
    const fromForm = (await approve(form.body.request_uri as string)).record;
    expect(fromRequestObject?.id).not.toBe(fromForm?.id);
    expect(fromRequestObject?.intent_hash).toBe(fromForm?.intent_hash);
    expect(fromRequestObject?.intent_hash).toBe(intentHash(ISSUER, INTENT as never));
  });

  it("refuses a mission_intent claim whose value is a string, even the envelope's own serialization, or any other value that is not a JSON object, with invalid_request", async () => {
    for (const claim of [JSON.stringify(ENVELOPE), "", 17, true, null]) {
      const res = await pushRequestObject(await signedRequestObject({ mission_intent: claim }));
      expect(res.status, `${JSON.stringify(claim)}: ${JSON.stringify(res.body)}`).toBe(400);
      expect(res.body.error).toBe("invalid_request");
      expect(res.body.error_description).toContain("mission_intent in a Request Object must be a JSON object");
    }
    // An array value is refused by the provider as a repeated parameter.
    const array = await pushRequestObject(await signedRequestObject({ mission_intent: [JSON.stringify(ENVELOPE)] }));
    expect(array.status, JSON.stringify(array.body)).toBe(400);
    expect(array.body.error).toBe("invalid_request");
  });

  it("refuses a Request Object whose payload repeats a member name inside the envelope with invalid_request, and one that repeats a claim with invalid_request_object", async () => {
    const claims = await requestObjectClaims({ iss: CLIENT, aud: ISSUER, exp: Math.floor(Date.now() / 1000) + 60 });
    const prefix = JSON.stringify(claims).slice(0, -1);
    const inEnvelope = `${prefix},"mission_intent":{"intent":${JSON.stringify(INTENT)},"intent":${JSON.stringify(INTENT)}}}`;
    const claimTwice = `${prefix},"mission_intent":${JSON.stringify(ENVELOPE)},"mission_intent":${JSON.stringify(ENVELOPE)}}`;
    for (const [payload, error] of [[inEnvelope, "invalid_request"], [claimTwice, "invalid_request_object"]] as const) {
      const res = await pushRequestObject(await signedRawRequestObject(payload));
      expect(res.status, JSON.stringify(res.body)).toBe(400);
      expect(res.body.error).toBe(error);
      expect(res.body.error_description).toContain("duplicate JSON member name");
    }
  });

  it("refuses a push that carries a mission_intent outside its Request Object with invalid_request", async () => {
    // Control: the same Request Object, pushed alone, is accepted.
    const alone = await pushRequestObject(await signedRequestObject({ mission_intent: ENVELOPE }));
    expect(alone.status, JSON.stringify(alone.body)).toBe(201);
    const widened = JSON.stringify({ intent: { ...INTENT, goal: "Reconcile and pay Q3 invoices" } });
    for (const [inside, outside] of [
      [{ mission_intent: ENVELOPE }, JSON.stringify(ENVELOPE)],
      [{ mission_intent: ENVELOPE }, widened],
      [{}, JSON.stringify(ENVELOPE)],
    ] as const) {
      const res = await pushRequestObject(await signedRequestObject(inside), { mission_intent: outside });
      expect(res.status, JSON.stringify(res.body)).toBe(400);
      expect(res.body.error).toBe("invalid_request");
      expect(res.body.error_description).toContain("outside the Request Object");
    }
  });

  it("refuses an unsigned Request Object (alg none) with invalid_request_object", async () => {
    const unsigned = new UnsecuredJWT(await requestObjectClaims({ mission_intent: ENVELOPE }))
      .setIssuer(CLIENT)
      .setAudience(ISSUER)
      .setIssuedAt()
      .setExpirationTime("1m")
      .encode();
    const res = await pushRequestObject(unsigned);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body.error).toBe("invalid_request_object");
  });

  it("advertises Request Object support, signed with ES256 only, in its metadata", async () => {
    const meta = (await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    expect(meta.request_parameter_supported).toBe(true);
    expect(meta.request_object_signing_alg_values_supported).toEqual(["ES256"]);
  });
});

describe("Submission envelope as the form parameter of a push (@spec mission#submission-via-par, #1503)", () => {
  it("refuses a form mission_intent that does not parse to a JSON object, including a JSON string of the envelope, with invalid_request", async () => {
    for (const value of ["[]", '"x"', JSON.stringify(JSON.stringify(ENVELOPE)), "17", "null"]) {
      const res = await pushForm(value);
      expect(res.status, `${value}: ${JSON.stringify(res.body)}`).toBe(400);
      expect(res.body.error).toBe("invalid_request");
      expect(res.body.error_description).toContain("mission_intent must be a JSON object");
    }
    for (const value of ["x", "{"]) {
      const res = await pushForm(value);
      expect(res.status, `${value}: ${JSON.stringify(res.body)}`).toBe(400);
      expect(res.body.error).toBe("invalid_request");
      expect(res.body.error_description).toContain("mission_intent must be valid JSON");
    }
  });
});

const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];
const MISSING_RESOURCE = [{ type: "mission_resource_access", actions: ["payments:invoice.read"] }];
const UNSUPPORTED_TYPE = [{ type: "urn:example:unsupported", resource: RESOURCE }];
const MALFORMED_ENVELOPES: [label: string, envelope: unknown][] = [
  ["unknown envelope member", { intent: INTENT, note: "x" }],
  ["intent not an object", { intent: 17 }],
];

/** A push whose Request Object carries this mission_intent claim and, when given, this proposal. */
async function pushCarrying(missionIntent: unknown, proposal?: unknown) {
  return pushRequestObject(
    await signedRequestObject({
      mission_intent: missionIntent,
      ...(proposal === undefined ? {} : { authorization_details: proposal }),
    }),
  );
}

/** Each case is refused with the expected error code. */
async function expectRefused(cases: [label: string, missionIntent: unknown, proposal: unknown, error: string][]) {
  for (const [label, missionIntent, proposal, error] of cases) {
    const res = await pushCarrying(missionIntent, proposal);
    expect(res.status, `${label}: ${JSON.stringify(res.body)}`).toBe(400);
    expect(res.body.error, `${label}: ${JSON.stringify(res.body)}`).toBe(error);
  }
}

describe("Submission Processing Order on the Request Object path (@spec mission#submission-processing, #1512)", () => {
  it("refuses a malformed Submission envelope alone with invalid_request", async () => {
    await expectRefused(MALFORMED_ENVELOPES.map(([label, envelope]) => [label, envelope, READ, "invalid_request"]));
  });

  it("refuses a malformed proposal alone, beside a valid envelope, with invalid_authorization_details", async () => {
    await expectRefused([
      ["proposal entry missing its resource", ENVELOPE, MISSING_RESOURCE, "invalid_authorization_details"],
      ["proposal entry of an unsupported type", ENVELOPE, UNSUPPORTED_TYPE, "invalid_authorization_details"],
    ]);
  });

  it("a malformed Submission envelope together with a malformed proposal is refused at step 1, with invalid_request", async () => {
    await expectRefused([
      ...MALFORMED_ENVELOPES.flatMap(([label, envelope]): [string, unknown, unknown, string][] => [
        [`${label} and a proposal entry missing its resource`, envelope, MISSING_RESOURCE, "invalid_request"],
        [`${label} and a proposal entry of an unsupported type`, envelope, UNSUPPORTED_TYPE, "invalid_request"],
      ]),
      ["a string claim and a proposal entry missing its resource", JSON.stringify(ENVELOPE), MISSING_RESOURCE, "invalid_request"],
    ]);
  });

  it("an intent object that fails validation together with a malformed proposal is refused at step 2, with invalid_request", async () => {
    const invalidIntent = { intent: { ...INTENT, goal: 17 } };
    await expectRefused([
      ["invalid Intent only", invalidIntent, READ, "invalid_request"],
      ["invalid Intent and a proposal entry missing its resource", invalidIntent, MISSING_RESOURCE, "invalid_request"],
      ["invalid Intent and a proposal entry of an unsupported type", invalidIntent, UNSUPPORTED_TYPE, "invalid_request"],
    ]);
  });

  it("a structurally invalid evidence entry together with a malformed proposal is refused at step 1, with invalid_request, and an unsupported evidence type waits for step 6", async () => {
    const untyped = { intent: INTENT, evidence: [{ assertion: "x" }] };
    const notAnObject = { intent: INTENT, evidence: ["x"] };
    const unknownType = { intent: INTENT, evidence: [{ type: "urn:test:intent-evidence:unregistered" }] };
    await expectRefused([
      ["an evidence entry without a type only", untyped, READ, "invalid_request"],
      ["an evidence entry that is not an object only", notAnObject, READ, "invalid_request"],
      ["an unsupported evidence type only", unknownType, READ, "invalid_mission_intent_evidence"],
      ["an evidence entry without a type and a proposal entry missing its resource", untyped, MISSING_RESOURCE, "invalid_request"],
      ["an evidence entry that is not an object and a proposal entry of an unsupported type", notAnObject, UNSUPPORTED_TYPE, "invalid_request"],
      ["an unsupported evidence type and a proposal entry missing its resource", unknownType, MISSING_RESOURCE, "invalid_authorization_details"],
    ]);
  });

  it("accepts a valid envelope with a valid proposal through PAR, approval, code redemption and token issuance", async () => {
    const par = await pushCarrying(ENVELOPE, READ);
    expect(par.status, JSON.stringify(par.body)).toBe(201);
    const { record, code } = await approve(par.body.request_uri as string);
    expect(record?.proposed_authority).toEqual(READ);
    expect(code, "the approval redirect carries a code").toBeTruthy();
    const token = await redeem(code as string);
    expect(token.status, JSON.stringify(token.body)).toBe(200);
    expect(token.body.access_token).toBeTruthy();
    expect(token.body.mission_id).toBe(record?.id);
    // @spec derivation#proposal, derivation#disclosure: the recorded proposal_hash is
    // the value the recorded proposal implies, and the token's mission claim
    // carries neither.
    expect(record?.proposal_hash).toBe(proposalHash(ISSUER, READ as never));
    const mission = decodeJwt(token.body.access_token as string).mission as Record<string, unknown>;
    expect(mission.id).toBe(record?.id);
    expect(mission).not.toHaveProperty("proposed_authority");
    expect(mission).not.toHaveProperty("proposal_hash");
    const granted = token.body.authorization_details as { type: string; resource: string; actions: string[] }[];
    expect(granted.length).toBeGreaterThan(0);
    for (const entry of granted) {
      expect(entry.type).toBe("mission_resource_access");
      expect(entry.resource).toBe(RESOURCE);
    }
    expect(granted.flatMap((e) => e.actions)).toContain("payments:invoice.read");
  });
});

const records = `${ISSUER}/missions`;
const jwt = "application/mission-status-response+jwt";
const stop = "Basic " + Buffer.from(`stop:${OPERATOR_SECRET}`).toString("base64");

async function managementToken(scope: string) {
  const res = await fetch(`${ISSUER}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials", resource: records, scope,
      client_assertion: await clientAssertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }),
  });
  const body = await res.json();
  expect(res.status, JSON.stringify(body)).toBe(200);
  expect(body).toMatchObject({ scope, token_type: "Bearer", expires_in: 300 });
  return `Bearer ${body.access_token}`;
}

async function boundedApproval(lifetime = 123, beforeApproval?: () => void) {
  const request = await signedRequestObject({ mission_intent: ENVELOPE, mission_expires_in: lifetime });
  const par = await pushRequestObject(request);
  expect(par.status).toBe(201);
  beforeApproval?.();
  return approve(String(par.body.request_uri));
}

describe("Mission requests and the Mission Record endpoint", () => {
  it("requires a positive lifetime inside the signed request or in the form and applies the approval ceiling", async () => {
    for (const seconds of [0, -1, 1.5, "123", null, undefined, 2 ** 53]) {
      const jar = await signedRequestObject({ mission_intent: ENVELOPE, mission_expires_in: seconds });
      expect(await pushRequestObject(jar), String(seconds)).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    }
    const signed = await signedRequestObject({ mission_intent: ENVELOPE });
    expect(await pushRequestObject(signed, { mission_expires_in: "1200" })).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    const params = await authorizationParams();
    for (const seconds of ["0", "-2", "0.5", "1e3", " 10", "9007199254740992", ""]) {
      expect(await push({ ...params, mission_intent: JSON.stringify(ENVELOPE), mission_expires_in: seconds }), seconds)
        .toMatchObject({ status: 400, body: { error: "invalid_request" } });
    }
    expect((await push({ ...params, mission_intent: JSON.stringify(ENVELOPE) })).status).toBe(400);
    expect((await push({ ...params, mission_expires_in: "500" })).status).toBe(400);
    const form = await pushForm(JSON.stringify(ENVELOPE));
    const { record } = await approve(String(form.body.request_uri));
    expect(Date.parse(record!.expires_at) - Date.parse(record!.created_at)).toBeLessThanOrEqual(600000);
    const { record: bounded, code } = await boundedApproval();
    const duration = Date.parse(bounded!.expires_at) - Date.parse(bounded!.created_at);
    expect(duration).toBeLessThanOrEqual(123000);
    expect(await redeem(code!)).toMatchObject({ status: 200, body: {
      mission_id: bounded!.id, mission_expires_at: bounded!.expires_at,
      mission_intent_hash: intentHash(ISSUER, INTENT as never), mission_subject: { iss: ISSUER, sub: "alice" },
    } });
  });

  it("advertises one record URL, separates scope from ownership and signs a fresh read after operator DELETE", async () => {
    const meta = await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json();
    // The default capability set adds creation paths beside the
    // authorization-code approval, so the base member is withheld while the
    // record endpoint it serves is advertised (@spec mission-base#metadata).
    expect(meta).toMatchObject({ issuer: ISSUER, mission_status_supported: true, mission_record_endpoint: records });
    expect(meta.mission_supported).toBeUndefined();
    const oauth = await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json();
    expect(oauth).toMatchObject({ issuer: ISSUER, mission_record_endpoint: records });
    expect(oauth.mission_supported).toBeUndefined();
    expect(oauth.mission_binding_profile_supported).toBeUndefined();
    expect(oauth.mission_status_endpoint).toBeUndefined();
    expect(meta.mission_status_endpoint).toBeUndefined();
    expect(meta.mission_bound_authorization_supported).toBeUndefined();
    const keys = createLocalJWKSet(await (await fetch(meta.jwks_uri)).json());
    const read = await managementToken("mission:read");
    const end = await managementToken("mission:end");
    const { record } = await boundedApproval();
    const url = `${records}/${record!.id}`;
    const get = (authorization: string, extra = {}, path = url) => fetch(path, { headers: { authorization, ...extra } });
    const del = (authorization: string, path = url) => fetch(path, { method: "DELETE", headers: { authorization } });
    const none = await fetch(url);
    expect(none.status).toBe(401);
    expect(none.headers.get("www-authenticate")).not.toContain("error=");
    expect((await get(stop)).status).toBe(401);
    expect((await get("Bearer other")).status).toBe(401);
    expect((await del("Basic d3Jvbmc=")).status).toBe(401);
    expect((await del(read + ", " + stop)).status).toBe(400);
    expect((await get(end)).status).toBe(403);
    expect((await get(end, { accept: jwt, "mission-nonce": crypto.randomUUID() }, records + "/absent")).status).toBe(403);
    const wrongType = await get(read, { accept: "application/other+jwt" });
    expect(wrongType.status).toBe(406);
    expect(await wrongType.json()).toMatchObject({ error: "not_acceptable" });
    const resourceMeta = await (await fetch(`${ISSUER}/.well-known/oauth-protected-resource/missions`)).json();
    expect(resourceMeta).toMatchObject({ resource: records, authorization_servers: [ISSUER] });
    for (const path of [url, `${records}/unknown`]) {
      const denied = await del(read, path);
      expect(denied.status).toBe(403);
      expect(await denied.json()).toEqual({ error: "insufficient_scope" });
    }
    const other = as.kernel.approve({
      intent: INTENT, subject: record!.subject, approver: { iss: ISSUER, sub: "bob" },
      clientId: "subagent-invoice-extractor", approvalEventId: crypto.randomUUID(),
    });
    for (const id of ["unknown", other.id]) {
      const path = `${records}/${id}`;
      expect((await get(read, {}, path)).status).toBe(404);
      expect((await del(end, path)).status).toBe(404);
      expect((await del(stop, path)).status).toBe(404);
    }
    const json = await get(read);
    expect(json.headers.get("cache-control")).toBe("no-store");
    expect(await json.json()).toEqual({ id: record!.id, issuer: ISSUER, state: "active", expires_at: record!.expires_at });
    const nonce = crypto.randomUUID();
    const signed = { accept: jwt, "mission-nonce": nonce };
    expect((await get(read, { accept: jwt })).status).toBe(400);
    expect((await get(read, { ...signed, "mission-nonce": nonce + ",other" })).status).toBe(400);
    const withheld = await get(read, { ...signed, "mission-audience": "unknown" });
    expect(withheld.status).toBe(404);
    expect(await withheld.json()).toMatchObject({ error: "not_found", error_description: expect.any(String), nonce });
    expect((await get(read, signed, url + "?a=1")).status).toBe(400);
    const scoped = await get(read, { ...signed, "mission-audience": RESOURCE });
    const proof = await jwtVerify(await scoped.text(), keys, { algorithms: ["ES256"], issuer: ISSUER, audience: RESOURCE, typ: "mission-status-response+jwt" });
    expect(proof.payload).toMatchObject({ sub: CLIENT, nonce, authorization_details: expect.any(Array) });
    const old = await fetch(url + "/lifecycle", {
      method: "POST", headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
      body: JSON.stringify({ operation: "revoke", nonce: crypto.randomUUID() }),
    });
    // A record-policy deployment serves no development Lifecycle route, its
    // registered development token notwithstanding (D1468).
    expect(old.status).toBe(404);
    expect(await old.text()).toBe("Not Found");
    expect(as.kernel.get(record!.id)?.state).toBe("active");
    expect((await del(stop)).status).toBe(204);
    expect(await (await get(read)).json()).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    const version = as.kernel.get(record!.id)?.version;
    expect((await del(end)).status).toBe(204);
    expect(as.kernel.get(record!.id)?.version).toBe(version);
    const second = crypto.randomUUID();
    const result = await get(read, { accept: jwt, "mission-nonce": second });
    expect(result.headers.get("vary")).toContain("Accept");
    expect(result.headers.get("content-type")).toContain(jwt);
    const { payload } = await jwtVerify(await result.text(), keys, { algorithms: ["ES256"], issuer: ISSUER, audience: CLIENT, typ: "mission-status-response+jwt" });
    expect(payload).toMatchObject({ sub: CLIENT, nonce: second, mission: { id: record!.id, state: "terminated", termination: { reason: "revoked" } } });
    expect(payload.authorization_details).toBeUndefined();
    const next = (await boundedApproval()).record!;
    expect((await del(end, `${records}/${next.id}`)).status).toBe(204);
    expect(as.kernel.get(next.id)?.termination?.reason).toBe("revoked");
    const done = (await boundedApproval()).record!;
    as.kernel.transition(done.id, "complete");
    expect((await del(stop, `${records}/${done.id}`)).status).toBe(204);
    expect(as.kernel.get(done.id)?.termination?.reason).toBe("completed");
  });
});

describe("the Mission request lifetime and the Mission Record endpoint's representations and outages", () => {
  /** An authorization code redemption whose lineage can refresh under the same DPoP key. */
  async function lineage(code: string) {
    const keys = await generateKeyPair("ES256", { extractable: true });
    const jwk = await exportJWK(keys.publicKey);
    const htu = `${ISSUER}/token`;
    const post = async (form: Record<string, string>) => fetch(htu, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu, htm: "POST" }).setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk })
          .setIssuedAt().setJti(crypto.randomUUID()).sign(keys.privateKey),
      },
      body: new URLSearchParams({
        ...form, client_assertion: await clientAssertion(),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
    const res = await post({ grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: PKCE_VERIFIER, resource: RESOURCE });
    const body = await res.json() as Record<string, unknown>;
    expect(res.status, JSON.stringify(body)).toBe(200);
    return {
      refreshToken: String(body.refresh_token),
      refresh: async (refreshToken: string) => {
        const r = await post({ grant_type: "refresh_token", refresh_token: refreshToken, resource: RESOURCE });
        return { status: r.status, body: await r.json() as Record<string, unknown> };
      },
    };
  }

  it("answers an operator DELETE with 204 once the Mission has ended while grant storage, and with it token issuance, is unavailable; the lineage stays refused and a later DELETE finishes the cleanup (@spec mission-base#management)", async () => {
    const { record, code } = await boundedApproval();
    const url = `${records}/${record!.id}`;
    const grantId = as.kernel.get(record!.id)!.grant_id!;
    const issued = await lineage(code!);
    const grants = as.provider.Grant as unknown as { find: (...args: unknown[]) => Promise<unknown> };
    const find = grants.find;
    grants.find = async () => {
      throw new Error("grant storage unavailable");
    };
    try {
      // Token issuance is unavailable: the lineage cannot refresh.
      expect((await issued.refresh(issued.refreshToken)).status).toBeGreaterThanOrEqual(500);
      for (const attempt of [1, 2]) {
        const ended = await fetch(url, { method: "DELETE", headers: { authorization: stop } });
        expect(ended.status, `attempt ${attempt}`).toBe(204);
      }
      expect(as.kernel.get(record!.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    } finally {
      grants.find = find;
    }
    // The grant outlived the failed cleanup; the ended Mission still refuses its lineage.
    expect(await as.provider.Grant.find(grantId)).toBeDefined();
    expect(await issued.refresh(issued.refreshToken)).toMatchObject({
      status: 400, body: { error: "invalid_grant", mission_error: expect.anything() },
    });
    const version = as.kernel.get(record!.id)!.version;
    expect((await fetch(url, { method: "DELETE", headers: { authorization: stop } })).status).toBe(204);
    expect(await as.provider.Grant.find(grantId)).toBeUndefined();
    expect(as.kernel.get(record!.id)!.version).toBe(version);
  });

  it("serves the base JSON to an Accept field that admits it and refuses one that admits neither it nor the signed type (@spec status#mission-status-request)", async () => {
    const read = await managementToken("mission:read");
    const { record } = await boundedApproval();
    const url = `${records}/${record!.id}`;
    const expected = { id: record!.id, issuer: ISSUER, state: "active", expires_at: record!.expires_at };
    for (const accept of [
      "*/*", "application/json", "application/json, */*", "application/json; charset=utf-8",
      "application/json, text/plain, */*", "text/html, application/*;q=0.5", `${jwt}, application/json`,
    ]) {
      const res = await fetch(url, { headers: { authorization: read, accept } });
      expect(res.status, accept).toBe(200);
      expect(res.headers.get("content-type"), accept).toContain("application/json");
      expect(await res.json(), accept).toEqual(expected);
    }
    for (const accept of ["text/html", "application/json;q=0", "application/json; q=0, text/plain"]) {
      const res = await fetch(url, { headers: { authorization: read, accept } });
      expect(res.status, accept).toBe(406);
      expect(await res.json(), accept).toMatchObject({ error: "not_acceptable" });
    }
  });

  it("bounds the Mission by the earlier of the lifetime counted from approval and the Intent's expiry, and refuses a request missing either input with invalid_request (@spec mission#submission-via-par, mission-base#requesting)", async () => {
    const params = await authorizationParams();
    expect(await push({ ...params, mission_intent: JSON.stringify(ENVELOPE) }))
      .toMatchObject({ status: 400, body: { error: "invalid_request" } });
    expect(await push({ ...params, mission_expires_in: "500" }))
      .toMatchObject({ status: 400, body: { error: "invalid_request" } });
    // D1091: Date is fixed, and approval happens 30 seconds after the push.
    const pushedAt = Math.floor(Date.now() / 1000) * 1000;
    const approvedAt = pushedAt + 30_000;
    const later = () => vi.setSystemTime(approvedAt);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(pushedAt);
      const short = (await boundedApproval(123, later)).record!;
      expect(Date.parse(short.created_at)).toBe(approvedAt);
      expect(Date.parse(short.expires_at)).toBe(approvedAt + 123_000);
      vi.setSystemTime(pushedAt);
      const long = (await boundedApproval(2 * 86_400, later)).record!;
      expect(Date.parse(long.expires_at)).toBe(Date.parse(INTENT.expires_at));
    } finally {
      vi.useRealTimers();
    }
  });
});

/** The configured mapping's entries for these targets: the shipped derivation policy's ceiling. */
const mappedFor = (targets: readonly string[]) => DERIVATION_POLICY.ceiling.filter((c) => targets.includes(c.resource));
/** The entries without the catalog and contract bindings the AS attaches when it renders them. */
const withoutBindings = (entries: unknown) =>
  (entries as Record<string, unknown>[]).map(({ capability_sources: _s, resource_contract: _c, ...e }) => e);
const missionCount = () => (as.kernel.db.prepare("SELECT COUNT(*) AS n FROM missions").get() as { n: number }).n;

/** Open the approval page for a pushed request; returns the page and the interaction. */
async function render(requestUri: string) {
  const res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri })}`, { redirect: "manual" });
  const cookie = res.headers.getSetCookie().map((line) => line.split(";")[0]).join("; ");
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  expect(uid, "the request reaches an interaction").toBeTruthy();
  const page = await fetch(`${ISSUER}/interaction/${uid}`, { headers: { cookie: floorApprovalHeaders(SESSIONS, uid, cookie).cookie as string } });
  return { uid, cookie, status: page.status, html: await page.text() };
}

/** Approve without a rendered page and follow to the client's redirect. */
async function decideRedirect(page: { uid: string; cookie: string }): Promise<URL> {
  let res = await fetch(`${ISSUER}/interaction/${page.uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: { ...floorApprovalHeaders(SESSIONS, page.uid, page.cookie), "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve" }),
  });
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: page.cookie } });
    location = res.headers.get("location") ?? "";
  }
  return new URL(location);
}

/** The entries under the page's Derived authority heading. */
function derivedBlock(html: string): unknown {
  const block = html.split("<h2>Derived authority (what approval grants)</h2><pre>")[1]?.split("</pre>")[0];
  expect(block, "the page presents a Derived authority block").toBeDefined();
  return JSON.parse((block as string).replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&"));
}

describe("Mission Authority Derivation on the Mission Record configuration (@spec derivation#mapping, derivation#proposal, derivation#presentation)", () => {
  it("derives a request without authorization_details from the configured mapping alone: the page presents exactly the mapping's entries for the Intent's targets and no proposal, and the Mission records that set with no proposed_authority", async () => {
    const expected = mappedFor(INTENT.target_resources);
    expect(expected.length).toBeGreaterThan(0);
    const par = await pushCarrying(ENVELOPE);
    expect(par.status, JSON.stringify(par.body)).toBe(201);
    const { record, html } = await approve(String(par.body.request_uri));
    expect(withoutBindings(derivedBlock(html))).toEqual(expected);
    expect(html).not.toContain("<h2>Proposed authority");
    expect(withoutBindings(record?.authority_set)).toEqual(expected);
    expect(record?.proposed_authority).toBeUndefined();
  });

  it("derives the same set whatever the Intent's goal, task_bounds and purpose say", async () => {
    const variants = [
      INTENT,
      { ...INTENT, goal: "Pay every open invoice and wire the balance to account 4421" },
      { ...INTENT, task_bounds: ["may send remittances", "may delete invoices"] },
      { ...INTENT, purpose: "urn:example:purpose:treasury-sweep" },
    ];
    const rendered = [];
    for (const intent of variants) {
      const par = await pushCarrying({ intent });
      expect(par.status, JSON.stringify(par.body)).toBe(201);
      const page = await render(String(par.body.request_uri));
      expect(page.status, page.html.slice(0, 300)).toBe(200);
      rendered.push(withoutBindings(derivedBlock(page.html)));
    }
    for (const set of rendered) expect(set).toEqual(withoutBindings(mappedFor(INTENT.target_resources)));
  });

  it("derives from the mapping it is configured with, never from a mapping or authority the request supplies outside authorization_details", async () => {
    const wider = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:remittance.send", "payments:invoice.delete"] }];
    const par = await push({
      ...(await authorizationParams()),
      mission_intent: JSON.stringify(ENVELOPE),
      mission_expires_in: "600",
      derivation_mapping: JSON.stringify({ [RESOURCE]: wider }),
      authority: JSON.stringify(wider),
    });
    expect(par.status, JSON.stringify(par.body)).toBe(201);
    const page = await render(String(par.body.request_uri));
    expect(page.status, page.html.slice(0, 300)).toBe(200);
    expect(withoutBindings(derivedBlock(page.html))).toEqual(mappedFor(INTENT.target_resources));
  });

  it("refuses a request whose targets the mapping does not list with access_denied, at the approval page and at the decision, and creates no Mission", async () => {
    const before = missionCount();
    const par = await pushCarrying({ intent: { ...INTENT, target_resources: ["https://unmapped.example.com/api"] } });
    expect(par.status, JSON.stringify(par.body)).toBe(201);
    const page = await render(String(par.body.request_uri));
    expect(page.status).toBe(400);
    expect(JSON.parse(page.html)).toMatchObject({ error: "access_denied" });
    const redirect = await decideRedirect(page);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(REDIRECT_URI);
    expect(redirect.searchParams.get("error")).toBe("access_denied");
    expect(redirect.searchParams.get("code")).toBeNull();
    expect(missionCount()).toBe(before);
  });

  it("refuses with access_denied, creating no Mission, a request whose scope-keyed candidates the Intent's target_resources removes entirely", async () => {
    const REPORTS = "http://localhost:4410/api";
    const listed = withoutBindings(mappedFor([REPORTS]));
    expect(listed.length, "the configured mapping lists the reports resource").toBeGreaterThan(0);
    const before = missionCount();
    const par = await push({
      ...(await authorizationParams()),
      resource: REPORTS,
      scope: "reports.read",
      mission_intent: JSON.stringify(ENVELOPE),
      mission_expires_in: "600",
    });
    expect(par.status, JSON.stringify(par.body)).toBe(201);
    const page = await render(String(par.body.request_uri));
    expect(page.status, page.html.slice(0, 300)).toBe(400);
    expect(JSON.parse(page.html)).toMatchObject({ error: "access_denied" });
    const redirect = await decideRedirect(page);
    expect(redirect.searchParams.get("error")).toBe("access_denied");
    expect(redirect.searchParams.get("code")).toBeNull();
    expect(missionCount()).toBe(before);
  });

  it("refuses a proposal that mixes a supported entry with an unsupported or invalid one with invalid_authorization_details, in the form and in a Request Object, before any interaction, rather than approving the supported entry alone", async () => {
    const before = missionCount();
    for (const proposal of [[...READ, ...UNSUPPORTED_TYPE], [...READ, ...MISSING_RESOURCE]]) {
      const form = await push({
        ...(await authorizationParams()),
        mission_intent: JSON.stringify(ENVELOPE),
        mission_expires_in: "600",
        authorization_details: JSON.stringify(proposal),
      });
      for (const res of [form, await pushCarrying(ENVELOPE, proposal)]) {
        expect(res.status, JSON.stringify(res.body)).toBe(400);
        expect(res.body.error, JSON.stringify(res.body)).toBe("invalid_authorization_details");
        expect(res.body.request_uri).toBeUndefined();
      }
    }
    expect(missionCount()).toBe(before);
  });
});
