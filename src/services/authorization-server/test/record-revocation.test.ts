/**
 * @spec mission#revocation, mission-base#management, continuation#invariant
 * (W2 route retirement slice 2, D1441): revocation at the Mission Record
 * endpoint, by a `DELETE` of the Mission's identifier, in a composition that
 * serves no Mission Lifecycle or Mission Status route.
 *
 * The composition adopts the record policy whole. The Mission's own client
 * (`ap-agent`) holds `mission:read` and `mission:end` and no exclusive
 * control, so it ends none of its Missions. Two clients registered under
 * the Mission's Subject's and its Approver's identifiers hold `mission:end`
 * with exclusive control: each may end its own Missions and no other. One
 * operator (`security-tool`) owns `ap-agent`'s Missions, and a second owns
 * only another client's.
 *
 * Covered:
 *  - an operator authenticated by HTTP Basic, presenting no token and able
 *    to obtain none, ends a Mission by its identifier; the refresh and a
 *    narrowing exchange that worked before then refuse with
 *    `mission_error: revoked`, issuing and saving nothing, both where the
 *    `DELETE` removed the provider Grant and where that removal failed;
 *  - a refresh racing the revocation either commits first or is refused at
 *    the save-time gate;
 *  - no role authorizes revocation alone: a caller authenticated as the
 *    Subject, as the Approver, as the Mission's own client without the
 *    policy's exclusive control, or as an operator for another tenant gets
 *    the 404 an unknown identifier gets; the Subject's access token and the
 *    approval service's credential authenticate no one here; the Mission is
 *    unchanged until the authorized operator ends it, reason `revoked`.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { type CryptoKey, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ALL_PROVIDER_CAPABILITIES, type BuiltAs, buildAuthorizationServer, type ProviderCapability } from "../src/index.js";
import { renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";
import { CLIENT_ASSERTION_TYPE, type LifecycleTestClient, lifecycleClientAssertion, newLifecycleClient } from "./lifecycle-endpoint.helper.js";

const CLIENT = "ap-agent";
/** The Subject and the Approver the trusted approval service selects. */
const SUBJECT = "alice";
const APPROVER = "bob";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const LIFETIME_S = 3600;
const VERIFIER = "record-revocation-verifier-0123456789-0123456789-0123456789";
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];
const SECURITY_TOOL = { id: "security-tool", secret: crypto.randomUUID() };
const OTHER_TENANT = { id: "other-tenant-console", secret: crypto.randomUUID() };
const UNKNOWN = "msn_unknown_0000000000000000000000";

/** No Mission Lifecycle route and no Mission Status route: the record endpoint is the only management surface. */
const OFF: readonly ProviderCapability[] = ["lifecycle-revoke", "lifecycle-extended", "status", "status-list", "discharge", "containment"];
const CAPABILITIES = new Set(ALL_PROVIDER_CAPABILITIES.filter((c) => !OFF.includes(c)));

type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Json = Record<string, unknown>;

let as: BuiltAs;
let server: Server;
let issuer: string;
let clientKey: CryptoKey;
/** A client registered under the Subject's identifier, and one under the Approver's. */
let subjectClient: LifecycleTestClient;
let approverClient: LifecycleTestClient;

const basic = (op: { id: string; secret: string }, secret = op.secret): string =>
  `Basic ${Buffer.from(`${op.id}:${secret}`).toString("base64")}`;

async function newKeys(): Promise<Keys> {
  return (await generateKeyPair("ES256", { extractable: true })) as Keys;
}

async function clientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(clientKey);
}

async function dpopProof(keys: Keys, extra: Json = {}): Promise<string> {
  return new SignJWT({ htu: `${issuer}/token`, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

async function token(params: Record<string, string>, keys: Keys): Promise<{ status: number; body: Json }> {
  const send = async (extra: Json = {}) =>
    fetch(`${issuer}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpopProof(keys, extra) },
      body: new URLSearchParams({ ...params, client_assertion: await clientAssertion(), client_assertion_type: CLIENT_ASSERTION_TYPE }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: (await res.json()) as Json };
}

/** PAR, approval and the code exchange: an active Mission's access and refresh token. */
async function issue(): Promise<{ missionId: string; accessToken: string; refreshToken: string; keys: Keys }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const expiresAt = new Date(Date.now() + LIFETIME_S * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const par = await fetch(`${issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      mission_expires_in: String(LIFETIME_S),
      mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: expiresAt } }),
      authorization_details: JSON.stringify(READ),
      client_assertion: await clientAssertion(),
      client_assertion_type: CLIENT_ASSERTION_TYPE,
    }).toString(),
  });
  const pushed = (await par.json()) as Json;
  expect(par.status, JSON.stringify(pushed)).toBe(201);
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: String(pushed.request_uri) })}`, {
    redirect: "manual",
  });
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const decideHeaders = { ...trustedApprovalHeaders(APPROVER, {}, SUBJECT), "content-type": "application/json", cookie: cookie() };
  const render_revision = await renderedRevision(issuer, uid, decideHeaders);
  res = await fetch(`${issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  const keys = await newKeys();
  const exchanged = await token(
    { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE },
    keys,
  );
  expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
  return {
    missionId: exchanged.body.mission_id as string,
    accessToken: exchanged.body.access_token as string,
    refreshToken: exchanged.body.refresh_token as string,
    keys,
  };
}

const refresh = (refreshToken: string, keys: Keys) => token({ grant_type: "refresh_token", refresh_token: refreshToken }, keys);

/** The narrowing exchange of the Mission access token (@spec mission-base#exchange). */
const narrowing = (m: { accessToken: string; keys: Keys }) =>
  token(
    {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: m.accessToken,
      subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
      resource: RESOURCE,
    },
    m.keys,
  );

/** An endpoint token for `client` with exactly `scope`, by the client credentials grant. */
async function endpointToken(client: LifecycleTestClient | typeof CLIENT, scope: string): Promise<string> {
  const assertion = client === CLIENT ? await clientAssertion() : await lifecycleClientAssertion(issuer, client, { typ: null });
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({ grant_type: "client_credentials", resource: `${issuer}/missions`, scope, client_assertion: assertion, client_assertion_type: CLIENT_ASSERTION_TYPE }),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  expect(body.scope).toBe(scope);
  return `Bearer ${String(body.access_token)}`;
}

/** A `DELETE` of `missionId` at the record endpoint under `authorization`, with no other header. */
async function end(missionId: string, authorization?: string, headers: Record<string, string> = {}) {
  const res = await fetch(`${issuer}/missions/${encodeURIComponent(missionId)}`, {
    method: "DELETE",
    headers: { ...(authorization !== undefined ? { authorization } : {}), ...headers },
  });
  const text = await res.text();
  return { status: res.status, text, json: text ? (JSON.parse(text) as Json) : undefined };
}

/** Run `fn`, counting the access and refresh tokens oidc-provider saves meanwhile. */
async function countingSaves<T>(fn: () => Promise<T>): Promise<{ result: T; saved: number }> {
  let saved = 0;
  const onSaved = () => {
    saved += 1;
  };
  as.provider.on("access_token.saved", onSaved);
  as.provider.on("refresh_token.saved", onSaved);
  try {
    return { result: await fn(), saved };
  } finally {
    as.provider.removeListener("access_token.saved", onSaved);
    as.provider.removeListener("refresh_token.saved", onSaved);
  }
}

beforeAll(async () => {
  subjectClient = await newLifecycleClient(SUBJECT);
  approverClient = await newLifecycleClient(APPROVER);
  for (const c of [subjectClient, approverClient]) c.metadata = { ...c.metadata, grant_types: ["client_credentials"] };
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    capabilities: CAPABILITIES,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    testClients: [subjectClient.metadata, approverClient.metadata],
    missionRecords: {
      clients: [
        { id: CLIENT, scopes: ["mission:read", "mission:end"] },
        { id: SUBJECT, scopes: ["mission:read", "mission:end"], exclusiveControl: true },
        { id: APPROVER, scopes: ["mission:read", "mission:end"], exclusiveControl: true },
      ],
      operators: [
        { ...SECURITY_TOOL, owners: [CLIENT] },
        { ...OTHER_TENANT, owners: ["subagent-invoice-extractor"] },
      ],
    },
  });
  server.on("request", as.provider.callback());
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server.closeAllConnections();
  server.close();
  as.suspensionScheduler?.stop();
  controlledClock.restore();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("revocation by a party holding no token, at the Mission Record endpoint (@spec mission#revocation, continuation#invariant, mission-base#management, W2 D1441)", () => {
  it("serves no Mission Lifecycle or Mission Status route, and the operator's identifier and secret obtain no token at the token endpoint", async () => {
    const meta = (await (await fetch(`${issuer}/.well-known/oauth-authorization-server`)).json()) as Json;
    expect(meta.mission_record_endpoint).toBe(`${issuer}/missions`);
    expect(Object.hasOwn(meta, "mission_lifecycle_endpoint")).toBe(false);
    expect(Object.hasOwn(meta, "mission_status_endpoint")).toBe(false);
    const res = await fetch(`${issuer}/token`, {
      method: "POST",
      headers: { authorization: basic(SECURITY_TOOL), "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials", resource: `${issuer}/missions`, scope: "mission:end" }).toString(),
    });
    const body = (await res.json()) as Json;
    expect(res.status, JSON.stringify(body)).toBe(401);
    expect(body.error).toBe("invalid_client");
    expect(body.access_token).toBeUndefined();
  });

  for (const cleanup of ["removed", "failed"] as const) {
    it(`an operator holding none of the Mission's tokens ends it by its identifier with HTTP Basic alone, and the refresh and a narrowing exchange that worked before then refuse mission_error revoked, issuing and saving nothing (provider Grant ${cleanup})`, async () => {
      const m = await issue();
      // The same exchange and a refresh deliver before the revocation, so
      // each refusal below is the revocation's and not the request's.
      const before = await narrowing(m);
      expect(before.status, JSON.stringify(before.body)).toBe(200);
      const renewed = await refresh(m.refreshToken, m.keys);
      expect(renewed.status, JSON.stringify(renewed.body)).toBe(200);
      const live = { ...m, refreshToken: renewed.body.refresh_token as string };

      const grantId = as.kernel.get(m.missionId)?.grant_id as string;
      expect(grantId).toBeTruthy();
      if (cleanup === "failed") vi.spyOn(as.provider.Grant, "find").mockRejectedValueOnce(new Error("grant storage unavailable"));
      const ended = await end(m.missionId, basic(SECURITY_TOOL));
      expect(ended.status, ended.text).toBe(204);
      vi.restoreAllMocks();
      expect(as.kernel.get(m.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
      // With the removal failed, the provider Grant outlives the ending, so
      // the refusals below are the Mission gate's.
      if (cleanup === "failed") expect(await as.provider.Grant.find(grantId)).toBeDefined();
      else expect(await as.provider.Grant.find(grantId)).toBeUndefined();
      const derivations = as.kernel.get(m.missionId)?.derivation_count;

      const after = await countingSaves(async () => [await refresh(live.refreshToken, live.keys), await narrowing(live)]);
      for (const res of after.result) {
        expect(res.status, JSON.stringify(res.body)).toBe(400);
        expect(res.body.mission_error, JSON.stringify(res.body)).toBe("revoked");
        expect(res.body.access_token).toBeUndefined();
        expect(res.body.refresh_token).toBeUndefined();
      }
      expect(after.result[0]?.body.error).toBe("invalid_grant");
      expect(after.result[1]?.body.error).toBe("invalid_request");
      expect(after.saved).toBe(0);
      expect(as.kernel.get(m.missionId)?.derivation_count).toBe(derivations);
    });
  }

  it("a racing refresh either commits before the revocation or is refused: a revocation landing after the refresh pre-check is still refused at the save-time gate", async () => {
    const committedFirst = await issue();
    const first = await refresh(committedFirst.refreshToken, committedFirst.keys);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const ended = await end(committedFirst.missionId, basic(SECURITY_TOOL));
    expect(ended.status, ended.text).toBe(204);

    const raced = await issue();
    const precheck = as.kernel.checkDerivation.bind(as.kernel);
    vi.spyOn(as.kernel, "checkDerivation").mockImplementation((id: string) => {
      const record = precheck(id);
      as.kernel.transition(id, "revoke"); // the revocation commits after the pre-check passed
      return record;
    });
    const res = await countingSaves(() => refresh(raced.refreshToken, raced.keys));
    vi.restoreAllMocks();
    expect(res.result.status, JSON.stringify(res.result.body)).toBe(400);
    expect(res.result.body.error).toBe("invalid_grant");
    expect(res.result.body.mission_error).toBe("revoked");
    expect(res.result.body.access_token).toBeUndefined();
    expect(res.saved).toBe(0);
  });
});

describe("no role authorizes revocation alone, at the Mission Record endpoint (@spec mission#revocation, mission-base#management, W2 D1441)", () => {
  it("the Subject, the Approver, the Mission's own client without exclusive control and an operator for another tenant each get the 404 an unknown identifier gets, the Subject's access token and the approval service's credential authenticate no one, and the Mission is unchanged until the authorized operator ends it, reason revoked", async () => {
    const m = await issue();
    const record = as.kernel.get(m.missionId);
    // The roles: the callers below are authenticated as these parties.
    expect(record?.client_id).toBe(CLIENT);
    expect(record?.subject.sub).toBe(subjectClient.clientId);
    expect(record?.approval_basis.consent_principal.sub).toBe(approverClient.clientId);
    const version = record?.version;
    const unchanged = (label: string) => {
      const now = as.kernel.get(m.missionId);
      expect(now?.state, label).toBe("active");
      expect(now?.version, label).toBe(version);
    };

    // An authorized operator asking about an unknown identifier: the answer
    // every refusal below must equal.
    const unknown = await end(UNKNOWN, basic(SECURITY_TOOL));
    expect(unknown.status, unknown.text).toBe(404);
    expect(unknown.json?.error).toBe("not_found");

    const authorizationRefusals: [string, string][] = [
      ["the Subject, authenticated as itself with mission:end and exclusive control over its own Missions", await endpointToken(subjectClient, "mission:end")],
      ["the Approver, authenticated as itself with mission:end and exclusive control over its own Missions", await endpointToken(approverClient, "mission:end")],
      ["the Mission's own client, holding mission:end without exclusive control", await endpointToken(CLIENT, "mission:end")],
      ["an operator whose owners cover only another client", basic(OTHER_TENANT)],
    ];
    for (const [label, authorization] of authorizationRefusals) {
      const refused = await end(m.missionId, authorization);
      expect(refused.status, `${label}: ${refused.text}`).toBe(404);
      expect(refused.json, label).toEqual(unknown.json);
      unchanged(label);
    }

    // Credentials that authenticate no one at this endpoint: the 401 comes
    // before any Mission is looked up.
    const approvalService = Object.keys(TEST_APPROVAL_PRINCIPALS)[0] as string;
    const authenticationRefusals: [string, string | undefined, Record<string, string>, string][] = [
      ["the Subject's access token", `Bearer ${m.accessToken}`, {}, "invalid_token"],
      ["the approval service's credential as a bearer token", `Bearer ${approvalService}`, {}, "invalid_token"],
      ["the approval service's credential in its own header", undefined, { "x-service-token": approvalService }, "unauthorized"],
      ["the other tenant's operator with a wrong secret", basic(OTHER_TENANT, crypto.randomUUID()), {}, "invalid_client"],
    ];
    for (const [label, authorization, headers, error] of authenticationRefusals) {
      const refused = await end(m.missionId, authorization, headers);
      expect(refused.status, `${label}: ${refused.text}`).toBe(401);
      expect(refused.json?.error, label).toBe(error);
      unchanged(label);
    }

    const ended = await end(m.missionId, basic(SECURITY_TOOL));
    expect(ended.status, ended.text).toBe(204);
    expect(as.kernel.get(m.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });
});
