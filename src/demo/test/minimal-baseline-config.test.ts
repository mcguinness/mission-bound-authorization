/**
 * #2009 P5 step 4: the OAuth binding's baseline flow on the reference
 * Authorization Server's minimal configuration, with the optional
 * capabilities unclaimed (`@spec mission#conformance`,
 * mission#optional-capabilities).
 *
 * The configuration claims the Mission Issuer role and nothing more. Its
 * capability set is empty. An operator can end the Mission by identifier
 * at the base endpoint without possessing any token. No Delegation,
 * Self-Exchange, Introspection or Cross-Domain capability, no evidence type,
 * no standing-consent basis, and no other companion surface is enabled:
 * Revocation propagation (`mission_max_stale_seconds`) and Derivation Limits
 * are off too (#2018). The authorization-details type is
 * `mission_resource_access`, the only type the reference supports.
 *
 * The Approver authenticates for real: the approval surface logs Bob in as
 * an OpenID Connect relying party of the reference upstream provider, by
 * password and a one-time code, and records the `acr` and `auth_time` of the
 * ID Token it validates. No headless adjudication or service-token approval
 * input is configured. The resource server is `plain-rs` (no Mission code,
 * JWT validation only), which authorizes on the `scope` the AS projects.
 * A second resource server, the SaaS resource, enforces the token's
 * `authorization_details` itself, from the checked token alone (#2019 G6).
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import {
  APPROVER_LOGIN_CALLBACK_PATH,
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  type ProviderCapability,
} from "@mission/authorization-server";
import { IssuerKeys } from "@mission/core";
import { INTROSPECTION_PRINCIPALS, type IntrospectionPrincipal, TOPOLOGY, trustedKids } from "@mission/demo-data";
import { SAAS_RESOURCE, SaasMcpServer } from "@mission/mcp-saas";
import { plainResourceServer } from "@mission/plain-rs";
import { decodeJwt, generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { resolveMissionApproval, type UpstreamApprovalConsole } from "../src/approval-console.js";
import { type ApproverAccount, type ApproverIdp, startApproverIdp } from "../src/approver-idp.js";
import { deleteMission } from "../src/mission-confirmation.js";
import { clientAssertionSigner, type CookieJar, type DpopKeys, dpopProofFor, jarClosures, tokenGrantRequest } from "../src/oauth-client.js";
import { CONTROLLED_CLOCK_MS } from "./controlled-clock.helper.js";

type Json = Record<string, unknown>;

// Record access and refresh token revocation are part of the base.
const MINIMAL_CAPABILITIES: ReadonlySet<ProviderCapability> = new Set<ProviderCapability>();

/** The plain RS audience: the shipped `scope_only` scope-projection mapping entry's key. */
const AUDIENCE = TOPOLOGY.resources.plainRs;
const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "minimal-baseline-config-verifier-0123456789-0123456789";
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const APPROVER = { sub: "idp-bob", username: "bob@acme.example" };
/** The Intent's requested expiry, a week after the controlled instant. */
const EXPIRES_AT = new Date(CONTROLLED_CLOCK_MS + 7 * 86_400_000).toISOString().replace(".000Z", "Z");
const READ = [{ type: "mission_resource_access", resource: AUDIENCE, actions: ["reports:report.read"] }];

let as: BuiltAs;
let asUrl: string;
let asServer: Server;
let rsUrl: string;
let rsServer: Server;
let idp: ApproverIdp;
let bob: UpstreamApprovalConsole;
const operator = { id: "stop", secret: crypto.randomUUID() };

/** A listener on any free port, its handler attached once the party behind it exists. */
async function listening(): Promise<{ server: Server; origin: string }> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  return { server, origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

async function readJson(res: Response): Promise<Json> {
  const text = await res.text();
  try {
    return JSON.parse(text) as Json;
  } catch {
    return { body: text };
  }
}

/** The Submission envelope for the reports Intent, with any extra envelope or Intent members. */
function envelope(opts: { intent?: Json; evidence?: unknown } = {}): string {
  return JSON.stringify({
    intent: { goal: "Read the quarterly reports", target_resources: [AUDIENCE], expires_at: EXPIRES_AT, ...opts.intent },
    ...(opts.evidence !== undefined ? { evidence: opts.evidence } : {}),
  });
}

/** A Pushed Authorization Request as `ap-agent` (private_key_jwt). */
async function par(params: Record<string, string>): Promise<{ status: number; body: Json }> {
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER)),
  ).toString("base64url");
  const assertion = await clientAssertionSigner(asUrl, as.agentClientJwk);
  const res = await fetch(`${asUrl}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: "ap-agent",
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: AUDIENCE,
      code_challenge: challenge,
      mission_expires_in: "86400",
      code_challenge_method: "S256",
      ...params,
      client_assertion: await assertion(),
      client_assertion_type: ASSERTION_TYPE,
    }).toString(),
  });
  return { status: res.status, body: await readJson(res) };
}

/**
 * Resolve the approval as Bob, returning the code and the approval page the
 * console rendered to him before deciding, read from the wire unchanged.
 */
async function approveReadingPage(pending: { uid: string; jar: CookieJar }): Promise<{ code: string; page: string }> {
  const pageUrl = `${asUrl}/interaction/${pending.uid}`;
  const pages: string[] = [];
  const realFetch = globalThis.fetch;
  const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const res = await realFetch(input, init);
    if (String(input) === pageUrl && (init?.method ?? "GET") === "GET") pages.push(await res.clone().text());
    return res;
  });
  try {
    const code = (await resolveMissionApproval(asUrl, bob, pending, "approve", "alice")) as string;
    expect(pages).toHaveLength(1);
    return { code, page: pages[0] as string };
  } finally {
    spy.mockRestore();
  }
}

/** The front channel: redeem the `request_uri` and land on the approval interaction. */
async function startInteraction(requestUri: string): Promise<{ uid: string; jar: CookieJar }> {
  const jar: CookieJar = new Map();
  const { storeCookies } = jarClosures(jar);
  const res = await fetch(`${asUrl}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: requestUri })}`, {
    redirect: "manual",
  });
  storeCookies(res);
  const location = res.headers.get("location") ?? "";
  expect(location).toContain("/interaction/");
  return { uid: location.split("/interaction/")[1] as string, jar };
}

/** One call to `plain-rs`, DPoP-bound to the token's key. */
async function callRs(method: "GET" | "POST", accessToken: string, keys: DpopKeys) {
  const url = `${rsUrl}/api/reports`;
  const res = await fetch(url, {
    method,
    headers: {
      authorization: `DPoP ${accessToken}`,
      dpop: await dpopProofFor(keys, url, method, accessToken),
      ...(method === "POST" ? { "content-type": "application/json" } : {}),
    },
    ...(method === "POST" ? { body: JSON.stringify({ title: "Q3" }) } : {}),
  });
  return { status: res.status, body: await readJson(res), challenge: res.headers.get("www-authenticate") };
}

beforeAll(async () => {
  const asListener = await listening();
  asServer = asListener.server;
  asUrl = asListener.origin;
  idp = await startApproverIdp({ redirectUri: `${asUrl}${APPROVER_LOGIN_CALLBACK_PATH}`, accounts: [APPROVER] });
  bob = { upstream: { account: idp.accounts.get(APPROVER.username) as ApproverAccount, secondFactor: "code" } };
  as = await buildAuthorizationServer({
    issuer: asUrl,
    capabilities: MINIMAL_CAPABILITIES,
    approvalSessions: new ApprovalSessionStore(),
    approverLogin: {
      allowLoopbackHttp: true,
      issuer: idp.issuer,
      clientId: idp.client.clientId,
      clientSecret: idp.client.clientSecret,
      idTokenSigningAlgs: ["ES256"],
      identities: [{ iss: idp.issuer, sub: APPROVER.sub, approver: "bob" }],
      acrValues: ["mfa"],
    },
    missionRecords: { clients: [{ id: "ap-agent", scopes: ["mission:read"] }], operators: [{ ...operator, owners: ["ap-agent"] }] },
  });
  asServer.on("request", as.provider.callback());

  const rsListener = await listening();
  rsServer = rsListener.server;
  rsUrl = rsListener.origin;
  const keys = new IssuerKeys({
    jwksUri: `${asUrl}/jwks`,
    roles: { accessToken: { kids: trustedKids(TOPOLOGY.keys.asToken), algs: [TOPOLOGY.keys.asToken.alg] } },
  });
  const handle = plainResourceServer({
    issuer: asUrl,
    audience: AUDIENCE,
    keys: keys.resolver("accessToken") as never,
    baseUrl: rsUrl,
  });
  rsServer.on("request", (req, res) => void handle(req, res));
});

afterAll(async () => {
  for (const server of [asServer, rsServer]) {
    server?.closeAllConnections();
    server?.close();
  }
  await idp?.close();
  controlledClock.restore();
});

describe("the baseline flow on the minimal configuration, optional capabilities unclaimed (#2009 P5 step 4; @spec mission#conformance)", () => {
  // State carried from step to step, in order.
  let requestUri = "";
  let code = "";
  let missionId = "";
  let accessToken = "";
  let refreshToken = "";
  let dpopKeys: DpopKeys;
  let approvalPage = "";

  it("PAR accepts a Mission Intent in the Submission envelope with an authority proposal (@spec mission#submission-via-par)", async () => {
    const pushed = await par({ mission_intent: envelope(), authorization_details: JSON.stringify(READ) });
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
    requestUri = String(pushed.body.request_uri);
    expect(requestUri).toMatch(/^urn:ietf:params:oauth:request_uri:/);
  });

  it("an Approver authenticated at the upstream provider approves, and the AS commits one active Mission with the code (@spec mission#approval-event, mission#approval-authentication)", async () => {
    const before = as.kernel.allMissions().length;
    const pending = await startInteraction(requestUri);
    // Nothing exists before the decision.
    expect(as.kernel.allMissions()).toHaveLength(before);
    const logins = idp.logins.length;
    const approved = await approveReadingPage(pending);
    code = approved.code;
    approvalPage = approved.page;
    expect(code).toBeTruthy();
    // The approval surface logged Bob in at the provider by password and a one-time code.
    expect(idp.logins.slice(logins)).toEqual([expect.objectContaining({ sub: APPROVER.sub, acr: "mfa", factors: ["pwd", "otp"] })]);
    const created = as.kernel.allMissions().slice(before);
    expect(created).toHaveLength(1);
    const record = created[0] as unknown as Json;
    missionId = String(record.id);
    expect(record.state).toBe("active");
    expect(record.approval_basis).toMatchObject({ type: "direct" });
    expect(record.authority_set).toEqual(READ);
    expect(typeof record.intent_hash).toBe("string");
    expect(typeof record.authority_hash).toBe("string");
  });

  it("without Derivation Limits the approval page renders no derivation limit and the record establishes none (#2018; @spec derivation-limits#approval-rendering, derivation-limits#record-member)", () => {
    // The page Bob reviewed is the approval page: it shows the derived authority.
    expect(approvalPage).toContain("reports:report.read");
    expect(approvalPage).not.toMatch(/derivation limit/i);
    const record = as.kernel.get(missionId) as unknown as Json;
    expect(record.derivation_limit).toBeNull();
    expect(record.intent as Json).not.toHaveProperty("requested_derivation_limit");
  });

  it("the code redeems for a Mission-bound access token carrying exactly the approved authority (@spec mission#mission-bound-tokens, mission#mission-response-parameters)", async () => {
    dpopKeys = await generateKeyPair("ES256", { extractable: true });
    const redeemed = await tokenGrantRequest(asUrl, as.agentClientJwk, dpopKeys, {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: VERIFIER,
      resource: AUDIENCE,
    });
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body.token_type).toBe("DPoP");
    expect(redeemed.body.mission_id).toBe(missionId);
    expect(typeof redeemed.body.mission_expires_at).toBe("string");
    expect(redeemed.body.authorization_details).toEqual(READ);
    accessToken = String(redeemed.body.access_token);
    refreshToken = String(redeemed.body.refresh_token ?? "");
    expect(refreshToken).not.toBe("");
    const claims = decodeJwt(accessToken);
    expect(claims.mission).toMatchObject({ id: missionId, issuer: asUrl });
    expect(claims.aud).toBe(AUDIENCE);
    expect(claims.scope).toBe("reports.read");
    expect(claims.cnf).toHaveProperty("jkt");
    expect(claims.act).toBeUndefined();
  });

  it("the resource server honors the token for the approved operation and refuses an operation outside it (@spec mission#rs-mission-unaware)", async () => {
    const read = await callRs("GET", accessToken, dpopKeys);
    expect(read.status, JSON.stringify(read.body)).toBe(200);
    const write = await callRs("POST", accessToken, dpopKeys);
    expect(write.status, JSON.stringify(write.body)).toBe(403);
    expect(write.challenge).toContain('error="insufficient_scope"');
  });

  it("refresh while the Mission is active issues a token bound to the same Mission (@spec mission#refresh-tokens)", async () => {
    const refreshed = await tokenGrantRequest(asUrl, as.agentClientJwk, dpopKeys, {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    });
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect((decodeJwt(String(refreshed.body.access_token)).mission as Json).id).toBe(missionId);
    accessToken = String(refreshed.body.access_token);
    refreshToken = String(refreshed.body.refresh_token ?? refreshToken);
    expect((await callRs("GET", accessToken, dpopKeys)).status).toBe(200);
  });

  it("a party holding none of the Mission's tokens revokes it by mission_id through an authenticated means (@spec mission#revocation)", async () => {
    const revoke = await deleteMission(`${asUrl}/missions`, missionId, operator);
    expect(revoke.status).toBe(204);
    const record = as.kernel.get(missionId);
    expect(record?.state).toBe("terminated");
    expect(record?.termination?.reason).toBe("revoked");
  });

  it("after revocation the refresh is refused invalid_grant and issues nothing; the issued access token is not recalled at a token-only resource server (@spec mission#refusing-a-derivation, mission#revocation)", async () => {
    const refused = await tokenGrantRequest(asUrl, as.agentClientJwk, dpopKeys, {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    });
    // The record endpoint's DELETE also destroys the Mission's OAuth grant;
    // the AS still recognizes the refresh token, so the gate refuses it.
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
    expect(refused.body).not.toHaveProperty("access_token");
    // Token validity and Mission validity are distinct: a consumer enforcing
    // from the token alone can honor it until it expires.
    expect((await callRs("GET", accessToken, dpopKeys)).status).toBe(200);
  });
});

describe("what this configuration does not implement is refused as the binding states (#2009 P5 step 4)", () => {
  it("without Derivation Limits a requested_derivation_limit is refused invalid_request under Closed top levels, while the identical Intent without it is accepted (#2018; @spec mission#submission-via-par, derivation-limits#introduction)", async () => {
    const refused = await par({
      mission_intent: envelope({ intent: { requested_derivation_limit: 5 } }),
      authorization_details: JSON.stringify(READ),
    });
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.error).toBe("invalid_request");
    expect(refused.body.error_description).toBe("unknown top-level member: requested_derivation_limit");
    expect(refused.body).not.toHaveProperty("request_uri");
    const accepted = await par({ mission_intent: envelope(), authorization_details: JSON.stringify(READ) });
    expect(accepted.status, JSON.stringify(accepted.body)).toBe(201);
  });

  it("without Introspection /introspect is not served (404) and neither introspection member is advertised (#2018; @spec mission#optional-capabilities, mission#introspection)", async () => {
    // The shipped plain-rs principal, which an introspecting plain-rs would use.
    const principal = INTROSPECTION_PRINCIPALS.find((p) => p.principal_id === "rs-plain") as IntrospectionPrincipal;
    const res = await fetch(`${asUrl}/introspect`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${Buffer.from(`${principal.principal_id}:${principal.secret}`).toString("base64")}`,
      },
      body: new URLSearchParams({ token: "x.y.z" }).toString(),
    });
    const body = await readJson(res);
    expect(res.status, JSON.stringify(body)).toBe(404);
    expect(body).not.toHaveProperty("active");
    const meta = (await (await fetch(`${asUrl}/.well-known/openid-configuration`)).json()) as Json;
    expect(meta).not.toHaveProperty("introspection_endpoint");
    expect(meta).not.toHaveProperty("introspection_endpoint_auth_methods_supported");
  });

  it("the base record endpoint needs neither a lifecycle capability nor a status signature", async () => {
    const meta = await (await fetch(`${asUrl}/.well-known/openid-configuration`)).json();
    expect(meta.mission_record_endpoint).toBe(`${asUrl}/missions`);
    for (const key of ["mission_max_stale_seconds", "mission_status_supported", "mission_status_signing_alg_values_supported",
      "mission_lifecycle_endpoint", "mission_bound_authorization_supported"]) expect(meta).not.toHaveProperty(key);
  });

  it("an evidence entry of a type the AS does not support is refused invalid_mission_intent_evidence, and one without a type invalid_request (@spec mission#intent-submission-evidence, mission#conformance-roles)", async () => {
    const unsupported = await par({
      mission_intent: envelope({ evidence: [{ type: "urn:example:intent-evidence:admission", assertion: "x" }] }),
      authorization_details: JSON.stringify(READ),
    });
    expect(unsupported.status, JSON.stringify(unsupported.body)).toBe(400);
    expect(unsupported.body.error).toBe("invalid_mission_intent_evidence");
    const untyped = await par({
      mission_intent: envelope({ evidence: [{ assertion: "x" }] }),
      authorization_details: JSON.stringify(READ),
    });
    expect(untyped.status, JSON.stringify(untyped.body)).toBe(400);
    expect(untyped.body.error).toBe("invalid_request");
  });

  it("an authority proposal of an unsupported authorization_details type is refused invalid_authorization_details (@spec mission#proposal-validation)", async () => {
    const pushed = await par({
      mission_intent: envelope(),
      authorization_details: JSON.stringify([{ type: "urn:example:unsupported-type", resource: AUDIENCE }]),
    });
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(400);
    expect(pushed.body.error).toBe("invalid_authorization_details");
  });

  it("without Self-Exchange or Delegation neither the Token Exchange nor the jwt-bearer grant is supported: a no-actor exchange of the Mission's access token, and that token presented as a jwt-bearer assertion, are each refused unsupported_grant_type with no token and no Mission member, and the Mission still refreshes (@spec mission#self-exchange, #2095)", async () => {
    // A fresh Mission-bound token, so the refusal is not the revoked Mission's.
    const pushed = await par({ mission_intent: envelope(), authorization_details: JSON.stringify(READ) });
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
    const pending = await startInteraction(String(pushed.body.request_uri));
    const issuedCode = (await resolveMissionApproval(asUrl, bob, pending, "approve", "alice")) as string;
    const keys = await generateKeyPair("ES256", { extractable: true });
    const redeemed = await tokenGrantRequest(asUrl, as.agentClientJwk, keys, {
      grant_type: "authorization_code",
      code: issuedCode,
      redirect_uri: REDIRECT_URI,
      code_verifier: VERIFIER,
      resource: AUDIENCE,
    });
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const missionId = (decodeJwt(String(redeemed.body.access_token)).mission as { id: string }).id;
    const exchange = await tokenGrantRequest(asUrl, as.agentClientJwk, keys, {
      grant_type: TOKEN_EXCHANGE,
      subject_token: String(redeemed.body.access_token),
      subject_token_type: ACCESS_TOKEN_TYPE,
      resource: AUDIENCE,
    });
    const bearer = await tokenGrantRequest(asUrl, as.agentClientJwk, keys, {
      grant_type: JWT_BEARER,
      assertion: String(redeemed.body.access_token),
    });
    for (const refused of [exchange, bearer]) {
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.error).toBe("unsupported_grant_type");
      for (const member of ["access_token", "refresh_token", "issued_token_type", "mission_error", "mission_refusal"]) {
        expect(refused.body).not.toHaveProperty(member);
      }
    }
    // Neither refusal judged the Mission: its refresh token still refreshes under it.
    const refreshed = await tokenGrantRequest(asUrl, as.agentClientJwk, keys, {
      grant_type: "refresh_token",
      refresh_token: String(redeemed.body.refresh_token),
    });
    expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
    expect((decodeJwt(String(refreshed.body.access_token)).mission as { id: string }).id).toBe(missionId);
    expect(as.kernel.get(missionId)?.state).toBe("active");
  });

  it("the metadata declares Mission Intent, Mission Authority Derivation, the Approval Ceremony, Commitments and the Binding Profile, not mission_supported, since a profile server refuses a request without a Mission Intent, and advertises no optional or companion capability beyond the revocation surface (@spec mission#discovery, mission#claiming-conformance, binding-profile#conformance, #2095, D1415)", async () => {
    const meta = (await (await fetch(`${asUrl}/.well-known/openid-configuration`)).json()) as Json;
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta.revocation_endpoint).toBe(`${asUrl}/token/revocation`);
    // Each layer member declares the whole document, and stays unadvertised
    // while any of its authorization server requirements is unverified (#2095).
    expect(meta.mission_derivation_supported).toBe(true);
    expect(meta.mission_intent_supported).toBe(true);
    expect(meta.mission_approval_ceremony_supported).toBe(true);
    expect(meta.mission_commitments_supported).toBe(true);
    expect(meta.mission_binding_profile_supported).toBe(true);
    // oidc-provider always lists `implicit`; its token endpoint refuses it.
    expect(meta.grant_types_supported).toEqual(["implicit", "authorization_code", "refresh_token", "client_credentials"]);
    expect(meta.authorization_details_types_supported).toEqual(["mission_resource_access"]);
    for (const member of [
      "mission_child_delegation_supported",
      "mission_device_authorization_supported",
      "identity_continuation_supported",
      "delegated_refresh_token_profile_supported",
      "deferred_token_response_supported",
      "mission_status_endpoint",
      "mission_join_assertion_endpoint",
      "transaction_authorization_endpoint",
      "device_authorization_endpoint",
      "userinfo_endpoint",
    ]) {
      expect(meta, member).not.toHaveProperty(member);
    }
    // Token-independent revocation uses the record URL.
    expect(meta.mission_record_endpoint).toBe(`${asUrl}/missions`);
  });
});

describe("a resource server enforcing authorization_details from the checked token, on the minimal configuration (#2019 G6; @spec mission#rs-enforcement)", () => {
  /** The approved entry: one action at the SaaS resource, bound to one vendor. */
  const VENDOR_READ = [
    { type: "mission_resource_access", resource: SAAS_RESOURCE, actions: ["ledger:vendor.read"], constraints: { vendors: ["acme"] } },
  ];

  it("the SaaS resource allows the operation the approved entry covers and refuses an action and a vendor outside it, with no effect (@spec mission#rs-enforcement)", async () => {
    const pushed = await par({
      mission_intent: envelope({ intent: { goal: "Look up the Acme vendor record", target_resources: [SAAS_RESOURCE] } }),
      authorization_details: JSON.stringify(VENDOR_READ),
      resource: SAAS_RESOURCE,
    });
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
    const pending = await startInteraction(String(pushed.body.request_uri));
    const issuedCode = (await resolveMissionApproval(asUrl, bob, pending, "approve", "alice")) as string;
    const keys = await generateKeyPair("ES256", { extractable: true });
    const redeemed = await tokenGrantRequest(asUrl, as.agentClientJwk, keys, {
      grant_type: "authorization_code",
      code: issuedCode,
      redirect_uri: REDIRECT_URI,
      code_verifier: VERIFIER,
      resource: SAAS_RESOURCE,
    });
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    const token = String(redeemed.body.access_token);
    // The checked token carries the approved entry for this audience, and no scope.
    const claims = decodeJwt(token);
    expect(claims.aud).toBe(SAAS_RESOURCE);
    expect(claims.authorization_details).toEqual(VENDOR_READ);
    expect(claims.scope).toBeUndefined();

    // The resource trusts this AS as the token's issuer and as the Mission Issuer.
    const jwks = (await (await fetch(`${asUrl}/jwks`)).json()) as ConstructorParameters<typeof SaasMcpServer>[0]["rasJwks"];
    const saas = new SaasMcpServer({ rasIssuer: asUrl, rasJwks: jwks, trustedMissionIssuers: [asUrl], resource: SAAS_RESOURCE });
    const call = async (tool: string, args: Record<string, unknown>) =>
      saas.callTool(tool, args, token, await dpopProofFor(keys, SAAS_RESOURCE, "POST", token));

    const within = await call("get_vendor_bank_details", { vendor_id: "acme" });
    expect(within, JSON.stringify(within)).toMatchObject({ ok: true, result: { vendor_id: "acme" } });
    // An action the entry does not grant.
    const write = await call("post_journal_entry", { vendor_id: "acme", amount: "10.00" });
    expect(write).toEqual({ ok: false, error: "out_of_authority" });
    expect(saas.journalEntries()).toEqual([]);
    // The granted action, for a vendor outside the entry's constraint.
    const otherVendor = await call("get_vendor_bank_details", { vendor_id: "globex" });
    expect(otherVendor).toEqual({ ok: false, error: "out_of_authority" });
  });
});
