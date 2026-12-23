/**
 * The issuance-only launcher's capability set (#873, PR #891 review). The
 * launcher's assembly (`startIssuanceOnly`) enables the issuance profile plus
 * the base record endpoint, and nothing else. Each test drives one
 * excluded path against that assembly over real HTTP and asserts the exact
 * standard refusal, so a path that silently succeeded, or refused for an
 * unrelated reason, fails. The last group covers the capability gates the
 * launcher's own wiring already shadows, on an assembly that does wire them,
 * and the default assembly, which must stay the full provider.
 */
import { randomUUID } from "node:crypto";
import type { Server } from "node:http";
import {
  buildAuthorizationServer,
  type BuiltAs,
  type ProviderCapability,
  STATUS_LIST_ID,
} from "@mission/authorization-server";
import {
  type CryptoKey,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  type IssuanceOnlyDeployment,
  ISSUANCE_ONLY_CAPABILITIES,
  PLAIN_RS_AUDIENCE,
  startIssuanceOnly,
} from "../src/issuance-only.js";
import { renderApproval } from "../src/approval-console.js";
import { newLifecycleConsole, requestLifecycle } from "../src/lifecycle-client.js";
import { deleteMission } from "../src/mission-confirmation.js";

type Json = Record<string, unknown>;
type Keys = { publicJwk: JWK; privateKey: CryptoKey };

const TE = "urn:ietf:params:oauth:grant-type:token-exchange";
const AT_TYPE = "urn:ietf:params:oauth:token-type:access_token";
const JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt";
const ID_JAG_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
const ICA_TYPE = "urn:ietf:params:oauth:token-type:identity-continuation";
const CHAIN_TYPE = "urn:ietf:params:oauth:token-type:mission-delegation-chain";
const DESIGNATION_TYPE = "urn:ietf:params:oauth:token-type:mission-designation";
const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const DEFERRED = "urn:ietf:params:oauth:grant-type:deferred";
const DISPATCH = "urn:ietf:params:oauth:grant-type:mission-dispatch";
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "issuance-only-capabilities-verifier-0123456789-0123456789";
const READ = [{ type: "mission_resource_access", resource: PLAIN_RS_AUDIENCE, actions: ["reports:report.read"] }];
/**
 * Metadata members no assembly advertises (#897): no capability controls them,
 * because the provider serves none of their surfaces. The token endpoint takes
 * no attenuation root request (an `attenuating_agent_token` authorization
 * detail), no route serves the in-process catalog, and no token exchange
 * issues a refresh token (#2095, D1378: the async delegation profile is
 * withdrawn).
 */
const WITHDRAWN_MEMBERS = ["mission_attenuation_supported", "service_catalog_endpoint", "delegated_refresh_token_profile_supported"];

const AS_PORT = 14664;
const RS_PORT = 14665;

let deployment: IssuanceOnlyDeployment;
let asUrl: string;
/** An active Mission's DPoP-bound access token, issued through the launcher. */
let base: { accessToken: string; missionId: string; keys: Keys };

async function newKeys(): Promise<Keys> {
  const k = await generateKeyPair("ES256", { extractable: true });
  return { publicJwk: await exportJWK(k.publicKey), privateKey: k.privateKey };
}

function proof(keys: Keys, htm: string, htu: string, extra: Json = {}): Promise<string> {
  return new SignJWT({ htm, htu, ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: keys.publicJwk })
    .setIssuedAt()
    .setJti(randomUUID())
    .sign(keys.privateKey);
}

async function clientAssertion(issuer: string, clientId: string, kid: string, jwk: Json): Promise<string> {
  const key = (await importJWK(jwk as JWK, "ES256")) as CryptoKey;
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(randomUUID())
    .sign(key);
}

const agentAssertion = (issuer: string, as: BuiltAs) =>
  clientAssertion(issuer, "ap-agent", "ap-agent-auth", as.agentClientJwk as Json);

async function readJson(res: Response): Promise<Json> {
  const text = await res.text();
  try {
    return JSON.parse(text) as Json;
  } catch {
    return { body: text };
  }
}

/** A token request as `ap-agent` (private_key_jwt), with a DPoP proof. */
async function token(
  issuer: string,
  as: BuiltAs,
  params: Record<string, string>,
  keys?: Keys,
): Promise<{ status: number; body: Json }> {
  const htu = `${issuer}/token`;
  const send = async (extra: Json = {}) =>
    fetch(htu, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        ...(keys ? { dpop: await proof(keys, "POST", htu, extra) } : {}),
      },
      body: new URLSearchParams({
        ...params,
        client_assertion: await agentAssertion(issuer, as),
        client_assertion_type: ASSERTION_TYPE,
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return { status: res.status, body: await readJson(res) };
}

function parBody(extra: Record<string, string> = {}): Record<string, string> {
  return {
    client_id: "ap-agent",
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: PLAIN_RS_AUDIENCE,
    code_challenge: VERIFIER_CHALLENGE,
    code_challenge_method: "S256",
    login_hint: "alice",
    mission_expires_in: "86400",
    mission_intent: JSON.stringify({
      intent: {
        goal: "Read the quarterly reports",
        target_resources: [PLAIN_RS_AUDIENCE],
        expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
      },
    }),
    authorization_details: JSON.stringify(READ),
    ...extra,
  };
}

let VERIFIER_CHALLENGE = "";

async function par(extra: Record<string, string> = {}): Promise<{ status: number; body: Json }> {
  const res = await fetch(`${asUrl}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      ...parBody(extra),
      client_assertion: await agentAssertion(asUrl, deployment.as),
      client_assertion_type: ASSERTION_TYPE,
    }).toString(),
  });
  return { status: res.status, body: await readJson(res) };
}

/** PAR, approval by the approver console, and the code exchange: an active Mission. */
async function issueBase(): Promise<{ accessToken: string; refreshToken: string; missionId: string; keys: Keys }> {
  const pushed = await par();
  expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
  const cookies = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      cookies.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(
    `${asUrl}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri: String(pushed.body.request_uri) })}`,
    { redirect: "manual" },
  );
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] ?? "";
  // The approver console renders the page and approves that rendering (#1446).
  const approver = { cookie: cookie(), "x-service-token": deployment.credentials.approverServiceToken };
  const render_revision = await renderApproval(asUrl, uid, approver);
  expect(render_revision).toBeTruthy();
  res = await fetch(`${asUrl}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/json", ...approver },
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(asUrl)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") ?? "";
  const keys = await newKeys();
  const exchanged = await token(
    asUrl,
    deployment.as,
    { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: PLAIN_RS_AUDIENCE },
    keys,
  );
  expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(200);
  const accessToken = String(exchanged.body.access_token);
  const missionId = (decodeJwt(accessToken).mission as { id: string }).id;
  return { accessToken, refreshToken: String(exchanged.body.refresh_token), missionId, keys };
}

/**
 * A request at the advertised Lifecycle endpoint, each member a form value (a
 * structured one JSON-encoded): served only where a Lifecycle operation is
 * enabled.
 */
async function lifecycle(missionId: string, body: Json): Promise<{ status: number; body: Json }> {
  const members = Object.entries({ mission_id: missionId, nonce: randomUUID(), ...body });
  const res = await fetch(`${asUrl}/mission/lifecycle`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(members.map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)])).toString(),
  });
  return { status: res.status, body: await readJson(res) };
}

/** A request at the development Lifecycle route under the operator's token: the record policy serves no such route (D1468). */
async function devLifecycle(missionId: string, body: Json): Promise<{ status: number; body: Json }> {
  const res = await fetch(`${asUrl}/missions/${missionId}/lifecycle`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-service-token": deployment.credentials.operatorServiceToken },
    body: JSON.stringify({ nonce: randomUUID(), ...body }),
  });
  return { status: res.status, body: await readJson(res) };
}

/** A route nothing serves: Koa's plain-text 404, not a JSON refusal from a handler. */
function expectUnservedRoute(r: { status: number; body: Json }) {
  expect(r.status, JSON.stringify(r.body)).toBe(404);
  expect(r.body.body).toBe("Not Found");
}

/**
 * The standard refusal of a grant type the AS does not support: it issues
 * nothing and carries no Mission member, since it judges no Mission (#2095).
 */
function expectUnsupportedGrant(r: { status: number; body: Json }) {
  expect(r.status, JSON.stringify(r.body)).toBe(400);
  expect(r.body.error).toBe("unsupported_grant_type");
  for (const member of ["access_token", "refresh_token", "issued_token_type", "mission_error", "mission_refusal"]) {
    expect(r.body).not.toHaveProperty(member);
  }
}

/** The Mission a refused grant presented stays usable: its refresh token still refreshes under it, and it stays active. */
async function expectRefreshes(m: { refreshToken: string; missionId: string; keys: Keys }) {
  const refreshed = await token(asUrl, deployment.as, { grant_type: "refresh_token", refresh_token: m.refreshToken }, m.keys);
  expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
  expect((decodeJwt(String(refreshed.body.access_token)).mission as { id: string }).id).toBe(m.missionId);
  expect(deployment.as.kernel.get(m.missionId)?.state).toBe("active");
}


beforeAll(async () => {
  VERIFIER_CHALLENGE = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER)),
  ).toString("base64url");
  deployment = await startIssuanceOnly({ introspection: false, asPort: AS_PORT, rsPort: RS_PORT });
  asUrl = deployment.credentials.asUrl;
  base = await issueBase();
});

afterAll(async () => {
  await deployment?.close();
});

describe("the issuance-only launcher refuses every excluded path (#873)", () => {
  it("an ordinary token exchange of the Mission's access token, and one requesting a refresh token (request_refresh_token), are each refused unsupported_grant_type with no token and no Mission member, and the Mission still refreshes (@spec mission#self-exchange, #2095)", async () => {
    const m = await issueBase();
    expectUnsupportedGrant(
      await token(
        asUrl,
        deployment.as,
        { grant_type: TE, subject_token: m.accessToken, subject_token_type: AT_TYPE, resource: PLAIN_RS_AUDIENCE },
        m.keys,
      ),
    );
    const r = await token(
      asUrl,
      deployment.as,
      {
        grant_type: TE,
        request_refresh_token: "true",
        subject_token: m.accessToken,
        subject_token_type: AT_TYPE,
        resource: PLAIN_RS_AUDIENCE,
        creation_request_id: randomUUID(),
        authorization_details: JSON.stringify(READ),
      },
      await newKeys(),
    );
    expectUnsupportedGrant(r);
    await expectRefreshes(m);
  });

  it("child creation token exchange (requested_token_type jwt) is refused unsupported_grant_type", async () => {
    const r = await token(
      asUrl,
      deployment.as,
      {
        grant_type: TE,
        subject_token: base.accessToken,
        subject_token_type: AT_TYPE,
        requested_token_type: JWT_TYPE,
        child_actor: "subagent-invoice-extractor",
        creation_request_id: randomUUID(),
        authorization_details: JSON.stringify(READ),
      },
      base.keys,
    );
    expectUnsupportedGrant(r);
  });

  it("the jwt-bearer grant, presenting the Mission's access token as its assertion, is refused unsupported_grant_type with no token and no Mission member, the Mission still refreshes, and the child client is not registered (#2095)", async () => {
    const m = await issueBase();
    expectUnsupportedGrant(await token(asUrl, deployment.as, { grant_type: JWT_BEARER, assertion: m.accessToken }, m.keys));
    await expectRefreshes(m);
    const child = await fetch(`${asUrl}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: JWT_BEARER,
        assertion: "x.y.z",
        client_assertion: await clientAssertion(
          asUrl,
          "subagent-invoice-extractor",
          "subagent-invoice-extractor-auth",
          deployment.as.childClientJwk as Json,
        ),
        client_assertion_type: ASSERTION_TYPE,
      }).toString(),
    });
    const body = await readJson(child);
    expect(child.status, JSON.stringify(body)).toBe(401);
    expect(body.error).toBe("invalid_client");
  });

  it("cross-domain continuation (ICA subject token to an ID-JAG) is refused unsupported_grant_type", async () => {
    const r = await token(asUrl, deployment.as, {
      grant_type: TE,
      subject_token: "x.y.z",
      subject_token_type: ICA_TYPE,
      requested_token_type: ID_JAG_TYPE,
      audience: "http://localhost:4405",
      resource: "http://localhost:4406/mcp",
    });
    expectUnsupportedGrant(r);
  });

  it("the cross-organization chain exchange is refused unsupported_grant_type", async () => {
    const r = await token(asUrl, deployment.as, {
      grant_type: TE,
      subject_token: "x.y.z",
      subject_token_type: CHAIN_TYPE,
      requested_token_type: AT_TYPE,
      resource: PLAIN_RS_AUDIENCE,
    });
    expectUnsupportedGrant(r);
  });

  it("the expansion exchange (requested_token_type access_token) is refused unsupported_grant_type", async () => {
    const r = await token(
      asUrl,
      deployment.as,
      {
        grant_type: TE,
        subject_token: base.accessToken,
        subject_token_type: AT_TYPE,
        requested_token_type: AT_TYPE,
        creation_request_id: randomUUID(),
        mission_intent: JSON.stringify({
          intent: {
            goal: "Read and write the quarterly reports",
            target_resources: [PLAIN_RS_AUDIENCE],
            expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
          },
        }),
      },
      base.keys,
    );
    expectUnsupportedGrant(r);
  });

  it("same-Mission delegation (a designation and its redemption) is refused unsupported_grant_type (@spec mission#delegation, D449)", async () => {
    expect(ISSUANCE_ONLY_CAPABILITIES.has("delegation")).toBe(false);
    const designation = await token(
      asUrl,
      deployment.as,
      {
        grant_type: TE,
        subject_token: base.accessToken,
        subject_token_type: AT_TYPE,
        requested_token_type: DESIGNATION_TYPE,
        audience: "subagent-invoice-extractor",
      },
      base.keys,
    );
    expectUnsupportedGrant(designation);
    const redemption = await token(
      asUrl,
      deployment.as,
      {
        grant_type: TE,
        subject_token: base.accessToken,
        subject_token_type: DESIGNATION_TYPE,
        requested_token_type: AT_TYPE,
        resource: PLAIN_RS_AUDIENCE,
      },
      base.keys,
    );
    expectUnsupportedGrant(redemption);
  });

  it("the AROP deferred grant is refused unsupported_grant_type", async () => {
    const r = await token(asUrl, deployment.as, { grant_type: DEFERRED, deferral_code: "x" });
    expectUnsupportedGrant(r);
  });

  it("template dispatch is refused unsupported_grant_type, and the template admin routes answer 501", async () => {
    const r = await token(asUrl, deployment.as, { grant_type: DISPATCH, template_id: "x" }, await newKeys());
    expectUnsupportedGrant(r);
    for (const path of ["/templates", "/templates/proposals", "/templates/x/lifecycle"]) {
      const res = await fetch(`${asUrl}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": deployment.credentials.operatorServiceToken },
        body: JSON.stringify({}),
      });
      expect(res.status, path).toBe(501);
      expect((await readJson(res)).error).toBe("temporarily_unavailable");
    }
  });

  it("the lifecycle contain operation reaches no served Lifecycle endpoint (404) and the Mission stays active", async () => {
    const r = await lifecycle(base.missionId, {
      operation: "contain",
      event: { type: "credential_compromise", source: "test", observed_at: new Date().toISOString(), event_id: randomUUID() },
      remove: [{ resource: PLAIN_RS_AUDIENCE, actions: ["reports:report.read"] }],
    });
    expectUnservedRoute(r);
    expect(deployment.as.kernel.get(base.missionId)?.state).toBe("active");
    expect(deployment.as.kernel.get(base.missionId)?.version).toBe(1);
  });

  it("protected-event ingestion answers 501 temporarily_unavailable", async () => {
    const res = await fetch(`${asUrl}/missions/${base.missionId}/protected-events`, {
      method: "POST",
      headers: { "content-type": "application/protected-event+jwt" },
      body: "x.y.z",
    });
    expect(res.status).toBe(501);
    expect((await readJson(res)).error).toBe("temporarily_unavailable");
  });

  it("the lifecycle discharge operation reaches no served Lifecycle endpoint (404)", async () => {
    const r = await lifecycle(base.missionId, {
      operation: "discharge",
      entry: "e1",
      condition: "c1",
      event_id: randomUUID(),
    });
    expectUnservedRoute(r);
  });

  it("the lifecycle suspend, resume and complete operations reach no served Lifecycle endpoint and no development route (404), and the Mission stays active", async () => {
    for (const operation of ["suspend", "resume", "complete"]) {
      expectUnservedRoute(await lifecycle(base.missionId, { operation }));
      expectUnservedRoute(await devLifecycle(base.missionId, { operation }));
    }
    expect(deployment.as.kernel.get(base.missionId)?.state).toBe("active");
  });

  it("the Mission Status operation is not served (404)", async () => {
    const res = await fetch(`${asUrl}/missions/${base.missionId}/status`, {
      headers: { "x-service-token": deployment.credentials.operatorServiceToken },
    });
    expectUnservedRoute({ status: res.status, body: await readJson(res) });
  });

  it("the Mission Status List is not served (404 not_found)", async () => {
    const res = await fetch(`${asUrl}/statuslist/${STATUS_LIST_ID}`);
    expect(res.status).toBe(404);
    expect((await readJson(res)).error).toBe("not_found");
  });

  it("transaction authorization answers 501 temporarily_unavailable", async () => {
    const res = await fetch(`${asUrl}/transaction`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "",
    });
    expect(res.status).toBe(501);
    expect((await readJson(res)).error).toBe("temporarily_unavailable");
  });

  it("the dev ordinary-token route answers 501 temporarily_unavailable", async () => {
    const res = await fetch(`${asUrl}/dev/ordinary-token`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": deployment.credentials.operatorServiceToken },
      body: JSON.stringify({ sub: "alice", scope: "reports.read" }),
    });
    expect(res.status).toBe(501);
    expect((await readJson(res)).error).toBe("temporarily_unavailable");
  });

  it("OIDC is off: openid is refused invalid_scope at PAR, and userinfo and RP-initiated logout are not served", async () => {
    const pushed = await par({ scope: "openid" });
    expect(pushed.status, JSON.stringify(pushed.body)).toBe(400);
    expect(pushed.body.error).toBe("invalid_scope");
    expect(pushed.body.error_description).toBe("OIDC is not enabled on this deployment");
    const userinfo = await fetch(`${asUrl}/me`, { headers: { authorization: `Bearer ${base.accessToken}` } });
    expectUnservedRoute({ status: userinfo.status, body: await readJson(userinfo) });
    const logout = await fetch(`${asUrl}/session/end`);
    expectUnservedRoute({ status: logout.status, body: await readJson(logout) });
  });

  it("the JWT cannot be revoked individually and revoking the refresh token ends the Mission exactly once", async () => {
    const m = await issueBase();
    const events = () => Number(deployment.as.kernel.db.prepare(
      "SELECT COUNT(*) AS n FROM lifecycle_events WHERE mission_id = ?",
    ).get(m.missionId)?.n);
    const count = events();
    const initial = deployment.as.kernel.get(m.missionId)!;
    const meta = await (await fetch(`${asUrl}/.well-known/openid-configuration`)).json();
    expect(meta.revocation_endpoint).toBe(`${asUrl}/token/revocation`);
    const revoke = async (value: string, hint: string) => fetch(meta.revocation_endpoint, {
      method: "POST",
      body: new URLSearchParams({ token: value, token_type_hint: hint,
        client_assertion_type: ASSERTION_TYPE, client_assertion: await agentAssertion(asUrl, deployment.as) }),
    });
    const access = await revoke(m.accessToken, "access_token");
    expect(access.status).toBe(400);
    expect(await access.json()).toMatchObject({ error: "unsupported_token_type" });
    expect(deployment.as.kernel.get(m.missionId)?.state).toBe("active");
    expect((await revoke(m.refreshToken, "refresh_token")).status).toBe(200);
    const ended = deployment.as.kernel.get(m.missionId)!;
    expect(ended).toMatchObject({ version: initial.version + 1, state: "terminated", termination: { reason: "revoked" } });
    expect((await revoke(m.refreshToken, "refresh_token")).status).toBe(200);
    const del = await deleteMission(meta.mission_record_endpoint, m.missionId, deployment.credentials.operator);
    expect(del.status).toBe(204);
    expect(events()).toBe(count + 1);
    expect(deployment.as.kernel.get(m.missionId)).toEqual(ended);
    // The revocation commits the transition event a record DELETE commits.
    const lastCommit = (id: string) => JSON.parse(String((deployment.as.kernel.db.prepare(
      "SELECT commit_json FROM lifecycle_events WHERE mission_id = ? ORDER BY seq DESC LIMIT 1",
    ).get(id) as { commit_json: string }).commit_json)) as Record<string, unknown>;
    const kind = (commit: Record<string, unknown>) => ({
      members: Object.keys(commit).sort(),
      termination: Object.keys(commit.termination as object).sort(),
      prior_state: commit.prior_state,
      state: commit.state,
      reason: (commit.termination as { reason?: unknown }).reason,
    });
    const other = await issueBase();
    expect((await deleteMission(meta.mission_record_endpoint, other.missionId, deployment.credentials.operator)).status).toBe(204);
    const byRevocation = lastCommit(m.missionId);
    expect(kind(byRevocation)).toEqual(kind(lastCommit(other.missionId)));
    expect(byRevocation).toMatchObject({ version: ended.version, state: "terminated", termination: { reason: "revoked" } });
  });

  it("the metadata advertises only the enabled surface", async () => {
    const meta = (await (await fetch(`${asUrl}/.well-known/openid-configuration`)).json()) as Json;
    // oidc-provider always lists `implicit`; its token endpoint refuses it, and
    // no client registers a response type that uses it.
    expect(meta.grant_types_supported).toEqual(["implicit", "authorization_code", "refresh_token", "client_credentials"]);
    for (const member of [
      "mission_child_delegation_supported",
      "identity_continuation_supported",
      "identity_chaining_requested_token_types_supported",
      "transaction_authorization_endpoint",
      "userinfo_endpoint",
      "end_session_endpoint",
      ...WITHDRAWN_MEMBERS,
    ]) {
      expect(meta, member).not.toHaveProperty(member);
    }
    // @spec mission-base#metadata (#2095, D1415): every Mission here carries
    // a Mission Intent, so the server does not accept a base-only request and
    // does not advertise mission_supported; each layer declares itself below.
    expect(meta).not.toHaveProperty("mission_supported");
    expect(meta.revocation_endpoint).toBe(`${asUrl}/token/revocation`);
    // Each layer member declares the whole document, and stays unadvertised
    // while any of its authorization server requirements is unverified (#2095).
    expect(meta.mission_derivation_supported).toBe(true);
    expect(meta.mission_intent_supported).toBe(true);
    expect(meta.mission_commitments_supported).toBe(true);
    // The launcher approves through a headless service principal whose acr
    // and boot-time auth_time are its registration's, not the Approver's
    // achieved authentication, so the Approval Ceremony member is withheld.
    for (const member of ["mission_approval_ceremony_supported", "mission_binding_profile_supported"]) {
      expect(meta, member).not.toHaveProperty(member);
    }
    expect(meta.introspection_endpoint).toBe(`${asUrl}/introspect`);
    expect(meta.mission_record_endpoint).toBe(`${asUrl}/missions`);
    expect(meta.mission_lifecycle_endpoint).toBeUndefined();
    expect(meta.mission_status_signing_alg_values_supported).toBeUndefined();
    // The revocation-propagation bound the 300 s access-token lifetime is sized to.
    expect(meta.mission_max_stale_seconds).toBe(300);
  });
});

/** Boot an assembly on `port` with the given options. */
async function boot(
  port: number,
  opts: Omit<Parameters<typeof buildAuthorizationServer>[0], "issuer">,
): Promise<{ as: BuiltAs; issuer: string; close: () => Promise<void> }> {
  const issuer = `http://localhost:${port}`;
  const as = await buildAuthorizationServer({ issuer, ...opts });
  const server: Server = as.provider.listen(port);
  await new Promise<void>((r) => server.once("listening", () => r()));
  return { as, issuer, close: () => new Promise<void>((r) => server.close(() => r())) };
}


describe("the record operator and the separate lifecycle console", () => {
  it("the operator revokes a Mission without any of its tokens", async () => {
    const m = await issueBase();
    const res = await deleteMission(`${asUrl}/missions`, m.missionId, deployment.credentials.operator);
    expect(res.status).toBe(204);
    expect(deployment.as.kernel.get(m.missionId)?.termination?.reason).toBe("revoked");
  });

  it("the lifecycle console authenticates a suspension by private_key_jwt with the issuer as sole audience", async () => {
    const consoleClient = await newLifecycleConsole();
    const service = await boot(15687, {
      lifecycleClients: [consoleClient.registration],
      missionRecords: {
        clients: [{ id: "ap-agent", scopes: ["mission:read"] }],
        operators: [{ id: "stop", secret: randomUUID(), owners: ["ap-agent"] }],
      },
    });
    try {
      const m = service.as.kernel.approve({
        intent: { goal: "Read the quarterly reports", target_resources: [PLAIN_RS_AUDIENCE], expires_at: new Date(Date.now() + 86400000).toISOString() },
        subject: { iss: service.issuer, sub: "alice" }, approver: { iss: service.issuer, sub: "bob" },
        clientId: "ap-agent", approvalEventId: randomUUID(),
      });
      const refused = await requestLifecycle(service.issuer, consoleClient.credentials, {
        mission_id: m.id, operation: "revoke", nonce: randomUUID(),
      }, { allowLoopbackHttp: true });
      expect(refused.status).toBe(400);
      expect(JSON.parse(refused.text)).toMatchObject({ error: "invalid_request" });
      const unauthorized = await fetch(`${service.issuer}/mission/lifecycle`, {
        method: "POST",
        body: new URLSearchParams({
          mission_id: m.id, operation: "suspend", nonce: randomUUID(), client_assertion_type: ASSERTION_TYPE,
          client_assertion: await agentAssertion(service.issuer, service.as),
        }),
      });
      expect(unauthorized.status).toBe(404);
      expect(await unauthorized.json()).toMatchObject({ error: "not_found" });
      expect(service.as.kernel.get(m.id)?.state).toBe("active");
      const sent: string[] = [];
      const realFetch = globalThis.fetch;
      const spy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
        if (typeof init?.body === "string" && init.body.includes("client_assertion=")) sent.push(init.body);
        return realFetch(input, init);
      });
      let suspension: Awaited<ReturnType<typeof requestLifecycle>>;
      try {
        suspension = await requestLifecycle(service.issuer, consoleClient.credentials, {
          mission_id: m.id,
          operation: "suspend",
          nonce: randomUUID(),
        }, { allowLoopbackHttp: true });
      } finally {
        spy.mockRestore();
      }
      expect(suspension.status, suspension.text).toBe(200);
      expect(suspension.contentType).toBe("application/mission-status-response+jwt");
      expect(sent).toHaveLength(1);
      const form = new URLSearchParams(sent[0]);
      expect(form.get("mission_id")).toBe(m.id);
      const assertion = form.get("client_assertion") as string;
      expect(decodeProtectedHeader(assertion).typ).toBe("client-authentication+jwt");
      expect(decodeJwt(assertion)).toMatchObject({
        iss: consoleClient.credentials.clientId,
        sub: consoleClient.credentials.clientId,
        aud: service.issuer,
      });
      expect(decodeJwt(suspension.text).aud).toBe(consoleClient.credentials.clientId);
      expect(service.as.kernel.get(m.id)?.state).toBe("suspended");
    } finally {
      await service.close();
    }
  });

  it("without the record endpoint, the Mission's own client holds no lifecycle grant: its suspend is answered as for an unknown Mission, the console's suspend takes effect, and revoke is not a Lifecycle operation for either (@spec status#lifecycle-authorization)", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Math.floor(Date.now() / 1000) * 1000);
    const consoleClient = await newLifecycleConsole();
    const service = await boot(15688, { lifecycleClients: [consoleClient.registration] });
    try {
      const m = service.as.kernel.approve({
        intent: { goal: "Read the quarterly reports", target_resources: [PLAIN_RS_AUDIENCE], expires_at: new Date(Date.now() + 86_400_000).toISOString() },
        subject: { iss: service.issuer, sub: "alice" }, approver: { iss: service.issuer, sub: "bob" },
        clientId: "ap-agent", approvalEventId: randomUUID(),
      });
      const asOwnClient = async (missionId: string, operation = "suspend") => {
        const res = await fetch(`${service.issuer}/mission/lifecycle`, {
          method: "POST",
          body: new URLSearchParams({
            mission_id: missionId, operation, nonce: randomUUID(), client_assertion_type: ASSERTION_TYPE,
            client_assertion: await agentAssertion(service.issuer, service.as),
          }),
        });
        const body = await readJson(res);
        return { status: res.status, error: body.error, ...(operation === "revoke" ? { description: body.error_description } : {}) };
      };
      const own = await asOwnClient(m.id);
      expect(own).toEqual({ status: 404, error: "not_found" });
      expect(own).toEqual(await asOwnClient("mission-that-does-not-exist"));
      expect(service.as.kernel.get(m.id)?.state).toBe("active");
      const suspended = await requestLifecycle(service.issuer, consoleClient.credentials, {
        mission_id: m.id, operation: "suspend", nonce: randomUUID(),
      }, { allowLoopbackHttp: true });
      expect(suspended.status, suspended.text).toBe(200);
      expect(service.as.kernel.get(m.id)?.state).toBe("suspended");
      // The record policy's DELETE is the one revocation surface; this
      // deployment adopts none, so neither client revokes here.
      const unsupported = { status: 400, error: "invalid_request", description: "operation revoke is not supported" };
      expect(await asOwnClient(m.id, "revoke")).toEqual(unsupported);
      const consoleRevoke = await requestLifecycle(service.issuer, consoleClient.credentials, {
        mission_id: m.id, operation: "revoke", nonce: randomUUID(),
      }, { allowLoopbackHttp: true });
      expect(consoleRevoke.status, consoleRevoke.text).toBe(400);
      expect(JSON.parse(consoleRevoke.text)).toMatchObject({ error: "invalid_request", error_description: "operation revoke is not supported" });
      expect(service.as.kernel.get(m.id)).toMatchObject({ state: "suspended", version: 2 });
      expect(service.as.kernel.get(m.id)?.termination).toBeUndefined();
    } finally {
      await service.close();
      vi.useRealTimers();
    }
  });

  it("the issuance-only server has no legacy lifecycle endpoint", async () => {
    const m = await issueBase();
    const res = await fetch(`${asUrl}/mission/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        mission_id: m.missionId,
        operation: "revoke",
        nonce: randomUUID(),
        client_assertion_type: ASSERTION_TYPE,
        client_assertion: await agentAssertion(asUrl, deployment.as),
      }).toString(),
    });
    const body = await readJson(res);
    expectUnservedRoute({ status: res.status, body });
    expect(deployment.as.kernel.get(m.missionId)?.state).toBe("active");
  });
});

describe("capability gates the launcher's wiring shadows, and the default assembly (#873)", () => {
  it("with the exchange grant registered for one profile, a disabled profile's exchange is refused invalid_request", async () => {
    const caps = new Set<ProviderCapability>([...ISSUANCE_ONLY_CAPABILITIES, "child-delegation"]);
    const { as, issuer, close } = await boot(14666, { capabilities: caps });
    try {
      // An Expansion request (mission_intent) selects the disabled expansion profile.
      const r = await token(issuer, as, {
        grant_type: TE,
        subject_token: "x.y.z",
        subject_token_type: AT_TYPE,
        requested_token_type: AT_TYPE,
        mission_intent: "{}",
      });
      expect(r.status, JSON.stringify(r.body)).toBe(400);
      expect(r.body.error).toBe("invalid_request");
      expect(r.body.error_description).toBe("this token exchange (expansion) is not enabled on this deployment");
    } finally {
      await close();
    }
  });

  it("an assembly that wires transaction authorization and dev issuance but leaves both capabilities off answers 501 and advertises neither", async () => {
    const { issuer, close } = await boot(14667, {
      capabilities: ISSUANCE_ONLY_CAPABILITIES,
      devOrdinaryIssuance: true,
      transactionAuthorization: {} as never,
    });
    try {
      const txn = await fetch(`${issuer}/transaction`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "",
      });
      expect(txn.status).toBe(501);
      expect((await readJson(txn)).error).toBe("temporarily_unavailable");
      const dev = await fetch(`${issuer}/dev/ordinary-token`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": "dev-service-token" },
        body: JSON.stringify({ sub: "alice", scope: "reports.read" }),
      });
      expect(dev.status).toBe(501);
      expect((await readJson(dev)).error).toBe("temporarily_unavailable");
      const meta = (await (await fetch(`${issuer}/.well-known/openid-configuration`)).json()) as Json;
      expect(meta).not.toHaveProperty("transaction_authorization_endpoint");
    } finally {
      await close();
    }
  });

  it("the default assembly (no capability set) is the full provider: every grant registered and every capability member advertised, and no withdrawn member", async () => {
    const { issuer, close } = await boot(14668, {});
    try {
      const meta = (await (await fetch(`${issuer}/.well-known/openid-configuration`)).json()) as Json;
      expect(new Set(meta.grant_types_supported as string[])).toEqual(
        new Set(["implicit", "authorization_code", "refresh_token", DEFERRED, JWT_BEARER, DISPATCH, TE]),
      );
      for (const member of [
        "mission_child_delegation_supported",
        "identity_continuation_supported",
        "identity_chaining_requested_token_types_supported",
        "userinfo_endpoint",
        "end_session_endpoint",
        "revocation_endpoint",
      ]) {
        expect(meta, member).toHaveProperty(member);
      }
      for (const member of WITHDRAWN_MEMBERS) {
        expect(meta, member).not.toHaveProperty(member);
      }
    } finally {
      await close();
    }
  });
});
