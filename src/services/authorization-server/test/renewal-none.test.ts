/**
 * @spec mission-base#lineage, mission-base#token-response,
 * mission-base#lifecycle, mission-base#management, mission-base#mission-claim
 * (#2095, D1409, D1411): the `none` renewal form on the authorization code
 * path, over HTTP.
 *
 * - A client the server issues no refresh tokens, whose Mission Record policy
 *   entry states its exclusive control and grants `mission:end`, gets a `none`
 *   Mission: no refresh token in any response, and a narrowing exchange that
 *   cannot outlast its subject token. Exclusive control is this server's
 *   explicit policy that the client alone holds its credentials and may end
 *   the Missions of every resource owner it serves.
 * - The client ends such a Mission at the Mission Record endpoint with the
 *   endpoint token the policy gives it; another client gets the uniform 404,
 *   and `mission:end` authorizes no read.
 * - Without that policy a client issued no refresh tokens gets no Mission:
 *   confidential client authentication alone, a policy to read only, a policy
 *   to end without exclusive control, a public client, a client whose tokens
 *   are all DPoP-bound, and a server with no Mission Record endpoint are each
 *   refused. Creating a Mission gives no
 *   client a grant type or an endpoint token.
 * - Neither the form nor the ending authorization is on a read, in
 *   introspection or in metadata.
 * - An introspected Mission access token carries an `exp` no later than the
 *   Mission's `expires_at`.
 * - A client-wide DELETE needs the exclusive-control policy under every
 *   renewal form: a client issued refresh tokens that the policy lets end its
 *   own Missions without stating its exclusive control ends none of them,
 *   while an operator still does, and the same client under a policy stating
 *   it ends its `refresh` Mission.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs } from "../src/index.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";

const RESOURCE = CANONICAL_RESOURCE;
const REDIRECT_URI = "http://localhost:9999/cb";
const FAR_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const VERIFIER = "renewal-none-verifier-0123456789-0123456789-0123456789-01";
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } }];
const SESSIONS = new ApprovalSessionStore();
const OPERATOR = { id: "renewal-none-stop", secret: crypto.randomUUID() };
/** The shipped introspection principal for the payments resource (config/introspection.json). */
const INTROSPECTOR = `Basic ${Buffer.from("rs-payments:dev-introspection-rs-payments").toString("base64")}`;

/** A confidential client with no refresh tokens that the policy lets end its own Missions: its Missions are `none`. */
const AGENT = "renewal-none-agent";
/** A second such client. */
const OTHER = "renewal-none-other";
/** Such a client that the policy also lets read its own Missions. */
const READER = "renewal-none-reader";
/** A confidential client with no refresh tokens that the policy does not name. */
const UNNAMED = "renewal-none-unnamed";
/** A confidential client with no refresh tokens that the policy lets read its Missions, not end them. */
const READ_ONLY = "renewal-none-read-only";
/** A confidential client with no refresh tokens that the policy lets end its Missions without stating its exclusive control. */
const END_ONLY = "renewal-none-end-only";
/** A public client with no refresh tokens: the policy names only confidential clients. */
const PUBLIC = "renewal-none-public";
/** A client the policy names with exclusive control and `mission:end` whose every token is DPoP-bound: the endpoint takes bearer tokens only. */
const BOUND = "renewal-none-bound";
/** The shipped agent: refresh tokens, so its Missions are `refresh`. */
const SHIPPED = "ap-agent";
/**
 * A confidential client issued refresh tokens, so its Missions are `refresh`,
 * that the main policy lets read and end its own Missions without stating its
 * exclusive control, and the `sole` policy names with it.
 */
const REFRESH_CLIENT = "renewal-none-refresh";

type Json = Record<string, unknown>;
type Keys = { privateKey: CryptoKey; publicKey: CryptoKey };
type Signer = { privateKey: CryptoKey };

interface Harness {
  as: BuiltAs;
  server: Server;
  issuer: string;
}

const keys = new Map<string, Signer>();
let dpopKeys: Keys;
let main: Harness;
let noEndpoint: Harness;
/** The same clients under a policy stating REFRESH_CLIENT's exclusive control. */
let sole: Harness;

async function registration(clientId: string, grantTypes: string[], extra: Json = {}): Promise<Json> {
  const pair = (await generateKeyPair("ES256", { extractable: true })) as Keys;
  keys.set(clientId, pair);
  return {
    client_id: clientId,
    client_name: clientId,
    grant_types: grantTypes,
    response_types: ["code"],
    redirect_uris: [REDIRECT_URI],
    token_endpoint_auth_method: "private_key_jwt",
    token_endpoint_auth_signing_alg: "ES256",
    authorization_details_types: ["mission_resource_access"],
    jwks: { keys: [{ ...(await exportJWK(pair.publicKey)), kid: `${clientId}-auth`, alg: "ES256", use: "sig" }] },
    ...extra,
  };
}

async function start(options: Record<string, unknown>): Promise<Harness> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const as = await buildAuthorizationServer({
    issuer,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: SESSIONS,
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people"
          ? { ...e, clients: [...(e.clients ?? []), AGENT, OTHER, READER, UNNAMED, READ_ONLY, END_ONLY, PUBLIC, BOUND, REFRESH_CLIENT] }
          : e,
      ),
    },
    ...options,
  } as never);
  server.on("request", as.provider.callback());
  return { as, server, issuer };
}

beforeAll(async () => {
  dpopKeys = (await generateKeyPair("ES256", { extractable: true })) as Keys;
  const testClients = [
    // Each client the policy names lists the client credentials grant itself.
    await registration(AGENT, ["authorization_code", TOKEN_EXCHANGE_GRANT_TYPE, "client_credentials"]),
    await registration(OTHER, ["authorization_code", "client_credentials"]),
    await registration(READER, ["authorization_code", "client_credentials"]),
    await registration(UNNAMED, ["authorization_code", TOKEN_EXCHANGE_GRANT_TYPE]),
    await registration(READ_ONLY, ["authorization_code", "client_credentials"]),
    await registration(END_ONLY, ["authorization_code", "client_credentials"]),
    await registration(BOUND, ["authorization_code", "client_credentials"], { dpop_bound_access_tokens: true }),
    await registration(REFRESH_CLIENT, ["authorization_code", "refresh_token", "client_credentials"]),
    {
      client_id: PUBLIC,
      client_name: PUBLIC,
      grant_types: ["authorization_code"],
      response_types: ["code"],
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: "none",
      authorization_details_types: ["mission_resource_access"],
    },
  ];
  main = await start({
    // Token Exchange (the delegation capability serves the exchange grant),
    // introspection and the signed Mission Status read.
    capabilities: new Set(["delegation", "introspection", "status"]),
    // The explicit client-wide policy: each client named with exclusive
    // control alone holds its credentials and may end the Missions of every
    // resource owner it serves, by mission:end.
    missionRecords: {
      clients: [
        { id: AGENT, scopes: ["mission:end"], exclusiveControl: true },
        { id: OTHER, scopes: ["mission:end"], exclusiveControl: true },
        { id: READER, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE], exclusiveControl: true },
        { id: END_ONLY, scopes: ["mission:end"] },
        { id: READ_ONLY, scopes: ["mission:read"] },
        { id: BOUND, scopes: ["mission:end"], exclusiveControl: true },
        { id: REFRESH_CLIENT, scopes: ["mission:read", "mission:end"] },
      ],
      operators: [{ ...OPERATOR, owners: [AGENT, OTHER, READER, REFRESH_CLIENT] }],
    },
    testClients,
  });
  noEndpoint = await start({ capabilities: new Set(), testClients });
  sole = await start({
    capabilities: new Set(),
    missionRecords: {
      clients: [{ id: REFRESH_CLIENT, scopes: ["mission:read", "mission:end"], exclusiveControl: true }],
      operators: [{ ...OPERATOR, owners: [REFRESH_CLIENT] }],
    },
    testClients,
  });
  keys.set(SHIPPED, { privateKey: (await importJWK(main.as.agentClientJwk as never, "ES256")) as CryptoKey });
});

afterAll(() => {
  for (const h of [main, noEndpoint, sole]) {
    h?.server.closeAllConnections();
    h?.server.close();
  }
  controlledClock.restore();
});

const assertion = (h: Harness, clientId: string) =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${clientId}-auth` })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(h.issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign((keys.get(clientId) as Signer).privateKey);

/** Client authentication for `clientId`: an assertion, or the bare identifier for the public client. */
async function authentication(h: Harness, clientId: string): Promise<Record<string, string>> {
  return clientId === PUBLIC
    ? { client_id: clientId }
    : { client_assertion: await assertion(h, clientId), client_assertion_type: JWT_BEARER };
}

/** A pushed authorization request for a Mission as `clientId` for `owner`, lasting `lifetime` seconds. */
async function push(h: Harness, clientId: string, lifetime = 3600, owner = "alice"): Promise<{ status: number; body: Json }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const res = await fetch(`${h.issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: owner,
      mission_expires_in: String(lifetime),
      mission_intent: JSON.stringify({ intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: FAR_EXP } }),
      authorization_details: JSON.stringify(READ),
      ...(await authentication(h, clientId)),
    }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

/**
 * PAR, Bob approving, and the code: the Mission and its authorization code.
 * Bob approves for Alice, or for himself where `owner` is "bob".
 */
async function approved(h: Harness, clientId: string, lifetime = 3600, owner = "alice"): Promise<{ missionId: string; code: string }> {
  const pushed = await push(h, clientId, lifetime, owner);
  expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const cookie = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  let res = await fetch(`${h.issuer}/auth?${new URLSearchParams({ client_id: clientId, request_uri: pushed.body.request_uri as string })}`, {
    redirect: "manual",
  });
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  const headers = {
    ...floorApprovalHeaders(SESSIONS, uid, cookie(), owner === "bob" ? { subject: null } : { subject: owner }),
    "content-type": "application/json",
  };
  const render_revision = await renderedRevision(h.issuer, uid, headers);
  res = await fetch(`${h.issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(h.issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  const committed = h.as.kernel.allMissions().filter((m) => m.client_id === clientId && m.approval_event_id === `apev_${uid}`);
  expect(committed).toHaveLength(1);
  return { missionId: committed[0]?.id as string, code };
}

async function proof(h: Harness): Promise<string> {
  return new SignJWT({ htu: `${h.issuer}/token`, htm: "POST" })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(dpopKeys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(dpopKeys.privateKey);
}

/** A token request as `clientId`, DPoP-bound under the test key. */
async function token(h: Harness, clientId: string, params: Record<string, string>): Promise<{ status: number; body: Json }> {
  const res = await fetch(`${h.issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proof(h) },
    body: new URLSearchParams({ ...params, ...(await authentication(h, clientId)) }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

const redeem = (h: Harness, clientId: string, code: string) =>
  token(h, clientId, { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER, resource: RESOURCE });

const narrow = (h: Harness, clientId: string, subjectToken: string) =>
  token(h, clientId, {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    resource: RESOURCE,
  });

/** A client credentials token for the Mission Record endpoint, as `clientId`, without DPoP. */
async function endpointToken(h: Harness, clientId: string, scope: string): Promise<{ status: number; body: Json }> {
  const res = await fetch(`${h.issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: `${h.issuer}/missions`,
      scope,
      ...(await authentication(h, clientId)),
    }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

const record = (h: Harness, id: string, method: "GET" | "DELETE", authorization: string, accept?: string) =>
  fetch(`${h.issuer}/missions/${encodeURIComponent(id)}`, {
    method,
    headers: { authorization, ...(accept ? { accept } : {}) },
  });

const bearer = (body: Json) => `Bearer ${String(body.access_token)}`;

/** Every member name of `value`, at any depth. */
function memberNames(value: unknown): string[] {
  if (Array.isArray(value)) return value.flatMap(memberNames);
  if (value && typeof value === "object") return Object.entries(value).flatMap(([k, v]) => [k, ...memberNames(v)]);
  return [];
}

/** No member of `value`, at any depth, names the renewal form or the ending authorization. */
function namesNoRenewal(value: unknown): void {
  const names = memberNames(value);
  expect(names.length).toBeGreaterThan(0);
  expect(names.filter((n) => /renewal|ending|refresh/i.test(n))).toEqual([]);
}

describe("the renewal form on the authorization code path (@spec mission-base#lineage, mission-base#token-response, #2095, D1409)", () => {
  it("gives a Mission none where the server issues the client no refresh tokens and the policy lets it end its own Missions: its first token response carries no refresh_token, and a refresh_token grant is refused with nothing issued, while a client issued refresh tokens gets refresh and one (@spec mission-base#lineage, #2095, D1409)", async () => {
    const none = await approved(main, AGENT);
    const first = await redeem(main, AGENT, none.code);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(first.body.mission_id).toBe(none.missionId);
    expect(first.body).not.toHaveProperty("refresh_token");
    expect(main.as.kernel.renewalOf(none.missionId)).toEqual({ form: "none", ending: { client_id: AGENT, breadth: "client-wide" } });
    const renewal = await token(main, AGENT, { grant_type: "refresh_token", refresh_token: String(first.body.access_token) });
    expect(renewal.status, JSON.stringify(renewal.body)).toBe(400);
    expect(renewal.body).toEqual({ error: "invalid_request", error_description: "requested grant type is not allowed for this client" });
    expect(renewal.body).not.toHaveProperty("access_token");
    expect(renewal.body).not.toHaveProperty("refresh_token");

    const refresh = await approved(main, SHIPPED);
    const issued = await redeem(main, SHIPPED, refresh.code);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    expect(typeof issued.body.refresh_token).toBe("string");
    expect(main.as.kernel.renewalOf(refresh.missionId)).toEqual({ form: "refresh" });
  });

  it("under none, a narrowing exchange of the Mission's access token succeeds with no refresh token and an expiry no later than the subject token's (@spec mission-base#lineage, #2095, D1409)", async () => {
    const none = await approved(main, AGENT);
    const first = await redeem(main, AGENT, none.code);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const subject = decodeJwt(String(first.body.access_token));
    // Later than the code's redemption, so a fresh token's own lifetime would outlast the subject token.
    controlledClock.advance(30_000);
    const narrowed = await narrow(main, AGENT, String(first.body.access_token));
    expect(narrowed.status, JSON.stringify(narrowed.body)).toBe(200);
    expect(narrowed.body).not.toHaveProperty("refresh_token");
    const issued = decodeJwt(String(narrowed.body.access_token));
    expect(issued.mission).toMatchObject({ id: none.missionId });
    expect(issued.exp as number).toBeLessThanOrEqual(subject.exp as number);
    expect(main.as.kernel.renewalOf(none.missionId)?.form).toBe("none");
  });
});

describe("ending a none Mission at the Mission Record endpoint under the explicit policy (@spec mission-base#lifecycle, mission-base#management, #2095, D1411)", () => {
  it("the Mission's own client ends it by DELETE with the client credentials endpoint token the policy gives it, 204, and the Mission then issues nothing (@spec mission-base#lifecycle, #2095, D1411)", async () => {
    const none = await approved(main, AGENT);
    const first = await redeem(main, AGENT, none.code);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const end = await endpointToken(main, AGENT, "mission:end");
    expect(end.status, JSON.stringify(end.body)).toBe(200);
    expect(end.body.scope).toBe("mission:end");
    const res = await record(main, none.missionId, "DELETE", bearer(end.body));
    expect(res.status, await res.clone().text()).toBe(204);
    expect(main.as.kernel.get(none.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    const after = await narrow(main, AGENT, String(first.body.access_token));
    expect(after.status, JSON.stringify(after.body)).toBe(400);
    expect(after.body.mission_error).toBe("revoked");
    expect(after.body).not.toHaveProperty("access_token");
  });

  it("two resource owners sharing one confidential client: without the policy neither gets a none Mission; under it each gets one, and the client ends each owner's Mission with one endpoint token of its own, issued for no resource owner (@spec mission-base#lifecycle, mission-base#management, #2095, D1411)", async () => {
    // Without the policy: confidential client authentication establishes no
    // client-wide ending, and this server issues no endpoint token for a user.
    for (const owner of ["alice", "bob"]) {
      const before = main.as.kernel.allMissions().length;
      const pushed = await push(main, UNNAMED, 3600, owner);
      expect(pushed.status, `${owner}: ${JSON.stringify(pushed.body)}`).toBe(400);
      expect(pushed.body.error, owner).toBe("unauthorized_client");
      expect(main.as.kernel.allMissions()).toHaveLength(before);
    }
    expect(main.as.kernel.allMissions().filter((m) => m.client_id === UNNAMED)).toEqual([]);
    // Under the policy: one Mission for Alice and one for Bob, both none.
    const alice = await approved(main, AGENT, 3600, "alice");
    const bob = await approved(main, AGENT, 3600, "bob");
    expect(main.as.kernel.get(alice.missionId)?.subject.sub).toBe("alice");
    expect(main.as.kernel.get(bob.missionId)?.subject.sub).toBe("bob");
    for (const m of [alice, bob]) {
      const first = await redeem(main, AGENT, m.code);
      expect(first.status, JSON.stringify(first.body)).toBe(200);
      expect(first.body).not.toHaveProperty("refresh_token");
    }
    const end = await endpointToken(main, AGENT, "mission:end");
    expect(end.status, JSON.stringify(end.body)).toBe(200);
    const ended = await record(main, alice.missionId, "DELETE", bearer(end.body));
    expect(ended.status, await ended.clone().text()).toBe(204);
    expect(main.as.kernel.get(alice.missionId)?.state).toBe("terminated");
    expect(main.as.kernel.get(bob.missionId)?.state).toBe("active");
    const endedToo = await record(main, bob.missionId, "DELETE", bearer(end.body));
    expect(endedToo.status, await endedToo.clone().text()).toBe(204);
    expect(main.as.kernel.get(bob.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });

  it("another client the policy names gets the uniform 404 for the Mission, as for an unknown identifier, and the Mission stays active; a client the policy does not name obtains no endpoint token, whatever Missions it holds (@spec mission-base#lifecycle, mission-base#management, #2095, D1411)", async () => {
    const mine = await approved(main, AGENT);
    const theirs = await endpointToken(main, OTHER, "mission:end");
    expect(theirs.status, JSON.stringify(theirs.body)).toBe(200);
    const refused = await record(main, mine.missionId, "DELETE", bearer(theirs.body));
    const unknown = await record(main, "mission-that-does-not-exist", "DELETE", bearer(theirs.body));
    expect(refused.status).toBe(404);
    expect(unknown.status).toBe(404);
    expect(await refused.text()).toBe(await unknown.text());
    expect(main.as.kernel.get(mine.missionId)?.state).toBe("active");
    // The shipped client holds a refresh Mission and no policy entry here:
    // its registration permits the client credentials grant, but only the
    // policy gives the endpoint's scope values, so the request names an
    // invalid target. The unnamed client's registration does not permit the
    // grant, and neither the policy nor its Missions added it.
    await approved(main, SHIPPED);
    const shipped = await endpointToken(main, SHIPPED, "mission:end");
    expect(shipped.status, JSON.stringify(shipped.body)).toBe(400);
    expect(shipped.body.error).toBe("invalid_target");
    expect(shipped.body).not.toHaveProperty("access_token");
    const unnamed = await endpointToken(main, UNNAMED, "mission:end");
    expect(unnamed.status, JSON.stringify(unnamed.body)).toBe(400);
    expect(unnamed.body).toEqual({ error: "invalid_request", error_description: "requested grant type is not allowed for this client" });
  });

  it("a DELETE of a none Mission reads its recorded ending authorization: one that names another client ends nothing, the uniform 404, though the policy grants the caller mission:end, while the Mission as recorded is ended (@spec mission-base#lifecycle, mission-base#management, #2095, D1411)", async () => {
    const tampered = await approved(main, AGENT);
    const intact = await approved(main, AGENT);
    main.as.kernel.db
      .prepare("UPDATE missions SET ending_authorization_json = ? WHERE id = ?")
      .run(JSON.stringify({ client_id: OTHER, breadth: "client-wide" }), tampered.missionId);
    const end = await endpointToken(main, AGENT, "mission:end");
    expect(end.status, JSON.stringify(end.body)).toBe(200);
    const refused = await record(main, tampered.missionId, "DELETE", bearer(end.body));
    const unknown = await record(main, "mission-that-does-not-exist", "DELETE", bearer(end.body));
    expect(refused.status, await refused.clone().text()).toBe(404);
    expect(await refused.text()).toBe(await unknown.text());
    expect(main.as.kernel.get(tampered.missionId)?.state).toBe("active");
    const ended = await record(main, intact.missionId, "DELETE", bearer(end.body));
    expect(ended.status, await ended.clone().text()).toBe(204);
  });

  it("mission:end authorizes no read: the endpoint token of a client the policy lets end only carries mission:end alone, and a GET with it is refused insufficient_scope (@spec mission-base#management, #2095, D1411)", async () => {
    const none = await approved(main, AGENT);
    const end = await endpointToken(main, AGENT, "mission:read mission:end");
    expect(end.status, JSON.stringify(end.body)).toBe(200);
    const read = await record(main, none.missionId, "GET", bearer(end.body));
    expect(read.status, await read.clone().text()).toBe(403);
    expect(((await read.json()) as Json).error).toBe("insufficient_scope");
    expect(end.body.scope).toBe("mission:end");
    expect(main.as.kernel.get(none.missionId)?.state).toBe("active");
  });

  it("neither the renewal form nor the ending authorization is on a read, the signed Status, introspection or metadata (@spec mission-base#lineage, #2095, D1409)", async () => {
    const none = await approved(main, READER);
    const first = await redeem(main, READER, none.code);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(main.as.kernel.renewalOf(none.missionId)?.form).toBe("none");
    const read = await endpointToken(main, READER, "mission:read");
    expect(read.status, JSON.stringify(read.body)).toBe(200);
    const json = await record(main, none.missionId, "GET", bearer(read.body));
    expect(json.status).toBe(200);
    const body = (await json.json()) as Json;
    expect(Object.keys(body).sort()).toEqual(["expires_at", "id", "issuer", "state"]);
    const status = await fetch(`${main.issuer}/missions/${encodeURIComponent(none.missionId)}`, {
      headers: { authorization: bearer(read.body), accept: "application/mission-status-response+jwt", "mission-nonce": "renewal-none-nonce-0123" },
    });
    expect(status.status, await status.clone().text()).toBe(200);
    namesNoRenewal(decodeJwt(await status.text()));
    const introspected = await fetch(`${main.issuer}/introspect`, {
      method: "POST",
      headers: { authorization: INTROSPECTOR, "content-type": "application/json" },
      body: JSON.stringify({ token: first.body.access_token }),
    });
    const introspection = (await introspected.json()) as Json;
    expect(introspection.active).toBe(true);
    namesNoRenewal(introspection);
    namesNoRenewal(await (await fetch(`${main.issuer}/.well-known/oauth-authorization-server`)).json());
    namesNoRenewal(decodeJwt(String(first.body.access_token)));
  });
});

describe("a client-wide DELETE needs the exclusive-control policy under every renewal form (@spec mission-base#management, mission-base#lifecycle, #2095, D1413)", () => {
  it("a client the policy lets read and end its own Missions without stating its exclusive control gets the uniform 404 on a DELETE of its own refresh Mission, which stays active and readable, while an operator ends it; the same client under a policy stating its exclusive control ends its refresh Mission, 204 (@spec mission-base#management, #2095, D1413)", async () => {
    const shared = await approved(main, REFRESH_CLIENT);
    const first = await redeem(main, REFRESH_CLIENT, shared.code);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(typeof first.body.refresh_token).toBe("string");
    expect(main.as.kernel.renewalOf(shared.missionId)).toEqual({ form: "refresh" });
    // The policy gives the client mission:end, but not exclusive control.
    const end = await endpointToken(main, REFRESH_CLIENT, "mission:end");
    expect(end.status, JSON.stringify(end.body)).toBe(200);
    expect(end.body.scope).toBe("mission:end");
    const refused = await record(main, shared.missionId, "DELETE", bearer(end.body));
    const unknown = await record(main, "mission-that-does-not-exist", "DELETE", bearer(end.body));
    expect(refused.status, await refused.clone().text()).toBe(404);
    expect(unknown.status).toBe(404);
    expect(await refused.text()).toBe(await unknown.text());
    expect(main.as.kernel.get(shared.missionId)?.state).toBe("active");
    // A read needs no exclusive control.
    const read = await endpointToken(main, REFRESH_CLIENT, "mission:read");
    expect(read.status, JSON.stringify(read.body)).toBe(200);
    const got = await record(main, shared.missionId, "GET", bearer(read.body));
    expect(got.status, await got.clone().text()).toBe(200);
    expect(await got.json()).toMatchObject({ id: shared.missionId, state: "active" });
    // An operator's DELETE is authorized independently.
    const basic = `Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}`;
    const stopped = await record(main, shared.missionId, "DELETE", basic);
    expect(stopped.status, await stopped.clone().text()).toBe(204);
    expect(main.as.kernel.get(shared.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    // The same client, under a policy stating its exclusive control.
    const owned = await approved(sole, REFRESH_CLIENT);
    const issued = await redeem(sole, REFRESH_CLIENT, owned.code);
    expect(issued.status, JSON.stringify(issued.body)).toBe(200);
    expect(typeof issued.body.refresh_token).toBe("string");
    expect(sole.as.kernel.renewalOf(owned.missionId)).toEqual({ form: "refresh" });
    const soleEnd = await endpointToken(sole, REFRESH_CLIENT, "mission:end");
    expect(soleEnd.status, JSON.stringify(soleEnd.body)).toBe(200);
    const ended = await record(sole, owned.missionId, "DELETE", bearer(soleEnd.body));
    expect(ended.status, await ended.clone().text()).toBe(204);
    expect(sole.as.kernel.get(owned.missionId)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });
});

describe("without the explicit policy, a client issued no refresh tokens gets no Mission (@spec mission-base#lifecycle, #2095, D1411)", () => {
  it("a confidential client the policy does not name, one it lets read only, one it lets end its Missions without stating its exclusive control, a public client, a client whose tokens are all DPoP-bound, and a confidential client where no Mission Record endpoint is served, each issued no refresh tokens, are refused unauthorized_client at PAR, and no Mission exists for any of them (@spec mission-base#lifecycle, #2095, D1411)", async () => {
    for (const [h, clientId] of [
      [main, UNNAMED],
      [main, READ_ONLY],
      [main, END_ONLY],
      [main, PUBLIC],
      [main, BOUND],
      [noEndpoint, AGENT],
    ] as const) {
      const before = h.as.kernel.allMissions().length;
      const pushed = await push(h, clientId);
      expect(pushed.status, `${clientId}: ${JSON.stringify(pushed.body)}`).toBe(400);
      expect(pushed.body.error, clientId).toBe("unauthorized_client");
      expect(pushed.body, clientId).not.toHaveProperty("request_uri");
      expect(h.as.kernel.allMissions().filter((m) => m.client_id === clientId)).toEqual([]);
      expect(h.as.kernel.allMissions()).toHaveLength(before);
    }
    expect(noEndpoint.as.renewalNoneReachable).toBe(false);
    expect(main.as.renewalNoneReachable).toBe(true);
  });
});

describe("the introspection exp of a Mission access token (@spec mission-base#mission-claim, #2095, D1409)", () => {
  it("an active introspection response carries an exp no later than the Mission's expires_at, for a Mission ending before the token's own lifetime would (@spec mission-base#mission-claim, #2095, D1409)", async () => {
    // A Mission of 120 seconds; the access token's own lifetime is 300.
    const short = await approved(main, AGENT, 120);
    const first = await redeem(main, AGENT, short.code);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const expiresAt = main.as.kernel.get(short.missionId)?.expires_at as string;
    const res = await fetch(`${main.issuer}/introspect`, {
      method: "POST",
      headers: { authorization: INTROSPECTOR, "content-type": "application/json" },
      body: JSON.stringify({ token: first.body.access_token }),
    });
    const body = (await res.json()) as Json;
    expect(body.active, JSON.stringify(body)).toBe(true);
    expect(body.mission).toMatchObject({ id: short.missionId });
    expect(typeof body.exp).toBe("number");
    expect((body.exp as number) * 1000).toBeLessThanOrEqual(Date.parse(expiresAt));
    expect((body.exp as number) - (body.iat as number)).toBeLessThan(300);
  });
});
