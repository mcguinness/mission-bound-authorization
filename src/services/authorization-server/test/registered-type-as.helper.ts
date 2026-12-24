/**
 * @spec mission-base#subset (W1a, D1424): the reference authorization server
 * in its base-only configuration with the test payment type of
 * payment-type.helper.ts registered as a deployment-defined type, and the
 * requests its clients make over HTTP. Shared by the W1a test files.
 *
 * The payment type names its audiences by `locations` and carries no
 * `resource`. Two audiences serve it, {@link RS_A} and {@link RS_B}, each
 * Mission-aware with the `authorization_details` projection mode, so no token
 * or response for them carries `scope`.
 */
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, DERIVATION_POLICY, SCOPE_PROJECTION } from "@mission/demo-data";
import { type CryptoKey, exportJWK, generateKeyPair, type JWK, SignJWT } from "jose";
import { expect } from "vitest";
import { TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type MissionLayers } from "../src/index.js";
import type { DeploymentDefinedTypes } from "../src/kernel/authorization-details-metadata.js";
import { RENDER_REVISION_HEADER } from "../src/adapters/approval-render-revision.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { PAY, payEntry, paymentType } from "./payment-type.helper.js";

/** The two audiences that serve the payment type. */
export const RS_A = "https://pay-a.example/api";
export const RS_B = "https://pay-b.example/api";

/** The client every flow uses unless it names another: confidential, `private_key_jwt`. */
export const PAY_AGENT = "pay-agent";
/** A confidential client authenticating with `client_secret_basic`. */
export const PAY_SECRET = "pay-secret";
export const PAY_SECRET_PASSWORD = "pay-secret-password-0123456789-0123456789";
/** A public client: `token_endpoint_auth_method` `none`. */
export const PAY_PUBLIC = "pay-public";
/** A confidential client registered `dpop_bound_access_tokens: true` (RFC 9449 Section 5.2). */
export const PAY_DPOP_REQUIRED = "pay-dpop-required";

export const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "registered-type-verifier-0123456789-0123456789-0123456789";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/** The issuance-only capabilities the base-only configuration is verified beside. */
export const ISSUANCE_ONLY = ["introspection", "revocation-propagation", "derivation-limits"] as const;
/** The introspection principal for both payment audiences. */
export const RS_PRINCIPAL = { principal_id: "pay-rs", secret: "pay-rs-secret-0123456789-0123456789" };

/** The ceiling the payment type is approved within: entries at each audience, and one at both. */
export const PAY_CEILING = [
  payEntry(RS_A, 50000),
  payEntry(RS_A, 25000),
  payEntry(RS_B, 50000),
  { ...payEntry(RS_A, 50000), locations: [RS_A, RS_B] },
];

export type Json = Record<string, unknown>;
type Jar = Map<string, string>;
export type DpopKeys = { privateKey: CryptoKey; jwk: JWK };

export interface PayHarness {
  as: BuiltAs;
  server: Server;
  issuer: string;
  /** Each `private_key_jwt` client's signing key. */
  keys: Map<string, CryptoKey>;
  sessions: ApprovalSessionStore;
}

const authKeys = await generateKeyPair("ES256", { extractable: true });

/** A client registration of `id` for the payment type, and any other type in `types`. */
async function registration(
  id: string,
  method: "private_key_jwt" | "client_secret_basic" | "none",
  extra: Json = {},
  types: readonly string[] = [],
): Promise<Json> {
  return {
    client_id: id,
    client_name: id,
    grant_types: ["authorization_code", "refresh_token", TOKEN_EXCHANGE_GRANT_TYPE, ...(method === "none" ? [] : ["client_credentials"])],
    response_types: ["code"],
    redirect_uris: [REDIRECT_URI],
    token_endpoint_auth_method: method,
    authorization_details_types: [PAY, ...types.filter((t) => t !== PAY)],
    ...(method === "private_key_jwt"
      ? {
          token_endpoint_auth_signing_alg: "ES256",
          jwks: { keys: [{ ...(await exportJWK(authKeys.publicKey)), kid: `${id}-auth`, alg: "ES256", use: "sig" }] },
        }
      : {}),
    ...(method === "client_secret_basic" ? { client_secret: PAY_SECRET_PASSWORD } : {}),
    ...extra,
  };
}

/** Every listening server a harness opened, for the caller's afterAll. */
export const payServers: Server[] = [];

/**
 * The base-only assembly with the payment type registered as `types`
 * (default: the type with no comparison), its approval-floor classification
 * at both audiences, its ceiling, and both audiences Mission-aware. Its
 * default capabilities are the issuance-only set and Token Exchange alone,
 * the configuration that advertises `mission_supported` with the exchange.
 * `ceiling` and `classification` add entries to the derivation ceiling and
 * the approval floor's classification, for a type `types` registers.
 */
export async function payAssembly(
  options: {
    types?: DeploymentDefinedTypes;
    capabilities?: readonly string[];
    layers?: MissionLayers;
    ceiling?: readonly Json[];
    classification?: readonly Json[];
    extra?: Json;
  } = {},
): Promise<PayHarness> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  payServers.push(server);
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const sessions = new ApprovalSessionStore();
  const clients = [PAY_AGENT, PAY_SECRET, PAY_PUBLIC, PAY_DPOP_REQUIRED];
  const confidential = clients.filter((id) => id !== PAY_PUBLIC);
  const as = await buildAuthorizationServer({
    issuer,
    capabilities: new Set(options.capabilities ?? [...ISSUANCE_ONLY, "token-exchange"]) as never,
    missionLayers: options.layers ?? "base-only",
    approvalFloor: {
      ...APPROVAL_FLOOR,
      classification: [
        ...APPROVAL_FLOOR.classification,
        { type: PAY, resource: RS_A, cross_domain: false, actions: { pay: "consequential_write" } },
        { type: PAY, resource: RS_B, cross_domain: false, actions: { pay: "consequential_write" } },
        ...(options.classification ?? []),
      ],
    },
    missionRecords: {
      clients: confidential.map((id) => ({ id, scopes: ["mission:read", "mission:end"], audiences: [RS_A, RS_B] })),
      operators: [{ id: "pay-operator", secret: "pay-operator-secret-0123456789-0123456789", owners: confidential }],
    },
    testClients: [
      await registration(PAY_AGENT, "private_key_jwt", {}, Object.keys(options.types ?? {})),
      await registration(PAY_SECRET, "client_secret_basic", {}, Object.keys(options.types ?? {})),
      await registration(PAY_PUBLIC, "none", {}, Object.keys(options.types ?? {})),
      await registration(PAY_DPOP_REQUIRED, "client_secret_basic", { dpop_bound_access_tokens: true }, Object.keys(options.types ?? {})),
    ],
    additionalAuthorizationDetailsTypes: options.types ?? { [PAY]: paymentType() },
    derivationPolicy: { ...DERIVATION_POLICY, ceiling: [...DERIVATION_POLICY.ceiling, ...PAY_CEILING, ...(options.ceiling ?? [])] },
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), ...clients], ceiling: [...e.ceiling, ...PAY_CEILING, ...(options.ceiling ?? [])] } : e,
      ),
    },
    scopeProjection: {
      audiences: {
        ...SCOPE_PROJECTION.audiences,
        [RS_A]: { version: "w1a-1", mission_aware: true, mode: "authorization_details" },
        [RS_B]: { version: "w1a-1", mission_aware: true, mode: "authorization_details" },
      },
    },
    testIntrospectionPrincipals: [{ ...RS_PRINCIPAL, audiences: [RS_A, RS_B], disclose: [] }],
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: sessions,
    ...(options.extra ?? {}),
  } as never);
  server.on("request", as.provider.callback());
  const keys = new Map<string, CryptoKey>([[PAY_AGENT, authKeys.privateKey as CryptoKey]]);
  return { as, server, issuer, keys, sessions };
}

/** `client`'s authentication at the token and PAR endpoints: its form parameters and headers. */
export async function clientAuth(h: PayHarness, client: string): Promise<{ params: Record<string, string>; headers: Record<string, string> }> {
  if (client === PAY_PUBLIC) return { params: { client_id: client }, headers: {} };
  if (client === PAY_SECRET || client === PAY_DPOP_REQUIRED) {
    return { params: {}, headers: { authorization: `Basic ${Buffer.from(`${client}:${PAY_SECRET_PASSWORD}`).toString("base64")}` } };
  }
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: `${client}-auth` })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(h.issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(h.keys.get(client) as CryptoKey);
  return { params: { client_assertion: assertion, client_assertion_type: JWT_BEARER }, headers: {} };
}

const cookieOf = (jar: Jar) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
function keep(jar: Jar, res: Response): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}

/** PAR for `entries` at `resource` as `client`: its status and body. */
export async function push(h: PayHarness, entries: readonly Json[], resource: string, client = PAY_AGENT): Promise<{ status: number; body: Json }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const auth = await clientAuth(h, client);
  const res = await fetch(`${h.issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...auth.headers },
    body: new URLSearchParams({
      client_id: client,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource,
      code_challenge: challenge,
      code_challenge_method: "S256",
      mission_expires_in: "3600",
      authorization_details: JSON.stringify(entries),
      ...auth.params,
    }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Json };
}

/**
 * PAR, the authorization endpoint and the Approver's approval of `entries`:
 * the code and the Mission it created.
 */
export async function approvedMission(
  h: PayHarness,
  entries: readonly Json[],
  resource = RS_A,
  client = PAY_AGENT,
): Promise<{ code: string; missionId: string }> {
  const pushed = await push(h, entries, resource, client);
  expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
  const jar: Jar = new Map();
  let res = await fetch(`${h.issuer}/auth?${new URLSearchParams({ client_id: client, request_uri: String(pushed.body.request_uri) })}`, {
    redirect: "manual",
    headers: { cookie: cookieOf(jar) },
  });
  keep(jar, res);
  const opened = res.headers.get("location") ?? "";
  expect(opened, opened).toContain("/interaction/");
  const uid = opened.split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(h.sessions, uid, cookieOf(jar)), "content-type": "application/json" };
  const render_revision = await renderedRevision(h.issuer, uid, headers);
  res = await fetch(`${h.issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  expect(res.status, await res.clone().text()).toBe(303);
  keep(jar, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(h.issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  expect(code, location).toBeTruthy();
  const created = h.as.kernel.allMissions().filter((m) => m.approval_event_id === `apev_${uid}`);
  expect(created).toHaveLength(1);
  return { code, missionId: created[0]?.id as string };
}

/**
 * PAR and the authorization endpoint for `entries`, then the Approver's
 * review and decision to approve them, with no expectation about the
 * outcome: the status and body of the step that answered (the review where
 * it refuses, else the decision), the client redirect, and how many
 * Missions the approval created. `approver` selects the Approver and Subject
 * as {@link floorApprovalHeaders} does (Bob for Alice unless given).
 */
export async function decide(
  h: PayHarness,
  entries: readonly Json[],
  resource = RS_A,
  client = PAY_AGENT,
  options: { render?: boolean; approver?: { sub?: string; subject?: string | null } } = {},
): Promise<{ status: number; body: string; location: string; created: number }> {
  const pushed = await push(h, entries, resource, client);
  expect(pushed.status, JSON.stringify(pushed.body)).toBe(201);
  const before = h.as.kernel.allMissions().length;
  const jar: Jar = new Map();
  const res = await fetch(`${h.issuer}/auth?${new URLSearchParams({ client_id: client, request_uri: String(pushed.body.request_uri) })}`, {
    redirect: "manual",
    headers: { cookie: cookieOf(jar) },
  });
  keep(jar, res);
  const opened = res.headers.get("location") ?? "";
  expect(opened, opened).toContain("/interaction/");
  const uid = opened.split("/interaction/")[1] as string;
  const headers = { ...floorApprovalHeaders(h.sessions, uid, cookieOf(jar), options.approver), "content-type": "application/json" };
  const { "content-type": _type, ...rendering } = headers;
  let render_revision: string | null = null;
  // `render: false` posts the decision with no rendering, as a client of the decision route may.
  if (options.render !== false) {
    const review = await fetch(`${h.issuer}/interaction/${uid}`, { headers: rendering });
    render_revision = review.headers.get(RENDER_REVISION_HEADER);
    if (review.status !== 200 || !render_revision) {
      return { status: review.status, body: await review.text(), location: "", created: h.as.kernel.allMissions().length - before };
    }
  }
  const decided = await fetch(`${h.issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify(render_revision === null ? { decision: "approve" } : { decision: "approve", render_revision }),
  });
  let location = decided.headers.get("location") ?? "";
  const body = await decided.text();
  // Follow the approval's redirects within the AS to the client's redirect, which carries the code.
  let hop = decided;
  while (hop.status === 303 && location.startsWith(h.issuer)) {
    hop = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, hop);
    location = hop.headers.get("location") ?? "";
  }
  return { status: decided.status, body, location, created: h.as.kernel.allMissions().length - before };
}

export const newKeys = async (): Promise<DpopKeys> => {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
};

/** A DPoP proof for the token endpoint under `k`. */
export async function dpopProof(h: PayHarness, k: DpopKeys, nonce?: string): Promise<string> {
  return new SignJWT({ htu: `${h.issuer}/token`, htm: "POST", ...(nonce ? { nonce } : {}) })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: k.jwk })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(k.privateKey);
}

/**
 * A token request as `client`: with a DPoP proof under `k` (one nonce retry),
 * or, where `k` is a string, that string as the `DPoP` header verbatim, or no
 * proof where `k` is undefined. A parameter given as an array is repeated.
 */
export async function token(
  h: PayHarness,
  params: Record<string, string | readonly string[]>,
  k: DpopKeys | string | undefined,
  client = PAY_AGENT,
): Promise<{ status: number; body: Json }> {
  const send = async (nonce?: string) => {
    const auth = await clientAuth(h, client);
    const dpop = k === undefined ? {} : { dpop: typeof k === "string" ? k : await dpopProof(h, k, nonce) };
    return fetch(`${h.issuer}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...dpop, ...auth.headers },
      body: new URLSearchParams(
        Object.entries({ ...params, ...auth.params }).flatMap(([name, value]) => (typeof value === "string" ? [[name, value]] : value.map((v) => [name, v]))),
      ).toString(),
    });
  };
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce && k !== undefined && typeof k !== "string") res = await send(nonce);
  return { status: res.status, body: (await res.json()) as Json };
}

/** The code's redemption for `resource`, naming `authorizationDetails` where given. */
export const redeem = (h: PayHarness, code: string, k: DpopKeys | undefined, resource = RS_A, client = PAY_AGENT, authorizationDetails?: readonly Json[]) =>
  token(
    h,
    {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: VERIFIER,
      resource,
      ...(authorizationDetails ? { authorization_details: JSON.stringify(authorizationDetails) } : {}),
    },
    k,
    client,
  );

/** Introspection of `accessToken` by the payment audiences' principal. */
export async function introspect(h: PayHarness, accessToken: string): Promise<Json> {
  const res = await fetch(`${h.issuer}/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from(`${RS_PRINCIPAL.principal_id}:${RS_PRINCIPAL.secret}`).toString("base64")}`,
    },
    body: new URLSearchParams({ token: accessToken }).toString(),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return body;
}

/** The authorization server metadata. */
export async function metadata(h: PayHarness): Promise<Json> {
  const res = await fetch(`${h.issuer}/.well-known/oauth-authorization-server`);
  expect(res.status).toBe(200);
  return (await res.json()) as Json;
}
