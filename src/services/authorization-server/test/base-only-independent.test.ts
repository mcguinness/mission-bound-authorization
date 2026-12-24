/**
 * @spec mission-base#requesting, mission-base#token-response, mission-base#exchange,
 * mission-base#window, mission-base#rs-enforcement, mission-base#challenge,
 * mission-base#governed (Stage 3 W1a part C, D1422, D1424): the independent
 * bounded-work fixture's client, payment resource server and auditor
 * (src/demo/test/bounded-work: client.ts, resource.ts, auditor.ts) run over
 * HTTP against the reference authorization server in its base-only
 * interoperability configuration:
 *
 * - `missionLayers: "base-only"`;
 * - the issuance-only capabilities beside Token Exchange alone
 *   (`introspection`, `revocation-propagation`, `derivation-limits`,
 *   `token-exchange`);
 * - the Bearer exchange option (`bearerTokenExchange`, D1424 option A);
 * - the fixture's payment type registered as deployment-defined, with its own
 *   subset comparison and `{"narrowing": true}` (payment-type.helper.ts).
 *
 * No resource takes a scope projection: each audience is Mission-aware in the
 * `authorization_details` mode, and the fixture's resource enforces
 * `authorization_details` itself. The fixture imports nothing from the
 * reference; only this file imports both. The fixture's rewriting proxy
 * (proxy.ts) is test infrastructure that records, and where a test says so
 * forges, the wire; it is not a party. Requests a test sends itself (a DPoP
 * exchange, a DPoP presentation, an ordinary client-credentials token) are
 * labelled so: the fixture client is base-minimal and Bearer-only.
 *
 * Every party reads one controlled clock (D1091): `Date` is a fixed instant
 * that moves only as the real time elapses and as a test advances it.
 *
 * With `BW_W1A_EVIDENCE_DIR` set, the run writes the Section 5.3 transcript
 * (`transcript.json`) and the measured window (`window.json`) there.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { APPROVAL_FLOOR, AUTHORITY_SOURCES, DERIVATION_POLICY, SCOPE_PROJECTION } from "@mission/demo-data";
import {
  type CryptoKey,
  calculateJwkThumbprint,
  createRemoteJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  type JWK,
  type JWTPayload,
  jwtVerify,
  SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { auditor } from "../../../demo/test/bounded-work/auditor.js";
import {
  access,
  basic,
  client,
  credential,
  declares,
  discover,
  end,
  exchange as EXCHANGE,
  type Metadata,
  pay,
  record,
  wire,
  work,
} from "../../../demo/test/bounded-work/client.js";
import { json, proxy, type Reply, type Seen } from "../../../demo/test/bounded-work/proxy.js";
import { payments } from "../../../demo/test/bounded-work/resource.js";
import { TOKEN_EXCHANGE_GRANT_TYPE } from "../src/adapters/continuation-grant.js";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, governedResourceRefusal } from "../src/index.js";
import { browserApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { comparedPaymentType, PAY } from "./payment-type.helper.js";

// --- Parties and credentials -------------------------------------------------

/** The fixture client, confidential (`client_secret_basic`). */
const AGENT = "bw-agent";
const AGENT_SECRET = "bw-agent-secret-0123456789-0123456789";
const AGENT_AUTH = basic(AGENT, AGENT_SECRET);
/** A client with no Mission: ordinary client-credentials tokens only. */
const PLAIN = "bw-plain";
const PLAIN_SECRET = "bw-plain-secret-0123456789-0123456789";
/** The Mission Record operator: ends a Mission holding none of its credentials. */
const OPERATOR = "bw-operator";
const OPERATOR_AUTH = basic(OPERATOR, "bw-operator-secret-0123456789-0123456789");
/** The fixture resources' introspection principal at the reference. */
const RS_ID = "bw-rs";
const RS_SECRET = "bw-rs-secret-0123456789-0123456789";
const RS_AUTH = basic(RS_ID, RS_SECRET);
const REDIRECT_URI = "http://localhost:9999/cb";
/** The base-only interoperability configuration's capabilities. */
const CAPABILITIES = ["introspection", "revocation-propagation", "derivation-limits", "token-exchange"] as const;
/** Every layer's and the Binding Profile's metadata member. */
const LAYER_MEMBERS = [
  "mission_intent_supported",
  "mission_approval_ceremony_supported",
  "mission_commitments_supported",
  "mission_binding_profile_supported",
];
/** Identifiers the deployment classifies, with authenticated metadata that would not govern them alone. */
const CLASSIFIED_FALSE = "https://classified-false.pay.example/api";
const CLASSIFIED_OMITS = "https://classified-omits.pay.example/api";
const METADATA_FALSE = "https://metadata-false.pay.example/api";

// --- The payment type as the fixture writes it -------------------------------

/** One payment entry, in the fixture client's own member order. */
const entry = (rs: string, max_minor: number, extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  type: PAY,
  actions: ["pay"],
  locations: [rs],
  currency: "USD",
  merchant: "shop",
  max_minor,
  ...extra,
});
const detail = (rs: string, max_minor: number, extra: Record<string, unknown> = {}) =>
  JSON.stringify([entry(rs, max_minor, extra)]);

// --- The controlled clock ----------------------------------------------------

const nowS = () => Math.floor(Date.now() / 1000);
/** Moves the controlled clock to the start of `second`, never backwards. */
function at(second: number): void {
  const now = Date.now();
  if (Math.floor(now / 1000) > second) throw new Error(`the clock is already past ${second}`);
  if (Math.floor(now / 1000) < second) controlledClock.advance(second * 1000 - now);
}
/** The second after the current one, at its start: every later step of a measurement reads from it. */
function freshSecond(): number {
  const next = nowS() + 1;
  at(next);
  return next;
}

// --- Evidence ----------------------------------------------------------------

type Exchange = {
  mode: string;
  step: string;
  via: string;
  method: string;
  path: string;
  request: Record<string, unknown>;
  status: number;
  response: Record<string, unknown> | string;
};
const transcript: Exchange[] = [];
const windowRows: Record<string, unknown>[] = [];
let mode = "";
let step = "";
const SECRET_FIELDS = new Set(["access_token", "refresh_token", "subject_token", "token", "code", "code_verifier", "request_uri", "id_token"]);
/** A body with each credential replaced by its kind, and each authorization_details entry summarized. */
function redact(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redact);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>).map(([k, v]) => {
      if (SECRET_FIELDS.has(k) && typeof v === "string") return [k, v.split(".").length === 3 ? "<JWT>" : "<opaque>"];
      if (k === "authorization_details" && typeof v === "string") {
        try {
          return [k, redact(JSON.parse(v))];
        } catch {
          return [k, v];
        }
      }
      return [k, redact(v)];
    }),
  );
}
function authorizationOf(header: string | undefined): string | undefined {
  if (!header) return undefined;
  const [scheme, value] = header.split(" ");
  if (scheme === "Basic") return `Basic <${Buffer.from(value ?? "", "base64").toString().split(":")[0]}>`;
  return `${scheme} <token>`;
}
function parsed(text: string): unknown {
  try {
    return redact(JSON.parse(text));
  } catch {
    return text.slice(0, 120);
  }
}
/** Records each request through `px` and the reply it got, labelled with the current step. */
function capture(px: Awaited<ReturnType<typeof proxy>>, via: string): void {
  px.control.rewrite = (seen: Seen, reply: Reply) => {
    let body: Record<string, unknown> | string = "";
    try {
      body = reply.body ? (redact(JSON.parse(reply.body)) as Record<string, unknown>) : "";
    } catch {
      body = reply.body.slice(0, 120);
    }
    if (!step) return undefined;
    const challenge = reply.headers.get("www-authenticate");
    transcript.push({
      mode,
      step,
      via,
      method: seen.method,
      path: seen.path,
      request: {
        ...(authorizationOf(seen.authorization) ? { authorization: authorizationOf(seen.authorization) } : {}),
        ...(redact(seen.fields) as Record<string, unknown>),
        ...(seen.method === "POST" && !Object.keys(seen.fields).length && seen.body ? { json: parsed(seen.body) } : {}),
      },
      status: reply.status,
      response: challenge ? { "www-authenticate": challenge, ...(typeof body === "object" ? body : {}) } : body,
    });
    return undefined;
  };
}

// --- The deployment ----------------------------------------------------------

let server: Server;
let issuer: string;
let as: BuiltAs;
const sessions = new ApprovalSessionStore();
/** The metadata as the fixture client reads it, through the recording proxy, and as published. */
let meta: Metadata;
let published: Metadata;
type Px = Awaited<ReturnType<typeof proxy>>;
type Rs = Awaited<ReturnType<typeof payments>>;
let pxAs: Px, pxIntro: Px, pxC: Px, pxE: Px, pxRsL: Px, pxRsI: Px;
let rsL0: Rs, rsI: Rs, rsC: Rs, rsE: Rs, rsGov: Rs, rsMis: Rs, rsPolicy: Rs;
/** The merchants rsPolicy admits, read at each payment: its own policy, which a test changes while a Mission is active. */
const admitted = ["shop"];
let plainRoute: { url: string; close: () => Promise<void> };
const closers: (() => unknown)[] = [];
/**
 * The clocks of the locally validating resources measured against an exact
 * one (D1438): how far each runs ahead of the issuer's, the correction its
 * synchronization supplies, and the uncertainty left after that, null where
 * nothing bounds it.
 */
const CLOCKS = [
  { name: "fast, bounded", skew: 30, correction: 0, uncertainty: 30 },
  { name: "fast, corrected", skew: 30, correction: -30, uncertainty: 0 },
  { name: "slow, corrected with a residual uncertainty", skew: -30, correction: 28, uncertainty: 3 },
  { name: "slow, bounded", skew: -30, correction: 0, uncertainty: 30 },
  { name: "slow, unbounded", skew: -30, correction: 0, uncertainty: null },
] as const;
type Clock = { name: string; skew: number; correction: number; uncertainty: number | null; rs: Rs };
let clocked: Clock[] = [];

/** A route outside any Mission: it validates an ordinary JWT access token itself, and governs nothing. Test infrastructure. */
async function ungovernedRoute(): Promise<{ url: string; close: () => Promise<void> }> {
  const keys = createRemoteJWKSet(new URL(`${issuer}/jwks`));
  let url = "";
  const srv = createServer(async (req, res) => {
    const token = /^Bearer (\S+)$/.exec(req.headers.authorization ?? "")?.[1] ?? "";
    try {
      const { payload } = await jwtVerify(token, keys, { issuer, audience: url, typ: "at+jwt" });
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, client_id: payload.client_id }));
    } catch {
      res.writeHead(401, { "www-authenticate": 'Bearer error="invalid_token"' }).end();
    }
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return {
    url,
    close: () =>
      new Promise<void>((resolve) => {
        srv.close(() => resolve());
        srv.closeAllConnections();
      }),
  };
}

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  closers.push(() => {
    server.closeAllConnections();
    server.close();
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  // The resources know the issuer and its JWKS URL before the AS answers: the
  // key set is fetched at first use. The AS's own configuration names them.
  const jwks = `${issuer}/jwks`;
  const clock = () => nowS();
  const local = (options: Record<string, unknown> = {}) => payments(issuer, jwks, clock, "local", false, options);
  const introspecting = (options: Record<string, unknown>) =>
    payments(issuer, jwks, clock, "introspect", false, { authorization: RS_AUTH, ...options });
  pxIntro = await proxy(issuer);
  pxC = await proxy(issuer);
  pxE = await proxy(issuer);
  rsL0 = await local();
  clocked = [];
  for (const c of CLOCKS) {
    const options = { correction: c.correction, uncertainty: c.uncertainty };
    clocked.push({ ...c, rs: await payments(issuer, jwks, () => nowS() + c.skew, "local", false, options) });
  }
  rsPolicy = await local({ merchants: admitted });
  rsI = await introspecting({ introspection: `${pxIntro.url}/introspect` });
  rsC = await introspecting({ cache: 60, introspection: `${pxC.url}/introspect` });
  rsE = await introspecting({ cache: 300, introspection: `${pxE.url}/introspect` });
  rsGov = await local();
  rsMis = await local();
  plainRoute = await ungovernedRoute();
  for (const c of [pxIntro, pxC, pxE, rsL0, ...clocked.map((k) => k.rs), rsI, rsC, rsE, rsGov, rsMis, rsPolicy, plainRoute]) closers.push(c.close);
  // The metadata each payment resource publishes (RFC 9728). The reference
  // fetches none: what it treats as authenticated is static configuration.
  const prm = async (rs: Rs) => (await (await fetch(`${rs.url}/.well-known/oauth-protected-resource`)).json()) as Record<string, unknown>;
  const governing = await prm(rsGov);
  const misbound = await prm(rsMis);
  const payResources = [rsL0, ...clocked.map((k) => k.rs), rsI, rsC, rsE, rsGov, rsPolicy].map((r) => r.url);
  const ceiling = payResources.flatMap((rs) => [entry(rs, 50000), entry(rs, 60000)]);
  as = await buildAuthorizationServer({
    issuer,
    capabilities: new Set(CAPABILITIES),
    missionLayers: "base-only",
    bearerTokenExchange: true,
    // The reference issues ordinary tokens only under this test option.
    testClientCredentials: true,
    additionalAuthorizationDetailsTypes: { [PAY]: comparedPaymentType() },
    approvalFloor: {
      ...APPROVAL_FLOOR,
      classification: [
        ...APPROVAL_FLOOR.classification,
        ...payResources.map((resource) => ({ type: PAY, resource, cross_domain: false, actions: { pay: "consequential_write" } })),
      ],
    },
    missionRecords: {
      clients: [{ id: AGENT, scopes: ["mission:read", "mission:end"], approvedAuthority: true, audiences: payResources }],
      operators: [{ id: OPERATOR, secret: "bw-operator-secret-0123456789-0123456789", owners: [AGENT] }],
    },
    testClients: [
      {
        client_id: AGENT,
        client_name: AGENT,
        client_secret: AGENT_SECRET,
        grant_types: ["authorization_code", "refresh_token", "client_credentials", TOKEN_EXCHANGE_GRANT_TYPE],
        response_types: ["code"],
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: "client_secret_basic",
        authorization_details_types: [PAY],
      },
      {
        client_id: PLAIN,
        client_name: PLAIN,
        client_secret: PLAIN_SECRET,
        grant_types: ["client_credentials"],
        response_types: [],
        redirect_uris: [],
        token_endpoint_auth_method: "client_secret_basic",
      },
    ],
    derivationPolicy: { ...DERIVATION_POLICY, ceiling: [...DERIVATION_POLICY.ceiling, ...ceiling] },
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.id === "acme-people" ? { ...e, clients: [...(e.clients ?? []), AGENT], ceiling: [...e.ceiling, ...ceiling] } : e,
      ),
    },
    scopeProjection: {
      audiences: {
        ...SCOPE_PROJECTION.audiences,
        ...Object.fromEntries(payResources.map((rs) => [rs, { version: "bw-1", mission_aware: true, mode: "authorization_details" }])),
      },
    },
    governedResources: {
      classification: { [CLASSIFIED_FALSE]: "governed", [CLASSIFIED_OMITS]: "governed" },
      authenticated_metadata: {
        // The governing resource's own metadata, bound to its own identifier.
        [String(governing.resource)]: { mission_required: governing.mission_required as boolean },
        [CLASSIFIED_FALSE]: { mission_required: false },
        [CLASSIFIED_OMITS]: {},
        [METADATA_FALSE]: { mission_required: false },
        // Wrongly bound: the misbound resource's metadata under another identifier.
        [`${String(misbound.resource)}/`]: { mission_required: misbound.mission_required as boolean },
      },
    },
    testIntrospectionPrincipals: [{ principal_id: RS_ID, secret: RS_SECRET, audiences: payResources, disclose: [] }],
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: sessions,
  } as never);
  server.on("request", as.provider.callback());
  pxAs = await proxy(issuer);
  pxRsL = await proxy(rsL0.url);
  pxRsI = await proxy(rsI.url);
  for (const c of [pxAs, pxRsL, pxRsI]) closers.push(c.close);
  capture(pxAs, "client to AS");
  capture(pxIntro, "resource to AS");
  capture(pxRsL, "client to resource");
  capture(pxRsI, "client to resource");
  published = await discover(issuer);
  meta = await discover(pxAs.url);
}, 60_000);

afterAll(async () => {
  const dir = process.env.BW_W1A_EVIDENCE_DIR;
  if (dir) {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "transcript.json"), `${JSON.stringify(transcript, null, 2)}\n`);
    writeFileSync(join(dir, "window.json"), `${JSON.stringify(windowRows, null, 2)}\n`);
  }
  for (const close of closers.reverse()) await close();
  controlledClock.restore();
});

// --- The parties' moves ------------------------------------------------------

type Jar = Map<string, string>;
const cookieOf = (jar: Jar) => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
function keep(jar: Jar, res: Response): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}

/**
 * The user's decision at the reference, outside the client: the authorization
 * endpoint opens the pushed request, Bob reviews the rendering in a browser
 * session he logged into just now (mfa) and approves for Alice; the code comes
 * back on the redirect.
 */
async function approve(requestUri: string): Promise<string | undefined> {
  const jar: Jar = new Map();
  let res = await fetch(`${issuer}/auth?${new URLSearchParams({ client_id: AGENT, request_uri: requestUri })}`, { redirect: "manual" });
  keep(jar, res);
  const opened = res.headers.get("location") ?? "";
  if (!opened.includes("/interaction/")) return undefined;
  const uid = opened.split("/interaction/")[1] as string;
  const headers = {
    ...browserApprovalHeaders(sessions, uid, { sub: "bob", acr: "mfa", auth_time: nowS(), subject: "alice" }, cookieOf(jar)),
    "content-type": "application/json",
  };
  const render_revision = await renderedRevision(issuer, uid, headers);
  res = await fetch(`${issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  if (res.status !== 303) return undefined;
  keep(jar, res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieOf(jar) } });
    keep(jar, res);
    location = res.headers.get("location") ?? "";
  }
  return new URL(location).searchParams.get("code") ?? undefined;
}

/**
 * An endpoint access token for reading the Mission Record, as the client
 * obtains one. Its resource indicator is the endpoint the AS publishes: the
 * proxy relinks the endpoint's URL to itself, which is not the endpoint's
 * identifier, so the request names the published one.
 */
async function reader(): Promise<string> {
  const t = await credential({ ...meta, mission_record_endpoint: published.mission_record_endpoint }, AGENT_AUTH, "mission:read");
  expect(t.status, JSON.stringify(t)).toBe(200);
  return `Bearer ${t.access_token}`;
}

/** One piece of work under one Mission for `rs`, run by the fixture client; payments go to `payTo`. */
async function job(rs: string, options: { payTo?: string; max?: number; lifetime?: number } = {}) {
  return work(client(meta, rs, AGENT_AUTH), {
    client_id: AGENT,
    rs: options.payTo ?? rs,
    details: detail(rs, options.max ?? 50000),
    lifetime: options.lifetime ?? 3600,
    approve,
    reader: await reader(),
  });
}
type Job = Awaited<ReturnType<typeof job>>;
/** A work begun: its first token response, which must name its Mission. */
async function begun(rs: string, options: { payTo?: string; max?: number; lifetime?: number } = {}) {
  const w = await job(rs, options);
  const t = await w.begin();
  expect(t.status, JSON.stringify(t)).toBe(200);
  expect(w.phase).toBe("active");
  return { w, t };
}

type DpopKeys = { privateKey: CryptoKey; jwk: JWK };
async function newKeys(): Promise<DpopKeys> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { privateKey: pair.privateKey as CryptoKey, jwk: await exportJWK(pair.publicKey) };
}
const proofOf = (k: DpopKeys, claims: Record<string, unknown>) =>
  new SignJWT(claims).setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: k.jwk }).setIssuedAt().setJti(crypto.randomUUID()).sign(k.privateKey);

/**
 * A test-sent exchange of `subject` for `max` at `rs`, by the fixture client's
 * credentials with a DPoP proof under `k` (one nonce retry): the fixture
 * client itself sends no DPoP.
 */
async function exchangeWithProof(subject: string, rs: string, max: number, k: DpopKeys) {
  const send = async (nonce?: string) =>
    fetch(`${issuer}/token`, {
      method: "POST",
      headers: {
        authorization: AGENT_AUTH,
        "content-type": "application/x-www-form-urlencoded",
        dpop: await proofOf(k, { htu: `${issuer}/token`, htm: "POST", ...(nonce ? { nonce } : {}) }),
      },
      body: new URLSearchParams({
        grant_type: EXCHANGE,
        subject_token_type: access,
        subject_token: subject,
        authorization_details: detail(rs, max),
        resource: rs,
      }),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send(nonce);
  return { status: res.status, ...((await res.json()) as Record<string, unknown>) } as Record<string, unknown> & { status: number };
}

/** A payment of 1 at `rs` with `token`: Bearer, or DPoP with a proof under `k` (test-sent). The status and the challenge. */
async function present(rs: Rs | string, token: string, k?: DpopKeys, amount = 1): Promise<[number, string | null]> {
  const url = typeof rs === "string" ? rs : rs.url;
  const res = k
    ? await fetch(`${url}/pay`, {
        method: "POST",
        headers: {
          authorization: `DPoP ${token}`,
          "content-type": "application/json",
          dpop: await proofOf(k, { htm: "POST", htu: `${url}/pay`, ath: createHash("sha256").update(token).digest("base64url") }),
        },
        body: JSON.stringify({ amount, currency: "USD", merchant: "shop" }),
      })
    : await pay(url, token, amount);
  return [res.status, res.headers.get("www-authenticate")];
}
const statusAt = async (rs: Rs | string, token: string, k?: DpopKeys) => (await present(rs, token, k))[0];

/** The reference's introspection response for `token`, to the payment resources' principal. */
async function introspection(token: string): Promise<Record<string, unknown>> {
  const r = await wire(`${issuer}/introspect`, RS_AUTH, { token });
  expect(r.status).toBe(200);
  const { status: _status, ...body } = r;
  return body;
}

/** An ordinary client-credentials token for `resource`, to a client with no Mission (the reference's test-only path). */
const ordinary = (resource: string) => wire(meta.token_endpoint, basic(PLAIN, PLAIN_SECRET), { grant_type: "client_credentials", resource });

/** The resource's challenge under `scheme`: its attributes, then its metadata location. */
const challengeAs = (scheme: string, rs: Rs, ...attributes: string[]) =>
  `${scheme} ${[...attributes, `resource_metadata="${rs.url}/.well-known/oauth-protected-resource"`].join(", ")}`;
const challenge = (rs: Rs, ...attributes: string[]) => challengeAs("Bearer", rs, ...attributes);

/** The members no Mission token, token response or introspection response here carries. */
function expectNoScope(label: string, value: Record<string, unknown>): void {
  expect(value, `${label}: ${JSON.stringify(value)}`).not.toHaveProperty("scope");
}

// --- The configuration -------------------------------------------------------

describe("the base-only interoperability configuration the fixture runs against (@spec mission-base#metadata, mission-base#exchange, Stage 3 W1a C1, D1422, D1424)", () => {
  it("advertises mission_supported and the exchange grant with no layer or profile member, publishes the payment type's narrowing declaration, and passes the fixture client's discovery check through the recording proxy", () => {
    expect(published.issuer).toBe(issuer);
    expect(published.mission_supported).toBe(true);
    expect(published.grant_types_supported).toContain(EXCHANGE);
    for (const member of LAYER_MEMBERS) expect(published, member).not.toHaveProperty(member);
    expect(published.jwks_uri).toBe(`${issuer}/jwks`);
    expect(published.mission_record_endpoint).toBe(`${issuer}/missions`);
    expect(published.introspection_endpoint).toBe(`${issuer}/introspect`);
    expect(published.authorization_details_types_supported).toContain(PAY);
    // The fixture client reads the same document through the proxy: its own
    // check for a request using only the base's members passes.
    expect(meta.issuer).toBe(issuer);
    expect(declares(meta, "base")).toBe(true);
    expect(declares(meta, "profile")).toBe(false);
    expect(meta.token_endpoint).toBe(`${pxAs.url}/token`);
  });
});

// --- Section 5.3 -------------------------------------------------------------

for (const validation of ["introspect", "local"] as const) {
  const label = validation === "local" ? "local validation" : "introspection";
  describe(`bounded-work Section 5.3 steps 1 to 6 with the fixture client and the fixture resource under ${label}, against the reference authorization server (@spec mission-base#requesting, mission-base#token-response, mission-base#exchange, mission-base#window, mission-base#decision, mission-base#rs-enforcement, Stage 3 W1a C1, D1422, D1424)`, () => {
    let rs: Rs;
    let payTo: string;
    let w1: Job, w2: Job;
    let t1: Record<string, unknown>, t2: Record<string, unknown>;
    let w2Before: Record<string, unknown>;
    let ended = 0;
    let logFrom = 0;
    beforeAll(() => {
      mode = validation;
      rs = validation === "local" ? rsL0 : rsI;
      payTo = validation === "local" ? pxRsL.url : pxRsI.url;
      logFrom = pxAs.log.length;
    });
    afterAll(() => {
      step = "";
    });

    it("step 1: approves W1 and W2 for the same client and subject, each with a live Bearer access token and refresh token valid no later than its Mission's expires_at, carrying the mission claim and the payment entry as approved with no scope member; the resource accepts a payment under each", async () => {
      step = "1";
      ({ w: w1, t: t1 } = await begun(rs.url, { payTo }));
      ({ w: w2, t: t2 } = await begun(rs.url, { payTo }));
      expect(t1.mission_id).not.toBe(t2.mission_id);
      for (const [t, w] of [
        [t1, w1],
        [t2, w2],
      ] as const) {
        expect(t).toMatchObject({ status: 200, token_type: "Bearer", mission_id: w.mission, authorization_details: [entry(rs.url, 50000)] });
        expectNoScope("token response", t);
        expect(t.refresh_token).toEqual(expect.any(String));
        const expiresAt = Date.parse(String(t.mission_expires_at)) / 1000;
        const claims = decodeJwt(String(t.access_token));
        expect(decodeProtectedHeader(String(t.access_token))).toMatchObject({ typ: "at+jwt", alg: "RS256" });
        expect(claims).toMatchObject({ iss: issuer, aud: rs.url, client_id: AGENT, mission: { id: w.mission, issuer }, authorization_details: [entry(rs.url, 50000)] });
        expect(claims).not.toHaveProperty("cnf");
        expectNoScope("access token", claims);
        expect(Number(claims.exp) - Number(claims.iat)).toBe(300);
        expect(Number(claims.exp)).toBeLessThanOrEqual(expiresAt);
        // The refresh token, as the reference introspects it, expires no later than the Mission.
        const rt = await introspection(String(t.refresh_token));
        expect(rt).toMatchObject({ active: true, mission: { id: w.mission, state: "active" } });
        expect(Number(rt.exp)).toBeLessThanOrEqual(expiresAt);
        expect(await w.pay(100)).toEqual({ status: 200 });
      }
      // The same client and the same subject, each with its own record.
      const [c1, c2] = [decodeJwt(String(t1.access_token)), decodeJwt(String(t2.access_token))];
      expect([c1.client_id, c1.sub]).toEqual([c2.client_id, c2.sub]);
      expect(c1.sub).toBe("alice");
      for (const w of [w1, w2]) {
        expect(await record(meta, await reader(), w.mission)).toMatchObject({
          status: 200,
          id: w.mission,
          state: "active",
          authority_set: [entry(rs.url, 50000)],
        });
      }
    });

    it("R7 and R8 before the ending: the resource names W1 from one of its tokens, an auditor verifies that token through the issuer's JWKS and names W1 from mission.id, and the record reads W1 active", async () => {
      step = "R7/R8";
      const paid = await pay(payTo, String(t1.access_token), 1);
      expect(paid.status).toBe(200);
      expect(((await paid.json()) as { mission: Record<string, unknown> }).mission).toMatchObject({ id: w1.mission, issuer });
      const audit = auditor({ issuer, jwks: `${issuer}/jwks`, records: meta.mission_record_endpoint, authorization: await reader() });
      expect(await audit(String(t1.access_token))).toEqual({ verified: true, mission: w1.mission, state: "active", active: true });
      expect(await w1.check()).toMatchObject({ status: 200, id: w1.mission, state: "active" });
      expect(w1.phase).toBe("active");
      w2Before = await record(meta, await reader(), w2.mission);
    });

    it("step 2: a party holding none of W1's credentials, the record operator, ends W1 with 204; R8 after: the record reads W1 terminated with reason revoked, and the auditor, verifying W1's token as history, reports it ended and never active", async () => {
      step = "2";
      ended = nowS();
      expect(await end(meta, OPERATOR_AUTH, w1.mission)).toEqual({ status: 204 });
      const after = await record(meta, await reader(), w1.mission);
      expect(after).toMatchObject({ status: 200, id: w1.mission, state: "terminated", termination: { reason: "revoked" } });
      const audit = auditor({ issuer, jwks: `${issuer}/jwks`, records: meta.mission_record_endpoint, authorization: await reader() });
      expect(await audit(String(t1.access_token))).toEqual({ verified: true, mission: w1.mission, state: "terminated", active: false });
      expect(await record(meta, await reader(), w1.mission)).toEqual(after);
    });

    it("step 3: every issuance path for W1 refuses: the client's refresh gets invalid_grant with mission_error revoked and the client ends the work, and an exchange of W1's unexpired access token gets invalid_request with mission_error revoked; the client sends no further token request for W1", async () => {
      step = "3";
      const refreshed = await w1.renew();
      expect(refreshed).toMatchObject({ status: 400, error: "invalid_grant", mission_error: "revoked" });
      expect(refreshed).not.toHaveProperty("access_token");
      expect(w1.phase).toBe("ended");
      const sent = pxAs.log.length;
      // The client stops: it sends no exchange and no payment for W1.
      expect(await w1.narrow(detail(rs.url, 1))).toEqual({ status: 0 });
      expect(await w1.pay(1)).toEqual({ status: 0 });
      expect(pxAs.log.length).toBe(sent);
      // An exchange of W1's access token while it is unexpired, sent by the test
      // on the client's credentials.
      expect(Number(decodeJwt(String(t1.access_token)).exp)).toBeGreaterThan(nowS());
      const exchanged = await client(meta, rs.url, AGENT_AUTH).exchange(String(t1.access_token), detail(rs.url, 1));
      expect(exchanged).toMatchObject({ status: 400, error: "invalid_request", mission_error: "revoked" });
      expect(exchanged).not.toHaveProperty("access_token");
    });

    it("step 4: W2 continues unaffected: its refresh is issued for W2 with mission_id and mission_expires_at as committed and no scope member, its payment is accepted, and its record reads as before W1 ended", async () => {
      step = "4";
      const r = await w2.renew();
      expect(r).toMatchObject({ status: 200, token_type: "Bearer", mission_id: w2.mission, mission_expires_at: t2.mission_expires_at });
      expectNoScope("refresh response", r);
      expect(w2.phase).toBe("active");
      expect(await w2.pay(1)).toEqual({ status: 200 });
      expect(await record(meta, await reader(), w2.mission)).toEqual(w2Before);
    });

    it(
      `step 5: W1's access token stops being accepted within the acceptance window: under ${validation === "local" ? "local validation it is accepted after the ending until the instant before its exp, and refused at its exp, at most 300 seconds after the ending" : "introspection it is refused at the ending instant, by a fresh introspection response reporting W1 terminated"}`,
      async () => {
        step = "5";
        const exp = Number(decodeJwt(String(t1.access_token)).exp);
        if (validation === "introspect") {
          expect(await present(payTo, String(t1.access_token))).toEqual([401, challenge(rs, 'error="invalid_token"')]);
          expect(nowS() - ended).toBeLessThanOrEqual(1);
          windowRows.push({ section: "5.3", validation, token: "W1 original", lastAccepted: "before the ending", refusedAt: nowS() - ended });
        } else {
          expect(await statusAt(payTo, String(t1.access_token))).toBe(200);
          at(exp - 1);
          expect(await statusAt(payTo, String(t1.access_token))).toBe(200);
          at(exp);
          expect(await present(payTo, String(t1.access_token))).toEqual([401, challenge(rs, 'error="invalid_token"')]);
          expect(exp - ended).toBeLessThanOrEqual(300);
          windowRows.push({ section: "5.3", validation, token: "W1 original", lastAccepted: exp - 1 - ended, refusedAt: exp - ended });
        }
      },
    );

    it("step 6: under W2 the client's exchange for 60000 against the 50000 approval is refused invalid_authorization_details, as are another currency, another merchant and an unknown member; one for 25000 is a Bearer token with no refresh token, and the resource refuses 25001 and accepts 25000 under it; a new approval for 60000 is a new Mission, and W2's record reads the same", async () => {
      step = "6";
      expect(await w2.renew()).toMatchObject({ status: 200, mission_id: w2.mission });
      expect(await w2.narrow(detail(rs.url, 60000))).toMatchObject({ status: 400, error: "invalid_authorization_details" });
      for (const extra of [{ currency: "EUR" }, { merchant: "other" }, { unknown: true }]) {
        expect(await w2.narrow(detail(rs.url, 20000, extra)), JSON.stringify(extra)).toMatchObject({ status: 400, error: "invalid_authorization_details" });
      }
      expect(w2.phase).toBe("active");
      const x = await w2.narrow(detail(rs.url, 25000));
      expect(x).toMatchObject({
        status: 200,
        issued_token_type: access,
        token_type: "Bearer",
        mission_id: w2.mission,
        mission_expires_at: t2.mission_expires_at,
        authorization_details: [entry(rs.url, 25000)],
      });
      expect(x).not.toHaveProperty("refresh_token");
      expectNoScope("exchange response", x);
      const claims = decodeJwt(String(x.access_token));
      expect(claims).toMatchObject({ aud: rs.url, mission: { id: w2.mission, issuer }, authorization_details: [entry(rs.url, 25000)] });
      expect(claims).not.toHaveProperty("cnf");
      expectNoScope("exchanged access token", claims);
      expect(Number(claims.exp)).toBeLessThanOrEqual(Number(decodeJwt(w2.access).exp));
      // Bounded by the presented token: 40000 from the 25000 token is refused.
      expect(await client(meta, rs.url, AGENT_AUTH).exchange(String(x.access_token), detail(rs.url, 40000))).toMatchObject({
        status: 400,
        error: "invalid_authorization_details",
      });
      expect(await present(payTo, String(x.access_token), undefined, 25001)).toEqual([403, challenge(rs, 'error="insufficient_scope"')]);
      expect((await present(payTo, String(x.access_token), undefined, 25000))[0]).toBe(200);
      const before = await record(meta, await reader(), w2.mission);
      const { w: w3 } = await begun(rs.url, { payTo, max: 60000 });
      expect(w3.mission).not.toBe(w2.mission);
      const r3 = await record(meta, await reader(), w3.mission);
      expect((r3.authority_set as Record<string, unknown>[])[0]?.max_minor).toBe(60000);
      expect(await record(meta, await reader(), w2.mission)).toEqual(before);
    });

    it(
      `R9: an ordinary token for W1's resource, issued outside any Mission to a client with none, is refused at the governed payment with ${validation === "local" ? "invalid_token, mission_denial mission_required and the metadata location" : "invalid_token alone, since the reference reports a token without a mission claim inactive at introspection"}; a Mission-bound token there is accepted`,
      async () => {
        step = "R9";
        const plain = await ordinary(rs.url);
        expect(plain).toMatchObject({ status: 200, token_type: "Bearer" });
        const claims = decodeJwt(String(plain.access_token));
        expect(claims).toMatchObject({ aud: rs.url, client_id: PLAIN });
        expect(claims).not.toHaveProperty("mission");
        if (validation === "local") {
          expect(await present(payTo, String(plain.access_token))).toEqual([401, challenge(rs, 'error="invalid_token"', 'mission_denial="mission_required"')]);
        } else {
          expect(await introspection(String(plain.access_token))).toEqual({ active: false });
          expect(await present(payTo, String(plain.access_token))).toEqual([401, challenge(rs, 'error="invalid_token"')]);
        }
        expect(await w2.pay(1)).toEqual({ status: 200 });
      },
    );

    it("the client's requests as the proxy saw them: each pushed request carrying mission_expires_in carries authorization_details, and each exchange names the access-token type as subject_token_type; no Mission token response, access token or introspection response carries scope", () => {
      step = "";
      const sent = pxAs.log.slice(logFrom);
      const pushed = sent.filter((s) => s.path === "/request");
      for (const s of pushed) {
        expect(s.fields.mission_expires_in).toBeDefined();
        expect(s.fields.authorization_details, "a pushed request with mission_expires_in").toEqual(expect.any(String));
        expect(JSON.parse(String(s.fields.authorization_details))).toEqual([expect.objectContaining({ type: PAY })]);
      }
      const exchanges = sent.filter((s) => s.fields.grant_type === EXCHANGE);
      for (const s of exchanges) expect(s.fields.subject_token_type).toBe(access);
      // Each request is checked before the counts, which depend on the steps above.
      expect(pushed.length).toBeGreaterThanOrEqual(3);
      expect(exchanges.length).toBeGreaterThanOrEqual(6);
      const mine = transcript.filter((e) => e.mode === validation && typeof e.response === "object");
      const missionResponses = mine.filter((e) => e.path === "/token" && e.status === 200 && (e.response as Record<string, unknown>).mission_id !== undefined);
      expect(missionResponses.length).toBeGreaterThanOrEqual(6);
      for (const e of missionResponses) expectNoScope(`${e.step} ${e.request.grant_type}`, e.response as Record<string, unknown>);
      const introspected = mine.filter((e) => e.path === "/introspect");
      if (validation === "introspect") expect(introspected.length).toBeGreaterThan(0);
      for (const e of introspected) expectNoScope(`introspection at ${e.step}`, e.response as Record<string, unknown>);
    });
  });
}

// --- The fixture client's own decisions against the reference -------------------

describe("the fixture client's decisions on the reference's responses (@spec mission-base#token-response, mission-base#requesting, Stage 3 W1a C1, D1422, D1424)", () => {
  beforeAll(() => {
    mode = "client";
    step = "";
  });

  it("never uses a first token response from the reference that a proxy has stripped of mission_id: the client requests revocation of its access and refresh tokens at the reference's revocation endpoint, the reference answers unsupported_token_type for the structured access token and revokes the refresh token, which ends the unused Mission with reason revoked; it then reports both tokens inactive, and no payment carries the access token", async () => {
    step = "downgrade";
    const w = await job(rsI.url, { payTo: pxRsI.url });
    const recording = pxAs.control.rewrite;
    pxAs.control.rewrite = (seen, reply) =>
      seen.path === "/token" && seen.fields.grant_type === "authorization_code" && reply.status === 200
        ? json(reply, ({ mission_id: _dropped, ...rest }) => rest)
        : recording?.(seen, reply);
    let t: Record<string, unknown>;
    const from = pxAs.log.length;
    try {
      t = await w.begin();
    } finally {
      pxAs.control.rewrite = recording;
    }
    expect(t).toMatchObject({ status: 200, token_type: "Bearer" });
    expect(t).not.toHaveProperty("mission_id");
    expect(w.phase).toBe("discarded");
    const revoked = pxAs.log.slice(from).filter((s) => `${pxAs.url}${s.path}` === meta.revocation_endpoint);
    // The client attempts both. The reference answers unsupported_token_type
    // (RFC 7009 Section 2.2.1) for a structured JWT access token, and revokes
    // the refresh token: revoking a lineage's refresh token ends its Mission
    // (mission-base#lifecycle).
    expect(revoked.map((s) => [s.fields.token, s.status])).toEqual([
      [t.access_token, 400],
      [t.refresh_token, 200],
    ]);
    const claims = decodeJwt(String(t.access_token));
    const mission = (claims.mission as { id: string }).id;
    expect(transcript.filter((e) => e.step === "downgrade" && e.path === "/token/revocation").map((e) => [e.status, e.response])).toEqual([
      [400, { error: "unsupported_token_type", error_description: expect.any(String) }],
      [200, ""],
    ]);
    expect(Number(claims.exp)).toBeGreaterThan(nowS());
    expect(await introspection(String(t.access_token))).toMatchObject({
      active: false,
      mission: { id: mission, state: "terminated", termination: { reason: "revoked" } },
    });
    expect(await introspection(String(t.refresh_token)), "refresh").toMatchObject({ active: false });
    expect(await record(meta, await reader(), mission)).toMatchObject({ status: 200, id: mission, state: "terminated", termination: { reason: "revoked" } });
    const presented = pxRsI.log.length;
    expect(await w.pay(1)).toEqual({ status: 0 });
    expect(pxRsI.log.length).toBe(presented);
    expect(pxRsI.log.some((s) => s.authorization === `Bearer ${t.access_token}`)).toBe(false);
    step = "";
  });

  it("keeps its grant and stops automatic retries when a proxy rewrites the reference's refusal of a refresh under a suspended Mission to a mission_refusal it does not recognize, while it retries automatically the reference's own suspended; once the Mission is active again an explicit retry refreshes with the grant it kept", async () => {
    const sent = (from: number) => pxAs.log.slice(from).map((s) => s.fields.grant_type ?? s.path);
    // The reference's own reason, which the client knows permits a retry. The
    // configuration serves no suspend operation, so the test reaches it through the kernel.
    const known = await begun(rsL0.url);
    as.kernel.transition(known.w.mission, "suspend");
    let mark = pxAs.log.length;
    expect(await known.w.renew()).toMatchObject({ status: 400, error: "mission_refused", mission_refusal: "suspended" });
    expect(sent(mark)).toEqual(["refresh_token", "refresh_token", "refresh_token"]);
    expect(known.w.phase).toBe("held");
    // The same refusal, rewritten to a reason the client does not recognize.
    const unknown = await begun(rsL0.url);
    as.kernel.transition(unknown.w.mission, "suspend");
    const recording = pxAs.control.rewrite;
    pxAs.control.rewrite = (seen, reply) =>
      seen.fields.grant_type === "refresh_token" && reply.status === 400
        ? json(reply, (b) => ({ ...b, mission_refusal: "example_paused" }))
        : recording?.(seen, reply);
    let refused: Record<string, unknown>;
    let later: Record<string, unknown>[];
    mark = pxAs.log.length;
    try {
      refused = await unknown.w.renew();
      // Nothing automatic follows. The access token it holds stays usable.
      later = [await unknown.w.renew(), await unknown.w.narrow(detail(rsL0.url, 1)), await unknown.w.pay(1)];
    } finally {
      pxAs.control.rewrite = recording;
    }
    expect(sent(mark)).toEqual(["refresh_token"]);
    expect(refused).toMatchObject({ status: 400, error: "mission_refused", mission_refusal: "example_paused" });
    expect(later).toEqual([{ status: 0 }, { status: 0 }, { status: 200 }]);
    expect(unknown.w.phase).toBe("held");
    // The grant is kept: once the Mission is active, an explicit retry refreshes.
    as.kernel.transition(unknown.w.mission, "resume");
    expect(await unknown.w.resume()).toMatchObject({ status: 200, mission_id: unknown.w.mission });
    expect(unknown.w.phase).toBe("active");
  });

  it("treats a Mission Record from the reference that a proxy rewrites to terminated with a reason it does not recognize as an ended Mission: the work ends for good and the client sends nothing more for it to the reference or the resource, while the Mission is still active at the reference", async () => {
    const { w } = await begun(rsI.url, { payTo: pxRsI.url });
    const recording = pxAs.control.rewrite;
    pxAs.control.rewrite = (seen, reply) =>
      seen.method === "GET" && seen.path.startsWith("/missions/")
        ? json(reply, (b) => ({
            ...b,
            state: "terminated",
            termination: { reason: "example_completed", terminated_at: new Date(nowS() * 1000).toISOString() },
          }))
        : recording?.(seen, reply);
    try {
      expect(await w.check()).toMatchObject({ status: 200, state: "terminated", termination: { reason: "example_completed" } });
    } finally {
      pxAs.control.rewrite = recording;
    }
    expect(w.phase).toBe("ended");
    const [asMark, rsMark] = [pxAs.log.length, pxRsI.log.length];
    const later = [await w.check(), await w.pay(1), await w.renew(), await w.narrow(detail(rsI.url, 1))];
    expect(later).toEqual([{ status: 0 }, { status: 0 }, { status: 0 }, { status: 0 }]);
    expect(pxAs.log.slice(asMark)).toEqual([]);
    expect(pxRsI.log.slice(rsMark)).toEqual([]);
    expect(await record(meta, await reader(), w.mission)).toMatchObject({ status: 200, id: w.mission, state: "active" });
  });

  it("acts only on the error code when a proxy rewrites the fixture resource's challenge to a reference token to carry a mission_denial value it does not recognize: with invalid_token it sends the reference the one refresh the bare code gives, with insufficient_scope nothing, and only mission_required sends a new Mission request", async () => {
    const location = `resource_metadata="${rsL0.url}/.well-known/oauth-protected-resource"`;
    // What the client sends the reference after one forged challenge.
    const reaction = async (status: number, params: string) => {
      const { w } = await begun(rsL0.url, { payTo: pxRsL.url });
      const recording = pxRsL.control.rewrite;
      pxRsL.control.rewrite = (seen, reply) =>
        seen.path === "/pay"
          ? { ...reply, status, headers: new Headers({ "www-authenticate": `Bearer ${params}, ${location}` }), body: "" }
          : recording?.(seen, reply);
      const mark = pxAs.log.length;
      try {
        const outcome = await w.pay(1);
        return { outcome, sent: pxAs.log.slice(mark).map((s) => s.fields.grant_type ?? s.path) };
      } finally {
        pxRsL.control.rewrite = recording;
      }
    };
    const bare = await reaction(401, 'error="invalid_token"');
    const unknown = await reaction(401, 'error="invalid_token", mission_denial="example_unknown"');
    const scope = await reaction(403, 'error="insufficient_scope"');
    const scopeUnknown = await reaction(403, 'error="insufficient_scope", mission_denial="example_unknown"');
    const required = await reaction(401, 'error="invalid_token", mission_denial="mission_required"');
    // An unrecognized value: exactly what the error code alone gives.
    expect(unknown.sent).toEqual(bare.sent);
    expect(scopeUnknown.sent).toEqual(scope.sent);
    expect([bare.sent, scope.sent]).toEqual([["refresh_token"], []]);
    expect([unknown.outcome, scopeUnknown.outcome]).toEqual([
      { status: 401, remedy: "refresh" },
      { status: 403, remedy: "none" },
    ]);
    // Control: mission_required sends a new Mission request.
    expect(required.sent).toEqual([new URL(String(meta.pushed_authorization_request_endpoint)).pathname]);
  });
});

// --- Isolation and the acceptance window ------------------------------------

/** The kinds of token measured apart: one a refresh issues, and one a Token Exchange issues, Bearer or DPoP-bound. */
const KINDS = ["original", "exchanged Bearer", "exchanged DPoP-bound"] as const;
type Kind = (typeof KINDS)[number];
type Held = { token: string; key?: DpopKeys; claims: JWTPayload };
/**
 * A token of `kind` for `w`'s Mission at `rs`, minted now: an original one by
 * the client's refresh; an exchanged one from a token the refresh has just
 * issued, by the client's own exchange (Bearer) or by a test-sent exchange
 * with a DPoP proof (DPoP-bound).
 */
async function mint(kind: Kind, w: Job, rs: string): Promise<Held> {
  expect(await w.renew()).toMatchObject({ status: 200, mission_id: w.mission });
  if (kind === "original") return { token: w.access, claims: decodeJwt(w.access) };
  if (kind === "exchanged Bearer") {
    const x = await w.narrow(detail(rs, 25000));
    expect(x).toMatchObject({ status: 200, token_type: "Bearer", issued_token_type: access, mission_id: w.mission });
    expect(x).not.toHaveProperty("refresh_token");
    expectNoScope("Bearer exchange response", x);
    return { token: String(x.access_token), claims: decodeJwt(String(x.access_token)) };
  }
  const key = await newKeys();
  const x = await exchangeWithProof(w.access, rs, 25000, key);
  expect(x).toMatchObject({ status: 200, token_type: "DPoP", issued_token_type: access, mission_id: w.mission });
  expect(x).not.toHaveProperty("refresh_token");
  expectNoScope("DPoP exchange response", x);
  const claims = decodeJwt(String(x.access_token));
  expect(claims.cnf).toEqual({ jkt: await calculateJwkThumbprint(key.jwk) });
  return { token: String(x.access_token), key, claims };
}
const schemeOf = (h: Held) => (h.key ? "DPoP" : "Bearer");

describe("isolation and the acceptance window against the reference, measured on the controlled clock (@spec mission-base#window, mission-base#lifecycle, mission-base#rs-enforcement, Stage 3 W1a C2, D1422, D1424)", () => {
  beforeAll(() => {
    mode = "window";
    step = "";
  });

  it("ending one Mission leaves another of the same client and subject unaffected, and an ordinary non-Mission token at an ungoverned route still accepted and still issued; the client reading the ended Mission's record treats it as ended and sends nothing more for it", async () => {
    const a = await begun(rsI.url);
    const b = await begun(rsI.url);
    const plain = await ordinary(plainRoute.url);
    expect(plain).toMatchObject({ status: 200, token_type: "Bearer" });
    expect(decodeJwt(String(plain.access_token))).not.toHaveProperty("mission");
    const atPlain = async (token: unknown) => (await fetch(`${plainRoute.url}/`, { headers: { authorization: `Bearer ${token}` } })).status;
    expect(await atPlain(plain.access_token)).toBe(200);
    const endpointToken = await reader();
    expect(await a.w.pay(1)).toEqual({ status: 200 });
    expect(await b.w.pay(1)).toEqual({ status: 200 });
    expect(await end(meta, OPERATOR_AUTH, a.w.mission)).toEqual({ status: 204 });
    expect(await statusAt(rsI, a.w.access)).toBe(401);
    // The client learns the ending from the record and stops for good.
    expect(await a.w.check()).toMatchObject({ status: 200, state: "terminated", termination: { reason: "revoked" } });
    expect(a.w.phase).toBe("ended");
    const sent = pxAs.log.length;
    expect(await a.w.renew()).toEqual({ status: 0 });
    expect(await a.w.narrow(detail(rsI.url, 1))).toEqual({ status: 0 });
    expect(pxAs.log.length).toBe(sent);
    // The other Mission: payment, refresh, exchange and its record.
    expect(await b.w.pay(1)).toEqual({ status: 200 });
    expect(await b.w.renew()).toMatchObject({ status: 200, mission_id: b.w.mission });
    expect(await b.w.narrow(detail(rsI.url, 25000))).toMatchObject({ status: 200, mission_id: b.w.mission });
    expect(await b.w.pay(1)).toEqual({ status: 200 });
    expect(await record(meta, endpointToken, b.w.mission)).toMatchObject({ status: 200, state: "active" });
    // Ordinary access: the token held before the ending, and a new one.
    expect(await atPlain(plain.access_token)).toBe(200);
    const again = await ordinary(plainRoute.url);
    expect(again.status).toBe(200);
    expect(await atPlain(again.access_token)).toBe(200);
  });

  for (const kind of KINDS) {
    it(`the ${kind} token: accepted just before the ending under local validation and introspection; refused by a fresh introspection response at the ending instant; under local validation accepted at the ending and at the last second before its exp, and refused at its exp, no more than 300 seconds after the ending`, async () => {
      const local = await begun(rsL0.url);
      const intro = await begun(rsI.url);
      freshSecond();
      const l = await mint(kind, local.w, rsL0.url);
      const i = await mint(kind, intro.w, rsI.url);
      expect(await statusAt(rsL0, l.token, l.key)).toBe(200);
      expect(await statusAt(rsI, i.token, i.key)).toBe(200);
      if (kind === "exchanged DPoP-bound") {
        // Presented as Bearer, a DPoP-bound token is not validated: invalid_token alone.
        expect(await present(rsL0, l.token)).toEqual([401, challenge(rsL0, 'error="invalid_token"')]);
        expect(await present(rsI, i.token)).toEqual([401, challenge(rsI, 'error="invalid_token"')]);
      }
      expect(await end(meta, OPERATOR_AUTH, local.w.mission)).toEqual({ status: 204 });
      expect(await end(meta, OPERATOR_AUTH, intro.w.mission)).toEqual({ status: 204 });
      const ended = nowS();
      expect(await present(rsI, i.token, i.key)).toEqual([401, challengeAs(schemeOf(i), rsI, 'error="invalid_token"')]);
      const refusedByIntrospection = nowS() - ended;
      expect(refusedByIntrospection).toBeLessThanOrEqual(1);
      expect(await statusAt(rsL0, l.token, l.key)).toBe(200);
      const exp = Number(l.claims.exp);
      at(exp - 1);
      expect(await statusAt(rsL0, l.token, l.key)).toBe(200);
      at(exp);
      expect(await present(rsL0, l.token, l.key)).toEqual([401, challengeAs(schemeOf(l), rsL0, 'error="invalid_token"')]);
      expect(exp - ended).toBeLessThanOrEqual(300);
      windowRows.push({
        kind,
        local: { iat: Number(l.claims.iat) - ended, exp: exp - ended, lastAccepted: exp - 1 - ended, refusedAt: exp - ended, lifetime: exp - Number(l.claims.iat) },
        introspection: { acceptedBefore: true, refusedAt: refusedByIntrospection },
      });
    });
  }

  it("the earlier expires_at: the original token and each exchanged one carry an exp the reference pins to the last whole second at or before the Mission's expires_at, and the resource accepts each the second before its exp and refuses it from its exp, under local validation and from a cached introspection response it reuses without a further call", async () => {
    const local = await begun(rsL0.url, { lifetime: 120 });
    const cached = await begun(rsE.url, { lifetime: 120 });
    const held: { rs: Rs; kind: Kind; h: Held; until: number }[] = [];
    for (const [rs, m] of [
      [rsL0, local],
      [rsE, cached],
    ] as const) {
      // The Mission's expires_at, in milliseconds as the record states it.
      const until = Date.parse(String(m.t.mission_expires_at));
      for (const kind of KINDS) {
        const h = await mint(kind, m.w, rs.url);
        // Whole seconds remaining, so exp is expires_at's second or the one before it.
        expect(Number(h.claims.exp) * 1000).toBeLessThanOrEqual(until);
        expect(Number(h.claims.exp)).toBeGreaterThanOrEqual(Math.floor(until / 1000) - 1);
        expect(Number(h.claims.exp) - Number(h.claims.iat)).toBeLessThan(300);
        expect(await statusAt(rs, h.token, h.key)).toBe(200);
        held.push({ rs, kind, h, until });
      }
    }
    const calls = pxE.log.length;
    const boundaries = [...new Set(held.map(({ h }) => Number(h.claims.exp)))].sort((a, b) => a - b);
    at(boundaries[0]! - 1);
    for (const { rs, h } of held) expect(await statusAt(rs, h.token, h.key)).toBe(200);
    for (const e of boundaries) {
      at(e);
      for (const { rs, h } of held) {
        if (Number(h.claims.exp) <= e) expect(await present(rs, h.token, h.key)).toEqual([401, challengeAs(schemeOf(h), rs, 'error="invalid_token"')]);
        else expect(await statusAt(rs, h.token, h.key)).toBe(200);
      }
    }
    // The cached responses answered: no introspection call since they were cached.
    expect(pxE.log.length).toBe(calls);
    for (const { rs, kind, h, until } of held) {
      windowRows.push({
        boundary: "expires_at",
        kind,
        validation: rs === rsE ? "cached introspection (300 s)" : "local",
        expiresAtMs: until - Number(h.claims.iat) * 1000,
        exp: Number(h.claims.exp) - Number(h.claims.iat),
        lastAccepted: Number(h.claims.exp) - 1 - Number(h.claims.iat),
        refusedAt: Number(h.claims.exp) - Number(h.claims.iat),
      });
    }
  });

  it("after the resource learns the ending from the reference: a resource reusing cached introspection responses refuses the original and both exchanged tokens at once, though each cached response is within its age bound, once a fresh response for another token of the Mission reports it terminated; past its age bound a cached response gives way to a fresh inactive one", async () => {
    const m = await begun(rsC.url);
    const cachedAt = freshSecond();
    const held = [];
    for (const kind of KINDS) held.push(await mint(kind, m.w, rsC.url));
    // Another token of the Mission, never presented.
    expect(await m.w.renew()).toMatchObject({ status: 200 });
    const unseen = m.w.access;
    for (const h of held) expect(await statusAt(rsC, h.token, h.key)).toBe(200);
    expect(await end(meta, OPERATOR_AUTH, m.w.mission)).toEqual({ status: 204 });
    const ended = nowS();
    // Before it learns, the cached responses answer within their bound.
    for (const h of held) expect(await statusAt(rsC, h.token, h.key)).toBe(200);
    // A fresh response, for the token it has not seen, reports the Mission terminated.
    expect(await present(rsC, unseen)).toEqual([401, challenge(rsC, 'error="invalid_token"')]);
    const learned = nowS();
    for (const h of held) expect(await present(rsC, h.token, h.key)).toEqual([401, challengeAs(schemeOf(h), rsC, 'error="invalid_token"')]);
    expect(nowS() - cachedAt).toBeLessThan(60);
    windowRows.push({ boundary: "after the resource learns", validation: "cached introspection", cachedAt: cachedAt - ended, learnedAt: learned - ended, refusedAt: nowS() - ended, kinds: KINDS });
    // Past the cache's bound, a fresh inactive response refuses the token it had cached.
    const n = await begun(rsC.url);
    const observed = freshSecond();
    expect(await statusAt(rsC, n.w.access)).toBe(200);
    expect(await end(meta, OPERATOR_AUTH, n.w.mission)).toEqual({ status: 204 });
    at(observed + 59);
    expect(await statusAt(rsC, n.w.access)).toBe(200);
    at(observed + 60);
    expect(await present(rsC, n.w.access)).toEqual([401, challenge(rsC, 'error="invalid_token"')]);
  });

  it("a resource reusing cached introspection responses learns a suspension from the reference's fresh response for another token of the Mission: it refuses the cached token while the Mission is suspended, though its cached response is within the age bound, and relies on it again once a fresh response reports the Mission active", async () => {
    const m = await begun(rsC.url);
    freshSecond();
    const cached = m.w.access;
    expect(await statusAt(rsC, cached)).toBe(200);
    expect(await m.w.renew()).toMatchObject({ status: 200, mission_id: m.w.mission });
    const other = m.w.access;
    // The reference serves no suspend operation in this configuration, so the
    // test reaches it through the kernel.
    as.kernel.transition(m.w.mission, "suspend");
    expect(await statusAt(rsC, cached)).toBe(200);
    expect(await present(rsC, other)).toEqual([401, challenge(rsC, 'error="invalid_token"')]);
    expect(await present(rsC, cached)).toEqual([401, challenge(rsC, 'error="invalid_token"')]);
    as.kernel.transition(m.w.mission, "resume");
    expect(await statusAt(rsC, other)).toBe(200);
    expect(await statusAt(rsC, cached)).toBe(200);
  });

  it("introspection failure with no usable cached observation: the original and both exchanged tokens are refused while the reference's introspection endpoint answers 503; once it answers they are accepted, and in a later outage a cached response serves to the second before its age bound and not at it", async () => {
    const m = await begun(rsC.url);
    const held = [];
    for (const kind of KINDS) held.push(await mint(kind, m.w, rsC.url));
    const outage = (_seen: Seen, _reply: Reply): Reply | undefined => ({ status: 503, headers: new Headers(), body: "" });
    pxC.control.rewrite = outage;
    try {
      for (const h of held) expect(await present(rsC, h.token, h.key)).toEqual([401, challengeAs(schemeOf(h), rsC, 'error="invalid_token"')]);
      pxC.control.rewrite = undefined;
      const observed = freshSecond();
      for (const h of held) expect(await statusAt(rsC, h.token, h.key)).toBe(200);
      pxC.control.rewrite = outage;
      at(observed + 59);
      for (const h of held) expect(await statusAt(rsC, h.token, h.key)).toBe(200);
      at(observed + 60);
      for (const h of held) expect(await statusAt(rsC, h.token, h.key)).toBe(401);
      windowRows.push({ boundary: "introspection failure", validation: "introspection, cache 60 s", nothingCached: 401, cachedUntil: 59, refusedAt: 60 });
    } finally {
      pxC.control.rewrite = undefined;
    }
  });

  it("no expiry leeway on the exact clock: a 300-second original token, and a shorter-lived token issued by exchange late in its subject token's life, are each accepted until their exp and refused at it, never past iat plus the window (D1438)", async () => {
    const t = await begun(rsL0.url);
    const start = freshSecond();
    const full = await mint("original", t.w, rsL0.url);
    expect(Number(full.claims.exp) - Number(full.claims.iat)).toBe(300);
    at(start + 100);
    const x = await t.w.narrow(detail(rsL0.url, 25000));
    expect(x).toMatchObject({ status: 200, token_type: "Bearer" });
    const short = decodeJwt(String(x.access_token));
    // Its expiry is its subject token's: a shorter lifetime, not a fresh interval.
    const exp = Number(full.claims.exp);
    expect(Number(short.exp)).toBe(exp);
    const lifetime = exp - Number(short.iat);
    expect(lifetime).toBeLessThan(300);
    at(exp - 1);
    expect(await statusAt(rsL0, full.token)).toBe(200);
    expect(await statusAt(rsL0, String(x.access_token))).toBe(200);
    at(exp);
    expect(await statusAt(rsL0, full.token)).toBe(401);
    expect(await statusAt(rsL0, String(x.access_token))).toBe(401);
    windowRows.push({
      boundary: "no expiry leeway, exact clock",
      original: { lifetime: 300, lastAccepted: 299, refusedAt: 300 },
      exchangedLate: { lifetime, lastAccepted: lifetime - 1, refusedAt: lifetime },
    });
  });

  // Before D1438 the fixture applied a configured clock tolerance up to the
  // window less the token's lifetime. On an exact clock, 30 and 280 seconds of
  // it accepted each token of a 120-second Mission to 28 and 179 seconds past
  // the Mission's expires_at (3e169dd1d). That formula is now a mutant this
  // test kills.
  it("no expiry leeway under each clock: on the shared clock no locally validating resource accepts a token at or after its exp, which the reference keeps no later than the Mission's expires_at; an exact clock, a corrected fast or slow clock and a slow clock with only a bound refuse at exp, or as much earlier as the remaining uncertainty requires; a fast clock with only a bound refuses that much earlier; a clock nothing bounds refuses from issuance; for 300-second tokens and for an earlier Mission expiry, original and exchanged, Bearer and DPoP-bound (D1438)", async () => {
    const configs: Clock[] = [{ name: "exact", skew: 0, correction: 0, uncertainty: 0, rs: rsL0 }, ...clocked];
    const missions = [
      ["300-second tokens", 3600],
      ["earlier Mission expiry", 120],
    ] as const;
    type Case = { c: Clock; mission: string; kind: Kind; h: Held; until: number; w: Job };
    const cases: Case[] = [];
    for (const c of configs)
      for (const [mission, lifetime] of missions) {
        const m = await begun(c.rs.url, { lifetime });
        const until = Date.parse(String(m.t.mission_expires_at));
        for (const kind of KINDS) {
          const h = await mint(kind, m.w, c.rs.url);
          expect(Number(h.claims.exp) * 1000).toBeLessThanOrEqual(until);
          cases.push({ c, mission, kind, h, until, w: m.w });
        }
      }
    const issued = nowS();
    // The first second on the shared clock at which a resource refuses: the
    // token's exp, less how far the corrected clock runs ahead, less the
    // uncertainty. Where nothing bounds the uncertainty, from issuance.
    const refusedFrom = ({ c, h }: Case) =>
      c.uncertainty === null ? issued : Number(h.claims.exp) - (c.skew + c.correction) - c.uncertainty;
    const probes: { second: number; k: Case; accepted: boolean }[] = [];
    for (const k of cases) {
      const exp = Number(k.h.claims.exp);
      const from = refusedFrom(k);
      expect(from, `${k.c.name} ${k.mission} ${k.kind}`).toBeLessThanOrEqual(exp);
      if (k.c.uncertainty !== null) probes.push({ second: from - 1, k, accepted: true });
      probes.push({ second: from, k, accepted: false });
      if (from < exp) probes.push({ second: exp, k, accepted: false });
    }
    probes.sort((a, b) => a.second - b.second);
    for (const { second, k, accepted } of probes) {
      at(second);
      const label = `${k.c.name}, ${k.mission}, ${k.kind}, at iat+${second - Number(k.h.claims.iat)}`;
      if (accepted) expect(await statusAt(k.c.rs, k.h.token, k.h.key), label).toBe(200);
      else expect(await present(k.c.rs, k.h.token, k.h.key), label).toEqual([401, challengeAs(schemeOf(k.h), k.c.rs, 'error="invalid_token"')]);
    }
    // Each earlier-expiring Mission has passed its expires_at: the reference issues nothing more.
    for (const w of new Set(cases.filter((k) => k.mission === "earlier Mission expiry").map((k) => k.w))) {
      expect(nowS() * 1000).toBeGreaterThanOrEqual(Math.max(...cases.filter((k) => k.w === w).map((k) => k.until)));
      expect(await w.renew()).toMatchObject({ status: 400, error: "invalid_grant", mission_error: "expired" });
    }
    for (const k of cases) {
      const iat = Number(k.h.claims.iat);
      const from = refusedFrom(k);
      windowRows.push({
        boundary: "no expiry leeway",
        clock: k.c.name,
        mission: k.mission,
        kind: k.kind,
        exp: Number(k.h.claims.exp) - iat,
        expiresAtMs: k.until - iat * 1000,
        lastAccepted: k.c.uncertainty === null ? "none" : from - 1 - iat,
        refusedAt: from - iat,
      });
    }
  });

  it("reports at introspection, by default and on no option, a token of a suspended or an ended Mission as active false with the Mission's state, and its termination once ended; the introspecting resource relies on neither, relies again once the Mission is active, and the client pauses and then ends the work", async () => {
    const m = await begun(rsI.url);
    const token = m.w.access;
    const id = m.w.mission;
    expect(await statusAt(rsI, token)).toBe(200);
    // Suspension: the reference serves no suspend operation in this
    // configuration, so the test reaches it through the kernel.
    as.kernel.transition(id, "suspend");
    expect(await introspection(token)).toEqual({
      active: false,
      mission: { id, issuer, state: "suspended", version: expect.any(Number), fresh_until: expect.any(String) },
    });
    expect(await present(rsI, token)).toEqual([401, challenge(rsI, 'error="invalid_token"')]);
    expect(await m.w.check()).toMatchObject({ status: 200, state: "suspended" });
    expect(m.w.phase).toBe("paused");
    as.kernel.transition(id, "resume");
    expect(await statusAt(rsI, token)).toBe(200);
    expect(await m.w.check()).toMatchObject({ status: 200, state: "active" });
    expect(m.w.phase).toBe("active");
    expect(await end(meta, OPERATOR_AUTH, id)).toEqual({ status: 204 });
    expect(await introspection(token)).toEqual({
      active: false,
      mission: {
        id,
        issuer,
        state: "terminated",
        termination: { reason: "revoked", terminated_at: expect.any(String), version: expect.any(Number) },
        version: expect.any(Number),
        fresh_until: expect.any(String),
      },
    });
    expect(await present(rsI, token)).toEqual([401, challenge(rsI, 'error="invalid_token"')]);
    expect(await m.w.check()).toMatchObject({ status: 200, state: "terminated" });
    expect(m.w.phase).toBe("ended");
  });

  it("relies on no Mission that the reference's fresh introspection response, rewritten by a proxy, reports in a state it does not recognize: it refuses that token and a cached token of the same Mission, though the cached response is within its age bound, and relies on both again once a later response reports the Mission active", async () => {
    const m = await begun(rsC.url);
    freshSecond();
    const cached = m.w.access;
    expect(await statusAt(rsC, cached)).toBe(200);
    expect(await m.w.renew()).toMatchObject({ status: 200, mission_id: m.w.mission });
    const other = m.w.access;
    pxC.control.rewrite = (seen, reply) =>
      seen.path === "/introspect" && seen.fields.token === other
        ? json(reply, (b) => ({ ...b, mission: { ...(b.mission as Record<string, unknown>), state: "example_paused" } }))
        : undefined;
    try {
      expect(await present(rsC, other)).toEqual([401, challenge(rsC, 'error="invalid_token"')]);
      expect(await present(rsC, cached)).toEqual([401, challenge(rsC, 'error="invalid_token"')]);
    } finally {
      pxC.control.rewrite = undefined;
    }
    expect(await introspection(other)).toMatchObject({ active: true, mission: { id: m.w.mission, state: "active" } });
    freshSecond();
    expect(await statusAt(rsC, other)).toBe(200);
    expect(await statusAt(rsC, cached)).toBe(200);
  });

  it("an authorization server clock behind the resource's ages each introspection response it dates: dated beyond the age bound before the resource's request, a fresh response reporting the Mission active establishes nothing, and the original and both exchanged tokens are refused at once; dated 50 seconds before, it is reused to the 9th second and, in an outage, not at the 10th", async () => {
    const m = await begun(rsC.url);
    const held = [];
    for (const kind of KINDS) held.push(await mint(kind, m.w, rsC.url));
    // The reference's own Date reads another clock than the controlled one; the proxy restates it.
    const behind =
      (seconds: number) =>
      (seen: Seen, reply: Reply): Reply | undefined => {
        if (seen.path !== "/introspect") return undefined;
        const headers = new Headers(reply.headers);
        headers.set("date", new Date((nowS() - seconds) * 1000).toUTCString());
        return { ...reply, headers };
      };
    const outage = (_seen: Seen, _reply: Reply): Reply | undefined => ({ status: 503, headers: new Headers(), body: "" });
    try {
      pxC.control.rewrite = behind(120);
      freshSecond();
      for (const h of held) {
        expect(await introspection(h.token)).toMatchObject({ active: true, mission: { id: m.w.mission, state: "active" } });
        expect(await present(rsC, h.token, h.key)).toEqual([401, challengeAs(schemeOf(h), rsC, 'error="invalid_token"')]);
      }
      pxC.control.rewrite = behind(50);
      const observed = freshSecond();
      for (const h of held) expect(await statusAt(rsC, h.token, h.key)).toBe(200);
      pxC.control.rewrite = outage;
      at(observed + 9);
      for (const h of held) expect(await statusAt(rsC, h.token, h.key)).toBe(200);
      at(observed + 10);
      for (const h of held) expect(await present(rsC, h.token, h.key)).toEqual([401, challengeAs(schemeOf(h), rsC, 'error="invalid_token"')]);
      windowRows.push({
        boundary: "authorization server clock behind",
        validation: "introspection, cache 60 s",
        datedBehind120: 401,
        datedBehind50: { cachedUntil: 9, refusedAt: 10 },
        kinds: KINDS,
      });
    } finally {
      pxC.control.rewrite = undefined;
    }
  });
});

// --- Authenticated resource metadata -----------------------------------------

describe("authenticated resource metadata at the reference, with the fixture's resources (@spec mission-base#governed, D1422 item 6, Stage 3 W1a C3)", () => {
  beforeAll(() => {
    mode = "metadata";
    step = "";
  });

  it("authenticated metadata declaring mission_required true, the governing resource's own, refuses an ordinary token for it invalid_target with the governed-resource refusal, while a Mission-bound token for it is issued and accepted there", async () => {
    const prm = (await (await fetch(`${rsGov.url}/.well-known/oauth-protected-resource`)).json()) as Record<string, unknown>;
    expect(prm).toMatchObject({ resource: rsGov.url, mission_required: true, authorization_servers: [issuer] });
    const refused = await ordinary(rsGov.url);
    expect(refused).toEqual({ status: 400, error: "invalid_target", error_description: governedResourceRefusal(rsGov.url) });
    const { w } = await begun(rsGov.url);
    expect(decodeJwt(w.access)).toMatchObject({ aud: rsGov.url, mission: { id: w.mission, issuer } });
    expect(await w.pay(1)).toEqual({ status: 200 });
  });

  it("metadata setting mission_required false, or omitting it, leaves the deployment's governed classification in force: an ordinary token for either resource is refused invalid_target; false metadata on a resource the deployment does not classify governs nothing", async () => {
    for (const resource of [CLASSIFIED_FALSE, CLASSIFIED_OMITS]) {
      expect(await ordinary(resource), resource).toEqual({ status: 400, error: "invalid_target", error_description: governedResourceRefusal(resource) });
    }
    const issued = await ordinary(METADATA_FALSE);
    expect(issued).toMatchObject({ status: 200, token_type: "Bearer" });
    expect(decodeJwt(String(issued.access_token))).toMatchObject({ aud: METADATA_FALSE });
  });

  it("metadata bound to another identifier establishes nothing for the resource: the misbound resource's own mission_required true, held under its identifier with a trailing slash, governs only that identifier; an ordinary token is issued for the resource itself, and the resource still refuses it at its governed payment", async () => {
    const prm = (await (await fetch(`${rsMis.url}/.well-known/oauth-protected-resource`)).json()) as Record<string, unknown>;
    expect(prm).toMatchObject({ resource: rsMis.url, mission_required: true });
    expect(await ordinary(`${rsMis.url}/`)).toEqual({
      status: 400,
      error: "invalid_target",
      error_description: governedResourceRefusal(`${rsMis.url}/`),
    });
    const issued = await ordinary(rsMis.url);
    expect(issued).toMatchObject({ status: 200, token_type: "Bearer" });
    const claims = decodeJwt(String(issued.access_token));
    expect(claims).toMatchObject({ aud: rsMis.url, client_id: PLAIN });
    expect(claims).not.toHaveProperty("mission");
    expect(await present(rsMis, String(issued.access_token))).toEqual([
      401,
      challenge(rsMis, 'error="invalid_token"', 'mission_denial="mission_required"'),
    ]);
  });
});

describe("historical approval against a current resource policy, at the reference (@spec mission-base#decision, Stage 3 W1a closeout, D1435 call 2)", () => {
  it("with the Mission active, the resource's withdrawal of the approved merchant refuses the payment with insufficient_scope while the token still verifies, the auditor still reads the Mission active, a refresh still issues and is refused too, and the Mission Record is unchanged; restoring the admission accepts the same token", async () => {
    const { w, t } = await begun(rsPolicy.url);
    const token = String(t.access_token);
    expect(await w.pay(1)).toEqual({ status: 200 });
    const audit = auditor({ issuer, jwks: `${issuer}/jwks`, records: meta.mission_record_endpoint, authorization: await reader() });
    const verified = { verified: true, mission: w.mission, state: "active", active: true };
    expect(await audit(token)).toEqual(verified);
    const before = await record(meta, await reader(), w.mission);
    expect(before).toMatchObject({ status: 200, id: w.mission, state: "active", authority_set: [entry(rsPolicy.url, 50000)] });
    // The resource's own policy changes while the Mission is active: it now
    // admits another merchant only. Nothing at the AS changes.
    admitted.splice(0, admitted.length, "market");
    try {
      // The historical approval still verifies, and the Mission is active.
      expect(await audit(token)).toEqual(verified);
      expect(await introspection(token)).toMatchObject({ active: true });
      // The operation it approved is refused under the current policy, as a
      // valid token without sufficient authority, not as an invalid one.
      expect(await present(rsPolicy, token)).toEqual([403, challenge(rsPolicy, 'error="insufficient_scope"')]);
      expect(await w.pay(1)).toEqual({ status: 403, remedy: "none" });
      expect(w.phase).toBe("active");
      // The Mission still issues; the refreshed token carries the same
      // approval and is refused the same way.
      const r = await w.renew();
      expect(r).toMatchObject({ status: 200, mission_id: w.mission });
      expect(await present(rsPolicy, String(r.access_token))).toEqual([403, challenge(rsPolicy, 'error="insufficient_scope"')]);
      // The historical decision is unchanged.
      expect(await audit(token)).toEqual(verified);
      expect(await record(meta, await reader(), w.mission)).toEqual(before);
    } finally {
      admitted.splice(0, admitted.length, "shop");
    }
    // The refusal came from the policy: with the admission restored, the same
    // token is accepted again.
    expect(await statusAt(rsPolicy, token)).toBe(200);
  });
});
