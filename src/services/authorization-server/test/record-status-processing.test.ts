/**
 * @spec status#mission-status-processing, status#mission-status-request,
 * status#security-considerations (W2 route retirement slice 2, D1441, D1443):
 * the signed Mission Status read at the Mission Record endpoint, in the
 * Status draft's processing order.
 *
 * 1. The token and its scope: no credential 401, an invalid token 401, a
 *    token without `mission:read` 403.
 * 2. The request syntax: a malformed `Mission-Nonce` or `Mission-Audience`,
 *    a repeated field, a body or a query is `invalid_request`.
 * 3. Authorization: the reader's grant, the Mission, and the requested
 *    audience, which the record grant must list for that caller (never by
 *    equality with its `client_id`); every failure is the unknown-identifier
 *    404.
 * 4. The read, signed.
 *
 * Before step 3 every refusal is the same for a known and an unknown Mission,
 * and no Mission is read. The per-consumer limit falls between steps 2 and 3.
 * Every refusal body carries `error` and `error_description`, and echoes the
 * request's `Mission-Nonce` exactly when it is well formed.
 *
 * Only a credential that cannot be read as one (a repeated or combined
 * `Authorization` field) is refused before step 1; record-conditional-
 * revocation witnesses that.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type IncomingHttpHeaders, request, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { createLocalJWKSet, type CryptoKey, decodeJwt, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type BuiltAs, buildAuthorizationServer, createChildMission, MISSION_STATUS_SCOPE } from "../src/index.js";
import type { MissionRecord } from "../src/kernel/types.js";
import { renderedRevision, TEST_APPROVAL_PRINCIPALS, trustedApprovalHeaders } from "./approval-fixture.js";
import { CLIENT_ASSERTION_TYPE, type LifecycleTestClient, lifecycleClientAssertion, newLifecycleClient } from "./lifecycle-endpoint.helper.js";

const CLIENT = "ap-agent";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SIGNED = "application/mission-status-response+jwt";
const FIXED_MS = Date.parse("2026-11-02T12:00:00Z");
/** The per-consumer limit on the rate-limited server. */
const LIMIT = 2;

type Json = Record<string, unknown>;

interface Composition {
  as: BuiltAs;
  server: Server;
  issuer: string;
  agentKey: CryptoKey;
}

/** Holds `mission:read` for RESOURCE and the Status read grant. */
let reader: LifecycleTestClient;
/** A second reader, for the per-consumer limit. */
let other: LifecycleTestClient;
/** Holds `mission:read` for RESOURCE and no Status read grant: it reads only its own Missions, and it owns none. */
let unauthorized: LifecycleTestClient;
/** Holds `mission:read` for RESOURCE and the Status read grant, covering only Missions whose Subject is carol. */
let covered: LifecycleTestClient;
/** An operator owning another client's Missions only. */
const ELSEWHERE = { id: "elsewhere", secret: crypto.randomUUID(), owners: ["another-client"] };
let main: Composition;
let limited: Composition;

async function compose(missionStatusRateLimit: { requests: number; windowSeconds: number }): Promise<Composition> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const as = await buildAuthorizationServer({
    issuer,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    testClients: [reader.metadata, other.metadata, unauthorized.metadata, covered.metadata],
    lifecycleClientGrants: {
      // The Mission's own client holds the Status read grant, covering every
      // Mission, so its reads may name an audience (D1460 R-F1).
      [CLIENT]: [MISSION_STATUS_SCOPE],
      [reader.clientId]: [MISSION_STATUS_SCOPE],
      [other.clientId]: [MISSION_STATUS_SCOPE],
      [covered.clientId]: { grants: [MISSION_STATUS_SCOPE], missions: { subjects: [{ iss: issuer, sub: "carol" }] } },
    },
    missionStatusRateLimit,
    now: () => new Date(FIXED_MS),
    missionRecords: {
      clients: [
        { id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE], exclusiveControl: true },
        { id: reader.clientId, scopes: ["mission:read"], audiences: [RESOURCE] },
        { id: other.clientId, scopes: ["mission:read"], audiences: [RESOURCE] },
        { id: unauthorized.clientId, scopes: ["mission:read"], audiences: [RESOURCE] },
        { id: covered.clientId, scopes: ["mission:read"], audiences: [RESOURCE] },
      ],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }, ELSEWHERE],
    },
  });
  server.on("request", as.provider.callback());
  return { as, server, issuer, agentKey: (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey };
}

beforeAll(async () => {
  for (const name of ["reader", "other", "unauthorized", "covered"]) {
    const client = await newLifecycleClient(`processing-${name}`);
    client.metadata = { ...client.metadata, grant_types: ["client_credentials"] };
    if (name === "reader") reader = client;
    else if (name === "other") other = client;
    else if (name === "unauthorized") unauthorized = client;
    else covered = client;
  }
  main = await compose({ requests: 100_000, windowSeconds: 60 });
  limited = await compose({ requests: LIMIT, windowSeconds: 60 });
});

afterAll(() => {
  for (const c of [main, limited]) {
    c?.server.closeAllConnections();
    c?.server.close();
  }
  controlledClock.restore();
});

function mission(c: Composition): MissionRecord {
  return c.as.kernel.approve({
    intent: { goal: "Reconcile Q3 invoices", target_resources: [RESOURCE], expires_at: new Date(FIXED_MS + 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z") },
    subject: { iss: c.issuer, sub: "alice" },
    approver: { iss: c.issuer, sub: "bob" },
    clientId: CLIENT,
    approvalEventId: `apev_${crypto.randomUUID()}`,
  });
}

/** A client assertion for the Mission's own client, `ap-agent`. */
function ownerAssertion(c: Composition): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(c.issuer)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(c.agentKey);
}

/** An endpoint token for `client` (the Mission's own client when "owner") with exactly `scope`. */
async function token(c: Composition, client: LifecycleTestClient | "owner", scope = "mission:read"): Promise<string> {
  const assertion = client === "owner" ? await ownerAssertion(c) : await lifecycleClientAssertion(c.issuer, client, { typ: null });
  const res = await fetch(`${c.issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({ grant_type: "client_credentials", resource: `${c.issuer}/missions`, scope, client_assertion: assertion, client_assertion_type: CLIENT_ASSERTION_TYPE }),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return `Bearer ${String(body.access_token)}`;
}

interface Answer {
  status: number;
  text: string;
  headers: IncomingHttpHeaders;
}

/** A raw request: a header given as an array is sent as that many field lines; a body is sent as given. */
function raw(url: string, headers: Record<string, string | string[]>, body?: string, method = "GET"): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = request(url, { method, headers }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => {
        text += chunk;
      });
      res.on("end", () => resolve({ status: res.statusCode as number, text, headers: res.headers }));
    });
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

const nonce = (): string => crypto.randomUUID().replaceAll("-", "");
const url = (c: Composition, id: string, query = "") => `${c.issuer}/missions/${encodeURIComponent(id)}${query}`;

/** The response a caller can observe, with the request's nonce removed from the body. */
function observable(a: Answer): Json {
  const { nonce: _n, ...body } = a.text ? (JSON.parse(a.text) as Json) : {};
  return {
    status: a.status,
    body,
    contentType: a.headers["content-type"],
    cacheControl: a.headers["cache-control"],
    challenge: a.headers["www-authenticate"],
  };
}

describe("the signed Status read at the Mission Record endpoint, in the Status draft's processing order (@spec status#mission-status-processing, W2 slice 2, D1441, D1443)", () => {
  it("refuses at the first failing step: the token, then its scope, then the request syntax, then authorization; every refusal before authorization is the same for a known and an unknown Mission and reads no Mission", async () => {
    const known = mission(main);
    const unknown = `mission-${crypto.randomUUID()}`;
    const read = await token(main, reader);
    const end = await token(main, "owner", "mission:end");
    const bad = "short";
    const signed = (extra: Record<string, string | string[]>) => ({ accept: SIGNED, ...extra });
    const steps: Array<[string, number, string | undefined, (id: string) => Promise<Answer>]> = [
      ["no credential, malformed nonce", 401, undefined, (id) => raw(url(main, id), signed({ "mission-nonce": bad }))],
      ["no credential, a query", 401, undefined, (id) => raw(url(main, id, "?mission_id=x"), signed({ "mission-nonce": nonce() }))],
      ["an invalid token, malformed nonce", 401, "invalid_token", (id) => raw(url(main, id), signed({ authorization: "Bearer not-a-token", "mission-nonce": bad }))],
      ["a token without mission:read, malformed nonce", 403, "insufficient_scope", (id) => raw(url(main, id), signed({ authorization: end, "mission-nonce": bad }))],
      ["a read token, malformed nonce", 400, "invalid_request", (id) => raw(url(main, id), signed({ authorization: read, "mission-nonce": bad }))],
      ["a read token, a malformed audience", 400, "invalid_request", (id) => raw(url(main, id), signed({ authorization: read, "mission-nonce": nonce(), "mission-audience": "a b" }))],
      ["a read token, a repeated Mission-Nonce", 400, "invalid_request", (id) => raw(url(main, id), signed({ authorization: read, "mission-nonce": [nonce(), nonce()] }))],
      ["a read token, combined Mission-Nonce values", 400, "invalid_request", (id) => raw(url(main, id), signed({ authorization: read, "mission-nonce": `${nonce()}, ${nonce()}` }))],
      ["a read token, a repeated Mission-Audience", 400, "invalid_request", (id) => raw(url(main, id), signed({ authorization: read, "mission-nonce": nonce(), "mission-audience": [RESOURCE, RESOURCE] }))],
      ["a read token, a query", 400, "invalid_request", (id) => raw(url(main, id, "?audience=x"), signed({ authorization: read, "mission-nonce": nonce() }))],
      ["a read token, a body", 400, "invalid_request", (id) => raw(url(main, id), signed({ authorization: read, "mission-nonce": nonce(), "content-type": "text/plain", "content-length": "1" }), "x")],
    ];
    const observed = vi.spyOn(main.as.kernel, "observedRecord");
    try {
      for (const [label, status, error, send] of steps) {
        observed.mockClear();
        const a = await send(known.id);
        const b = await send(unknown);
        expect(a.status, `${label} ${a.text}`).toBe(status);
        if (error !== undefined) expect((JSON.parse(a.text) as Json).error, label).toBe(error);
        expect(observable(a), label).toEqual(observable(b));
        expect(observed, label).not.toHaveBeenCalled();
      }
    } finally {
      observed.mockRestore();
    }
    // Step 3: an audience the reader's grant does not list is the unknown-identifier 404.
    const unlisted = await raw(url(main, known.id), signed({ authorization: read, "mission-nonce": nonce(), "mission-audience": "https://unlisted.example/api" }));
    const missing = await raw(url(main, unknown), signed({ authorization: read, "mission-nonce": nonce(), "mission-audience": "https://unlisted.example/api" }));
    expect(unlisted.status, unlisted.text).toBe(404);
    expect(observable(unlisted)).toEqual(observable(missing));
    // Step 4.
    const ok = await raw(url(main, known.id), signed({ authorization: read, "mission-nonce": nonce(), "mission-audience": RESOURCE }));
    expect(ok.status, ok.text).toBe(200);
    expect(ok.headers["content-type"]).toBe(SIGNED);
  });

  it("answers a caller not authorized for a Mission the unknown-identifier response even where reading that Mission fails: a reader without the Status read and one whose coverage needs the record, signed, and an operator that does not own it, by DELETE; the Mission's own client gets 503 (@spec status#mission-status-anti-oracle, mission-base#management, D1458 review)", async () => {
    const known = mission(main);
    const unknown = `mission-${crypto.randomUUID()}`;
    const read = await token(main, unauthorized);
    const coveredRead = await token(main, covered);
    const ownRead = await token(main, "owner");
    const basic = `Basic ${Buffer.from(`${ELSEWHERE.id}:${ELSEWHERE.secret}`).toString("base64")}`;
    const del = (id: string) =>
      new Promise<Answer>((resolve, reject) => {
        const req = request(url(main, id), { method: "DELETE", headers: { authorization: basic } }, (res) => {
          let text = "";
          res.setEncoding("utf8");
          res.on("data", (chunk) => {
            text += chunk;
          });
          res.on("end", () => resolve({ status: res.statusCode as number, text, headers: res.headers }));
        });
        req.on("error", reject);
        req.end();
      });
    const callers: Array<[string, (id: string) => Promise<Answer>]> = [
      ["reader without the Status read", (id) => raw(url(main, id), { authorization: read, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": RESOURCE })],
      ["reader whose coverage needs the record", (id) => raw(url(main, id), { authorization: coveredRead, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": RESOURCE })],
      ["operator for another client", del],
    ];
    // Reading this Mission's row fails, as a corrupt row would; an unknown identifier reads nothing.
    const get = main.as.kernel.get.bind(main.as.kernel);
    const fault = vi.spyOn(main.as.kernel, "get").mockImplementation((id: string) => {
      if (id === known.id) throw new Error("storage fault reading this Mission");
      return get(id);
    });
    try {
      for (const [label, send] of callers) {
        const a = await send(known.id);
        const b = await send(unknown);
        expect(b.status, `${label} ${b.text}`).toBe(404);
        expect(observable(a), label).toEqual(observable(b));
      }
      // Authorized for the Mission, its own client learns the read failed.
      const own = await raw(url(main, known.id), { authorization: ownRead, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": RESOURCE });
      expect(own.status, own.text).toBe(503);
    } finally {
      fault.mockRestore();
    }
    expect(main.as.kernel.get(known.id)?.state).toBe("active");
  });

  it("honors a requested audience only where the record grant lists it for the caller, never by equality with its client_id, and signs aud as that audience", async () => {
    const known = mission(main);
    const unknown = `mission-${crypto.randomUUID()}`;
    const keys = createLocalJWKSet(await (await fetch(`${main.issuer}/jwks`)).json());
    for (const [caller, auth] of [
      [reader.clientId, await token(main, reader)],
      [CLIENT, await token(main, "owner")],
    ] as const) {
      const own = await raw(url(main, known.id), { authorization: auth, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": caller });
      const none = await raw(url(main, unknown), { authorization: auth, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": caller });
      expect(own.status, `${caller} ${own.text}`).toBe(404);
      expect(observable(own), caller).toEqual(observable(none));
      const n = nonce();
      const listed = await raw(url(main, known.id), { authorization: auth, accept: SIGNED, "mission-nonce": n, "mission-audience": RESOURCE });
      expect(listed.status, `${caller} ${listed.text}`).toBe(200);
      const { payload } = await jwtVerify(listed.text, keys, { issuer: main.issuer, audience: RESOURCE, typ: "mission-status-response+jwt", currentDate: new Date(FIXED_MS) });
      expect(payload.sub, caller).toBe(caller);
      expect(payload.nonce, caller).toBe(n);
    }
  });
});

describe("the signed Status read of a Mission whose lifecycle cannot be read (@spec status#mission-status-response, mission-base#gating, D1486 item 2)", () => {
  const setLifecycle = (id: string, state: string, termination: string | null) =>
    main.as.kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, termination, id);
  const lifecycleRow = (id: string) =>
    main.as.kernel.db.prepare("SELECT state, termination_json, version FROM missions WHERE id = ?").get(id);
  const signedRead = (auth: string, id: string) =>
    raw(url(main, id), { authorization: auth, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": RESOURCE });

  it("answers 503 unavailable, signing nothing, for the Mission's own unreadable lifecycle and for a Child Mission under it, after authorization: an unauthorized reader gets the unknown-identifier 404; once the lifecycle reads again the same reads sign the established state", async () => {
    const parent = mission(main);
    const child = createChildMission(main.as.kernel, {
      parentId: parent.id,
      intent: { goal: "Read Q3 invoices", target_resources: [RESOURCE], expires_at: parent.expires_at },
      proposedAuthority: parent.authority_set,
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    }).child;
    const unknown = `mission-${crypto.randomUUID()}`;
    const own = await token(main, "owner");
    const delegated = await token(main, reader);
    const outsider = await token(main, unauthorized);
    const keys = createLocalJWKSet(await (await fetch(`${main.issuer}/jwks`)).json());
    setLifecycle(parent.id, "terminated", "{not json");
    const rows = [lifecycleRow(parent.id), lifecycleRow(child.id)];
    try {
      for (const [label, auth, id] of [
        ["the owner, its own Mission", own, parent.id],
        ["a Status reader, the Mission", delegated, parent.id],
        ["a Status reader, the Child Mission", delegated, child.id],
      ] as const) {
        const answer = await signedRead(auth, id);
        expect(answer.status, `${label} ${answer.text}`).toBe(503);
        expect(answer.headers["content-type"], label).not.toContain(SIGNED);
        expect((JSON.parse(answer.text) as Json).error, label).toBe("unavailable");
      }
      for (const id of [parent.id, child.id]) {
        const refused = await signedRead(outsider, id);
        expect(refused.status, refused.text).toBe(404);
        expect(observable(refused)).toEqual(observable(await signedRead(outsider, unknown)));
      }
      expect([lifecycleRow(parent.id), lifecycleRow(child.id)]).toEqual(rows);
    } finally {
      setLifecycle(parent.id, "active", null);
    }
    for (const [auth, id] of [[own, parent.id], [delegated, child.id]] as const) {
      const answer = await signedRead(auth, id);
      expect(answer.status, answer.text).toBe(200);
      const { payload } = await jwtVerify(answer.text, keys, { issuer: main.issuer, audience: RESOURCE, typ: "mission-status-response+jwt", currentDate: new Date(FIXED_MS) });
      expect(payload.mission).toMatchObject({ id, state: "active" });
      expect(payload.mission).not.toHaveProperty("termination");
    }
  });

  it("signs a recorded termination whose reason this AS does not recognize as recorded: an unfamiliar reason is an established ending, not an unreadable lifecycle", async () => {
    const m = mission(main);
    const recorded = { reason: "withdrawn_by_sponsor", terminated_at: new Date(FIXED_MS).toISOString() };
    setLifecycle(m.id, "terminated", JSON.stringify(recorded));
    const keys = createLocalJWKSet(await (await fetch(`${main.issuer}/jwks`)).json());
    const answer = await signedRead(await token(main, "owner"), m.id);
    expect(answer.status, answer.text).toBe(200);
    const { payload } = await jwtVerify(answer.text, keys, { issuer: main.issuer, audience: RESOURCE, typ: "mission-status-response+jwt", currentDate: new Date(FIXED_MS) });
    expect(payload.mission).toMatchObject({ id: m.id, state: "terminated", termination: recorded });
  });
});

describe("the signed Status read's Mission-Nonce syntax (@spec status#mission-status-request, D1463)", () => {
  it("answers a Mission-Nonce of 16 or of 128 ASCII letters, digits, hyphens and underscores, echoing it in the signed response, and refuses one of 15 or 129 characters, or carrying padding or a base64 character outside that set, invalid_request without echoing it", async () => {
    const known = mission(main);
    const read = await token(main, reader);
    const get = (n: string) => raw(url(main, known.id), { accept: SIGNED, authorization: read, "mission-nonce": n });
    for (const n of ["A".repeat(16), "aZ09-_".repeat(21).concat("xy")]) {
      expect(n.length === 16 || n.length === 128).toBe(true);
      const a = await get(n);
      expect(a.status, `${n.length} ${a.text}`).toBe(200);
      expect(decodeJwt(a.text).nonce).toBe(n);
    }
    for (const n of ["A".repeat(15), "A".repeat(129), `${"A".repeat(20)}==`, `${"A".repeat(20)}+`, `${"A".repeat(20)}/`, `${"A".repeat(20)}.`]) {
      const a = await get(n);
      expect(a.status, `${n} ${a.text}`).toBe(400);
      const body = JSON.parse(a.text) as Json;
      expect(body.error, n).toBe("invalid_request");
      expect(body, n).not.toHaveProperty("nonce");
    }
  });
});

describe("the signed Status read's error bodies (@spec status#mission-status-errors, W2 slice 7, D1441)", () => {
  it("carries error and error_description on each refusal, and echoes the Mission-Nonce exactly when the request carried a well-formed one", async () => {
    const known = mission(main);
    const read = await token(main, reader);
    const end = await token(main, "owner", "mission:end");
    const signed = (extra: Record<string, string>) => ({ accept: SIGNED, ...extra });
    const describedAs = (a: Answer, label: string, status: number, error: string): Json => {
      expect(a.status, `${label} ${a.text}`).toBe(status);
      const body = JSON.parse(a.text) as Json;
      expect(body.error, label).toBe(error);
      expect(typeof body.error_description, label).toBe("string");
      expect((body.error_description as string).length, label).toBeGreaterThan(0);
      return body;
    };
    const wellFormed: Array<[string, number, string, (n: string) => Promise<Answer>]> = [
      ["no credential", 401, "unauthorized", (n) => raw(url(main, known.id), signed({ "mission-nonce": n }))],
      ["an invalid token", 401, "invalid_token", (n) => raw(url(main, known.id), signed({ authorization: "Bearer not-a-token", "mission-nonce": n }))],
      ["a token without mission:read", 403, "insufficient_scope", (n) => raw(url(main, known.id), signed({ authorization: end, "mission-nonce": n }))],
      ["a malformed audience", 400, "invalid_request", (n) => raw(url(main, known.id), signed({ authorization: read, "mission-nonce": n, "mission-audience": "a b" }))],
      ["an unlisted audience", 404, "not_found", (n) => raw(url(main, known.id), signed({ authorization: read, "mission-nonce": n, "mission-audience": "https://unlisted.example/api" }))],
      ["an unknown Mission", 404, "not_found", (n) => raw(url(main, `mission-${crypto.randomUUID()}`), signed({ authorization: read, "mission-nonce": n }))],
    ];
    for (const [label, status, error, send] of wellFormed) {
      const n = nonce();
      expect(describedAs(await send(n), label, status, error).nonce, label).toBe(n);
    }
    // A malformed nonce is refused or outranked, and never echoed.
    const bad = "short";
    const malformed: Array<[string, number, string, Record<string, string>]> = [
      ["no credential, malformed nonce", 401, "unauthorized", signed({ "mission-nonce": bad })],
      ["a token without mission:read, malformed nonce", 403, "insufficient_scope", signed({ authorization: end, "mission-nonce": bad })],
      ["a read token, malformed nonce", 400, "invalid_request", signed({ authorization: read, "mission-nonce": bad })],
    ];
    for (const [label, status, error, headers] of malformed) {
      expect(describedAs(await raw(url(main, known.id), headers), label, status, error), label).not.toHaveProperty("nonce");
    }
  });
});

describe("the per-consumer limit on the signed Status read at the Mission Record endpoint (@spec status#security-considerations, status#mission-status-errors, W2 slice 2, D1441)", () => {
  it("refuses a reader over its limit rate_limited (429) with Retry-After, retry_after and its nonce, alike for a known and an unknown Mission and before any Mission is read, while another reader is unaffected", async () => {
    const known = mission(limited);
    const read = await token(limited, reader);
    for (let i = 0; i < LIMIT; i += 1) {
      const ok = await raw(url(limited, known.id), { authorization: read, accept: SIGNED, "mission-nonce": nonce() });
      expect(ok.status, ok.text).toBe(200);
    }
    const observed = vi.spyOn(limited.as.kernel, "observedRecord");
    try {
      for (const id of [known.id, `mission-${crypto.randomUUID()}`]) {
        const n = nonce();
        const over = await raw(url(limited, id), { authorization: read, accept: SIGNED, "mission-nonce": n });
        expect(over.status, over.text).toBe(429);
        const body = JSON.parse(over.text) as Json;
        expect(body.error).toBe("rate_limited");
        expect(body.nonce).toBe(n);
        expect(typeof body.retry_after).toBe("number");
        expect(over.headers["retry-after"]).toBe(String(body.retry_after));
        expect(over.headers["cache-control"]).toBe("no-store");
      }
      expect(observed).not.toHaveBeenCalled();
    } finally {
      observed.mockRestore();
    }
    // The syntax step precedes the limit: an over-limit reader's malformed
    // request (a well-formed nonce, a malformed audience) is still invalid_request.
    const malformed = await raw(url(limited, known.id), { authorization: read, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": "a b" });
    expect(malformed.status, malformed.text).toBe(400);
    expect((JSON.parse(malformed.text) as Json).error).toBe("invalid_request");
    // The limit precedes authorization: an audience the reader's grant does not list is refused rate_limited, not not_found.
    const unlisted = await raw(url(limited, known.id), { authorization: read, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": "https://unlisted.example/api" });
    expect(unlisted.status, unlisted.text).toBe(429);
    // Another reader keeps its own window.
    const fresh = await raw(url(limited, known.id), { authorization: await token(limited, other), accept: SIGNED, "mission-nonce": nonce() });
    expect(fresh.status, fresh.text).toBe(200);
  });

  it("counts an unauthenticated or invalid-token request against no reader", async () => {
    const known = mission(limited);
    for (let i = 0; i < LIMIT + 2; i += 1) {
      const anon = await raw(url(limited, known.id), { accept: SIGNED, "mission-nonce": nonce() });
      expect(anon.status).toBe(401);
      const invalid = await raw(url(limited, known.id), { authorization: "Bearer not-a-token", accept: SIGNED, "mission-nonce": nonce() });
      expect(invalid.status).toBe(401);
    }
    const owner = await token(limited, "owner");
    for (let i = 0; i < LIMIT; i += 1) {
      const ok = await raw(url(limited, known.id), { authorization: owner, accept: SIGNED, "mission-nonce": nonce() });
      expect(ok.status, ok.text).toBe(200);
    }
  });
});

const REDIRECT_URI = "http://localhost:9999/cb";
const VERIFIER = "record-status-processing-verifier-0123456789-0123456789-0123";

/**
 * PAR, the trusted approval service's approval and the code exchange:
 * ap-agent's Mission access token for RESOURCE, its resource server, as a
 * client holds one. DPoP-bound, as this server issues it.
 */
async function missionAccessToken(c: Composition): Promise<{ missionId: string; accessToken: string }> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(VERIFIER))).toString("base64url");
  const par = await fetch(`${c.issuer}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT,
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      mission_expires_in: "3600",
      mission_intent: JSON.stringify({
        intent: { goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: new Date(FIXED_MS + 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z") },
      }),
      authorization_details: JSON.stringify([{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }]),
      client_assertion: await ownerAssertion(c),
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
  let res = await fetch(`${c.issuer}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: String(pushed.request_uri) })}`, { redirect: "manual" });
  keep(res);
  const uid = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
  // The approval service's login is at the AS's fixed instant, never after it.
  const decideHeaders = {
    ...trustedApprovalHeaders("bob", { approver_auth_time: Math.floor(FIXED_MS / 1000) }, "alice"),
    "content-type": "application/json",
    cookie: cookie(),
  };
  const render_revision = await renderedRevision(c.issuer, uid, decideHeaders);
  res = await fetch(`${c.issuer}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  keep(res);
  let location = res.headers.get("location") ?? "";
  while (location.startsWith(c.issuer)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookie() } });
    keep(res);
    location = res.headers.get("location") ?? "";
  }
  const code = new URL(location).searchParams.get("code") as string;
  const keys = await generateKeyPair("ES256", { extractable: true });
  const tokenEndpoint = `${c.issuer}/token`;
  const exchange = async (extra: Json = {}) =>
    fetch(tokenEndpoint, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: await new SignJWT({ htu: tokenEndpoint, htm: "POST", ...extra })
          .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(keys.privateKey),
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: VERIFIER,
        resource: RESOURCE,
        client_assertion: await ownerAssertion(c),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
      }).toString(),
    });
  let exchanged = await exchange();
  const dpopNonce = exchanged.headers.get("dpop-nonce");
  if (exchanged.status === 400 && dpopNonce) exchanged = await exchange({ nonce: dpopNonce });
  const body = (await exchanged.json()) as Json;
  expect(exchanged.status, JSON.stringify(body)).toBe(200);
  return { missionId: body.mission_id as string, accessToken: body.access_token as string };
}

describe("the Mission Record endpoint refuses a valid access token the AS issued for another resource (@spec status#mission-status-processing step 1, mission-base#management, D1460)", () => {
  /** The three requests the endpoint serves, each under `authorization`. */
  const requests: Array<[string, string, (id: string, authorization: string) => Promise<Answer>]> = [
    ["signed GET", "invalid_token", (id, authorization) => raw(url(main, id), { authorization, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": RESOURCE })],
    ["JSON GET", "invalid_token", (id, authorization) => raw(url(main, id), { authorization, accept: "application/json" })],
    ["DELETE", "invalid_token", (id, authorization) => raw(url(main, id), { authorization }, undefined, "DELETE")],
  ];
  const challenge = () => `Bearer error="invalid_token", resource_metadata="${main.issuer}/.well-known/oauth-protected-resource/missions"`;

  /**
   * Each request under `authorization` is refused 401 with the invalid_token
   * challenge, its body the one that request gives an unusable token, alike
   * for `missionId` and an unknown identifier, and no Mission is read.
   */
  async function refusedAsUnusable(missionId: string, authorization: string): Promise<void> {
    const unknown = `mission-${crypto.randomUUID()}`;
    const clientOf = vi.spyOn(main.as.kernel, "clientIdOf");
    const observed = vi.spyOn(main.as.kernel, "observedRecord");
    try {
      for (const [label, error, send] of requests) {
        const own = await send(missionId, authorization);
        const none = await send(unknown, authorization);
        const unusable = await send(missionId, "Bearer not-a-token");
        expect(own.status, `${label} ${own.text}`).toBe(401);
        expect(own.headers["www-authenticate"], label).toBe(challenge());
        expect((JSON.parse(own.text) as Json).error, label).toBe(error);
        expect(observable(own), label).toEqual(observable(unusable));
        expect(observable(own), label).toEqual(observable(none));
      }
      expect(clientOf).not.toHaveBeenCalled();
      expect(observed).not.toHaveBeenCalled();
    } finally {
      clientOf.mockRestore();
      observed.mockRestore();
    }
    expect(main.as.kernel.get(missionId)?.state).toBe("active");
  }

  it("refuses the Mission access token a client holds for its resource server, on the signed GET, the JSON GET and the DELETE: 401 with the invalid_token challenge an unusable token gets, alike for its own Mission and an unknown identifier, reading no Mission. It is no client-credentials token, so the token lookup refuses it before the audience check", async () => {
    const { missionId, accessToken } = await missionAccessToken(main);
    expect(decodeJwt(accessToken)).toMatchObject({ client_id: CLIENT, aud: RESOURCE });
    // The check that refuses it: the endpoint's client-credentials token lookup finds nothing.
    expect(await main.as.provider.ClientCredentials.find(accessToken)).toBeUndefined();
    await refusedAsUnusable(missionId, `Bearer ${accessToken}`);
  });

  it("refuses at the audience check a client-credentials token for another resource, though it carries mission:read and its client owns the Mission: 401 with the invalid_token challenge, alike for the Mission and an unknown identifier, reading no Mission. This composition issues no such token over the wire (invalid_target), so the AS's own token model mints it", async () => {
    const missionId = mission(main).id;
    const wire = await fetch(`${main.issuer}/token`, {
      method: "POST",
      body: new URLSearchParams({ grant_type: "client_credentials", resource: RESOURCE, scope: "mission:read", client_assertion: await ownerAssertion(main), client_assertion_type: CLIENT_ASSERTION_TYPE }),
    });
    const refused = (await wire.json()) as Json;
    expect(wire.status, JSON.stringify(refused)).toBe(400);
    expect(refused.error).toBe("invalid_target");
    expect(refused.access_token).toBeUndefined();
    // Minted as the client credentials grant mints one, for RESOURCE instead
    // of the record endpoint: opaque, bearer, ap-agent's, mission:read.
    const provider = main.as.provider;
    const ResourceServer = (provider as unknown as { ResourceServer: new (identifier: string, data: unknown) => unknown }).ResourceServer;
    const client = await provider.Client.find(CLIENT);
    if (!client) throw new Error(`${CLIENT} is registered`);
    const minted = new provider.ClientCredentials({ client, scope: "mission:read" });
    (minted as unknown as { resourceServer: unknown }).resourceServer = new ResourceServer(RESOURCE, {
      audience: RESOURCE,
      scope: "mission:read",
      accessTokenFormat: "opaque",
      accessTokenTTL: 300,
    });
    const value = await minted.save();
    const found = await provider.ClientCredentials.find(value);
    expect(found?.isValid).toBe(true);
    expect(found?.clientId).toBe(CLIENT);
    expect(found?.aud).toBe(RESOURCE);
    expect(found?.scopes.has("mission:read")).toBe(true);
    await refusedAsUnusable(missionId, `Bearer ${value}`);
    // The control: the same client's record endpoint token reads the Mission.
    const own = await raw(url(main, missionId), { authorization: await token(main, "owner"), accept: SIGNED, "mission-nonce": nonce(), "mission-audience": RESOURCE });
    expect(own.status, own.text).toBe(200);
  });

  it("refuses a record endpoint token bound to a key, by DPoP (jkt) or by certificate (x5t#S256), though it carries mission:read and its client owns the Mission: 401 with the invalid_token challenge, alike for the Mission and an unknown identifier, reading no Mission; minted the same way unbound, it reads the Mission (@spec mission-base#management, W2 closure item 2)", async () => {
    const missionId = mission(main).id;
    const provider = main.as.provider;
    const ResourceServer = (provider as unknown as { ResourceServer: new (identifier: string, data: unknown) => unknown }).ResourceServer;
    const client = await provider.Client.find(CLIENT);
    if (!client) throw new Error(`${CLIENT} is registered`);
    const audience = `${main.issuer}/missions`;
    // Minted as the client credentials grant mints a record endpoint token:
    // opaque, ap-agent's, mission:read, for the record endpoint.
    const mint = async (binding: Record<string, string>) => {
      const minted = new provider.ClientCredentials({ client, scope: "mission:read" });
      Object.assign(minted, binding);
      (minted as unknown as { resourceServer: unknown }).resourceServer = new ResourceServer(audience, {
        audience,
        scope: "mission:read",
        accessTokenFormat: "opaque",
        accessTokenTTL: 300,
      });
      return minted.save();
    };
    for (const [member, value] of [["jkt", "A".repeat(43)], ["x5t#S256", "B".repeat(43)]] as const) {
      const bound = await mint({ [member]: value });
      const found = await provider.ClientCredentials.find(bound);
      expect(found?.isValid, member).toBe(true);
      expect(found?.clientId, member).toBe(CLIENT);
      expect(found?.aud, member).toBe(audience);
      expect(found?.scopes.has("mission:read"), member).toBe(true);
      expect((found as unknown as Record<string, unknown>)[member], member).toBe(value);
      await refusedAsUnusable(missionId, `Bearer ${bound}`);
    }
    const unbound = await mint({});
    const own = await raw(url(main, missionId), { authorization: `Bearer ${unbound}`, accept: SIGNED, "mission-nonce": nonce(), "mission-audience": RESOURCE });
    expect(own.status, own.text).toBe(200);
  });
});
