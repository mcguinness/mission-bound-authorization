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
import { createLocalJWKSet, type CryptoKey, importJWK, jwtVerify, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type BuiltAs, buildAuthorizationServer, MISSION_STATUS_SCOPE } from "../src/index.js";
import type { MissionRecord } from "../src/kernel/types.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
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

/** An endpoint token for `client` (the Mission's own client when "owner") with exactly `scope`. */
async function token(c: Composition, client: LifecycleTestClient | "owner", scope = "mission:read"): Promise<string> {
  const assertion =
    client === "owner"
      ? await new SignJWT({})
          .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
          .setIssuer(CLIENT)
          .setSubject(CLIENT)
          .setAudience(c.issuer)
          .setIssuedAt()
          .setExpirationTime("2m")
          .setJti(crypto.randomUUID())
          .sign(c.agentKey)
      : await lifecycleClientAssertion(c.issuer, client, { typ: null });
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
function raw(url: string, headers: Record<string, string | string[]>, body?: string): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = request(url, { method: "GET", headers }, (res) => {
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
      ["an invalid token, malformed nonce", 401, "unauthorized", (id) => raw(url(main, id), signed({ authorization: "Bearer not-a-token", "mission-nonce": bad }))],
      ["a token without mission:read, malformed nonce", 403, "insufficient_scope", (id) => raw(url(main, id), signed({ authorization: end, "mission-nonce": bad }))],
      ["a read token, malformed nonce", 400, "invalid_request", (id) => raw(url(main, id), signed({ authorization: read, "mission-nonce": bad }))],
      ["a read token, a malformed audience", 400, "invalid_request", (id) => raw(url(main, id), signed({ authorization: read, "mission-nonce": nonce(), "mission-audience": "a b" }))],
      ["a read token, a repeated Mission-Nonce", 400, "invalid_request", (id) => raw(url(main, id), signed({ authorization: read, "mission-nonce": [nonce(), nonce()] }))],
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
      ["an invalid token", 401, "unauthorized", (n) => raw(url(main, known.id), signed({ authorization: "Bearer not-a-token", "mission-nonce": n }))],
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
