/**
 * @spec mission-base#management, status#mission-status-authentication (W2
 * route retirement slice 1, D1441 A): a signed Mission Status read at the
 * Mission Record endpoint by a client that is not the Mission's client, the
 * base's Delegated case.
 *
 * The reader presents an endpoint token with `mission:read` from the record
 * policy, which also authorizes the requested audience. The Mission is
 * authorized separately, by the deployment's Status read policy for that
 * client read at the request: the `mission_status` grant, then the Missions
 * its policy covers. Join Disclosure and the `provenance` privilege apply as
 * at the Status endpoint. The reader gets the signed representation only: a
 * JSON read, a `DELETE`, and a read the policy does not authorize each get
 * the 404 an unknown identifier gets.
 *
 * A side-by-side comparison runs the retiring Status endpoint (`POST`) on a
 * second server with the same readers and the same Mission history, both on
 * one fixed kernel clock. Both responses are verified against their own
 * issuer's keys, and their payloads must be equal once the issuer, the
 * Mission identifier, the request nonce and `authority_hash` (a digest over
 * issuer-specific members) are normalized. The one intended difference is
 * the audience: the record policy authorizes it, so an audience outside the
 * reader's grant is 404 here where the Status endpoint served it.
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { createLocalJWKSet, type CryptoKey, importJWK, type JWTPayload, jwtVerify, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { STATUS_ENDPOINT_PATH } from "../src/adapters/lifecycle-endpoint.js";
import { type BuiltAs, buildAuthorizationServer, MISSION_LIFECYCLE_SCOPE, MISSION_STATUS_SCOPE } from "../src/index.js";
import type { MissionRecord } from "../src/kernel/types.js";
import { TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { CLIENT_ASSERTION_TYPE, type LifecycleTestClient, lifecycleClientAssertion, newLifecycleClient } from "./lifecycle-endpoint.helper.js";

/** The Mission's client in most cases; it holds `mission:read` and no Status grant. */
const CLIENT = "ap-agent";
/** Another Mission's client, outside the scoped reader's coverage. */
const STRANGER = "subagent-invoice-extractor";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
/** An audience the enrolled PDP's record grant lists but its enrollment does not. */
const OTHER = "https://other.example/api";
/** An audience no reader's record grant lists. */
const UNLISTED = "https://unlisted.example/api";
const SIGNED = "application/mission-status-response+jwt";
const FIXED_MS = Date.parse("2026-11-02T12:00:00Z");

type Json = Record<string, unknown>;

interface Reader {
  key: string;
  client: LifecycleTestClient;
  record: { scopes: ("mission:read" | "mission:end")[]; audiences: string[] };
  status?: string[] | { grants: string[]; missions?: { clients: string[] }; disclose?: string[] };
}

const readers: Record<string, Reader> = {};

/**
 * The Mission's own client's Status grant and disclosure privileges, and the
 * join enrollment, shared by both servers and read at each request: empty
 * except while one test gives the owner a grant and privileges.
 */
const OWNER_STATUS = { grants: [] as string[], disclose: [] as string[] };
const ENROLLMENT: Record<string, { roles: ("pdp" | "pep")[]; enforcementScopes: string[] }> = {};

interface Composition {
  as: BuiltAs;
  server: Server;
  issuer: string;
  jwks: ReturnType<typeof createLocalJWKSet>;
}

let legacy: Composition;
let record: Composition;
let agentKey: CryptoKey;
/** The Mission's own client, authenticating at the legacy server's Status endpoint. */
let legacyOwner: LifecycleTestClient;

async function listen(): Promise<{ server: Server; issuer: string }> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  return { server, issuer: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

async function keysOf(issuer: string): Promise<ReturnType<typeof createLocalJWKSet>> {
  const meta = (await (await fetch(`${issuer}/.well-known/oauth-authorization-server`)).json()) as Json;
  return createLocalJWKSet(await (await fetch(String(meta.jwks_uri))).json());
}

beforeAll(async () => {
  const define = async (key: string, record: Reader["record"], status?: Reader["status"]) => {
    const client = await newLifecycleClient(`delegated-${key}`);
    client.metadata = { ...client.metadata, grant_types: ["client_credentials"] };
    readers[key] = { key, client, record, ...(status ? { status } : {}) };
  };
  await define("reader", { scopes: ["mission:read"], audiences: [RESOURCE] }, [MISSION_STATUS_SCOPE]);
  await define("scoped", { scopes: ["mission:read"], audiences: [RESOURCE] }, { grants: [MISSION_STATUS_SCOPE], missions: { clients: [CLIENT] } });
  await define("auditor", { scopes: ["mission:read"], audiences: [RESOURCE] }, { grants: [MISSION_STATUS_SCOPE], disclose: ["provenance"] });
  await define("pdp", { scopes: ["mission:read"], audiences: [RESOURCE, OTHER] }, [MISSION_STATUS_SCOPE]);
  // Holds `mission:end` at the record endpoint and every lifecycle grant:
  // none of it ends another client's Mission there.
  await define("ender", { scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }, {
    grants: [MISSION_STATUS_SCOPE, MISSION_LIFECYCLE_SCOPE],
  });
  // An endpoint token with `mission:read` and no Status grant.
  await define("ungranted", { scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] });

  ENROLLMENT[readers.pdp!.client.clientId] = { roles: ["pdp"], enforcementScopes: [RESOURCE] };
  const all = Object.values(readers);
  const shared = {
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    testClients: all.map((r) => r.client.metadata),
    lifecycleClientGrants: {
      ...Object.fromEntries(all.filter((r) => r.status).map((r) => [r.client.clientId, r.status])),
      [CLIENT]: OWNER_STATUS,
    } as never,
    joinEnrollment: ENROLLMENT,
    missionStatusRateLimit: { requests: 100_000, windowSeconds: 60 },
    now: () => new Date(FIXED_MS),
  };

  const a = await listen();
  const legacyAs = await buildAuthorizationServer({ ...shared, issuer: a.issuer });
  a.server.on("request", legacyAs.provider.callback());
  legacy = { as: legacyAs, server: a.server, issuer: a.issuer, jwks: await keysOf(a.issuer) };

  const b = await listen();
  const recordAs = await buildAuthorizationServer({
    ...shared,
    issuer: b.issuer,
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read"], audiences: [RESOURCE] }, ...all.map((r) => ({ id: r.client.clientId, ...r.record }))],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
  });
  b.server.on("request", recordAs.provider.callback());
  record = { as: recordAs, server: b.server, issuer: b.issuer, jwks: await keysOf(b.issuer) };
  agentKey = (await importJWK(recordAs.agentClientJwk as never, "ES256")) as CryptoKey;
  legacyOwner = {
    clientId: CLIENT,
    kid: "ap-agent-auth",
    alg: "ES256",
    privateKey: (await importJWK(legacyAs.agentClientJwk as never, "ES256")) as CryptoKey,
    metadata: {},
  } as LifecycleTestClient;
});

afterAll(() => {
  for (const c of [legacy, record]) {
    c?.server.closeAllConnections();
    c?.server.close();
  }
  controlledClock.restore();
});

/** One Mission in a composition, from inputs both compositions share. */
function approve(c: Composition, n: number, client: string): MissionRecord {
  return c.as.kernel.approve({
    intent: { goal: "Reconcile Q3 invoices", target_resources: [RESOURCE], expires_at: new Date(FIXED_MS + 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z") },
    subject: { iss: c.issuer, sub: "alice" },
    approver: { iss: c.issuer, sub: "bob" },
    clientId: client,
    approvalEventId: `apev_delegated_${n}`,
  });
}

let count = 0;
/** The same Mission, by the same history, in both compositions, moved to `state`. */
function pair(state: "active" | "suspended" | "terminated", client = CLIENT): { legacy: MissionRecord; record: MissionRecord } {
  count += 1;
  const out = { legacy: approve(legacy, count, client), record: approve(record, count, client) };
  for (const [c, m] of [[legacy, out.legacy], [record, out.record]] as const) {
    if (state === "suspended") c.as.kernel.transition(m.id, "suspend");
    if (state === "terminated") c.as.kernel.transition(m.id, "revoke");
  }
  return { legacy: legacy.as.kernel.get(out.legacy.id) as MissionRecord, record: record.as.kernel.get(out.record.id) as MissionRecord };
}

const nonce = (): string => crypto.randomUUID().replaceAll("-", "");

/** An endpoint token for `client` with exactly `scope`, by the client credentials grant. */
async function token(client: LifecycleTestClient | "owner", scope = "mission:read"): Promise<string> {
  const assertion =
    client === "owner"
      ? await new SignJWT({})
          .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
          .setIssuer(CLIENT)
          .setSubject(CLIENT)
          .setAudience(record.issuer)
          .setIssuedAt()
          .setExpirationTime("2m")
          .setJti(crypto.randomUUID())
          .sign(agentKey)
      : await lifecycleClientAssertion(record.issuer, client, { typ: null });
  const res = await fetch(`${record.issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({ grant_type: "client_credentials", resource: `${record.issuer}/missions`, scope, client_assertion: assertion, client_assertion_type: CLIENT_ASSERTION_TYPE }),
  });
  const body = (await res.json()) as Json;
  expect(res.status, JSON.stringify(body)).toBe(200);
  expect(body.scope).toBe(scope);
  return `Bearer ${String(body.access_token)}`;
}

interface Answer {
  status: number;
  text: string;
  contentType: string | null;
  cacheControl: string | null;
  challenge: string | null;
}

async function answer(res: Response): Promise<Answer> {
  return {
    status: res.status,
    text: await res.text(),
    contentType: res.headers.get("content-type"),
    cacheControl: res.headers.get("cache-control"),
    challenge: res.headers.get("www-authenticate"),
  };
}

/** A signed read at the record endpoint. */
async function signedGet(authorization: string, id: string, n: string, audience?: string): Promise<Answer> {
  return answer(
    await fetch(`${record.issuer}/missions/${encodeURIComponent(id)}`, {
      headers: { authorization, accept: SIGNED, "mission-nonce": n, ...(audience !== undefined ? { "mission-audience": audience } : {}) },
    }),
  );
}

/** A read at the record endpoint asking for JSON (or with the given `accept`, none when null). */
async function jsonGet(authorization: string, id: string, accept: string | null = "application/json"): Promise<Answer> {
  return answer(await fetch(`${record.issuer}/missions/${encodeURIComponent(id)}`, { headers: { authorization, ...(accept === null ? {} : { accept }) } }));
}

/** A read at the retiring Status endpoint. */
async function statusPost(client: LifecycleTestClient, id: string, n: string, audience?: string): Promise<Answer> {
  return answer(
    await fetch(`${legacy.issuer}${STATUS_ENDPOINT_PATH}`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        mission_id: id,
        nonce: n,
        ...(audience !== undefined ? { audience } : {}),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await lifecycleClientAssertion(legacy.issuer, client),
      }).toString(),
    }),
  );
}

/** Verify a signed response against its own issuer's keys, bound to the caller and the request nonce. */
async function verified(c: Composition, res: Answer, caller: string, n: string, audience?: string): Promise<JWTPayload> {
  expect(res.status, res.text).toBe(200);
  expect(res.contentType).toBe(SIGNED);
  expect(res.cacheControl).toBe("no-store");
  const { payload, protectedHeader } = await jwtVerify(res.text, c.jwks, {
    issuer: c.issuer,
    audience: audience ?? caller,
    typ: "mission-status-response+jwt",
    currentDate: new Date(FIXED_MS),
  });
  expect(protectedHeader.typ).toBe("mission-status-response+jwt");
  expect(payload.nonce).toBe(n);
  expect(payload.sub).toBe(caller);
  return payload;
}

/** The payload with the composition-specific values replaced, and the request nonce removed. */
function normalized(payload: JWTPayload, c: Composition, m: MissionRecord): Json {
  const { nonce: _nonce, ...rest } = payload;
  const text = JSON.stringify(rest).replaceAll(c.issuer, "ISSUER").replaceAll(m.id, "MISSION").replaceAll(m.authority_hash, "AUTHORITY_HASH");
  return JSON.parse(text) as Json;
}

/** The 404 an unknown identifier gets for the same request shape, with the nonce removed from both. */
function expectUniform404(res: Answer, unknown: Answer, label: string): void {
  expect(res.status, `${label} ${res.text}`).toBe(404);
  expect(unknown.status, label).toBe(404);
  const strip = (a: Answer) => {
    const { nonce: _n, ...body } = JSON.parse(a.text) as Json;
    return { body, contentType: a.contentType, cacheControl: a.cacheControl, challenge: a.challenge };
  };
  expect(strip(res), label).toEqual(strip(unknown));
}

describe("a signed Status read by a client that is not the Mission's client, at the Mission Record endpoint (@spec mission-base#management, status#mission-status-authentication, W2 slice 1, D1441 A)", () => {
  it("matches the Status endpoint's signed response for each reader, audience and state, verified against each issuer's keys", async () => {
    const cases: Array<[string, string | undefined]> = [
      ["reader", RESOURCE],
      ["reader", undefined],
      ["scoped", RESOURCE],
      ["auditor", RESOURCE],
      ["pdp", RESOURCE],
      ["pdp", OTHER],
      ["pdp", undefined],
      ["ender", RESOURCE],
    ];
    let compared = 0;
    for (const state of ["active", "suspended", "terminated"] as const) {
      const m = pair(state);
      for (const [key, audience] of cases) {
        const r = readers[key] as Reader;
        const id = r.client.clientId;
        const n1 = nonce();
        const n2 = nonce();
        const before = record.as.kernel.get(m.record.id);
        const viaPost = normalized(await verified(legacy, await statusPost(r.client, m.legacy.id, n1, audience), id, n1, audience), legacy, m.legacy);
        const viaGet = normalized(await verified(record, await signedGet(await token(r.client), m.record.id, n2, audience), id, n2, audience), record, m.record);
        const label = `${state} ${key} ${audience ?? "(no audience)"}`;
        expect(viaGet, label).toEqual(viaPost);
        expect((viaGet.mission as Json).state, label).toBe(state);
        // The read changed nothing.
        expect(record.as.kernel.get(m.record.id), label).toEqual(before);
        compared += 1;
      }
    }
    expect(compared).toBe(24);
  });

  it("gives the Mission's own client the disclosure its privileges give, as the Status endpoint does: authority_hash to a provenance holder, subject and client_id where it is enrolled as a PDP for the audience", async () => {
    const owner = await token("owner");
    const compare = async (audience: string | undefined, label: string) => {
      const m = pair("active");
      const n1 = nonce();
      const n2 = nonce();
      const viaPost = normalized(await verified(legacy, await statusPost(legacyOwner, m.legacy.id, n1, audience), CLIENT, n1, audience), legacy, m.legacy);
      const viaGet = normalized(await verified(record, await signedGet(owner, m.record.id, n2, audience), CLIENT, n2, audience), record, m.record);
      expect(viaGet, label).toEqual(viaPost);
      return viaGet.mission as Json;
    };
    OWNER_STATUS.grants.push(MISSION_STATUS_SCOPE);
    try {
      // The read grant alone discloses nothing more.
      let mission = await compare(RESOURCE, "grant only");
      for (const member of ["authority_hash", "subject", "client_id"]) expect(Object.hasOwn(mission, member), member).toBe(false);
      OWNER_STATUS.disclose.push("provenance");
      ENROLLMENT[CLIENT] = { roles: ["pdp"], enforcementScopes: [RESOURCE] };
      mission = await compare(RESOURCE, "provenance, enrolled for the audience");
      expect(mission.authority_hash).toBe("AUTHORITY_HASH");
      expect(mission.subject).toEqual({ iss: "ISSUER", sub: "alice" });
      expect(mission.client_id).toBe(CLIENT);
      mission = await compare(undefined, "provenance, no audience");
      expect(mission.authority_hash).toBe("AUTHORITY_HASH");
      expect(Object.hasOwn(mission, "subject")).toBe(false);
    } finally {
      OWNER_STATUS.grants.length = 0;
      OWNER_STATUS.disclose.length = 0;
      delete ENROLLMENT[CLIENT];
    }
  });

  it("applies the disclosure rules: authority_hash only to the provenance holder, subject and client_id only to the PDP enrolled for that audience", async () => {
    const m = pair("active");
    const mission = async (key: string, audience?: string) => {
      const r = readers[key] as Reader;
      const n = nonce();
      return (await verified(record, await signedGet(await token(r.client), m.record.id, n, audience), r.client.clientId, n, audience)).mission as Json;
    };
    expect((await mission("auditor", RESOURCE)).authority_hash).toBe(m.record.authority_hash);
    for (const key of ["reader", "scoped", "pdp", "ender"]) expect(Object.hasOwn(await mission(key, RESOURCE), "authority_hash"), key).toBe(false);
    const enrolled = await mission("pdp", RESOURCE);
    expect(enrolled.subject).toEqual({ iss: record.issuer, sub: "alice" });
    expect(enrolled.client_id).toBe(CLIENT);
    for (const [key, audience] of [["pdp", OTHER], ["pdp", undefined], ["reader", RESOURCE], ["auditor", RESOURCE]] as const) {
      const other = await mission(key, audience);
      expect(Object.hasOwn(other, "subject"), `${key} ${audience}`).toBe(false);
      expect(Object.hasOwn(other, "client_id"), `${key} ${audience}`).toBe(false);
    }
  });

  it("returns the unknown-identifier 404 where the Status read policy does not authorize the client for the Mission, and serves the same client where it does", async () => {
    const own = pair("active");
    const foreign = pair("active", STRANGER);
    const unknown = async (auth: string) => signedGet(auth, `mission-${crypto.randomUUID()}`, nonce(), RESOURCE);

    // The scoped reader's policy covers CLIENT's Missions only.
    const scoped = await token((readers.scoped as Reader).client);
    expectUniform404(await signedGet(scoped, foreign.record.id, nonce(), RESOURCE), await unknown(scoped), "outside the scoped reader's coverage");
    const n = nonce();
    await verified(record, await signedGet(scoped, own.record.id, n, RESOURCE), (readers.scoped as Reader).client.clientId, n, RESOURCE);
    const nf = nonce();
    await verified(record, await signedGet(await token((readers.reader as Reader).client), foreign.record.id, nf, RESOURCE), (readers.reader as Reader).client.clientId, nf, RESOURCE);

    // An endpoint token with `mission:read` and no Status grant reads no other client's Mission.
    const ungranted = await token((readers.ungranted as Reader).client);
    expectUniform404(await signedGet(ungranted, own.record.id, nonce(), RESOURCE), await unknown(ungranted), "no Status grant");

    // The Mission's own client holding `mission:read` and no Status grant reads
    // its own Mission, and no other client's.
    const owner = await token("owner");
    const no = nonce();
    await verified(record, await signedGet(owner, own.record.id, no, RESOURCE), CLIENT, no, RESOURCE);
    expectUniform404(await signedGet(owner, foreign.record.id, nonce(), RESOURCE), await unknown(owner), "another client's Mission, owner token without a Status grant");
  });

  it("authorizes the audience by the record policy: an audience outside the reader's grant is 404 here, where the Status endpoint served it", async () => {
    const m = pair("active");
    const r = readers.reader as Reader;
    const n = nonce();
    await verified(legacy, await statusPost(r.client, m.legacy.id, n, UNLISTED), r.client.clientId, n, UNLISTED);
    const auth = await token(r.client);
    expectUniform404(await signedGet(auth, m.record.id, nonce(), UNLISTED), await signedGet(auth, `mission-${crypto.randomUUID()}`, nonce(), UNLISTED), "unlisted audience");
    // The enrolled PDP's record grant lists OTHER, outside its enrollment: served, without Join Disclosure (above).
    const pdp = readers.pdp as Reader;
    const no = nonce();
    await verified(record, await signedGet(await token(pdp.client), m.record.id, no, OTHER), pdp.client.clientId, no, OTHER);
  });

  it("gives a reader authorized only for signed Status no JSON record, under any Accept that admits JSON", async () => {
    const m = pair("active");
    for (const key of ["reader", "auditor", "pdp", "ender"]) {
      const auth = await token((readers[key] as Reader).client);
      for (const accept of ["application/json", null, "*/*", `${SIGNED}, application/json`, "application/*"]) {
        const label = `${key} accept=${accept}`;
        const res = await jsonGet(auth, m.record.id, accept);
        expectUniform404(res, await jsonGet(auth, `mission-${crypto.randomUUID()}`, accept), label);
        expect(res.text, label).not.toContain(m.record.id);
      }
    }
  });

  it("gives a reader authorized only for signed Status no revocation authority: 403 without mission:end, the uniform 404 with it, the Mission unchanged", async () => {
    const m = pair("active");
    const before = record.as.kernel.get(m.record.id);
    const del = async (auth: string, id: string) => answer(await fetch(`${record.issuer}/missions/${encodeURIComponent(id)}`, { method: "DELETE", headers: { authorization: auth } }));

    const reader = await token((readers.reader as Reader).client);
    const refused = await del(reader, m.record.id);
    expect(refused.status, refused.text).toBe(403);
    expect(refused.challenge).toContain('error="insufficient_scope"');

    for (const key of ["ender", "ungranted"]) {
      const end = await token((readers[key] as Reader).client, "mission:end");
      expectUniform404(await del(end, m.record.id), await del(end, `mission-${crypto.randomUUID()}`), `${key} DELETE`);
    }
    expect(record.as.kernel.get(m.record.id)).toEqual(before);
    expect(before?.state).toBe("active");
  });
});
