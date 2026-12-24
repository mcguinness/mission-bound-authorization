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
 * Each signed response is pinned whole on one fixed kernel clock: the
 * envelope, the Mission's members, the audience projection and each
 * disclosure, for each reader, audience and state. These are the payloads the
 * Status endpoint (`POST`) answered for the same readers and Mission history
 * until W2 slice 7 removed it, now stated directly. An audience outside the
 * reader's record grant is 404.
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
 * The Mission's own client's Status grant, the Missions it covers and its
 * disclosure privileges, and the join enrollment, read at each request: empty
 * except while a test gives the owner a grant, coverage or privileges.
 */
const OWNER_STATUS: { grants: string[]; disclose: string[]; missions?: { subjects: { iss: string; sub: string }[] } } = { grants: [], disclose: [] };
const ENROLLMENT: Record<string, { roles: ("pdp" | "pep")[]; enforcementScopes: string[] }> = {};

interface Composition {
  as: BuiltAs;
  server: Server;
  issuer: string;
  jwks: ReturnType<typeof createLocalJWKSet>;
}

let record: Composition;
let agentKey: CryptoKey;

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
});

afterAll(() => {
  record?.server.closeAllConnections();
  record?.server.close();
  controlledClock.restore();
});

/** The Mission's `expires_at`, an hour after the fixed clock. */
const EXPIRES_AT = "2026-11-02T13:00:00Z";

let count = 0;
/** One Mission of `client`, moved to `state` on the fixed clock. */
function pair(state: "active" | "suspended" | "terminated", client = CLIENT): { record: MissionRecord } {
  count += 1;
  const m = record.as.kernel.approve({
    intent: { goal: "Reconcile Q3 invoices", target_resources: [RESOURCE], expires_at: EXPIRES_AT },
    subject: { iss: record.issuer, sub: "alice" },
    approver: { iss: record.issuer, sub: "bob" },
    clientId: client,
    approvalEventId: `apev_delegated_${count}`,
  });
  if (state === "suspended") record.as.kernel.transition(m.id, "suspend");
  if (state === "terminated") record.as.kernel.transition(m.id, "revoke");
  return { record: record.as.kernel.get(m.id) as MissionRecord };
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

/** Verify a signed response against the issuer's keys, bound to the caller and the request nonce. */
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

/**
 * What one signed read carries, stated directly: the payload the retired
 * Status endpoint answered for the same reader, audience and Mission (W2
 * slice 7). The envelope binds the issuer, the reader as `sub`, the audience (the
 * reader's `client_id` when none is named), the request nonce and the fixed
 * clock's lifetime of 60 seconds. The Mission's members are its recorded
 * ones; `authority_hash` only where the reader holds the provenance
 * privilege, and `subject` and `client_id` only where it is enrolled as a PDP
 * for that audience. With an audience the projection follows: the Mission's
 * recorded entries for RESOURCE, both of them, and none for another
 * audience; without one the response is state-only and carries no
 * `authorization_details`.
 */
function expectedPayload(
  m: MissionRecord,
  reader: string,
  n: string,
  audience: string | undefined,
  disclosed: { provenance?: boolean; join?: boolean } = {},
): Json {
  const iat = FIXED_MS / 1000;
  const version = m.state === "active" ? 1 : 2;
  return {
    iss: record.issuer,
    sub: reader,
    aud: audience ?? reader,
    nonce: n,
    iat,
    exp: iat + 60,
    mission: {
      id: m.id,
      issuer: record.issuer,
      state: m.state,
      version,
      expires_at: EXPIRES_AT,
      fresh_until: new Date(FIXED_MS + 60_000).toISOString(),
      ...(m.state === "terminated" ? { termination: { reason: "revoked", terminated_at: new Date(FIXED_MS).toISOString(), version: 2 } } : {}),
      ...(disclosed.provenance ? { authority_hash: m.authority_hash } : {}),
      ...(disclosed.join ? { subject: { iss: record.issuer, sub: "alice" }, client_id: m.client_id } : {}),
    },
    ...(audience === undefined ? {} : { authorization_details: audience === RESOURCE ? m.authority_set : [] }),
  };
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
  it("pins the signed response for each reader, audience and state, verified against the issuer's keys: the envelope, the Mission's members, the audience projection and each disclosure", async () => {
    // Which reader receives which disclosure for which audience: the auditor
    // holds the provenance privilege; the PDP is enrolled for RESOURCE alone.
    const cases: Array<[string, string | undefined, { provenance?: boolean; join?: boolean }]> = [
      ["reader", RESOURCE, {}],
      ["reader", undefined, {}],
      ["scoped", RESOURCE, {}],
      ["auditor", RESOURCE, { provenance: true }],
      ["pdp", RESOURCE, { join: true }],
      ["pdp", OTHER, {}],
      ["pdp", undefined, {}],
      ["ender", RESOURCE, {}],
    ];
    let pinned = 0;
    for (const state of ["active", "suspended", "terminated"] as const) {
      const m = pair(state).record;
      // The Mission's two recorded entries both name RESOURCE.
      expect(m.authority_set.map((e) => e.resource)).toEqual([RESOURCE, RESOURCE]);
      for (const [key, audience, disclosed] of cases) {
        const r = readers[key] as Reader;
        const id = r.client.clientId;
        const n = nonce();
        const before = record.as.kernel.get(m.id);
        const label = `${state} ${key} ${audience ?? "(no audience)"}`;
        const payload = await verified(record, await signedGet(await token(r.client), m.id, n, audience), id, n, audience);
        expect(payload, label).toEqual(expectedPayload(m, id, n, audience, disclosed));
        // The read changed nothing.
        expect(record.as.kernel.get(m.id), label).toEqual(before);
        pinned += 1;
      }
    }
    expect(pinned).toBe(24);
  });

  it("gives the Mission's own client the disclosure its privileges give: authority_hash to a provenance holder, subject and client_id where it is enrolled as a PDP for the audience", async () => {
    const owner = await token("owner");
    // Each case pins only what the owner's configured grants give it: the
    // Status read grant, then the provenance privilege and the PDP
    // enrollment for RESOURCE, beside the record grant listing RESOURCE.
    const pin = async (audience: string | undefined, disclosed: { provenance?: boolean; join?: boolean }, label: string) => {
      const m = pair("active").record;
      const n = nonce();
      const payload = await verified(record, await signedGet(owner, m.id, n, audience), CLIENT, n, audience);
      expect(payload, label).toEqual(expectedPayload(m, CLIENT, n, audience, disclosed));
      return { mission: payload.mission as Json, m };
    };
    OWNER_STATUS.grants.push(MISSION_STATUS_SCOPE);
    try {
      // The read grant alone discloses nothing more.
      let { mission } = await pin(RESOURCE, {}, "grant only");
      for (const member of ["authority_hash", "subject", "client_id"]) expect(Object.hasOwn(mission, member), member).toBe(false);
      OWNER_STATUS.disclose.push("provenance");
      ENROLLMENT[CLIENT] = { roles: ["pdp"], enforcementScopes: [RESOURCE] };
      const enrolled = await pin(RESOURCE, { provenance: true, join: true }, "provenance, enrolled for the audience");
      expect(enrolled.mission.authority_hash).toBe(enrolled.m.authority_hash);
      expect(enrolled.mission.subject).toEqual({ iss: record.issuer, sub: "alice" });
      expect(enrolled.mission.client_id).toBe(CLIENT);
      ({ mission } = await pin(undefined, { provenance: true }, "provenance, no audience"));
      expect(typeof mission.authority_hash).toBe("string");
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
    // its own Mission's signed state, no audience's projection of it, and no
    // other client's Mission (D1460 R-F1).
    const owner = await token("owner");
    const no = nonce();
    expect(await verified(record, await signedGet(owner, own.record.id, no), CLIENT, no)).toEqual(expectedPayload(own.record, CLIENT, no, undefined));
    expectUniform404(await signedGet(owner, own.record.id, nonce(), RESOURCE), await unknown(owner), "an audience's projection of its own Mission, owner token without a Status grant");
    expectUniform404(await signedGet(owner, foreign.record.id, nonce(), RESOURCE), await unknown(owner), "another client's Mission, owner token without a Status grant");
  });

  it("authorizes the audience by the record policy: an audience outside the reader's grant is 404", async () => {
    const m = pair("active");
    const r = readers.reader as Reader;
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

describe("ownership bypasses no disclosure restriction at the signed read (@spec status#mission-status-authentication, mission-base#management, D1460 R-F1)", () => {
  /** Run `body` with the owner's Status configuration and enrollment as given, then clear them. */
  async function asOwner(config: { grants?: string[]; disclose?: string[]; carolOnly?: boolean; enrolled?: boolean }, body: () => Promise<void>): Promise<void> {
    OWNER_STATUS.grants.push(...(config.grants ?? []));
    OWNER_STATUS.disclose.push(...(config.disclose ?? []));
    if (config.carolOnly) OWNER_STATUS.missions = { subjects: [{ iss: record.issuer, sub: "carol" }] };
    if (config.enrolled) ENROLLMENT[CLIENT] = { roles: ["pdp"], enforcementScopes: [RESOURCE] };
    try {
      await body();
    } finally {
      OWNER_STATUS.grants.length = 0;
      OWNER_STATUS.disclose.length = 0;
      delete OWNER_STATUS.missions;
      delete ENROLLMENT[CLIENT];
    }
  }
  const unknownFor = (auth: string) => signedGet(auth, `mission-${crypto.randomUUID()}`, nonce(), RESOURCE);
  const STATE_ONLY = ["authority_hash", "subject", "client_id"];

  it("scenario A: the Mission's own client whose Status read covers only carol's Missions reads alice's Mission's signed state with no disclosure, and gets the unknown-identifier 404 for an audience's projection, though it holds provenance and a PDP enrollment; covering alice's Missions serves both", async () => {
    const m = pair("active").record;
    expect(m.subject.sub).toBe("alice");
    const owner = await token("owner");
    await asOwner({ grants: [MISSION_STATUS_SCOPE], disclose: ["provenance"], carolOnly: true, enrolled: true }, async () => {
      const n = nonce();
      const state = await verified(record, await signedGet(owner, m.id, n), CLIENT, n);
      expect(state).toEqual(expectedPayload(m, CLIENT, n, undefined));
      expect(Object.hasOwn(state, "authorization_details")).toBe(false);
      for (const member of STATE_ONLY) expect(Object.hasOwn(state.mission as Json, member), member).toBe(false);
      expectUniform404(await signedGet(owner, m.id, nonce(), RESOURCE), await unknownFor(owner), "outside the owner's Status coverage");
      // The control: one change, the coverage naming alice.
      OWNER_STATUS.missions = { subjects: [{ iss: record.issuer, sub: "alice" }] };
      const c = nonce();
      expect(await verified(record, await signedGet(owner, m.id, c, RESOURCE), CLIENT, c, RESOURCE)).toEqual(
        expectedPayload(m, CLIENT, c, RESOURCE, { provenance: true, join: true }),
      );
    });
  });

  it("scenario B: the Mission's own client holding the provenance privilege and a PDP enrollment but no Status read grant reads its Mission's signed state without authority_hash or the join members, and gets the unknown-identifier 404 for an audience's projection; the read grant serves both", async () => {
    const m = pair("active").record;
    const owner = await token("owner");
    await asOwner({ disclose: ["provenance"], enrolled: true }, async () => {
      const n = nonce();
      const state = await verified(record, await signedGet(owner, m.id, n), CLIENT, n);
      expect(state).toEqual(expectedPayload(m, CLIENT, n, undefined));
      for (const member of STATE_ONLY) expect(Object.hasOwn(state.mission as Json, member), member).toBe(false);
      expectUniform404(await signedGet(owner, m.id, nonce(), RESOURCE), await unknownFor(owner), "no Status read grant");
      // The control: one change, the read grant.
      OWNER_STATUS.grants.push(MISSION_STATUS_SCOPE);
      const c = nonce();
      expect(await verified(record, await signedGet(owner, m.id, c), CLIENT, c)).toEqual(expectedPayload(m, CLIENT, c, undefined, { provenance: true }));
      const r = nonce();
      expect(await verified(record, await signedGet(owner, m.id, r, RESOURCE), CLIENT, r, RESOURCE)).toEqual(
        expectedPayload(m, CLIENT, r, RESOURCE, { provenance: true, join: true }),
      );
    });
  });

  it("authorizes no projection for the Mission's own client where its Status read cannot be evaluated: an audience's projection gets the unknown-identifier 404", async () => {
    const m = pair("active").record;
    const owner = await token("owner");
    await asOwner({ grants: [MISSION_STATUS_SCOPE], carolOnly: true }, async () => {
      // The coverage reads the Mission's Subject, and that read fails, as a corrupt row would.
      const get = record.as.kernel.get.bind(record.as.kernel);
      const fault = vi.spyOn(record.as.kernel, "get").mockImplementation((id: string) => {
        if (id === m.id) throw new Error("storage fault reading this Mission");
        return get(id);
      });
      try {
        expectUniform404(await signedGet(owner, m.id, nonce(), RESOURCE), await unknownFor(owner), "a Status read that cannot be evaluated");
      } finally {
        fault.mockRestore();
      }
    });
  });
});
