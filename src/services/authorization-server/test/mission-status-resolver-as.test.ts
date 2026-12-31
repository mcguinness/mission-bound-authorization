/**
 * @spec authority-server#mission-join rule 2, authority-server#join-disclosure,
 * status#mission-status-caching (#818), status#mission-status-request,
 * mission-base#management (W2 slice 5, D1441, D1447)
 *
 * The PDP's remote Mission Status resolver (`@mission/pdp`) against the
 * reference authorization server serving Mission Status over HTTP, with no
 * handle on its kernel. The server adopts the record policy whole, so it
 * advertises signed Mission Status at `mission_record_endpoint` and refuses
 * the Status POST. The transport (the signed GET), the keys and
 * `mission_max_stale_seconds` come from the server's published metadata, the
 * Mission's Subject and client from its Join Disclosure, and state changes
 * from the record operator's bodyless `DELETE`.
 *
 * The signed GET reads `/missions/{id}` accepting only the signed media type,
 * with a fresh `Mission-Nonce` and the PDP's enforcement scope as
 * `Mission-Audience`, under a `mission:read` endpoint token the PDP obtains
 * by the client credentials grant at the advertised token endpoint,
 * authenticated by private-key JWT (#1407). Each Status client's own
 * registration lists `client_credentials`, and the record policy grants it
 * `mission:read` for `CANONICAL_RESOURCE`. Its Mission and disclosure
 * authorization stay its Status client's: the `mission_status` grant, the
 * `provenance` privilege and, for the PDP alone, Join Disclosure enrollment.
 * The test holds the kernel only to approve Missions, as an operator console
 * would.
 */

import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { CANONICAL_RESOURCE, TOPOLOGY } from "@mission/demo-data";
import {
  declaredStatusKeys,
  deriveJoinDelegation,
  type MissionStatusResolution,
  MissionStatusResolver,
  type MissionStatusResolverOptions,
  privateKeyJwtClient,
  RECORD_READ_SCOPE,
  SIGNED_STATUS_MEDIA_TYPE,
  selectStatusTransport,
  type StatusClientCredential,
  type StatusTransport,
} from "@mission/pdp";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  type BuiltAs,
  buildAuthorizationServer,
  MISSION_STATUS_SCOPE,
  type MissionRecord,
  validateMissionIntent,
} from "../src/index.js";
import { CLIENT_ASSERTION_TYPE, type LifecycleTestClient, newLifecycleClient } from "./lifecycle-endpoint.helper.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 14827;
const ISSUER = `http://localhost:${PORT}`;
/** The advertised record endpoint, also the endpoint token's resource. */
const RECORDS = `${ISSUER}/missions`;
/** An audience no record grant here lists. */
const OTHER_AUDIENCE = "https://other.example/api";
/** The joining PDP: a Status client enrolled for the payments scope. */
let pdp: LifecycleTestClient;
/** A Status client holding the same grants, enrolled for nothing. */
let reader: LifecycleTestClient;
/**
 * A Status client holding the reader's grants and privilege, except that its
 * Status grant covers only another client's Missions, so no Mission approved
 * here.
 */
let scoped: LifecycleTestClient;
/** A client the server has never registered. */
let stranger: LifecycleTestClient;
/** The transport the resolver selects from what the server publishes (D1447). */
let transport: StatusTransport;
let metadata: Record<string, unknown>;

/** The record operator's HTTP Basic credentials, owning `ap-agent`'s Missions (D1441 D). */
const RECORD_OPERATOR = { id: "resolver-as-record-operator", secret: `record-operator-${crypto.randomUUID()}` };

const credential = (client: LifecycleTestClient): StatusClientCredential =>
  privateKeyJwtClient({ clientId: client.clientId, issuer: ISSUER, privateKey: client.privateKey, kid: client.kid, now: clock });

/** The AS's kernel clock and the resolver's, moved together. */
let offsetMs = 0;
const clock = () => new Date(Date.now() + offsetMs);

let as: BuiltAs;
let server: Server;
let published: { keys: Record<string, unknown>[] };
let maxStaleSeconds: number;

const listen = (): Promise<void> =>
  new Promise((resolve) => {
    server = as.provider.listen(PORT, () => resolve());
  });
const stop = (): Promise<void> => {
  server.closeAllConnections();
  return new Promise((resolve) => server.close(() => resolve()));
};

beforeAll(async () => {
  pdp = await newLifecycleClient("resolver-as-pdp");
  reader = await newLifecycleClient("resolver-as-reader");
  scoped = await newLifecycleClient("resolver-as-scoped");
  stranger = await newLifecycleClient("resolver-as-stranger");
  // Each Status client's own registration lists the client credentials
  // grant, for its endpoint token; the record policy never adds it (D1441 B).
  for (const client of [pdp, reader, scoped]) client.metadata = { ...client.metadata, grant_types: ["client_credentials"] };
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    now: clock,
    testClients: [pdp.metadata, reader.metadata, scoped.metadata],
    // A PDP's policy view commits `authority_hash`, so both PDP credentials
    // hold the configured `provenance` disclosure privilege (#1682, D795);
    // only `pdp` is enrolled for Join Disclosure.
    lifecycleClientGrants: {
      [pdp.clientId]: { grants: [MISSION_STATUS_SCOPE], disclose: ["provenance"] },
      [reader.clientId]: { grants: [MISSION_STATUS_SCOPE], disclose: ["provenance"] },
      [scoped.clientId]: { grants: [MISSION_STATUS_SCOPE], disclose: ["provenance"], missions: { clients: ["resolver-as-another-agent"] } },
    },
    joinEnrollment: { [pdp.clientId]: { roles: ["pdp"], enforcementScopes: [CANONICAL_RESOURCE] } },
    // @spec mission-base#management (W2, D1441 B, D1447): the record policy,
    // adopted whole. Each Status client reads Missions at the record endpoint
    // under `mission:read` for the payments scope; the operator ends
    // `ap-agent`'s Missions and reads nothing.
    missionRecords: {
      clients: [pdp, reader, scoped].map((c) => ({ id: c.clientId, scopes: [RECORD_READ_SCOPE], audiences: [CANONICAL_RESOURCE] })),
      operators: [{ ...RECORD_OPERATOR, owners: ["ap-agent"] }],
    },
  });
  await listen();
  // What the PDP is configured from is what the server publishes.
  metadata = (await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
  published = (await (await fetch(String(metadata.jwks_uri))).json()) as { keys: Record<string, unknown>[] };
  maxStaleSeconds = metadata.mission_max_stale_seconds as number;
  transport = selectStatusTransport(metadata, ["ES256"]);
});

afterAll(async () => {
  if (server.listening) await stop();
});

beforeEach(() => {
  offsetMs = 0;
});

/**
 * A `fetch` that sends the record endpoint's requests to the relay at `via`
 * (an origin), the path and every request field unchanged. The endpoint
 * token is still requested, at the advertised token endpoint, for the
 * advertised record endpoint: the relay stands in front of the read only.
 */
const relayedThrough =
  (via: string): typeof fetch =>
  (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    return fetch(url.startsWith(`${RECORDS}/`) ? `${via}${url.slice(ISSUER.length)}` : input, init);
  };

/** The resolver as the PDP configures it; `via` places a relay in front of the server's record endpoint. */
function resolver(extra: Partial<MissionStatusResolverOptions> = {}, via?: string): MissionStatusResolver {
  return new MissionStatusResolver({
    issuer: ISSUER,
    transport,
    audience: CANONICAL_RESOURCE,
    keys: declaredStatusKeys(published as never, [TOPOLOGY.keys.asStatus.kid]),
    client: credential(pdp),
    maxStaleSeconds,
    timeoutMs: 2000,
    maxResponseBytes: 64 * 1024,
    now: clock,
    ...(via === undefined ? {} : { fetch: relayedThrough(via) }),
    allowLoopbackHttp: true,
    ...extra,
  });
}

/** The signed GET's request fields a relay forwards: the path travels as the request target. */
function signedGetFields(req: IncomingMessage): Record<string, string> {
  const fields: Record<string, string> = {};
  for (const name of ["authorization", "accept", "mission-nonce", "mission-audience"]) {
    const value = req.headers[name];
    if (typeof value === "string") fields[name] = value;
  }
  return fields;
}

/** An endpoint token for `client`: `mission:read` for the record endpoint, by the client credentials grant. */
async function recordToken(client: LifecycleTestClient): Promise<string> {
  const res = await fetch(String(metadata.token_endpoint), {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: RECORDS,
      scope: RECORD_READ_SCOPE,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: await credential(client).assertion(),
    }).toString(),
  });
  const body = (await res.json()) as { access_token?: string };
  expect(res.status, JSON.stringify(body)).toBe(200);
  return String(body.access_token);
}

function approve(label: string): MissionRecord {
  return as.kernel.approve({
    intent: validateMissionIntent(
      JSON.stringify({ goal: `Resolver: ${label}`, target_resources: [CANONICAL_RESOURCE], expires_at: LATER_EXPIRES_AT }),
    ),
    proposedAuthority: [
      {
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions: ["payments:invoice.read", "payments:invoice.list"],
        constraints: { vendors: ["acme"] },
        delegation: { max_depth: 1, allowed_delegates: [{ sub_profile: "ai_agent" }] },
      },
    ],
    subject: { iss: ISSUER, sub: "alice" },
    approver: { iss: ISSUER, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-resolver-as-${label}-${Math.random().toString(36).slice(2)}`,
  });
}

/** Revoke with the record operator's bodyless `DELETE` at the record endpoint, as an operator's tool would. */
async function revoke(missionId: string): Promise<void> {
  const basic = Buffer.from([RECORD_OPERATOR.id, RECORD_OPERATOR.secret].map(encodeURIComponent).join(":")).toString("base64");
  const res = await fetch(`${RECORDS}/${encodeURIComponent(missionId)}`, {
    method: "DELETE",
    headers: { authorization: `Basic ${basic}` },
  });
  expect(res.status).toBe(204);
  await res.arrayBuffer();
}

const resolved = (r: MissionStatusResolution) => {
  expect(r.ok, JSON.stringify(r)).toBe(true);
  return r as Extract<MissionStatusResolution, { ok: true }>;
};

describe("the remote resolver against the reference authorization server (@spec authority-server#mission-join rule 2)", () => {
  it("resolves an approved Mission from its signed Status, with the Join Disclosure an enrolled PDP reads", async () => {
    // Selected from the published metadata: the signed GET, the only surface this server advertises.
    expect(transport).toEqual({ kind: "signed-get", recordEndpoint: RECORDS, tokenEndpoint: `${ISSUER}/token` });
    const record = approve("positive");
    const { view, observedAtMs, freshUntilMs, source } = resolved(await resolver().resolve({ id: record.id, issuer: ISSUER }));
    expect(source).toBe("fetched");
    expect(view).toMatchObject({
      id: record.id,
      issuer: ISSUER,
      state: "active",
      version: record.version,
      authority_hash: record.authority_hash,
      subject: { iss: ISSUER, sub: "alice" },
      client_id: "ap-agent",
    });
    const recorded = record.authority_set[0];
    expect(recorded?.delegation).toBeDefined();
    expect(view.authority_set).toEqual([
      expect.objectContaining({
        resource: CANONICAL_RESOURCE,
        actions: recorded?.actions,
        join_delegation: deriveJoinDelegation(recorded?.delegation as never),
      }),
    ]);
    // The observation point is the signed `iat`, and reliance ends at the
    // signed `fresh_until`, inside the advertised maximum staleness.
    expect(Math.abs(observedAtMs - clock().getTime())).toBeLessThan(2000);
    expect(freshUntilMs).toBeGreaterThan(observedAtMs);
    expect(freshUntilMs).toBeLessThanOrEqual(observedAtMs + maxStaleSeconds * 1000);
  });

  it("advertises no Status POST under the record policy and refuses it, for a client that holds the Status grant", async () => {
    expect(metadata.mission_status_supported).toBe(true);
    expect(metadata.mission_record_endpoint).toBe(RECORDS);
    expect(metadata.mission_status_endpoint).toBeUndefined();
    const record = approve("no-post");
    // The PDP's own authenticated Status POST, as the retired transport sent it.
    const res = await fetch(`${ISSUER}/mission/status`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: SIGNED_STATUS_MEDIA_TYPE },
      body: new URLSearchParams({
        mission_id: record.id,
        audience: CANONICAL_RESOURCE,
        nonce: crypto.randomUUID(),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await credential(pdp).assertion(),
      }).toString(),
    });
    expect(res.status).toBe(404);
    expect(res.headers.get("content-type") ?? "").not.toContain(SIGNED_STATUS_MEDIA_TYPE);
    await res.arrayBuffer();
  });

  it("reads no subject and no client_id with the credential of a PDP the server has not enrolled", async () => {
    const record = approve("not-enrolled");
    const { view } = resolved(await resolver({ client: credential(reader) }).resolve({ id: record.id, issuer: ISSUER }));
    expect(view.state).toBe("active");
    expect("subject" in view).toBe(false);
    expect("client_id" in view).toBe(false);
  });

  it("is refused unauthorized when the server does not know its client", async () => {
    const record = approve("stranger");
    expect(await resolver({ client: credential(stranger) }).resolve({ id: record.id, issuer: ISSUER })).toMatchObject({
      ok: false,
      reason: "unauthorized",
      detail: "token invalid_client",
    });
  });

  it("reads nothing, as for an unknown Mission, for an audience its record grant does not list or a Mission its Status grant does not cover", async () => {
    const record = approve("outside");
    // The PDP's endpoint token is valid; the record grant lists the payments scope only.
    expect(await resolver({ audience: OTHER_AUDIENCE }).resolve({ id: record.id, issuer: ISSUER })).toEqual({
      ok: false,
      reason: "not_found",
      detail: "status 404",
    });
    // The audience is listed; the Status read policy covers another client's Missions only.
    expect(await resolver({ client: credential(scoped) }).resolve({ id: record.id, issuer: ISSUER })).toEqual({
      ok: false,
      reason: "not_found",
      detail: "status 404",
    });
    // The same PDP, for its own scope, reads that Mission.
    expect(resolved(await resolver().resolve({ id: record.id, issuer: ISSUER })).view.state).toBe("active");
  });

  it("refuses an answer the server signed for another client, as a relay that swaps in its own credential obtains (consumer check 6)", async () => {
    const record = approve("relay");
    // A relay in front of the server that presents its own client's endpoint
    // token in place of the PDP's: the server answers the relay's client.
    const relay: Server = createServer((req, res) => {
      req.resume();
      req.on("end", async () => {
        const upstream = await fetch(`${ISSUER}${req.url}`, {
          headers: { ...signedGetFields(req), authorization: `Bearer ${await recordToken(reader)}` },
        });
        res.writeHead(upstream.status, { "content-type": upstream.headers.get("content-type") ?? "text/plain" });
        res.end(Buffer.from(await upstream.arrayBuffer()));
      });
    });
    await new Promise<void>((resolve) => relay.listen(0, "127.0.0.1", resolve));
    try {
      const via = `http://127.0.0.1:${(relay.address() as AddressInfo).port}`;
      expect(await resolver({}, via).resolve({ id: record.id, issuer: ISSUER })).toMatchObject({
        ok: false,
        reason: "unverifiable",
        detail: "sub",
      });
    } finally {
      relay.closeAllConnections();
      await new Promise<void>((resolve) => relay.close(() => resolve()));
    }
  });

  it("observes a revocation at once on a fresh read, and on a cached read once the signed bound passes", async () => {
    const fresh = approve("revoke-fresh");
    const bounded = approve("revoke-bounded");
    const r = resolver();
    for (const m of [fresh, bounded]) expect(resolved(await r.resolve({ id: m.id, issuer: ISSUER })).view.state).toBe("active");
    await revoke(fresh.id);
    await revoke(bounded.id);

    // A fresh read (the commit phase's) reaches the server and sees it now.
    const now = resolved(await r.resolve({ id: fresh.id, issuer: ISSUER }, { fresh: true }));
    expect(now).toMatchObject({ source: "fetched", view: { state: "terminated" } });

    // A cached read relies on the earlier observation only inside its bound:
    // the answer it reuses is still the one the server signed before the
    // revocation, and once that answer's `fresh_until` passes the next read
    // goes back to the server.
    const within = resolved(await r.resolve({ id: bounded.id, issuer: ISSUER }));
    expect(within).toMatchObject({ source: "cached", view: { state: "active" } });
    offsetMs = within.freshUntilMs - Date.now();
    const after = resolved(await r.resolve({ id: bounded.id, issuer: ISSUER }));
    expect(after).toMatchObject({ source: "fetched", view: { state: "terminated" } });
  });

  it("establishes nothing while the server is down, caches nothing from it, and resolves again once it is back", async () => {
    const record = approve("stop-start");
    const r = resolver();
    const first = resolved(await r.resolve({ id: record.id, issuer: ISSUER }));
    await stop();
    try {
      // A commit-phase read cannot reach the source.
      expect(await r.resolve({ id: record.id, issuer: ISSUER }, { fresh: true })).toMatchObject({
        ok: false,
        reason: "unavailable",
        detail: "transport",
      });
      // An answer whose bound has passed is not reused in the source's absence.
      offsetMs = first.freshUntilMs - Date.now();
      expect(await r.resolve({ id: record.id, issuer: ISSUER })).toMatchObject({ ok: false, reason: "unavailable" });
    } finally {
      await listen();
    }
    expect(resolved(await r.resolve({ id: record.id, issuer: ISSUER }))).toMatchObject({
      source: "fetched",
      view: { state: "active" },
    });
  });

  it("gives up at its deadline on a source that answers too slowly", async () => {
    const record = approve("slow");
    // A forwarding proxy in front of the server's record endpoint that holds
    // each signed GET, then forwards its path and request fields.
    const proxy: Server = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        setTimeout(async () => {
          try {
            const upstream = await fetch(`${ISSUER}${req.url}`, { headers: signedGetFields(req) });
            res.writeHead(upstream.status, { "content-type": upstream.headers.get("content-type") ?? "text/plain" });
            res.end(Buffer.from(await upstream.arrayBuffer()));
          } catch {
            res.destroy();
          }
        }, 1500);
      });
    });
    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    const via = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
    try {
      const r = resolver({ timeoutMs: 300 }, via);
      const started = Date.now();
      expect(await r.resolve({ id: record.id, issuer: ISSUER })).toMatchObject({ ok: false, reason: "unavailable", detail: "timeout" });
      expect(Date.now() - started).toBeLessThan(1200);
      // The same proxy, given the time, delivers an answer that verifies.
      const patient = resolver({ timeoutMs: 5000 }, via);
      expect(resolved(await patient.resolve({ id: record.id, issuer: ISSUER })).view.state).toBe("active");
    } finally {
      proxy.closeAllConnections();
      await new Promise<void>((resolve) => proxy.close(() => resolve()));
    }
  });
});
