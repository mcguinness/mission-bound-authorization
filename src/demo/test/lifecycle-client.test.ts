/**
 * @spec status#lifecycle-operations, status#idempotency: the reference
 * Lifecycle client (src/lifecycle-client.ts) against a real reference AS.
 *
 * The client draws a fresh `nonce` for each new operation it requests on a
 * Mission and repeats it only to retransmit that request, from the request it
 * retained. It verifies each response by the consumer checks, with keys the
 * AS's `jwks_uri` publishes at verification time, and accepts a replay whose
 * `exp` has passed only as confirmation of its retained request's outcome,
 * when it correlates to that request and passes every other check. Every
 * request goes to the advertised `mission_lifecycle_endpoint` under the
 * console's own private-key-JWT credential. The AS runs on a key ring and a
 * kernel file, so it can be stopped, have its Status key compromised, and be
 * started again with its retained responses intact.
 */
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type BuiltAs,
  buildAuthorizationServer,
  compromiseSigningKeyGeneration,
  initSigningKeyRing,
  type MissionRecord,
  validateMissionIntent,
} from "@mission/authorization-server";
import { CANONICAL_RESOURCE, TOPOLOGY } from "@mission/demo-data";
import { decodeJwt, decodeProtectedHeader, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  discoverLifecycleEndpoint,
  discoverLifecycleIssuer,
  type LifecycleConsoleCredentials,
  type LifecycleRequestRecord,
  newLifecycleConsole,
  newLifecycleRequest,
  requestLifecycle,
  transmitLifecycle,
  verifyLifecycleResponse,
} from "../src/lifecycle-client.js";
import { protectedConsoleOperations } from "../src/console-operations.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

const PORT = 15411;
const ISSUER = `http://localhost:${PORT}`;
/** The reference AS listens over http at a loopback host, which the client accepts only when told to. */
const LOOPBACK = { allowLoopbackHttp: true } as const;
const ROLES = {
  asToken: TOPOLOGY.keys.asToken,
  asStatus: TOPOLOGY.keys.asStatus,
  asTxn: TOPOLOGY.keys.asTxn,
  asContinuation: TOPOLOGY.keys.asContinuation,
};

let dir: string;
let ring: string;
let kernelFile: string;
let as: BuiltAs | undefined;
let server: Server | undefined;
let registrations: Awaited<ReturnType<typeof newLifecycleConsole>>["registration"][];
/** The lifecycle console under test. */
let console1: LifecycleConsoleCredentials;
let approvals = 0;

/** Start the AS on the ring and the kernel file. */
async function start(): Promise<BuiltAs> {
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    signingKeys: { ring },
    kernelStore: { file: kernelFile },
    lifecycleClients: registrations,
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server?.once("listening", () => r()));
  return as;
}

/** Stop the AS, releasing its port and its kernel file. */
async function stop(): Promise<void> {
  if (server) await new Promise<void>((r) => server?.close(() => r()));
  as?.kernel.db.close();
  server = undefined;
  as = undefined;
}

function running(): BuiltAs {
  if (!as) throw new Error("the AS is not running");
  return as;
}

function approve(): MissionRecord {
  approvals += 1;
  return running().kernel.approve({
    intent: validateMissionIntent(
      JSON.stringify({ goal: "Read Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: LATER_EXPIRES_AT }),
    ),
    proposedAuthority: [{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] }],
    subject: { iss: ISSUER, sub: "alice" },
    approver: { iss: ISSUER, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-lifecycle-client-${approvals}`,
  });
}

const versionOf = (id: string): number => (running().kernel.get(id) as MissionRecord).version;

/** The form members of every Lifecycle request `spy` saw sent, client authentication removed. */
function sentForms(spy: { mock: { calls: unknown[][] } }): Record<string, string>[] {
  return spy.mock.calls
    .filter(([url, init]) => String(url).endsWith("/mission/lifecycle") && (init as RequestInit | undefined)?.method === "POST")
    .map(([, init]) => {
      const form = Object.fromEntries(new URLSearchParams(String((init as RequestInit).body)));
      delete form.client_assertion;
      delete form.client_assertion_type;
      return form;
    });
}

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "lifecycle-client-"));
  ring = join(dir, "keys", "as-signing-keys.json");
  kernelFile = join(dir, "kernel.db");
  await initSigningKeyRing(ring, ISSUER, ROLES);
  const first = await newLifecycleConsole("lifecycle-console-1");
  console1 = first.credentials;
  registrations = [first.registration];
  await start();
});

afterAll(async () => {
  await stop();
  rmSync(dir, { recursive: true, force: true });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the reference Lifecycle client's nonces (@spec status#lifecycle-operations, status#idempotency)", () => {
  it("draws a fresh nonce for each new operation on a Mission and repeats it only to retransmit that request, so the AS replays the original response with no second transition", async () => {
    const m = approve();
    const fetches = vi.spyOn(globalThis, "fetch");
    const suspend: LifecycleRequestRecord = newLifecycleRequest(m.id, { operation: "suspend" });
    const first = await transmitLifecycle(ISSUER, console1, suspend, LOOPBACK);
    expect(first.status, first.text).toBe(200);
    // A second new operation on the same Mission: a reused nonce with other
    // members would be refused invalid_request, never performed.
    const resume = newLifecycleRequest(m.id, { operation: "resume" });
    expect(resume.nonce).not.toBe(suspend.nonce);
    const second = await transmitLifecycle(ISSUER, console1, resume, LOOPBACK);
    expect(second.status, second.text).toBe(200);
    const resumed = versionOf(m.id);
    expect(running().kernel.get(m.id)?.state).toBe("active");
    // The retransmit of the first request: its members and nonce, so the AS
    // replays the original suspend and does not suspend the resumed Mission.
    const retransmit = await transmitLifecycle(ISSUER, console1, suspend, LOOPBACK);
    expect(retransmit.status).toBe(200);
    expect(retransmit.text).toBe(first.text);
    expect(versionOf(m.id)).toBe(resumed);
    expect(running().kernel.get(m.id)?.state).toBe("active");
    const [sentFirst, sentSecond, sentRetransmit] = sentForms(fetches);
    expect(sentFirst).toEqual({ operation: "suspend", mission_id: m.id, nonce: suspend.nonce });
    expect(sentSecond).toEqual({ operation: "resume", mission_id: m.id, nonce: resume.nonce });
    expect(sentRetransmit).toEqual(sentFirst);
    // Unique among the console's nonces for the Mission, however many it draws.
    const drawn = new Set(Array.from({ length: 1000 }, () => newLifecycleRequest(m.id, { operation: "revoke" }).nonce));
    expect(drawn.size).toBe(1000);
  });
});

/** The verification context for a retained request: the configured issuer, the console, and the Status kid it trusts. */
const verifying = (request: LifecycleRequestRecord, extra: { now?: () => Date; trustedKids?: string[] } = {}) => ({
  issuer: ISSUER,
  client: console1,
  request,
  trustedKids: [ROLES.asStatus.kid],
  allowLoopbackHttp: true,
  ...extra,
});

/** An instant two minutes past a response's `exp`, well beyond the profile's 30 second skew. */
const afterExpiry = (jws: string) => () => new Date(((decodeJwt(jws).exp as number) + 120) * 1000);

/** A new suspend on a fresh Mission, transmitted: the retained request and the AS's signed answer. */
async function suspended(): Promise<{ m: MissionRecord; request: LifecycleRequestRecord; jws: string }> {
  const m = approve();
  const request = newLifecycleRequest(m.id, { operation: "suspend" });
  const answer = await transmitLifecycle(ISSUER, console1, request, LOOPBACK);
  expect(answer.status, answer.text).toBe(200);
  return { m, request, jws: answer.text };
}

describe("the reference Lifecycle client's verification of an expired replay (@spec status#idempotency, status#mission-status-response)", () => {
  it("accepts the AS's replay of its retained request, verified after its exp, only as confirmation of that request's outcome, which carries no Mission state", async () => {
    const { m, request, jws } = await suspended();
    expect(await verifyLifecycleResponse(jws, verifying(request))).toMatchObject({
      kind: "observation",
      mission: { id: m.id, state: "suspended" },
    });
    const replay = await transmitLifecycle(ISSUER, console1, request, LOOPBACK);
    expect(replay.text).toBe(jws);
    // Exactly the confirmation: no payload, no Mission object, nothing to cache or rely on.
    expect(await verifyLifecycleResponse(replay.text, verifying(request, { now: afterExpiry(jws) }))).toEqual({
      kind: "confirmation",
      missionId: m.id,
      nonce: request.nonce,
      outcome: { state: "suspended", version: m.version + 1 },
    });
  });

  it("refuses an expired replay that does not correlate to the retained request: another request's nonce, or another Mission", async () => {
    const { m, request, jws } = await suspended();
    const late = afterExpiry(jws);
    const another = newLifecycleRequest(m.id, { operation: "suspend" });
    expect(await verifyLifecycleResponse(jws, verifying(another, { now: late }))).toEqual({ kind: "refused", reason: "nonce" });
    const elsewhere: LifecycleRequestRecord = { missionId: approve().id, members: request.members, nonce: request.nonce };
    expect(await verifyLifecycleResponse(jws, verifying(elsewhere, { now: late }))).toEqual({
      kind: "refused",
      reason: "signature or claims",
    });
  });

  it("refuses an expired replay that fails any other check: an audience or a sub naming another client, or a kid its configuration does not trust", async () => {
    const { request, jws } = await suspended();
    const late = afterExpiry(jws);
    // Variants of the AS's own answer, signed under the AS's Status key, each failing one check.
    const ringFile = JSON.parse(readFileSync(ring, "utf8")) as {
      roles: { asStatus: { generations: Array<{ kid: string; private_jwk: JWK }> } };
    };
    const generation = ringFile.roles.asStatus.generations.find((g) => g.kid === ROLES.asStatus.kid);
    const statusKey = await importJWK(generation?.private_jwk as JWK, ROLES.asStatus.alg);
    const variant = (edit: Record<string, unknown>) =>
      new SignJWT({ ...decodeJwt(jws), ...edit })
        .setProtectedHeader({ alg: ROLES.asStatus.alg, kid: ROLES.asStatus.kid, typ: "mission-status-response+jwt" })
        .sign(statusKey);
    // The unedited re-signature is accepted: each refusal below is its one edit's.
    expect(await verifyLifecycleResponse(await variant({}), verifying(request, { now: late }))).toMatchObject({ kind: "confirmation" });
    expect(await verifyLifecycleResponse(await variant({ aud: "another-console" }), verifying(request, { now: late }))).toEqual({
      kind: "refused",
      reason: "signature or claims",
    });
    expect(await verifyLifecycleResponse(await variant({ sub: "another-console" }), verifying(request, { now: late }))).toEqual({
      kind: "refused",
      reason: "sub",
    });
    expect(
      await verifyLifecycleResponse(jws, verifying(request, { now: late, trustedKids: ["as-status-of-another-role"] })),
    ).toEqual({ kind: "refused", reason: "signature or claims" });
  });

  it("takes a replay at or past its exp as confirmation only, inside the 30 second skew allowance and beyond it, and one second before its exp as an observation (#1757 review)", async () => {
    const { m, request, jws } = await suspended();
    const exp = decodeJwt(jws).exp as number;
    const at = (s: number) => () => new Date(s * 1000);
    expect(await verifyLifecycleResponse(jws, verifying(request, { now: at(exp - 1) }))).toMatchObject({
      kind: "observation",
      mission: { id: m.id, state: "suspended" },
    });
    for (const offset of [0, 1, 29, 30, 31, 120]) {
      expect(await verifyLifecycleResponse(jws, verifying(request, { now: at(exp + offset) })), `exp + ${offset}`).toEqual({
        kind: "confirmation",
        missionId: m.id,
        nonce: request.nonce,
        outcome: { state: "suspended", version: m.version + 1 },
      });
    }
  });

  // @spec status#signing-key-retention (#1977): the client keeps no copy of
  // the key set, so a fetch that fails leaves it nothing to verify under.
  it("accepts nothing when its jwks_uri or metadata fetch fails, even with a valid body, though the same response verifies when the fetch succeeds (#1977)", async () => {
    const { m, request, jws } = await suspended();
    // The control: the key set is published, and the response verifies.
    expect(await verifyLifecycleResponse(jws, verifying(request))).toMatchObject({
      kind: "observation",
      mission: { id: m.id, state: "suspended" },
    });
    const { jwksUri } = await discoverLifecycleIssuer(ISSUER, LOOPBACK);
    const metadataUri = `${ISSUER}/.well-known/openid-configuration`;
    // The bodies a successful fetch would carry, served under a failure status.
    const publishedKeys = await (await fetch(jwksUri)).text();
    const publishedMetadata = await (await fetch(metadataUri)).text();
    const realFetch = globalThis.fetch;
    const failures: [string, string, () => Promise<Response>][] = [
      ["the network fails", jwksUri, () => Promise.reject(new TypeError("fetch failed"))],
      ["the AS answers 503", jwksUri, () => Promise.resolve(new Response("unavailable", { status: 503 }))],
      ["a 503 carrying a valid key set", jwksUri, () => Promise.resolve(new Response(publishedKeys, { status: 503 }))],
      ["a 503 carrying valid metadata", metadataUri, () => Promise.resolve(new Response(publishedMetadata, { status: 503 }))],
    ];
    for (const [label, url, failure] of failures) {
      const spy = vi
        .spyOn(globalThis, "fetch")
        .mockImplementation((input, init) => (String(input) === url ? failure() : realFetch(input, init)));
      await expect(verifyLifecycleResponse(jws, verifying(request)), label).rejects.toThrow();
      expect(spy.mock.calls.some(([input]) => String(input) === url), label).toBe(true);
      spy.mockRestore();
    }
  });

  // Last: it compromises the AS's Status key.
  it("refuses the AS's replay of its retained request once the Status key that signed it is compromised, before and after its exp", async () => {
    const { m, request, jws } = await suspended();
    expect(decodeProtectedHeader(jws).kid).toBe(ROLES.asStatus.kid);
    expect(await verifyLifecycleResponse(jws, verifying(request))).toMatchObject({ kind: "observation" });
    await stop();
    const { replacement } = await compromiseSigningKeyGeneration(ring, ISSUER, ROLES, "asStatus", ROLES.asStatus.kid);
    await start();
    // The AS replays the original response unchanged, signed under the withdrawn key.
    const replay = await transmitLifecycle(ISSUER, console1, request, LOOPBACK);
    expect(replay.status).toBe(200);
    expect(replay.text).toBe(jws);
    // Trusted by configuration, but no longer published at the jwks_uri: refused, never even a confirmation.
    const trustedKids = [ROLES.asStatus.kid, replacement as string];
    const refused = { kind: "refused", reason: "signature or claims" };
    expect(await verifyLifecycleResponse(replay.text, verifying(request, { trustedKids }))).toEqual(refused);
    expect(await verifyLifecycleResponse(replay.text, verifying(request, { trustedKids, now: afterExpiry(jws) }))).toEqual(refused);
    // A new operation is signed under the replacement, which verifies.
    const resume = newLifecycleRequest(m.id, { operation: "resume" });
    const resumed = await transmitLifecycle(ISSUER, console1, resume, LOOPBACK);
    expect(decodeProtectedHeader(resumed.text).kid).toBe(replacement);
    expect(await verifyLifecycleResponse(resumed.text, verifying(resume, { trustedKids }))).toMatchObject({
      kind: "observation",
      mission: { id: m.id, state: "active" },
    });
  });
});

describe("the Lifecycle client sends its assertion, and reads the issuer's metadata and keys, only at a credential destination and never through a redirect (@spec status#mission-status-authentication, status#as-metadata, RFC 8414 Section 2, D1470)", () => {
  const HTTPS_ISSUER = "https://as.example";
  const request = newLifecycleRequest("msn-destination", { operation: "suspend" });

  /** Answers the discovery URL with `meta` and every other URL with an empty key set, recording each request the client makes. */
  function serving(meta: Record<string, unknown>): string[] {
    const sent: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      sent.push(`${init?.method ?? "GET"} ${url}`);
      if (url === `${HTTPS_ISSUER}/.well-known/openid-configuration`) return Response.json(meta);
      return Response.json({ keys: [] });
    });
    return sent;
  }

  const metadata = (edit: Record<string, unknown>) => ({
    issuer: HTTPS_ISSUER,
    mission_lifecycle_endpoint: `${HTTPS_ISSUER}/mission/lifecycle`,
    jwks_uri: `${HTTPS_ISSUER}/jwks`,
    mission_status_signing_alg_values_supported: ["ES256"],
    ...edit,
  });

  it("reads no metadata from an issuer whose discovery URL is no credential destination: http without the development allowance, http at another host, or a URL carrying userinfo", async () => {
    const sent = serving(metadata({}));
    const cases: [string, string, { allowLoopbackHttp?: boolean }, string][] = [
      ["loopback http, not allowed", "http://localhost:4400", {}, "is not an https URL"],
      ["http at another host", "http://as.example", LOOPBACK, "is not an https URL or an http URL at a loopback host"],
      ["userinfo", "https://operator:secret@as.example", {}, "carries embedded credentials"],
      ["userinfo at loopback", "http://operator@localhost:4400", LOOPBACK, "carries embedded credentials"],
    ];
    for (const [name, issuer, opts, why] of cases) {
      await expect(discoverLifecycleIssuer(issuer, opts), name).rejects.toThrow(`${issuer}'s metadata URL ${why}`);
      await expect(requestLifecycle(issuer, console1, { mission_id: "m", operation: "suspend", nonce: "n" }, opts), name).rejects.toThrow(why);
      await expect(
        verifyLifecycleResponse("a.b.c", { issuer, client: console1, request, trustedKids: [], ...opts }),
        name,
      ).rejects.toThrow(why);
    }
    expect(sent).toEqual([]);
  });

  it("sends no client assertion where the advertised mission_lifecycle_endpoint is no credential destination: http at a loopback host without the allowance, http at another host, a URL carrying userinfo, or no URL", async () => {
    const what = `${HTTPS_ISSUER}'s mission_lifecycle_endpoint`;
    const cases: [string, unknown, string][] = [
      ["loopback http, not allowed", "http://localhost:4400/mission/lifecycle", `${what} is not an https URL`],
      ["http at another host", "http://as.example/mission/lifecycle", `${what} is not an https URL`],
      ["userinfo", "https://console:secret@as.example/mission/lifecycle", `${what} carries embedded credentials`],
      ["not a string", 42, `${what} is not a URL`],
      ["absent", undefined, `${HTTPS_ISSUER} advertises no mission_lifecycle_endpoint`],
    ];
    for (const [name, endpoint, why] of cases) {
      vi.restoreAllMocks();
      const sent = serving(metadata({ mission_lifecycle_endpoint: endpoint }));
      await expect(transmitLifecycle(HTTPS_ISSUER, console1, request), name).rejects.toThrow(why);
      // The issuer's metadata is read; nothing is sent to the endpoint it names.
      expect(sent, name).toEqual([`GET ${HTTPS_ISSUER}/.well-known/openid-configuration`]);
    }
    vi.restoreAllMocks();
    const sent = serving(metadata({}));
    const answer = await transmitLifecycle(HTTPS_ISSUER, console1, request);
    expect(answer.status).toBe(200);
    expect(sent).toEqual([`GET ${HTTPS_ISSUER}/.well-known/openid-configuration`, `POST ${HTTPS_ISSUER}/mission/lifecycle`]);
  });

  it("fetches no keys, and sends nothing, where the advertised jwks_uri is no https URL: http at a loopback host without the allowance, http at another host, a URL carrying userinfo, or no URL", async () => {
    const what = `${HTTPS_ISSUER}'s jwks_uri`;
    const { privateKey } = await generateKeyPair("ES256");
    const jws = await new SignJWT({}).setProtectedHeader({ alg: "ES256" }).sign(privateKey);
    const cases: [string, unknown, string][] = [
      ["loopback http, not allowed", "http://localhost:4400/jwks", `${what} is not an https URL`],
      ["http at another host", "http://as.example/jwks", `${what} is not an https URL`],
      ["userinfo", "https://reader:secret@as.example/jwks", `${what} carries embedded credentials`],
      ["absent", undefined, `${HTTPS_ISSUER} advertises no jwks_uri`],
    ];
    for (const [name, jwksUri, why] of cases) {
      vi.restoreAllMocks();
      const sent = serving(metadata({ jwks_uri: jwksUri }));
      await expect(verifyLifecycleResponse(jws, { issuer: HTTPS_ISSUER, client: console1, request, trustedKids: [] }), name).rejects.toThrow(why);
      await expect(transmitLifecycle(HTTPS_ISSUER, console1, request), name).rejects.toThrow(why);
      expect(sent, name).toEqual([
        `GET ${HTTPS_ISSUER}/.well-known/openid-configuration`,
        `GET ${HTTPS_ISSUER}/.well-known/openid-configuration`,
      ]);
    }
    vi.restoreAllMocks();
    const sent = serving(metadata({}));
    // An https jwks_uri is fetched; the empty set it answers verifies nothing.
    expect(await verifyLifecycleResponse(jws, { issuer: HTTPS_ISSUER, client: console1, request, trustedKids: [] })).toEqual({
      kind: "refused",
      reason: "signature or claims",
    });
    expect(sent).toEqual([`GET ${HTTPS_ISSUER}/.well-known/openid-configuration`, `GET ${HTTPS_ISSUER}/jwks`]);
  });

  it("holds the operator console to its own allowance: built without it, the console sends no Lifecycle request to a loopback http endpoint, and fetches no keys from a loopback http jwks_uri the metadata names when it verifies", async () => {
    const { privateKey } = await generateKeyPair("ES256");
    const jws = await new SignJWT({}).setProtectedHeader({ alg: "ES256" }).sign(privateKey);
    const discovery = `GET ${HTTPS_ISSUER}/.well-known/openid-configuration`;
    /** The console's transition, with each discovery answered by the next of `metas` (the last repeating). */
    const transition = async (metas: Record<string, unknown>[], allowLoopbackHttp: boolean) => {
      vi.restoreAllMocks();
      const sent: string[] = [];
      let discoveries = 0;
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
        const url = String(input);
        sent.push(`${init?.method ?? "GET"} ${url}`);
        if (url === `${HTTPS_ISSUER}/.well-known/openid-configuration`) return Response.json(metas[Math.min(discoveries++, metas.length - 1)]);
        if (url.endsWith("/mission/lifecycle")) return new Response(jws, { headers: { "content-type": "application/mission-status-response+jwt" } });
        return Response.json({ keys: [] });
      });
      const consoleOps = protectedConsoleOperations({
        issuer: HTTPS_ISSUER,
        recordOperator: { id: "operator", secret: "secret" },
        lifecycleConsole: console1,
        evidence: async () => {
          throw new Error("no evidence read");
        },
        trustedKids: [],
        allowLoopbackHttp,
      });
      const outcome = await consoleOps.transition("msn-destination", "suspend").catch((e: unknown) => e);
      return { sent, outcome };
    };
    const unverified = { ok: true, status: 200, detail: "suspend answered 200; its response did not verify as a current observation (signature or claims)" };

    // The advertised endpoint is http at a loopback host.
    const loopbackEndpoint = [metadata({ mission_lifecycle_endpoint: "http://localhost:4400/mission/lifecycle" })];
    const strictSend = await transition(loopbackEndpoint, false);
    expect(String(strictSend.outcome)).toContain(`${HTTPS_ISSUER}'s mission_lifecycle_endpoint is not an https URL`);
    expect(strictSend.sent).toEqual([discovery]);
    const allowedSend = await transition(loopbackEndpoint, true);
    expect(allowedSend.outcome).toMatchObject(unverified);
    expect(allowedSend.sent).toEqual([discovery, "POST http://localhost:4400/mission/lifecycle", discovery, `GET ${HTTPS_ISSUER}/jwks`]);

    // The request goes to an https endpoint; by the time the console verifies, the metadata names a loopback http jwks_uri.
    const movedKeys = [metadata({}), metadata({ jwks_uri: "http://localhost:4400/jwks" })];
    const strictVerify = await transition(movedKeys, false);
    expect(String(strictVerify.outcome)).toContain(`${HTTPS_ISSUER}'s jwks_uri is not an https URL`);
    expect(strictVerify.sent).toEqual([discovery, `POST ${HTTPS_ISSUER}/mission/lifecycle`, discovery]);
    const allowedVerify = await transition(movedKeys, true);
    expect(allowedVerify.outcome).toMatchObject(unverified);
    expect(allowedVerify.sent).toEqual([discovery, `POST ${HTTPS_ISSUER}/mission/lifecycle`, discovery, "GET http://localhost:4400/jwks"]);
  });

  it("takes no endpoint and no keys from metadata naming another issuer, or none: it sends no assertion and fetches no keys (RFC 8414 Section 3.3)", async () => {
    const { privateKey } = await generateKeyPair("ES256");
    const jws = await new SignJWT({}).setProtectedHeader({ alg: "ES256" }).sign(privateKey);
    const discovery = `GET ${HTTPS_ISSUER}/.well-known/openid-configuration`;
    const verify = () => verifyLifecycleResponse(jws, { issuer: HTTPS_ISSUER, client: console1, request, trustedKids: [] });
    const cases: [string, string | undefined, string][] = [
      ["another issuer", "https://as.other.example", "https://as.other.example"],
      ["a trailing slash", `${HTTPS_ISSUER}/`, `${HTTPS_ISSUER}/`],
      ["no issuer", undefined, "undefined"],
    ];
    for (const [name, issuer, named] of cases) {
      vi.restoreAllMocks();
      const sent = serving(metadata({ issuer }));
      const why = `${HTTPS_ISSUER} serves metadata for issuer ${named}`;
      await expect(transmitLifecycle(HTTPS_ISSUER, console1, request), name).rejects.toThrow(why);
      await expect(verify(), name).rejects.toThrow(why);
      // The metadata is read twice; nothing is sent to the endpoint or the jwks_uri it names.
      expect(sent, name).toEqual([discovery, discovery]);
    }
    vi.restoreAllMocks();
    const sent = serving(metadata({}));
    expect(await verify()).toEqual({ kind: "refused", reason: "signature or claims" });
    expect(sent).toEqual([discovery, `GET ${HTTPS_ISSUER}/jwks`]);
  });

  it("follows no redirect: a discovery URL, a Lifecycle endpoint or a jwks_uri answered 307 sends nothing to the redirect's target", async () => {
    const seen: string[] = [];
    let redirecting = "";
    let origin = "";
    const fake = createServer((req: IncomingMessage, res: ServerResponse) => {
      seen.push(`${req.method} ${req.url}`);
      if (req.url === "/elsewhere") {
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ issuer: origin, keys: [] }));
        return;
      }
      if (`${req.method} ${req.url}` === redirecting) {
        res.writeHead(307, { location: `${origin}/elsewhere` }).end();
        return;
      }
      if (req.url === "/.well-known/openid-configuration") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ issuer: origin, mission_lifecycle_endpoint: `${origin}/mission/lifecycle`, jwks_uri: `${origin}/jwks`, mission_status_signing_alg_values_supported: ["ES256"] }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ keys: [] }));
    });
    await new Promise<void>((r) => fake.listen(0, "127.0.0.1", () => r()));
    try {
      const address = fake.address();
      if (address === null || typeof address === "string") throw new Error("no port");
      origin = `http://127.0.0.1:${address.port}`;
      const { privateKey } = await generateKeyPair("ES256");
      const jws = await new SignJWT({}).setProtectedHeader({ alg: "ES256" }).sign(privateKey);
      const verify = () => verifyLifecycleResponse(jws, { issuer: origin, client: console1, request, trustedKids: [], allowLoopbackHttp: true });

      // Without a redirect, each request reaches its own URL.
      expect(await verify()).toEqual({ kind: "refused", reason: "signature or claims" });
      expect(seen).toEqual(["GET /.well-known/openid-configuration", "GET /jwks"]);

      for (const target of ["GET /.well-known/openid-configuration", "POST /mission/lifecycle", "GET /jwks"]) {
        seen.length = 0;
        redirecting = target;
        if (target.startsWith("POST")) await expect(transmitLifecycle(origin, console1, request, LOOPBACK), target).rejects.toThrow();
        else await expect(verify(), target).rejects.toThrow();
        expect(seen, target).toContain(target);
        expect(seen.filter((r) => r.endsWith("/elsewhere")), target).toEqual([]);
      }
    } finally {
      await new Promise<void>((r) => fake.close(() => r()));
    }
  });
});
