/**
 * @spec authority-server#join-assertion-request, authority-server#enterprise-prerequisites (#1454 review)
 *
 * The pilot MAS's acting-token establishment (`pilotJoinAssertions`) against
 * a stub estate whose introspection answer each test sets, so every branch is
 * driven exactly: the MAS introspects every acting token first; the estate's
 * `unsupported_token_type` error alone sends a JWT to local validation under
 * the estate's published keys (the estate's own contract, an HTTP 400 with
 * that error, which RFC 7662 does not define); an inactive answer is refused with no local
 * check; an estate that cannot be asked is `unavailable`, with no local
 * fallback; and an opaque token is introspection only. Local validation uses
 * only the estate kids the configuration trusts (`estate.trusted_kids`, #831
 * C2b), never every key the estate publishes. Defined for the owner's
 * confirmation. No OpenFGA.
 */

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { CANONICAL_RESOURCE } from "@mission/demo-data";
import { ActorRecords } from "@mission/mcp-payments";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MemoryScopeBindingLedger } from "../src/mas-pilot/scope-binding-ledger.js";
import { loadMasPilotConfig, type MasPilotConfig } from "../src/mas-pilot/config.js";
import { pilotJoinAssertions } from "../src/mas-pilot/mas-join-assertions.js";
import { relocateEstate } from "./mas-pilot-support.js";

type Answer = { status: number; body: unknown; delayMs?: number };

let server: Server;
let base: string;
let signer: CryptoKey;
let untrustedSigner: CryptoKey;
let introspection: (token: string) => Answer;
const asked: string[] = [];
/** Every path the stub estate was asked for. */
const estateSeen: string[] = [];
type MetadataAnswer = { status: number; headers?: Record<string, string>; body?: unknown };
const standardMetadata = (): MetadataAnswer => ({ status: 200, body: { issuer: base, jwks_uri: `${base}/jwks`, introspection_endpoint: `${base}/introspect` } });
let metadata: () => MetadataAnswer = standardMetadata;
/** Where the stub estate's `/jwks-moved` redirects. */
let movedKeysTo = "";

beforeAll(async () => {
  const key = await generateKeyPair("ES256", { extractable: true });
  signer = key.privateKey;
  const jwk = { ...(await exportJWK(key.publicKey)), kid: "stub-estate-1", alg: "ES256", use: "sig" };
  // Published by the estate, but not among the kids the pilot's configuration trusts.
  const untrusted = await generateKeyPair("ES256", { extractable: true });
  untrustedSigner = untrusted.privateKey;
  const untrustedJwk = { ...(await exportJWK(untrusted.publicKey)), kid: "stub-estate-2", alg: "ES256", use: "sig" };
  server = createServer((req, res) => {
    estateSeen.push(req.url ?? "");
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(typeof body === "string" ? body : JSON.stringify(body));
      };
      if (req.url === "/.well-known/openid-configuration") {
        const answer = metadata();
        res.writeHead(answer.status, { "content-type": "application/json", ...answer.headers });
        return res.end(answer.body === undefined ? "" : JSON.stringify(answer.body));
      }
      if (req.url === "/jwks") return send(200, { keys: [jwk, untrustedJwk] });
      if (req.url === "/jwks-moved") {
        res.writeHead(302, { location: movedKeysTo });
        return res.end();
      }
      const token = new URLSearchParams(Buffer.concat(chunks).toString("utf8")).get("token") ?? "";
      asked.push(token);
      const answer = introspection(token);
      setTimeout(() => send(answer.status, answer.body), answer.delayMs ?? 0);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(() => {
  server.closeAllConnections();
  server.close();
});

/** The pilot's configuration with the estate at the stub, its trusted kids, the path declared, and a short introspection deadline. */
function deploymentAtStub(trustedKids = ["stub-estate-1"], allowLoopbackHttp = true) {
  const port = Number(new URL(base).port);
  const moved: MasPilotConfig = relocateEstate(loadMasPilotConfig(), port);
  const config: MasPilotConfig = {
    ...moved,
    estate: { ...moved.estate, trusted_kids: trustedKids },
    introspection: { ...moved.introspection, timeout_ms: 300, cache_max_seconds: 0 },
    join_assertion: { introspection_client_id: "mas-join-introspector", required: false, required_classes: [], pdp_algorithms: ["ES256"] },
  };
  return pilotJoinAssertions(config, {
    introspectionSecret: "stub-secret",
    actorRecords: new ActorRecords(),
    scopeBindings: new MemoryScopeBindingLedger(),
    allowLoopbackHttp,
  });
}

/** A JWT access token the stub estate issued, which validates locally under its published key. */
function estateJwt(sub = "u-1001"): Promise<string> {
  return new SignJWT({ client_id: "estate-ap-bot-7f3", aud: CANONICAL_RESOURCE, cnf: { jkt: "jkt-stub" }, scope: "invoices.read" })
    .setProtectedHeader({ alg: "ES256", kid: "stub-estate-1", typ: "at+jwt" })
    .setIssuer(base)
    .setSubject(sub)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(signer);
}

const activeAnswer = (sub: string): Answer => ({
  status: 200,
  body: {
    active: true,
    iss: base,
    sub,
    client_id: "estate-ap-bot-7f3",
    aud: CANONICAL_RESOURCE,
    exp: Math.floor(Date.now() / 1000) + 300,
    cnf: { jkt: "jkt-introspected" },
    token_type: "DPoP",
  },
});
const unsupported: Answer = { status: 400, body: { error: "unsupported_token_type", error_description: "structured tokens cannot be introspected" } };

describe("the pilot MAS introspects every acting token first (@spec authority-server#join-assertion-request, #1454 review)", () => {
  it("introspects a JWT the estate can introspect, and takes the token from the answer, not from its own claims", async () => {
    introspection = () => activeAnswer("u-from-introspection");
    asked.length = 0;
    const jwt = await estateJwt("u-from-claims");
    const result = await deploymentAtStub().establishActingToken({ accessToken: jwt });
    expect(asked).toEqual([jwt]);
    expect(result).toMatchObject({ ok: true, token: { subject: "u-from-introspection", cnf: { jkt: "jkt-introspected" } } });
  });

  it("validates a JWT locally under the estate's published keys only on unsupported_token_type, and refuses one that fails that validation", async () => {
    introspection = () => unsupported;
    const result = await deploymentAtStub().establishActingToken({ accessToken: await estateJwt() });
    expect(result).toMatchObject({ ok: true, token: { issuer: base, subject: "u-1001", clientId: "estate-ap-bot-7f3", cnf: { jkt: "jkt-stub" } } });
    const forged = await new SignJWT({ client_id: "estate-ap-bot-7f3", aud: CANONICAL_RESOURCE, cnf: { jkt: "jkt-stub" } })
      .setProtectedHeader({ alg: "ES256", kid: "stub-estate-1", typ: "at+jwt" })
      .setIssuer(base)
      .setSubject("u-1001")
      .setExpirationTime("5m")
      .sign((await generateKeyPair("ES256")).privateKey);
    expect(await deploymentAtStub().establishActingToken({ accessToken: forged })).toEqual({ ok: false, reason: "inactive" });
  });

  it("validates locally only under the estate kids the configuration trusts, never every key the estate publishes (#831 C2b, D825)", async () => {
    introspection = () => unsupported;
    const published = await new SignJWT({ client_id: "estate-ap-bot-7f3", aud: CANONICAL_RESOURCE, cnf: { jkt: "jkt-stub" } })
      .setProtectedHeader({ alg: "ES256", kid: "stub-estate-2", typ: "at+jwt" })
      .setIssuer(base)
      .setSubject("u-1001")
      .setExpirationTime("5m")
      .sign(untrustedSigner);
    expect(await deploymentAtStub().establishActingToken({ accessToken: published })).toEqual({ ok: false, reason: "inactive" });
    // The same token, once the configuration names its kid: the refusal was the configuration's.
    expect(await deploymentAtStub(["stub-estate-1", "stub-estate-2"]).establishActingToken({ accessToken: published })).toMatchObject({
      ok: true,
      token: { subject: "u-1001" },
    });
  });

  it("refuses a JWT the estate reports inactive, though it would validate locally", async () => {
    introspection = () => ({ status: 200, body: { active: false } });
    expect(await deploymentAtStub().establishActingToken({ accessToken: await estateJwt() })).toEqual({ ok: false, reason: "inactive" });
  });

  it("is unavailable, with no local fallback, when introspection of a locally valid JWT cannot be answered: a server error, another error code, a malformed answer, a timeout", async () => {
    const cases: Array<[string, Answer]> = [
      ["a server error", { status: 503, body: { error: "temporarily_unavailable" } }],
      ["a 401 carrying unsupported_token_type", { status: 401, body: { error: "unsupported_token_type" } }],
      ["a 403 carrying unsupported_token_type", { status: 403, body: { error: "unsupported_token_type" } }],
      ["a 500 carrying unsupported_token_type", { status: 500, body: { error: "unsupported_token_type" } }],
      ["a 503 carrying unsupported_token_type", { status: 503, body: { error: "unsupported_token_type" } }],
      ["another error code", { status: 400, body: { error: "invalid_request" } }],
      ["an error member that is not exactly unsupported_token_type", { status: 400, body: { error: "Unsupported_Token_Type" } }],
      ["a malformed answer", { status: 200, body: "[]" }],
      ["a timeout", { status: 200, body: { active: true }, delayMs: 1000 }],
    ];
    for (const [label, answer] of cases) {
      introspection = () => answer;
      expect(await deploymentAtStub().establishActingToken({ accessToken: await estateJwt() }), label).toEqual({ ok: false, reason: "unavailable" });
    }
  });

  it("establishes an opaque token by introspection only: active is used, unsupported_token_type and inactive refuse, an estate that cannot answer is unavailable", async () => {
    const opaque = `opaque-${crypto.randomUUID()}`;
    introspection = () => activeAnswer("u-1001");
    expect(await deploymentAtStub().establishActingToken({ accessToken: opaque })).toMatchObject({ ok: true, token: { subject: "u-1001" } });
    introspection = () => unsupported;
    expect(await deploymentAtStub().establishActingToken({ accessToken: opaque })).toEqual({ ok: false, reason: "inactive" });
    introspection = () => ({ status: 200, body: { active: false } });
    expect(await deploymentAtStub().establishActingToken({ accessToken: opaque })).toEqual({ ok: false, reason: "inactive" });
    introspection = () => ({ status: 503, body: {} });
    expect(await deploymentAtStub().establishActingToken({ accessToken: opaque })).toEqual({ ok: false, reason: "unavailable" });
  });
});

describe("the MAS sends its introspection credential and the acting token only to the configured estate (@spec authority-server#join-assertion-request, D1478 K1)", () => {
  // Another server, posing as the estate: its metadata names the configured
  // estate as issuer, it publishes a key under the trusted kid, and it answers
  // every introspection active. Any request reaching it is a failure.
  let other: Server;
  let otherBase = "";
  let otherPort = 0;
  let forger: CryptoKey;
  const otherSaw: { url: string; authorization?: string | undefined; body: string }[] = [];

  beforeAll(async () => {
    const forged = await generateKeyPair("ES256", { extractable: true });
    forger = forged.privateKey;
    const forgedJwk = { ...(await exportJWK(forged.publicKey)), kid: "stub-estate-1", alg: "ES256", use: "sig" };
    other = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        otherSaw.push({ url: req.url ?? "", authorization: req.headers.authorization, body: Buffer.concat(chunks).toString("utf8") });
        res.writeHead(200, { "content-type": "application/json" });
        if (req.url === "/.well-known/openid-configuration") {
          return res.end(JSON.stringify({ issuer: base, jwks_uri: `${otherBase}/jwks`, introspection_endpoint: `${otherBase}/introspect` }));
        }
        if (req.url === "/jwks") return res.end(JSON.stringify({ keys: [forgedJwk] }));
        res.end(JSON.stringify(activeAnswer("u-from-the-other-server").body));
      });
    });
    await new Promise<void>((resolve) => other.listen(0, "127.0.0.1", resolve));
    otherPort = (other.address() as AddressInfo).port;
    otherBase = `http://127.0.0.1:${otherPort}`;
  });

  afterAll(() => {
    other.closeAllConnections();
    other.close();
    metadata = standardMetadata;
  });

  /** A JWT under the trusted kid, signed by the other server's key and naming the configured estate. */
  const forgedJwt = () =>
    new SignJWT({ client_id: "estate-ap-bot-7f3", aud: CANONICAL_RESOURCE, cnf: { jkt: "jkt-forged" } })
      .setProtectedHeader({ alg: "ES256", kid: "stub-estate-1", typ: "at+jwt" })
      .setIssuer(base)
      .setSubject("u-forged")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(forger);

  const reset = () => {
    otherSaw.length = 0;
    asked.length = 0;
    estateSeen.length = 0;
  };

  it("refuses metadata naming another issuer, before any request reaches the endpoints it names", async () => {
    reset();
    introspection = () => activeAnswer("u-1001");
    metadata = () => ({ status: 200, body: { issuer: otherBase, jwks_uri: `${otherBase}/jwks`, introspection_endpoint: `${otherBase}/introspect` } });
    try {
      expect(await deploymentAtStub().establishActingToken({ accessToken: "opaque-token" })).toEqual({ ok: false, reason: "unavailable" });
    } finally {
      metadata = standardMetadata;
    }
    expect(otherSaw).toEqual([]);
    expect(asked).toEqual([]);
  });

  it("follows no redirect on metadata retrieval: a redirect to a server claiming to be the estate is refused, and that server receives nothing", async () => {
    reset();
    metadata = () => ({ status: 302, headers: { location: `${otherBase}/.well-known/openid-configuration` } });
    try {
      // The redirect is real: a fetch that follows it reaches the other server.
      await fetch(`${base}/.well-known/openid-configuration`);
      expect(otherSaw.map((s) => s.url)).toEqual(["/.well-known/openid-configuration"]);
      reset();
      expect(await deploymentAtStub().establishActingToken({ accessToken: "opaque-token" })).toEqual({ ok: false, reason: "unavailable" });
    } finally {
      metadata = standardMetadata;
    }
    expect(otherSaw).toEqual([]);
    expect(asked).toEqual([]);
  });

  it("refuses an introspection_endpoint or jwks_uri that is plain http at a host that is not a literal loopback host, or carries embedded credentials, before sending anything there", async () => {
    // http://0.0.0.0 reaches the other server, but is not a literal loopback host.
    const notLoopback = `http://0.0.0.0:${otherPort}`;
    reset();
    expect(await (await fetch(`${notLoopback}/introspect`, { method: "POST", body: "control" })).json()).toMatchObject({ active: true });
    expect(otherSaw.map((s) => s.url)).toEqual(["/introspect"]);
    const credentialed = `http://user:pass@127.0.0.1:${otherPort}`;
    const cases: Array<[string, Record<string, string>, () => Answer]> = [
      ["introspection_endpoint at plain http, not loopback", { introspection_endpoint: `${notLoopback}/introspect` }, () => activeAnswer("u-1001")],
      ["introspection_endpoint with embedded credentials", { introspection_endpoint: `${credentialed}/introspect` }, () => activeAnswer("u-1001")],
      ["jwks_uri at plain http, not loopback", { jwks_uri: `${notLoopback}/jwks` }, () => unsupported],
      ["jwks_uri with embedded credentials", { jwks_uri: `${credentialed}/jwks` }, () => unsupported],
    ];
    for (const [label, member, answer] of cases) {
      reset();
      introspection = answer;
      metadata = () => ({ status: 200, body: { ...(standardMetadata().body as Record<string, string>), ...member } });
      try {
        const token = await forgedJwt();
        expect(await deploymentAtStub().establishActingToken({ accessToken: token }), label).toEqual({ ok: false, reason: "unavailable" });
      } finally {
        metadata = standardMetadata;
      }
      expect(otherSaw, label).toEqual([]);
      expect(asked, label).toEqual([]);
    }
  });

  it("follows no redirect on key retrieval: a jwks_uri redirecting to the other server's keys validates nothing under them", async () => {
    movedKeysTo = `${otherBase}/jwks`;
    reset();
    // The redirect is real: a fetch that follows it reaches the other server's keys.
    expect(await (await fetch(`${base}/jwks-moved`)).json()).toMatchObject({ keys: [{ kid: "stub-estate-1" }] });
    expect(otherSaw.map((s) => s.url)).toEqual(["/jwks"]);
    reset();
    introspection = () => unsupported;
    metadata = () => ({ status: 200, body: { ...(standardMetadata().body as Record<string, string>), jwks_uri: `${base}/jwks-moved` } });
    try {
      const result = await deploymentAtStub().establishActingToken({ accessToken: await forgedJwt() });
      expect(result.ok).toBe(false);
    } finally {
      metadata = standardMetadata;
    }
    expect(otherSaw).toEqual([]);
  });

  it("refuses an estate at plain http unless the deployment allows loopback http: no request reaches the estate", async () => {
    reset();
    introspection = () => activeAnswer("u-1001");
    expect(await deploymentAtStub(undefined, false).establishActingToken({ accessToken: "opaque-token" })).toEqual({ ok: false, reason: "unavailable" });
    expect(estateSeen).toEqual([]);
    // The same deployment allowing loopback http reaches the estate and establishes the token.
    expect(await deploymentAtStub(undefined, true).establishActingToken({ accessToken: "opaque-token" })).toMatchObject({ ok: true, token: { subject: "u-1001" } });
    expect(estateSeen).toEqual(["/.well-known/openid-configuration", "/introspect"]);
  });
});
