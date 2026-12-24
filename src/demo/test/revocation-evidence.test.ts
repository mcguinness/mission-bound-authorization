/**
 * @spec mission-base#management, status#conditional-revocation,
 * status#mission-status-response (W2 route retirement, D1441 C): the
 * revocation helper's outcome table and its evidence validation, against a
 * stub record endpoint at a path other than the reference AS's, so every
 * request follows the endpoints the issuer's metadata names (D1466 R5-C4).
 * The composed stack's own run is shared-demo-record-policy.test.ts.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { createLocalJWKSet, exportJWK, generateKeyPair, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { newLifecycleConsole, requestLifecycle } from "../src/lifecycle-client.js";
import {
  credentialDestination,
  type DeleteOutcome,
  deleteRecord,
  EvidenceTokenRefused,
  type EvidenceOutcome,
  interpretRevocation,
  readSignedEvidence,
  recordEndpoint,
  recordReadToken,
  revokeWithEvidence,
  statusEvidenceKeys,
} from "../src/revocation-evidence.js";

const ISSUER = "https://as.example";
const READER = "reader-client";
const ID = "msn_evidence";
const OPERATOR = { id: "stub-operator", secret: "s".repeat(32) };

describe("the D1441 C outcome table (@spec status#conditional-revocation, mission-base#management)", () => {
  const verified = (state: string, reason?: string): EvidenceOutcome => ({ kind: "verified", state, ...(reason ? { reason } : {}), payload: {} });
  const rows: [string, DeleteOutcome, EvidenceOutcome, ReturnType<typeof interpretRevocation>][] = [
    ["204, verified terminated", { kind: "ended" }, verified("terminated", "revoked"), { ending: "confirmed", message: "ending confirmed with signed evidence" }],
    ["204, unavailable", { kind: "ended" }, { kind: "unavailable", detail: "status 503" }, { ending: "confirmed", message: "ending confirmed, signed evidence unavailable", next: "read the Mission again" }],
    ["204, unauthorized", { kind: "ended" }, { kind: "unauthorized", status: 404 }, { ending: "confirmed", message: "ending confirmed, caller lacks evidence authorization" }],
    ["412, verified", { kind: "precondition-failed" }, verified("active"), { ending: "unchanged", message: "conditional revocation refused", next: "obtain fresh state" }],
    ["412, not read", { kind: "precondition-failed" }, { kind: "not-read" }, { ending: "unchanged", message: "conditional revocation refused", next: "obtain fresh state" }],
    ["response lost, verified terminated", { kind: "lost", detail: "socket hang up" }, verified("terminated", "revoked"), { ending: "established", message: "ending established, initiating request unconfirmed" }],
    ["no record endpoint, no DELETE sent", { kind: "not-sent", cause: "no-record-endpoint", detail: "x" }, { kind: "not-read" }, { ending: "unchanged", message: "revocation not sent: no record endpoint from the issuer's metadata", next: "check the issuer's metadata" }],
    ["no record URL for the identifier, no DELETE sent", { kind: "not-sent", cause: "no-record-url", detail: "x" }, { kind: "not-read" }, { ending: "unchanged", message: "revocation not sent: no record URL carries this identifier" }],
  ];
  it.each(rows)("%s", (_, del, evidence, expected) => {
    expect(interpretRevocation(del, evidence)).toEqual(expected);
  });

  it("never reports a 204 as a failed revocation, whatever the evidence read returns", () => {
    const evidence: EvidenceOutcome[] = [
      verified("terminated"),
      verified("active"),
      { kind: "unauthorized", status: 401 },
      { kind: "unavailable", detail: "x" },
      { kind: "not-read" },
    ];
    for (const e of evidence) expect(interpretRevocation({ kind: "ended" }, e).ending, e.kind).toBe("confirmed");
  });

  it("leaves a lost response unknown unless verified evidence shows the Mission terminated, and a refused or unconfirmed DELETE never confirmed", () => {
    expect(interpretRevocation({ kind: "lost", detail: "x" }, verified("active"))).toMatchObject({ ending: "unknown", next: "repeat the DELETE" });
    expect(interpretRevocation({ kind: "lost", detail: "x" }, { kind: "unavailable", detail: "x" })).toMatchObject({ ending: "unknown" });
    expect(interpretRevocation({ kind: "refused", status: 404 }, { kind: "not-read" })).toEqual({ ending: "refused", message: "revocation refused (404)" });
    expect(interpretRevocation({ kind: "not-confirmed", status: 503 }, { kind: "not-read" })).toMatchObject({ ending: "unknown", next: "repeat the DELETE" });
  });
});

describe("the revocation helper against a stub record endpoint (@spec status#mission-status-response, mission-base#management)", () => {
  let server: Server;
  let records: string;
  let handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>;
  let privateKey: CryptoKey;
  let keys: ReturnType<typeof createLocalJWKSet>;
  /** The Status key's public JWK, published as `k1`. */
  let statusJwk: JWK;
  beforeAll(async () => {
    const pair = await generateKeyPair("ES256", { extractable: true });
    privateKey = pair.privateKey;
    statusJwk = { ...(await exportJWK(pair.publicKey)), kid: "k1", alg: "ES256" } as JWK;
    keys = createLocalJWKSet({ keys: [statusJwk] });
    server = createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    records = `http://127.0.0.1:${(server.address() as AddressInfo).port}/records`;
  });
  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const signed = (claims: Record<string, unknown>, opts: { typ?: string; aud?: string; iss?: string } = {}) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", kid: "k1", typ: opts.typ ?? "mission-status-response+jwt" })
      .setIssuer(opts.iss ?? ISSUER)
      .setAudience(opts.aud ?? READER)
      .setIssuedAt(typeof claims.iat === "number" ? claims.iat : undefined)
      .setExpirationTime("5m")
      .sign(privateKey);
  /** Serve a signed read for `claims` (the request's nonce filled in unless overridden). */
  const serveSigned = (claims: (nonce: string) => Record<string, unknown>, opts: Parameters<typeof signed>[1] = {}, contentType = "application/mission-status-response+jwt") => {
    handler = async (req, res) => {
      const nonce = String(req.headers["mission-nonce"] ?? "");
      res.writeHead(200, { "content-type": contentType });
      res.end(await signed(claims(nonce), opts));
    };
  };
  /** A Status response the AS would sign for this read: the reader as `sub`, the state ceiling inside the response's lifetime. */
  const terminated = (nonce: string) => ({
    nonce,
    sub: READER,
    mission: {
      id: ID,
      issuer: ISSUER,
      state: "terminated",
      termination: { reason: "revoked" },
      expires_at: "2099-01-01T00:00:00Z",
      fresh_until: new Date(Date.now() + 60_000).toISOString(),
    },
  });
  /** The issuer's metadata, naming the stub's record endpoint. */
  const metadata = async () => ({ issuer: ISSUER, mission_record_endpoint: records });
  const read = (nonce?: string) => readSignedEvidence({ records, id: ID, token: "t", issuer: ISSUER, reader: READER, keys, ...(nonce ? { nonce } : {}) });

  it("verifies a signed read with the issuer's key, typ, issuer, the reader as aud, the request's nonce and the Mission's identifier", async () => {
    let seen: IncomingMessage | undefined;
    serveSigned(terminated);
    const inner = handler;
    handler = (req, res) => {
      seen = req;
      return inner(req, res);
    };
    await expect(read()).resolves.toMatchObject({ kind: "verified", state: "terminated", reason: "revoked" });
    expect(seen?.headers.authorization).toBe("Bearer t");
    expect(seen?.headers.accept).toBe("application/mission-status-response+jwt");
    expect(String(seen?.headers["mission-nonce"])).toMatch(/^[A-Za-z0-9_-]{16,128}$/);
  });

  it("treats as unavailable, never verified, a read for another reader, another issuer, another typ, another nonce, another Mission, another media type or another key", async () => {
    const cases: [string, () => void][] = [
      ["aud", () => serveSigned(terminated, { aud: "someone-else" })],
      ["iss", () => serveSigned(terminated, { iss: "https://other.example" })],
      ["typ", () => serveSigned(terminated, { typ: "JWT" })],
      ["nonce", () => serveSigned(() => terminated("A".repeat(22)))],
      ["mission", () => serveSigned((n) => ({ nonce: n, mission: { id: "msn_other", state: "terminated" } }))],
      ["media type", () => serveSigned(terminated, {}, "application/json")],
    ];
    for (const [name, arrange] of cases) {
      arrange();
      expect((await read()).kind, name).toBe("unavailable");
    }
    const other = await generateKeyPair("ES256");
    handler = async (req, res) => {
      res.writeHead(200, { "content-type": "application/mission-status-response+jwt" });
      res.end(
        await new SignJWT(terminated(String(req.headers["mission-nonce"])))
          .setProtectedHeader({ alg: "ES256", kid: "k1", typ: "mission-status-response+jwt" })
          .setIssuer(ISSUER)
          .setAudience(READER)
          .setIssuedAt()
          .setExpirationTime("5m")
          .sign(other.privateKey),
      );
    };
    expect((await read()).kind, "key").toBe("unavailable");
  });

  it("treats as unavailable, never verified, a read signed for another requesting client, naming another issuer inside the Mission, issued in the future, or whose state ceiling outlives the response (@spec status#mission-status-response consumer checks 4, 6, 9 and 10, D1458 review)", async () => {
    const valid = terminated;
    serveSigned(valid);
    expect((await read()).kind, "valid").toBe("verified");
    const cases: [string, () => void][] = [
      ["sub", () => serveSigned((n) => ({ ...valid(n), sub: "someone-else" }))],
      ["mission.issuer", () => serveSigned((n) => ({ ...valid(n), mission: { ...valid(n).mission, issuer: "https://other.example" } }))],
      ["iat", () => serveSigned((n) => ({ ...valid(n), iat: Math.floor(Date.now() / 1000) + 3600 }))],
      ["fresh_until", () => serveSigned((n) => ({ ...valid(n), mission: { ...valid(n).mission, fresh_until: "2099-01-01T00:00:00Z" } }))],
    ];
    for (const [name, arrange] of cases) {
      arrange();
      expect((await read()).kind, name).toBe("unavailable");
    }
  });

  it("verifies evidence only under the issuer's declared Status key: a response signed by a key the issuer publishes for another role is unavailable (@spec status#mission-status-response consumer check 3, D1458 review)", async () => {
    const other = await generateKeyPair("ES256", { extractable: true });
    const published = { keys: [statusJwk, { ...(await exportJWK(other.publicKey)), kid: "token-key", alg: "ES256" }] };
    const signedBy = (key: CryptoKey, kid: string, nonce: string) =>
      new SignJWT(terminated(nonce))
        .setProtectedHeader({ alg: "ES256", kid, typ: "mission-status-response+jwt" })
        .setIssuer(ISSUER)
        .setAudience(READER)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(key);
    let signer: [CryptoKey, string] = [privateKey, "k1"];
    handler = async (req, res) => {
      if (req.url === "/jwks") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(published));
        return;
      }
      res.writeHead(200, { "content-type": "application/mission-status-response+jwt" });
      res.end(await signedBy(signer[0], signer[1], String(req.headers["mission-nonce"])));
    };
    const base = records.replace(/\/records$/, "");
    const metadata = {
      issuer: ISSUER,
      jwks_uri: `${base}/jwks`,
      mission_status_supported: true,
      mission_record_endpoint: records,
      token_endpoint: `${base}/token`,
      mission_status_signing_alg_values_supported: ["ES256"],
    };
    const statusKeys = statusEvidenceKeys(ISSUER, { kid: "k1", algs: ["ES256"], read: async () => metadata, allowLoopbackHttp: true });
    const readUnder = () => readSignedEvidence({ records, id: ID, token: "t", issuer: ISSUER, reader: READER, keys: statusKeys });
    await expect(readUnder()).resolves.toMatchObject({ kind: "verified", state: "terminated" });
    signer = [other.privateKey, "token-key"];
    expect((await readUnder()).kind).toBe("unavailable");
  });

  it("reports a 401, 403 or 404 read as unauthorized, and a 503 or an unreachable endpoint as unavailable", async () => {
    for (const status of [401, 403, 404]) {
      handler = (_req, res) => {
        res.writeHead(status).end();
      };
      await expect(read()).resolves.toEqual({ kind: "unauthorized", status });
    }
    handler = (_req, res) => {
      res.writeHead(503).end();
    };
    await expect(read()).resolves.toEqual({ kind: "unavailable", detail: "status 503" });
    const gone = await readSignedEvidence({ records: "http://127.0.0.1:1/missions", id: ID, token: "t", issuer: ISSUER, reader: READER, keys });
    expect(gone.kind).toBe("unavailable");
  });

  it("classifies the DELETE: 204 ended, 412 precondition failed, 400, 401 and 404 refused, 503 not confirmed, no response lost, sending the operator's Basic credential and any If-Match", async () => {
    let seen: IncomingMessage | undefined;
    const answer = (status: number) => {
      handler = (req, res) => {
        seen = req;
        res.writeHead(status).end();
      };
    };
    answer(204);
    await expect(deleteRecord(records, ID, OPERATOR, { ifMatch: '"v1"' })).resolves.toEqual({ kind: "ended" });
    expect(seen?.method).toBe("DELETE");
    expect(seen?.url).toBe(`/records/${ID}`);
    expect(seen?.headers.authorization).toBe(`Basic ${Buffer.from(`${OPERATOR.id}:${OPERATOR.secret}`).toString("base64")}`);
    expect(seen?.headers["if-match"]).toBe('"v1"');
    answer(412);
    await expect(deleteRecord(records, ID, OPERATOR)).resolves.toEqual({ kind: "precondition-failed" });
    for (const status of [400, 401, 404]) {
      answer(status);
      await expect(deleteRecord(records, ID, OPERATOR)).resolves.toEqual({ kind: "refused", status });
    }
    answer(503);
    await expect(deleteRecord(records, ID, OPERATOR)).resolves.toEqual({ kind: "not-confirmed", status: 503 });
    handler = (req) => {
      req.socket.destroy();
    };
    await expect(deleteRecord(records, ID, OPERATOR)).resolves.toMatchObject({ kind: "lost" });
  });

  it("establishes an ending whose DELETE response was lost when verified evidence shows it terminated, and reports a 204 with unauthorized evidence as confirmed", async () => {
    handler = async (req, res) => {
      if (req.method === "DELETE") {
        req.socket.destroy();
        return;
      }
      res.writeHead(200, { "content-type": "application/mission-status-response+jwt" });
      res.end(await signed(terminated(String(req.headers["mission-nonce"]))));
    };
    const evidence = { token: async () => "t", issuer: ISSUER, reader: READER, keys };
    const lost = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, read: metadata, id: ID, operator: OPERATOR, evidence });
    expect(lost.del.kind).toBe("lost");
    expect(lost.interpretation).toEqual({ ending: "established", message: "ending established, initiating request unconfirmed" });

    handler = (req, res) => {
      res.writeHead(req.method === "DELETE" ? 204 : 404).end();
    };
    const unauthorized = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, read: metadata, id: ID, operator: OPERATOR, evidence });
    expect(unauthorized.evidence).toEqual({ kind: "unauthorized", status: 404 });
    expect(unauthorized.interpretation).toEqual({ ending: "confirmed", message: "ending confirmed, caller lacks evidence authorization" });
  });

  it("reports a reader the token endpoint refuses with an OAuth error as unauthorized and any other token failure as unavailable, the 204 confirmed either way", async () => {
    let tokenAnswer: { status: number; body: Record<string, unknown> } = { status: 400, body: { error: "invalid_target" } };
    const tokenEndpoint = records.replace(/\/records$/, "/oauth2/token");
    let tokenRequest = new URLSearchParams();
    handler = async (req, res) => {
      if (req.method === "POST" && req.url === "/oauth2/token") {
        const chunks: Buffer[] = [];
        for await (const chunk of req) chunks.push(chunk as Buffer);
        tokenRequest = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
        res.writeHead(tokenAnswer.status, { "content-type": "application/json" }).end(JSON.stringify(tokenAnswer.body));
        return;
      }
      res.writeHead(req.method === "DELETE" ? 204 : 500).end();
    };
    const assertion = async () => "assertion";
    await expect(recordReadToken(tokenEndpoint, records, assertion)).rejects.toBeInstanceOf(EvidenceTokenRefused);
    expect(tokenRequest.get("resource")).toBe(records);
    const evidence = { issuer: ISSUER, reader: READER, keys, token: () => recordReadToken(tokenEndpoint, records, assertion) };
    const refused = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, read: metadata, id: ID, operator: OPERATOR, evidence });
    expect(refused.evidence).toEqual({ kind: "unauthorized", status: 400 });
    expect(refused.interpretation).toEqual({ ending: "confirmed", message: "ending confirmed, caller lacks evidence authorization" });

    tokenAnswer = { status: 503, body: { error: "temporarily_unavailable" } };
    const failed = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, read: metadata, id: ID, operator: OPERATOR, evidence });
    expect(failed.evidence.kind).toBe("unavailable");
    expect(failed.interpretation).toMatchObject({ ending: "confirmed", message: "ending confirmed, signed evidence unavailable" });

    tokenAnswer = { status: 200, body: { access_token: "issued", token_type: "Bearer" } };
    await expect(recordReadToken(tokenEndpoint, records, assertion)).resolves.toBe("issued");
  });

  it("revokes and reads at the record endpoint the expected issuer's metadata names, wherever it points, and sends no DELETE where that metadata names another issuer, gives no record endpoint, or cannot be read (@spec mission-base#management, mission-base#metadata, D1466 R5-C4)", async () => {
    const seen: string[] = [];
    handler = async (req, res) => {
      seen.push(`${req.method} ${req.url}`);
      if (req.method === "DELETE") {
        res.writeHead(204).end();
        return;
      }
      res.writeHead(200, { "content-type": "application/mission-status-response+jwt" });
      res.end(await signed(terminated(String(req.headers["mission-nonce"]))));
    };
    const asked: string[] = [];
    const evidence = { token: async () => "t", issuer: ISSUER, reader: READER, keys };
    const at = (doc: unknown) => async (url: string) => {
      asked.push(url);
      return doc;
    };
    const ended = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, read: at({ issuer: ISSUER, mission_record_endpoint: records }), id: ID, operator: OPERATOR, evidence });
    expect(asked).toEqual([`${ISSUER}/.well-known/openid-configuration`]);
    expect(seen).toEqual([`DELETE /records/${ID}`, `GET /records/${ID}`]);
    expect(ended.interpretation).toEqual({ ending: "confirmed", message: "ending confirmed with signed evidence" });

    const refusals: [string, unknown][] = [
      ["another issuer", { issuer: "https://other.example", mission_record_endpoint: records }],
      ["no record endpoint", { issuer: ISSUER }],
      ["a record endpoint that is not a URL", { issuer: ISSUER, mission_record_endpoint: "records" }],
      ["no document", null],
    ];
    seen.length = 0;
    for (const [name, doc] of refusals) {
      const r = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, read: at(doc), id: ID, operator: OPERATOR, evidence });
      expect(r.del.kind, name).toBe("not-sent");
      expect(r.evidence, name).toEqual({ kind: "not-read" });
      expect(r.interpretation, name).toEqual({ ending: "unchanged", message: "revocation not sent: no record endpoint from the issuer's metadata", next: "check the issuer's metadata" });
    }
    const origin = records.replace(/\/records$/, "");
    handler = (req, res) => {
      seen.push(`${req.method} ${req.url}`);
      res.writeHead(404).end();
    };
    const unread = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: origin, id: ID, operator: OPERATOR, evidence });
    expect(unread.del).toEqual({ kind: "not-sent", cause: "no-record-endpoint", detail: `${origin}/.well-known/openid-configuration answered 404` });
    expect(seen).toEqual(["GET /.well-known/openid-configuration"]);
    await expect(recordEndpoint(origin, at({ issuer: origin, mission_record_endpoint: `${origin}/elsewhere` }), { allowLoopbackHttp: true })).resolves.toBe(`${origin}/elsewhere`);
  });

  it("sends no DELETE and reads nothing for an identifier no record URL carries as one segment, reporting that cause and not the issuer's metadata", async () => {
    const seen: string[] = [];
    handler = (req, res) => {
      seen.push(`${req.method} ${req.url}`);
      res.writeHead(204).end();
    };
    const evidence = { token: async () => "t", issuer: ISSUER, reader: READER, keys };
    for (const id of [".", ".."]) {
      await expect(deleteRecord(records, id, OPERATOR), id).resolves.toEqual({ kind: "not-sent", cause: "no-record-url", detail: "no record URL carries this identifier" });
      await expect(revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, read: metadata, id, operator: OPERATOR, evidence }), id).resolves.toEqual({
        del: { kind: "not-sent", cause: "no-record-url", detail: "no record URL carries this identifier" },
        evidence: { kind: "not-read" },
        interpretation: { ending: "unchanged", message: "revocation not sent: no record URL carries this identifier" },
      });
      await expect(readSignedEvidence({ records, id, token: "t", issuer: ISSUER, reader: READER, keys }), id).resolves.toEqual({ kind: "unavailable", detail: "no record URL carries this identifier" });
    }
    expect(seen).toEqual([]);
  });

  it("takes as a credential destination only https, or http at a literal loopback host where the caller allows it for development, and never a URL carrying userinfo (@spec mission-base#management, D1468)", () => {
    const loopback = { allowLoopbackHttp: true };
    const accepted: [string, typeof loopback | undefined][] = [
      ["https://as.example/records", undefined],
      ["https://as.example/records", loopback],
      ["http://127.0.0.1:4400/records", loopback],
      ["http://127.8.9.10/records", loopback],
      ["http://localhost:4400/records", loopback],
      ["http://LOCALHOST:4400/records", loopback],
      ["http://[::1]:4400/records", loopback],
    ];
    for (const [url, opts] of accepted) expect(credentialDestination(url, "it", opts), url).toBe(url);
    const refused: [string, typeof loopback | undefined, string][] = [
      ["http://127.0.0.1:4400/records", undefined, "it is not an https URL"],
      ["http://localhost:4400/records", undefined, "it is not an https URL"],
      ["http://as.example/records", loopback, "it is not an https URL or an http URL at a loopback host"],
      ["http://localhost.evil.test/records", loopback, "it is not an https URL or an http URL at a loopback host"],
      ["http://127.0.0.1.evil.test/records", loopback, "it is not an https URL or an http URL at a loopback host"],
      ["http://[::2]/records", loopback, "it is not an https URL or an http URL at a loopback host"],
      ["ftp://as.example/records", loopback, "it is not an https URL or an http URL at a loopback host"],
      ["https://operator:secret@as.example/records", undefined, "it carries embedded credentials"],
      ["https://operator@as.example/records", undefined, "it carries embedded credentials"],
      ["http://operator@127.0.0.1/records", loopback, "it carries embedded credentials"],
      ["records", loopback, "it is not a URL"],
    ];
    for (const [url, opts, why] of refused) expect(() => credentialDestination(url, "it", opts), url).toThrow(why);
    expect(() => credentialDestination(42, "it", loopback)).toThrow("it is not a URL");
  });

  it("reads the issuer's metadata only at a destination it accepts: an issuer at plain http that is not a literal loopback host, at loopback http without the development allowance, or carrying userinfo is read nowhere and sends no DELETE (@spec mission-base#management, D1478 K2)", async () => {
    const seen: string[] = [];
    handler = (req, res) => {
      seen.push(`${req.method} ${req.url}`);
      res.writeHead(204).end();
    };
    const asked: string[] = [];
    // Metadata that names its issuer and a record endpoint the caller accepts:
    // only the metadata URL's destination refuses it.
    const answering = (issuer: string) => async (url: string) => {
      asked.push(url);
      return { issuer, mission_record_endpoint: records };
    };
    const origin = records.replace(/\/records$/, "");
    const cases: [string, string, boolean][] = [
      ["http at another host", "http://as.example", true],
      ["http at 0.0.0.0, not a literal loopback host", origin.replace("127.0.0.1", "0.0.0.0"), true],
      ["loopback http, not allowed", origin, false],
      ["userinfo", "https://operator:secret@as.example", true],
    ];
    for (const [name, issuer, allowLoopbackHttp] of cases) {
      const r = await revokeWithEvidence({ allowLoopbackHttp, issuer, read: answering(issuer), id: ID, operator: OPERATOR });
      expect(r.del, name).toMatchObject({ kind: "not-sent", cause: "no-record-endpoint", detail: expect.stringContaining("the issuer's metadata URL") });
      expect(asked, name).toEqual([]);
    }
    expect(seen).toEqual([]);
    const allowed = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: origin, read: answering(origin), id: ID, operator: OPERATOR });
    expect(asked).toEqual([`${origin}/.well-known/openid-configuration`]);
    expect(allowed.del).toEqual({ kind: "ended" });
    expect(seen).toEqual([`DELETE /records/${ID}`]);
  });

  it("sends no DELETE where the metadata's record endpoint is no credential destination: http without the development allowance, http at another host, or a URL carrying userinfo (@spec mission-base#management, D1468)", async () => {
    const seen: string[] = [];
    handler = (req, res) => {
      seen.push(`${req.method} ${req.url}`);
      res.writeHead(204).end();
    };
    const evidence = { token: async () => "t", issuer: ISSUER, reader: READER, keys };
    const at = (endpoint: string) => async () => ({ issuer: ISSUER, mission_record_endpoint: endpoint });
    const withUserinfo = records.replace("http://", "http://operator:secret@");
    const cases: [string, Parameters<typeof revokeWithEvidence>[0]][] = [
      ["loopback http, not allowed", { issuer: ISSUER, read: at(records), id: ID, operator: OPERATOR, evidence }],
      ["http at another host", { allowLoopbackHttp: true, issuer: ISSUER, read: at("http://records.example/records"), id: ID, operator: OPERATOR, evidence }],
      ["userinfo", { allowLoopbackHttp: true, issuer: ISSUER, read: at(withUserinfo), id: ID, operator: OPERATOR, evidence }],
    ];
    for (const [name, opts] of cases) {
      const r = await revokeWithEvidence(opts);
      expect(r.del, name).toMatchObject({ kind: "not-sent", cause: "no-record-endpoint" });
      expect(r.interpretation.message, name).toBe("revocation not sent: no record endpoint from the issuer's metadata");
    }
    expect(seen).toEqual([]);
    const allowed = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: ISSUER, read: at(records), id: ID, operator: OPERATOR });
    expect(allowed.del).toEqual({ kind: "ended" });
    expect(seen).toEqual([`DELETE /records/${ID}`]);
  });

  it("follows no redirect with a credential: a DELETE answered 307 is refused 307 with no evidence read; a metadata read, a signed read, an endpoint token request or a Lifecycle request answered 307 sends nothing to the redirect's target (@spec mission-base#management, status#mission-status-request, D1468)", async () => {
    const origin = records.replace(/\/records$/, "");
    const seen: string[] = [];
    let redirecting = "";
    handler = (req, res) => {
      seen.push(`${req.method} ${req.url}`);
      if (req.url === "/elsewhere") {
        res.writeHead(204).end();
        return;
      }
      if (`${req.method} ${req.url}`.startsWith(redirecting)) {
        res.writeHead(307, { location: `${origin}/elsewhere` }).end();
        return;
      }
      if (req.url === "/.well-known/openid-configuration") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ issuer: origin, mission_record_endpoint: records, mission_lifecycle_endpoint: `${origin}/lifecycle`, jwks_uri: `${origin}/jwks` }));
        return;
      }
      res.writeHead(req.method === "DELETE" ? 204 : 500).end();
    };
    const evidence = { token: async () => "t", issuer: ISSUER, reader: READER, keys };

    redirecting = "DELETE /records/";
    const del = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: origin, id: ID, operator: OPERATOR, evidence });
    expect(del.del).toEqual({ kind: "refused", status: 307 });
    expect(del.evidence).toEqual({ kind: "not-read" });
    expect(del.interpretation).toEqual({ ending: "refused", message: "revocation refused (307)" });

    redirecting = "GET /.well-known/openid-configuration";
    const meta = await revokeWithEvidence({ allowLoopbackHttp: true, issuer: origin, id: ID, operator: OPERATOR, evidence });
    expect(meta.del).toMatchObject({ kind: "not-sent", cause: "no-record-endpoint" });

    redirecting = "GET /records/";
    await expect(read()).resolves.toMatchObject({ kind: "unavailable" });

    redirecting = "POST /oauth2/token";
    const tokenEndpoint = `${origin}/oauth2/token`;
    await expect(recordReadToken(tokenEndpoint, records, async () => "assertion")).rejects.not.toBeInstanceOf(EvidenceTokenRefused);
    const viaToken = await revokeWithEvidence({
      allowLoopbackHttp: true,
      issuer: origin,
      id: ID,
      operator: OPERATOR,
      evidence: { ...evidence, token: (r: string) => recordReadToken(tokenEndpoint, r, async () => "assertion") },
    });
    expect(viaToken.del).toEqual({ kind: "ended" });
    expect(viaToken.evidence.kind).toBe("unavailable");
    expect(viaToken.interpretation.ending).toBe("confirmed");

    redirecting = "POST /lifecycle";
    const { credentials } = await newLifecycleConsole();
    await expect(
      requestLifecycle(origin, credentials, { mission_id: ID, operation: "suspend", nonce: "n-1" }, { allowLoopbackHttp: true }),
    ).rejects.toThrow();
    expect(seen).toContain("POST /lifecycle");

    expect(seen.filter((r) => r.endsWith("/elsewhere"))).toEqual([]);
  });

  it("verifies no evidence under key metadata the consumer refuses: a jwks_uri or mission_historical_jwks_uri at plain http, carrying userinfo, or retrieved through a redirect leaves a 204 confirmed with signed evidence unavailable, and the redirect's target is never requested (@spec status#signing-keys, status#historical-key-set, D1475)", async () => {
    const origin = records.replace(/\/records$/, "");
    const seen: string[] = [];
    handler = async (req, res) => {
      seen.push(String(req.url));
      if (req.method === "DELETE") {
        res.writeHead(204).end();
      } else if (req.url === "/keys" || req.url === "/moved-keys") {
        res.writeHead(200, { "content-type": "application/json", "cache-control": "max-age=300" });
        res.end(JSON.stringify({ keys: [statusJwk] }));
      } else if (req.url === "/jwks" || req.url === "/historical") {
        res.writeHead(307, { location: `${origin}/moved${String(req.url).replace("/jwks", "-keys").replace("/historical", "-historical")}` }).end();
      } else {
        res.writeHead(200, { "content-type": "application/mission-status-response+jwt" });
        res.end(await signed(terminated(String(req.headers["mission-nonce"]))));
      }
    };
    const statusMetadata = (extra: Record<string, unknown>) => ({
      issuer: ISSUER,
      mission_status_supported: true,
      mission_record_endpoint: records,
      token_endpoint: `${origin}/token`,
      mission_status_signing_alg_values_supported: ["ES256"],
      jwks_uri: `${origin}/keys`,
      ...extra,
    });
    const revokeUnder = (extra: Record<string, unknown>, allowLoopbackHttp = true) =>
      revokeWithEvidence({
        allowLoopbackHttp: true,
        issuer: ISSUER,
        read: metadata,
        id: ID,
        operator: OPERATOR,
        evidence: {
          token: async () => "t",
          issuer: ISSUER,
          reader: READER,
          keys: statusEvidenceKeys(ISSUER, { kid: "k1", algs: ["ES256"], read: async () => statusMetadata(extra), allowLoopbackHttp }),
        },
      });
    const unavailable = { ending: "confirmed", message: "ending confirmed, signed evidence unavailable", next: "read the Mission again" };
    const verified = { ending: "confirmed", message: "ending confirmed with signed evidence" };

    expect((await revokeUnder({})).interpretation).toEqual(verified);
    expect((await revokeUnder({ jwks_uri: `${origin}/moved-keys` })).interpretation).toEqual(verified);
    expect((await revokeUnder({}, false)).interpretation).toEqual(unavailable);
    for (const jwks of [`${origin}/jwks`, "http://keys.as.example/keys", `http://reader:secret@${origin.replace("http://", "")}/keys`]) {
      seen.length = 0;
      const outcome = await revokeUnder({ jwks_uri: jwks });
      expect(outcome.del, jwks).toEqual({ kind: "ended" });
      expect(outcome.interpretation, jwks).toEqual(unavailable);
      expect(seen.filter((r) => r === "/keys" || r === "/moved-keys"), jwks).toEqual([]);
    }
    seen.length = 0;
    const refusedSet = await revokeUnder({ mission_historical_jwks_uri: "http://keys.as.example/historical" });
    expect(refusedSet.interpretation).toEqual(unavailable);
    expect(seen.filter((r) => r === "/keys")).toEqual([]);
    seen.length = 0;
    await revokeUnder({ mission_historical_jwks_uri: `${origin}/historical` });
    expect(seen).toContain("/historical");
    expect(seen).not.toContain("/moved-historical");
  });
});
