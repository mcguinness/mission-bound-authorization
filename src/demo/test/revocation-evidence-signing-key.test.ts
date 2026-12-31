/**
 * @spec status#mission-status-response consumer checks 2 and 3,
 * status#conditional-revocation, mission-base#management (D1441 C, D1460):
 * revocation evidence at both operator console call sites verifies only
 * under the issuer's declared Status key and only under an algorithm the
 * issuer advertises. The MAS pilot's operator console is driven through its
 * revoke route. The exhibit's evidence read cannot run in place (the exhibit
 * is a script), so it is driven through the helper it calls,
 * `agentRevocationEvidence`, exactly as the exhibit passes it to
 * `revokeWithEvidence`. The console's route calls the same helper.
 *
 * The issuer is a stand-in on an ephemeral port: it serves its metadata, a key
 * set publishing the declared Status kid and another key, an endpoint token,
 * the record DELETE, and a signed GET whose signer each test chooses. Its
 * record and token endpoints are at paths other than the reference AS's, so
 * each request follows the endpoints its metadata names (D1466 R5-C4). Every
 * component reads one fixed instant.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { TOPOLOGY } from "@mission/demo-data";
import { exportJWK, generateKeyPair, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { PilotMas } from "../src/mas-pilot/mas-as.js";
import { protectedConsoleOperations } from "../src/console-operations.js";
import { masConsoleRoutes } from "../src/mas-pilot/operator-console.js";
import { agentRevocationEvidence, revokeWithEvidence } from "../src/revocation-evidence.js";

const CLOCK_MS = Date.parse("2026-11-02T12:00:00Z");
const STATUS_KID = TOPOLOGY.keys.asStatus.kid;
const OTHER_KID = "as-token-signing";
const READER = "ap-agent";
const OPERATOR = { id: "stand-in-operator", secret: "s".repeat(32) };

type Signer = { alg: "ES256" | "EdDSA"; kid: string; key: CryptoKey };

let server: Server;
let issuer: string;
let records: string;
let agentClientJwk: Record<string, unknown>;
/** The declared Status key, and another key the issuer also publishes. */
let statusSigner: Signer;
let otherSigner: Signer;
let statusPublic: JWK;
let otherPublic: JWK;
/** An Ed25519 key published under the Status kid where a test says so. */
let edStatusSigner: Signer;
let edStatusPublic: JWK;

/** What the stand-in serves now. */
let advertised: string[];
let published: JWK[];
let signer: Signer;
let metadataIssuer: (own: string) => string;
let metadataServed: boolean;
let statusSupported: boolean;
let loseDelete: boolean;
let deletes: number;
/** Each request the stand-in received, as `METHOD path`, and the endpoint token requests' `resource`. */
let requests: string[];
let tokenResources: string[];
/** The metadata documents served so far, and what the later ones name where a test changes them (D1468). */
let metadataReads: number;
let laterRecords: string | undefined;
let tokenEndpointOverride: string | undefined;

const metadata = () => ({
  issuer: metadataIssuer(issuer),
  jwks_uri: `${issuer}/jwks`,
  mission_status_supported: statusSupported,
  mission_record_endpoint: metadataReads > 1 && laterRecords !== undefined ? laterRecords : records,
  token_endpoint: tokenEndpointOverride ?? `${issuer}/oauth2/token`,
  mission_status_signing_alg_values_supported: advertised,
});

/** The Mission's ending as the issuer signs it for the reader's read: valid in every member but the signer. */
const terminated = (id: string, nonce: string, by: Signer): Promise<string> => {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({
    sub: READER,
    nonce,
    mission: {
      id,
      issuer,
      state: "terminated",
      termination: { reason: "revoked" },
      version: 4,
      expires_at: new Date(CLOCK_MS + 86_400_000).toISOString(),
      fresh_until: new Date((now + 60) * 1000).toISOString(),
    },
  })
    .setProtectedHeader({ alg: by.alg, kid: by.kid, typ: "mission-status-response+jwt" })
    .setIssuer(issuer)
    .setAudience(READER)
    .setIssuedAt(now)
    .setExpirationTime(now + 120)
    .sign(by.key);
};

const json = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
};

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? "/", issuer);
  requests.push(`${req.method} ${url.pathname}`);
  if (req.method === "GET" && url.pathname === "/.well-known/openid-configuration") {
    metadataReads += 1;
    return metadataServed ? json(res, 200, metadata()) : json(res, 404, { error: "not_found" });
  }
  if (req.method === "GET" && url.pathname === "/jwks") return json(res, 200, { keys: published });
  if (req.method === "POST" && url.pathname === "/oauth2/token") {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    tokenResources.push(String(new URLSearchParams(Buffer.concat(chunks).toString("utf8")).get("resource")));
    return json(res, 200, { access_token: "reader-token", token_type: "Bearer", expires_in: 300 });
  }
  const record = /^\/mission-records\/([^/]+)$/.exec(url.pathname);
  if (record && req.method === "DELETE") {
    deletes += 1;
    if (loseDelete) {
      req.socket.destroy();
      return;
    }
    res.writeHead(204).end();
    return;
  }
  if (record && req.method === "GET") {
    res.writeHead(200, { "content-type": "application/mission-status-response+jwt" });
    res.end(await terminated(decodeURIComponent(record[1] as string), String(req.headers["mission-nonce"] ?? ""), signer));
    return;
  }
  json(res, 404, { error: "not_found" });
}

beforeAll(async () => {
  vi.useFakeTimers({ toFake: ["Date"], shouldAdvanceTime: true });
  vi.setSystemTime(CLOCK_MS);
  const status = await generateKeyPair("ES256", { extractable: true });
  const other = await generateKeyPair("ES256", { extractable: true });
  const ed = await generateKeyPair("EdDSA", { crv: "Ed25519", extractable: true });
  const agent = await generateKeyPair("ES256", { extractable: true });
  statusSigner = { alg: "ES256", kid: STATUS_KID, key: status.privateKey };
  otherSigner = { alg: "ES256", kid: OTHER_KID, key: other.privateKey };
  edStatusSigner = { alg: "EdDSA", kid: STATUS_KID, key: ed.privateKey };
  statusPublic = { ...(await exportJWK(status.publicKey)), kid: STATUS_KID, alg: "ES256", use: "sig" };
  otherPublic = { ...(await exportJWK(other.publicKey)), kid: OTHER_KID, alg: "ES256", use: "sig" };
  edStatusPublic = { ...(await exportJWK(ed.publicKey)), kid: STATUS_KID, alg: "EdDSA", use: "sig" };
  agentClientJwk = { ...(await exportJWK(agent.privateKey)) };
  server = createServer((req, res) => void handle(req, res));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  records = `${issuer}/mission-records`;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  vi.useRealTimers();
});

beforeEach(() => {
  advertised = ["ES256"];
  published = [statusPublic, otherPublic];
  signer = statusSigner;
  metadataIssuer = (own) => own;
  metadataServed = true;
  statusSupported = true;
  loseDelete = false;
  deletes = 0;
  requests = [];
  tokenResources = [];
  metadataReads = 0;
  laterRecords = undefined;
  tokenEndpointOverride = undefined;
});

/** The requests other than metadata and key set reads, in order. */
const endpointRequests = () => requests.filter((r) => r !== "GET /.well-known/openid-configuration" && r !== "GET /jwks");

/** The stand-in's signed GET signed by the other published key under its own kid, or by it under the Status kid. */
const UNAUTHORIZED: [string, () => Signer][] = [
  ["the other key under its own kid", () => otherSigner],
  ["the other key under the Status kid", () => ({ ...otherSigner, kid: STATUS_KID })],
];

describe("the MAS pilot operator console's revoke route reads evidence only under the declared Status key and an advertised algorithm (@spec status#mission-status-response consumer checks 2 and 3, status#conditional-revocation, D1460)", () => {
  const routes = (evidenceAlgs?: readonly string[]) =>
    masConsoleRoutes(
      {
        issuer,
        operator: { agentClientJwk, approvalToken: "unused", lifecycle: {} as never, recordOperator: OPERATOR },
        built: {} as never,
      } as Pick<PilotMas, "issuer" | "operator" | "built">,
      { allowLoopbackHttp: true, ...(evidenceAlgs ? { evidenceAlgs } : {}) },
    );
  const revoke = (id: string, evidenceAlgs?: readonly string[]) => routes(evidenceAlgs)("POST", `/missions/${id}/revoke`, {});
  const unavailable = (id: string) => ({
    status: 200,
    body: {
      mission_id: id,
      delete_status: 204,
      evidence: "unavailable",
      ending: "confirmed",
      interpretation: "ending confirmed, signed evidence unavailable",
    },
  });

  it("reports the ending verified under the Status key (the control)", async () => {
    expect(await revoke("msn_console_control")).toEqual({
      status: 200,
      body: {
        mission_id: "msn_console_control",
        delete_status: 204,
        evidence: "verified",
        ending: "confirmed",
        interpretation: "ending confirmed with signed evidence",
        state: "terminated",
        version: 4,
      },
    });
  });

  it.each(UNAUTHORIZED)("reports evidence signed by %s unavailable, never verified, and the 204 confirmed without it", async (_, by) => {
    signer = by();
    expect(await revoke("msn_console_other")).toEqual(unavailable("msn_console_other"));
    expect(deletes).toBe(1);
  });

  it("never reports a lost DELETE's ending established by evidence the other key signed: unknown, 502; under the Status key it is established", async () => {
    loseDelete = true;
    signer = otherSigner;
    expect(await revoke("msn_console_lost")).toEqual({
      status: 502,
      body: { mission_id: "msn_console_lost", evidence: "unavailable", ending: "unknown", interpretation: "outcome unknown: the DELETE's response was lost" },
    });
    signer = statusSigner;
    const established = await revoke("msn_console_lost");
    expect(established?.status).toBe(200);
    expect(established?.body).toMatchObject({ evidence: "verified", ending: "established", interpretation: "ending established, initiating request unconfirmed" });
  });

  it("reports unavailable a response signed EdDSA under the Status kid, published as an Ed25519 key, where the issuer advertises only ES256, whether the console's reader verifies ES256 alone or EdDSA too; the same response is verified once the issuer advertises EdDSA", async () => {
    published = [edStatusPublic, otherPublic];
    signer = edStatusSigner;
    expect(await revoke("msn_console_alg")).toEqual(unavailable("msn_console_alg"));
    expect(await revoke("msn_console_alg", ["ES256", "EdDSA"])).toEqual(unavailable("msn_console_alg"));
    advertised = ["ES256", "EdDSA"];
    const control = await revoke("msn_console_alg", ["ES256", "EdDSA"]);
    expect(control?.status).toBe(200);
    expect(control?.body).toMatchObject({ evidence: "verified", ending: "confirmed", interpretation: "ending confirmed with signed evidence", state: "terminated" });
  });

  it("revokes and reads at the record endpoint the MAS's validated metadata names, and obtains the reader's token at its token endpoint for that record endpoint (@spec mission-base#management, status#as-metadata, D1466 R5-C4)", async () => {
    expect((await revoke("msn_console_relocated"))?.body).toMatchObject({ delete_status: 204, evidence: "verified", ending: "confirmed" });
    expect(endpointRequests()).toEqual(["DELETE /mission-records/msn_console_relocated", "POST /oauth2/token", "GET /mission-records/msn_console_relocated"]);
    expect(tokenResources).toEqual([records]);
  });

  it("sends no DELETE where the MAS's metadata names another issuer or cannot be read, answering 502 revocation not sent; metadata that declares no signed Mission Status still gives the record endpoint, so the DELETE is sent and confirmed and the evidence is unavailable (@spec mission-base#management, D1466 R5-C4)", async () => {
    const notSent = (id: string, detail: string) => ({
      status: 502,
      body: { mission_id: id, detail, evidence: "not-read", ending: "unchanged", interpretation: "revocation not sent: no record endpoint from the issuer's metadata" },
    });
    metadataIssuer = () => "https://impostor.example";
    expect(await revoke("msn_console_metadata")).toEqual(
      notSent("msn_console_metadata", `the issuer metadata at ${issuer} names https://impostor.example, not the expected issuer ${issuer}`),
    );
    metadataIssuer = (own) => own;
    metadataServed = false;
    expect(await revoke("msn_console_metadata")).toEqual(notSent("msn_console_metadata", `${issuer}/.well-known/openid-configuration answered 404`));
    expect(deletes).toBe(0);
    metadataServed = true;
    statusSupported = false;
    expect(await revoke("msn_console_metadata")).toEqual(unavailable("msn_console_metadata"));
    expect(deletes).toBe(1);
  });
});

describe("the exhibit's evidence read, through the helper both consoles call, verifies only under the declared Status key and an advertised algorithm (@spec status#mission-status-response consumer checks 2 and 3, status#conditional-revocation, D1460)", () => {
  /** The exhibit's call: the record operator's DELETE, then ap-agent's evidence read, built by the shared helper. */
  const exhibitRevocation = async (id: string, algs?: readonly string[]) =>
    revokeWithEvidence({
      issuer,
      id,
      operator: OPERATOR,
      evidence: await agentRevocationEvidence(issuer, agentClientJwk, { allowLoopbackHttp: true, ...(algs ? { algs } : {}) }),
      allowLoopbackHttp: true,
    });

  it("verifies the ending under the Status key (the control)", async () => {
    const r = await exhibitRevocation("msn_exhibit_control");
    expect(r.evidence).toMatchObject({ kind: "verified", state: "terminated", reason: "revoked" });
    expect(r.interpretation).toEqual({ ending: "confirmed", message: "ending confirmed with signed evidence" });
  });

  it.each(UNAUTHORIZED)("treats evidence signed by %s as unavailable, never verified", async (_, by) => {
    signer = by();
    const r = await exhibitRevocation("msn_exhibit_other");
    expect(r.del).toEqual({ kind: "ended" });
    expect(r.evidence).toEqual({ kind: "unavailable", detail: "not verified: signature or claims" });
    expect(r.interpretation).toEqual({ ending: "confirmed", message: "ending confirmed, signed evidence unavailable", next: "read the Mission again" });
  });

  it("never establishes a lost DELETE's ending by evidence the other key signed", async () => {
    loseDelete = true;
    signer = otherSigner;
    const r = await exhibitRevocation("msn_exhibit_lost");
    expect(r.del.kind).toBe("lost");
    expect(r.evidence.kind).toBe("unavailable");
    expect(r.interpretation).toEqual({ ending: "unknown", message: "outcome unknown: the DELETE's response was lost", next: "repeat the DELETE" });
  });

  it("refuses a response signed EdDSA under the Status kid, published as an Ed25519 key, where the issuer advertises only ES256 and the reader verifies both; the same response verifies once the issuer advertises EdDSA", async () => {
    published = [edStatusPublic, otherPublic];
    signer = edStatusSigner;
    const refused = await exhibitRevocation("msn_exhibit_alg", ["ES256", "EdDSA"]);
    expect(refused.evidence.kind).toBe("unavailable");
    expect(refused.interpretation.message).toBe("ending confirmed, signed evidence unavailable");
    advertised = ["ES256", "EdDSA"];
    const control = await exhibitRevocation("msn_exhibit_alg", ["ES256", "EdDSA"]);
    expect(control.evidence).toMatchObject({ kind: "verified", state: "terminated" });
  });

  it("revokes and reads at the record endpoint the issuer's validated metadata names, and obtains the reader's token at its token endpoint for that record endpoint (@spec mission-base#management, status#as-metadata, D1466 R5-C4)", async () => {
    const r = await exhibitRevocation("msn_exhibit_relocated");
    expect(r.evidence).toMatchObject({ kind: "verified", state: "terminated" });
    expect(endpointRequests()).toEqual(["DELETE /mission-records/msn_exhibit_relocated", "POST /oauth2/token", "GET /mission-records/msn_exhibit_relocated"]);
    expect(tokenResources).toEqual([records]);
  });

  it("sends no DELETE where the issuer's metadata names another issuer or cannot be read; metadata that declares no signed Mission Status still gives the record endpoint, so the DELETE is sent and confirmed and the evidence is unavailable (@spec mission-base#management, D1466 R5-C4)", async () => {
    metadataIssuer = () => "https://impostor.example";
    const impostor = await exhibitRevocation("msn_exhibit_metadata");
    expect(impostor.del.kind).toBe("not-sent");
    expect(impostor.evidence).toEqual({ kind: "not-read" });
    expect(impostor.interpretation.ending).toBe("unchanged");
    metadataIssuer = (own) => own;
    metadataServed = false;
    const unread = await exhibitRevocation("msn_exhibit_metadata");
    expect(unread.del.kind).toBe("not-sent");
    expect(deletes).toBe(0);
    metadataServed = true;
    statusSupported = false;
    const noStatus = await exhibitRevocation("msn_exhibit_metadata");
    expect(noStatus.del).toEqual({ kind: "ended" });
    expect(noStatus.evidence.kind).toBe("unavailable");
    expect(noStatus.interpretation).toEqual({ ending: "confirmed", message: "ending confirmed, signed evidence unavailable", next: "read the Mission again" });
    expect(deletes).toBe(1);
  });
});

describe("the evidence token is requested for the record endpoint the revocation used, and only from a credential destination (@spec mission-base#management, status#mission-status-request, D1468)", () => {
  const revocation = async (id: string) =>
    revokeWithEvidence({
      issuer,
      id,
      operator: OPERATOR,
      evidence: await agentRevocationEvidence(issuer, agentClientJwk, { allowLoopbackHttp: true }),
      allowLoopbackHttp: true,
    });

  it("requests no token and reads nothing where the issuer's metadata names another record endpoint by the evidence read: the ending is confirmed and the evidence unavailable", async () => {
    laterRecords = `${issuer}/moved-records`;
    const r = await revocation("msn_moved");
    expect(r.del).toEqual({ kind: "ended" });
    expect(r.evidence).toEqual({
      kind: "unavailable",
      detail: `the issuer's metadata now names the record endpoint ${issuer}/moved-records, not ${records}`,
    });
    expect(r.interpretation).toEqual({ ending: "confirmed", message: "ending confirmed, signed evidence unavailable", next: "read the Mission again" });
    expect(endpointRequests()).toEqual(["DELETE /mission-records/msn_moved"]);
    expect(tokenResources).toEqual([]);
    // The control: unchanged metadata gives a token for the record endpoint the DELETE used.
    laterRecords = undefined;
    requests = [];
    expect((await revocation("msn_unmoved")).evidence.kind).toBe("verified");
    expect(tokenResources).toEqual([records]);
  });

  it("requests no token from a token endpoint that is no credential destination: the ending is confirmed and the evidence unavailable", async () => {
    tokenEndpointOverride = "http://token.example/oauth2/token";
    const r = await revocation("msn_plain_token");
    expect(r.del).toEqual({ kind: "ended" });
    expect(r.evidence).toEqual({ kind: "unavailable", detail: "the token_endpoint is not an https URL or an http URL at a loopback host" });
    expect(endpointRequests()).toEqual(["DELETE /mission-records/msn_plain_token"]);
  });
});

describe("the shared demo console's revoke follows the endpoints the issuer's validated metadata names (@spec mission-base#management, status#as-metadata, D1466 R5-C4)", () => {
  const consoleOps = () =>
    protectedConsoleOperations({
      issuer,
      recordOperator: OPERATOR,
      lifecycleConsole: {} as never,
      evidence: () => agentRevocationEvidence(issuer, agentClientJwk, { allowLoopbackHttp: true }),
      trustedKids: [STATUS_KID],
      allowLoopbackHttp: true,
    });

  it("revokes and reads at the advertised record endpoint, with the reader's token from the advertised token endpoint for it", async () => {
    expect(await consoleOps().revoke("msn_shared_relocated")).toEqual({
      id: "msn_shared_relocated",
      operation: "revoke",
      ok: true,
      status: 204,
      state: "terminated",
      reason: "revoked",
      detail: "ending confirmed with signed evidence",
    });
    expect(endpointRequests()).toEqual(["DELETE /mission-records/msn_shared_relocated", "POST /oauth2/token", "GET /mission-records/msn_shared_relocated"]);
    expect(tokenResources).toEqual([records]);
  });

  it("sends no DELETE where the issuer's metadata names another issuer, reporting the revocation not sent", async () => {
    metadataIssuer = () => "https://impostor.example";
    expect(await consoleOps().revoke("msn_shared_metadata")).toEqual({
      id: "msn_shared_metadata",
      operation: "revoke",
      ok: false,
      detail: "revocation not sent: no record endpoint from the issuer's metadata; check the issuer's metadata",
    });
    expect(deletes).toBe(0);
  });
});
