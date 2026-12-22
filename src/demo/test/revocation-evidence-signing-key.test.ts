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
 * the record DELETE, and a signed GET whose signer each test chooses. Every
 * component reads one fixed instant.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { TOPOLOGY } from "@mission/demo-data";
import { exportJWK, generateKeyPair, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { PilotMas } from "../src/mas-pilot/mas-as.js";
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
let loseDelete: boolean;
let deletes: number;

const metadata = () => ({
  issuer: metadataIssuer(issuer),
  jwks_uri: `${issuer}/jwks`,
  mission_status_supported: true,
  mission_record_endpoint: records,
  token_endpoint: `${issuer}/token`,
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
  if (req.method === "GET" && url.pathname === "/.well-known/openid-configuration") {
    return metadataServed ? json(res, 200, metadata()) : json(res, 404, { error: "not_found" });
  }
  if (req.method === "GET" && url.pathname === "/jwks") return json(res, 200, { keys: published });
  if (req.method === "POST" && url.pathname === "/token") return json(res, 200, { access_token: "reader-token", token_type: "Bearer", expires_in: 300 });
  const record = /^\/missions\/([^/]+)$/.exec(url.pathname);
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
  records = `${issuer}/missions`;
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
  loseDelete = false;
  deletes = 0;
});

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
      evidenceAlgs ? { evidenceAlgs } : {},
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

  it("still sends the DELETE and reports it confirmed where the issuer's metadata names another issuer: the evidence is unavailable", async () => {
    metadataIssuer = () => "https://impostor.example";
    expect(await revoke("msn_console_metadata")).toEqual(unavailable("msn_console_metadata"));
    expect(deletes).toBe(1);
  });
});

describe("the exhibit's evidence read, through the helper both consoles call, verifies only under the declared Status key and an advertised algorithm (@spec status#mission-status-response consumer checks 2 and 3, status#conditional-revocation, D1460)", () => {
  /** The exhibit's call: the record operator's DELETE, then ap-agent's evidence read, built by the shared helper. */
  const exhibitRevocation = async (id: string, algs?: readonly string[]) =>
    revokeWithEvidence({
      records,
      id,
      operator: OPERATOR,
      evidence: await agentRevocationEvidence(issuer, records, agentClientJwk, algs ? { algs } : {}),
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

  it("still sends the DELETE and reports it confirmed where the issuer's metadata cannot be read or names another issuer", async () => {
    metadataIssuer = () => "https://impostor.example";
    const impostor = await exhibitRevocation("msn_exhibit_metadata");
    expect(impostor.del).toEqual({ kind: "ended" });
    expect(impostor.evidence.kind).toBe("unavailable");
    metadataIssuer = (own) => own;
    metadataServed = false;
    const unread = await exhibitRevocation("msn_exhibit_metadata");
    expect(unread.del).toEqual({ kind: "ended" });
    expect(unread.evidence.kind).toBe("unavailable");
    expect(unread.interpretation.ending).toBe("confirmed");
    expect(deletes).toBe(2);
  });
});
