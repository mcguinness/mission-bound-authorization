/**
 * @spec status#mission-status-response consumer check 2, status#as-metadata
 * (D1460): the PDP's Mission Status read verifies a response only under an
 * algorithm the consumer verifies AND the issuer lists in
 * `mission_status_signing_alg_values_supported`, never under the consumer's
 * own list alone. The issuer is a stand-in reached through the resolver's
 * `read`, `fetch` and key-set `fetch` options: no port is opened. Every
 * component reads one fixed instant.
 */
import { exportJWK, generateKeyPair, jwtVerify, SignJWT } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import {
  MissionStatusResolver,
  missionStatusIssuer,
  privateKeyJwtClient,
  type StatusClientCredential,
} from "../src/mission-status-resolver.js";

const FIXED_MS = Date.parse("2026-11-02T12:00:00Z");
const NOW_S = Math.floor(FIXED_MS / 1000);
const ISSUER = "https://mas.advertised-algs.example";
const RECORD = `${ISSUER}/missions`;
const TOKEN = `${ISSUER}/token`;
const STATUS = `${ISSUER}/mission/status`;
const JWKS = `${ISSUER}/jwks`;
const AUDIENCE = "https://payments.example/api";
const CLIENT_ID = "pdp-advertised-algs";
const MISSION = "msn_advertised_algs_0001";
/** Two declared Status keys: a P-256 key and an Ed25519 key. */
const EC_KID = "as-status";
const ED_KID = "as-status-ed";
const CONSUMER_ALGS = ["ES256", "EdDSA"];

type Signer = { alg: "ES256" | "EdDSA"; kid: string; key: CryptoKey };
let ec: Signer;
let ed: Signer;
let published: { keys: Record<string, unknown>[] };
let client: StatusClientCredential;

beforeAll(async () => {
  const ecPair = await generateKeyPair("ES256", { extractable: true });
  const edPair = await generateKeyPair("EdDSA", { crv: "Ed25519", extractable: true });
  ec = { alg: "ES256", kid: EC_KID, key: ecPair.privateKey };
  ed = { alg: "EdDSA", kid: ED_KID, key: edPair.privateKey };
  published = {
    keys: [
      { ...(await exportJWK(ecPair.publicKey)), kid: EC_KID, alg: "ES256", use: "sig" },
      { ...(await exportJWK(edPair.publicKey)), kid: ED_KID, alg: "EdDSA", use: "sig" },
    ],
  };
  const clientPair = await generateKeyPair("ES256", { extractable: true });
  client = privateKeyJwtClient({ clientId: CLIENT_ID, issuer: ISSUER, privateKey: clientPair.privateKey, kid: "pdp-key", now: () => new Date(FIXED_MS) });
});

/** A Mission Status Response for this PDP's read under `nonce`, valid in every member, signed by `signer`. */
function signedStatus(signer: Signer, nonce: string): Promise<string> {
  return new SignJWT({
    sub: CLIENT_ID,
    nonce,
    mission: {
      id: MISSION,
      issuer: ISSUER,
      authority_hash: "sha-256:advertised-algs",
      state: "active",
      version: 1,
      expires_at: new Date(FIXED_MS + 86_400_000).toISOString(),
      fresh_until: new Date((NOW_S + 60) * 1000).toISOString(),
    },
    authorization_details: [{ type: "mission_resource_access", resource: AUDIENCE, actions: ["payments:invoice.read"] }],
  })
    .setProtectedHeader({ alg: signer.alg, kid: signer.kid, typ: "mission-status-response+jwt" })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt(NOW_S)
    .setExpirationTime(NOW_S + 60)
    .sign(signer.key);
}

/** The stand-in issuer's signed-GET metadata, listing `algs`. */
const signedGetMetadata = (algs: unknown) => ({
  issuer: ISSUER,
  jwks_uri: JWKS,
  mission_status_supported: true,
  mission_record_endpoint: RECORD,
  token_endpoint: TOKEN,
  mission_status_signing_alg_values_supported: algs,
});

/** The stand-in's key set, at the metadata's `jwks_uri` only. */
const keySetFetch = async (url: string) =>
  new Response(JSON.stringify(url === JWKS ? published : { keys: [] }), { headers: { "cache-control": "max-age=60" } });

/** The issuer's Status read as the PDP configures it, under `metadata`, the consumer verifying CONSUMER_ALGS. */
const configured = (metadata: Record<string, unknown>) =>
  missionStatusIssuer(ISSUER, { read: async () => metadata, kids: [EC_KID, ED_KID], algs: CONSUMER_ALGS, now: () => FIXED_MS, fetch: keySetFetch });

/**
 * A resolver over the configured transport whose HTTP stand-in grants an
 * endpoint token and answers the signed GET with a response signed by
 * `signer` for the request's nonce.
 */
async function resolverSigningWith(metadata: Record<string, unknown>, signer: () => Signer): Promise<MissionStatusResolver> {
  const issuer = await configured(metadata);
  const http = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url === TOKEN && init?.method === "POST") {
      return new Response(JSON.stringify({ access_token: "tok", token_type: "Bearer", expires_in: 300 }), {
        headers: { "content-type": "application/json" },
      });
    }
    if (url === `${RECORD}/${MISSION}` && init?.method === "GET") {
      const nonce = new Headers(init.headers).get("mission-nonce") ?? "";
      return new Response(await signedStatus(signer(), nonce), { headers: { "content-type": "application/mission-status-response+jwt" } });
    }
    return new Response("{}", { status: 500 });
  }) as typeof fetch;
  return new MissionStatusResolver({
    issuer: ISSUER,
    transport: issuer.transport,
    audience: AUDIENCE,
    keys: issuer.keys,
    client,
    maxStaleSeconds: 300,
    timeoutMs: 5000,
    maxResponseBytes: 64 * 1024,
    now: () => new Date(FIXED_MS),
    fetch: http,
  });
}

/** A signature and key check at the fixed instant, as the resolver's own verification makes it. */
const verifyAt = (jws: string, keys: Parameters<typeof jwtVerify>[1]) => jwtVerify(jws, keys as never, { currentDate: new Date(FIXED_MS) });

const resolve = (resolver: MissionStatusResolver) => resolver.resolve({ id: MISSION, issuer: ISSUER }, { fresh: true });

describe("the PDP's Mission Status read verifies only under an algorithm the issuer advertises (@spec status#mission-status-response consumer check 2, D1460)", () => {
  it("refuses a response signed EdDSA under a declared Status kid published as an Ed25519 key, where the issuer advertises only ES256 and the consumer verifies both; an ES256 response under an advertised key verifies; the same EdDSA response verifies once the issuer advertises EdDSA", async () => {
    const onlyEs256 = signedGetMetadata(["ES256"]);
    const edUnadvertised = await resolve(await resolverSigningWith(onlyEs256, () => ed));
    expect(edUnadvertised).toMatchObject({ ok: false, reason: "unverifiable" });
    const ecAdvertised = await resolve(await resolverSigningWith(onlyEs256, () => ec));
    expect(ecAdvertised).toMatchObject({ ok: true, source: "fetched", view: { id: MISSION, state: "active" } });
    // The control: one change, the advertised list, and the same EdDSA response verifies.
    const edAdvertised = await resolve(await resolverSigningWith(signedGetMetadata(["ES256", "EdDSA"]), () => ed));
    expect(edAdvertised).toMatchObject({ ok: true, view: { id: MISSION, state: "active" } });
  });

  it("keeps the advertised list when the declared kids are replaced, and never counts none", async () => {
    const issuer = await configured(signedGetMetadata(["ES256", "none"]));
    issuer.trust([EC_KID, ED_KID]);
    await expect(verifyAt(await signedStatus(ed, "n"), issuer.keys)).rejects.toThrow(/alg EdDSA is not accepted/);
    await expect(verifyAt(await signedStatus(ec, "n"), issuer.keys)).resolves.toMatchObject({ protectedHeader: { alg: "ES256" } });
    await expect(configured(signedGetMetadata(["none"]))).rejects.toThrow(/advertises signed Mission Status without/);
    // A consumer that lists none, under legacy metadata that lists only none: no algorithm remains.
    await expect(
      missionStatusIssuer(ISSUER, {
        read: async () => ({ issuer: ISSUER, jwks_uri: JWKS, mission_status_endpoint: STATUS, mission_status_signing_alg_values_supported: ["none"] }),
        kids: [EC_KID],
        algs: ["ES256", "none"],
        now: () => FIXED_MS,
        fetch: keySetFetch,
      }),
    ).rejects.toThrow(/advertises no mission_status_signing_alg_values_supported value this consumer verifies/);
  });

  it("applies the advertised list to the legacy Status POST where its metadata carries one, refuses one naming none of the consumer's algorithms, and leaves the consumer's algorithms standing where it carries none", async () => {
    const legacy = { issuer: ISSUER, jwks_uri: JWKS, mission_status_endpoint: STATUS };
    const listed = await configured({ ...legacy, mission_status_signing_alg_values_supported: ["ES256"] });
    expect(listed.transport.kind).toBe("status-post");
    await expect(verifyAt(await signedStatus(ed, "n"), listed.keys)).rejects.toThrow(/alg EdDSA is not accepted/);
    await expect(verifyAt(await signedStatus(ec, "n"), listed.keys)).resolves.toBeDefined();
    for (const value of [["RS256"], "ES256"]) {
      await expect(configured({ ...legacy, mission_status_signing_alg_values_supported: value }), JSON.stringify(value)).rejects.toThrow(
        /advertises no mission_status_signing_alg_values_supported value this consumer verifies/,
      );
    }
    const unlisted = await configured(legacy);
    await expect(verifyAt(await signedStatus(ed, "n"), unlisted.keys)).resolves.toBeDefined();
  });
});
