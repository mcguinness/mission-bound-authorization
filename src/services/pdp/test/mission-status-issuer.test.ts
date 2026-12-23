/**
 * @spec status#mission-status (#1724 D5): a consumer resolves the signed
 * Mission Status read from the expected issuer its own configuration names,
 * retrieves that issuer's metadata validated as RFC 8414 Section 3.3 requires,
 * and verifies responses with keys from that issuer's `jwks_uri`
 * (`missionStatusIssuer`, the separated MAS pilot's configuration step).
 */
import { exportJWK, generateKeyPair, jwtVerify, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { missionStatusIssuer, selectStatusTransport } from "../src/index.js";

const ISSUER = "https://as.test";
const STATUS_KID = "as-status";

async function statusKey() {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  return {
    jwk: { ...(await exportJWK(publicKey)), kid: STATUS_KID, alg: "ES256" },
    sign: () => new SignJWT({ iss: ISSUER }).setProtectedHeader({ alg: "ES256", kid: STATUS_KID }).sign(privateKey),
  };
}

/** Metadata for `issuer`, declaring signed Mission Status with its record and token endpoints, and its key set location. */
const metadataOf = (issuer: string, extra: Record<string, unknown> = {}) => ({
  issuer,
  mission_status_supported: true,
  mission_record_endpoint: `${issuer}/missions`,
  token_endpoint: `${issuer}/token`,
  mission_status_signing_alg_values_supported: ["ES256"],
  jwks_uri: "https://keys.as.test/status-jwks",
  ...extra,
});
/** The transport that metadata selects at the expected issuer. */
const SIGNED_GET = { kind: "signed-get", recordEndpoint: `${ISSUER}/missions`, tokenEndpoint: `${ISSUER}/token` };

describe("a consumer configures the Mission Status operation from the issuer it expects (@spec status#mission-status, #1724 D5)", () => {
  it("retrieves the expected issuer's metadata, at that identifier unless the configuration places it elsewhere, and takes the endpoint it advertises", async () => {
    const reads: string[] = [];
    const read = async (url: string) => {
      reads.push(url);
      return metadataOf(ISSUER);
    };
    const direct = await missionStatusIssuer(ISSUER, { read, kids: [STATUS_KID], algs: ["ES256"] });
    expect(direct.transport).toEqual(SIGNED_GET);
    const placed = await missionStatusIssuer(ISSUER, { read, location: "http://127.0.0.1:9/", kids: [STATUS_KID], algs: ["ES256"], allowLoopbackHttp: true });
    expect(placed.transport).toEqual(SIGNED_GET);
    expect(reads).toEqual([`${ISSUER}/.well-known/openid-configuration`, "http://127.0.0.1:9/.well-known/openid-configuration"]);
  });

  it("refuses metadata whose issuer is not the identifier it expects, and metadata advertising no Status endpoint or no jwks_uri", async () => {
    const config = { kids: [STATUS_KID], algs: ["ES256"] };
    await expect(missionStatusIssuer(ISSUER, { ...config, read: async () => metadataOf("https://impostor.test") })).rejects.toThrow(
      /names https:\/\/impostor\.test, not the expected issuer https:\/\/as\.test/,
    );
    await expect(missionStatusIssuer(ISSUER, { ...config, read: async () => metadataOf(`${ISSUER}/`) })).rejects.toThrow(
      /not the expected issuer/,
    );
    await expect(
      missionStatusIssuer(ISSUER, { ...config, read: async () => metadataOf(ISSUER, { mission_record_endpoint: undefined }) }),
    ).rejects.toThrow(/advertises signed Mission Status without mission_record_endpoint/);
    await expect(
      missionStatusIssuer(ISSUER, { ...config, read: async () => metadataOf(ISSUER, { mission_status_supported: undefined }) }),
    ).rejects.toThrow(/advertises no signed Mission Status/);
    await expect(missionStatusIssuer(ISSUER, { ...config, read: async () => metadataOf(ISSUER, { jwks_uri: undefined }) })).rejects.toThrow(
      /advertises no jwks_uri/,
    );
  });

  it("verifies only under the declared Status keys at the validated metadata's jwks_uri, never a key served elsewhere", async () => {
    const advertised = await statusKey();
    const elsewhere = await statusKey();
    const served: Record<string, unknown> = {
      "https://keys.as.test/status-jwks": { keys: [advertised.jwk] },
      [`${ISSUER}/jwks`]: { keys: [elsewhere.jwk] },
    };
    const fetched: string[] = [];
    const { keys } = await missionStatusIssuer(ISSUER, {
      read: async () => metadataOf(ISSUER),
      kids: [STATUS_KID],
      algs: ["ES256"],
      fetch: async (url) => {
        fetched.push(String(url));
        return new Response(JSON.stringify(served[String(url)] ?? { keys: [] }), { headers: { "cache-control": "max-age=60" } });
      },
    });
    await jwtVerify(await advertised.sign(), keys);
    await expect(jwtVerify(await elsewhere.sign(), keys)).rejects.toThrow();
    expect(fetched).toEqual(["https://keys.as.test/status-jwks"]);
  });
});

describe("a consumer selects its one Mission Status transport from the issuer's validated metadata (@spec status#as-metadata, W2 slice 4, D1447)", () => {
  const RECORD = `${ISSUER}/missions`;
  const TOKEN = `${ISSUER}/token`;
  const STATUS = `${ISSUER}/mission/status`;
  /** Signed Mission Status declared with every member the signed GET requires. */
  const signed = {
    mission_status_supported: true,
    mission_record_endpoint: RECORD,
    token_endpoint: TOKEN,
    mission_status_signing_alg_values_supported: ["ES256"],
  };
  const signedGet = { kind: "signed-get", recordEndpoint: RECORD, tokenEndpoint: TOKEN };

  it("selects the signed GET where Status support is declared with its members, whatever else is advertised, and refuses metadata advertising only the retired mission_status_endpoint", () => {
    expect(selectStatusTransport({ issuer: ISSUER, ...signed }, ["ES256"])).toEqual(signedGet);
    expect(selectStatusTransport({ issuer: ISSUER, ...signed, mission_status_endpoint: STATUS }, ["ES256"])).toEqual(signedGet);
    for (const legacy of [
      { issuer: ISSUER, mission_status_endpoint: STATUS },
      { issuer: ISSUER, mission_status_supported: false, mission_status_endpoint: STATUS },
    ]) {
      expect(() => selectStatusTransport(legacy, ["ES256"]), JSON.stringify(legacy)).toThrow(/^advertises no signed Mission Status$/);
    }
  });

  it("never selects the signed GET on mission_record_endpoint alone: Status support is its own declaration", () => {
    for (const metadata of [
      { issuer: ISSUER, mission_record_endpoint: RECORD, token_endpoint: TOKEN },
      { issuer: ISSUER, mission_record_endpoint: RECORD, token_endpoint: TOKEN, mission_status_endpoint: STATUS },
    ]) {
      expect(() => selectStatusTransport(metadata, ["ES256"]), JSON.stringify(metadata)).toThrow(/^advertises no signed Mission Status$/);
    }
  });

  it("refuses signed Status declared with a required member missing, though the retired mission_status_endpoint is also advertised", () => {
    for (const [missing, edit] of [
      ["mission_record_endpoint", { mission_record_endpoint: undefined }],
      ["mission_record_endpoint", { mission_record_endpoint: "not a url" }],
      ["token_endpoint", { token_endpoint: undefined }],
      ["mission_status_signing_alg_values_supported", { mission_status_signing_alg_values_supported: undefined }],
      ["mission_status_signing_alg_values_supported", { mission_status_signing_alg_values_supported: ["RS256"] }],
      ["mission_status_signing_alg_values_supported", { mission_status_signing_alg_values_supported: ["none"] }],
      ["mission_status_signing_alg_values_supported", { mission_status_signing_alg_values_supported: "ES256" }],
    ] as const) {
      const metadata = { issuer: ISSUER, ...signed, mission_status_endpoint: STATUS, ...edit };
      expect(() => selectStatusTransport(metadata, ["ES256"]), JSON.stringify(edit)).toThrow(
        new RegExp(`advertises signed Mission Status without .*${missing}`),
      );
    }
  });

  it("refuses a mission_status_supported that is not a boolean, and metadata that declares no signed Mission Status", () => {
    for (const value of ["true", 1, null]) {
      expect(() => selectStatusTransport({ issuer: ISSUER, ...signed, mission_status_supported: value, mission_status_endpoint: STATUS }, ["ES256"]), String(value)).toThrow(
        /mission_status_supported that is not a boolean/,
      );
    }
    expect(() => selectStatusTransport({ issuer: ISSUER }, ["ES256"])).toThrow(/^advertises no signed Mission Status$/);
  });

  it("names the issuer location when its validated metadata selects no transport", async () => {
    const config = { kids: [STATUS_KID], algs: ["ES256"] };
    await expect(
      missionStatusIssuer(ISSUER, { ...config, read: async () => ({ issuer: ISSUER, ...signed, token_endpoint: undefined, jwks_uri: "https://keys.as.test/status-jwks" }) }),
    ).rejects.toThrow(/^the issuer at https:\/\/as\.test advertises signed Mission Status without token_endpoint$/);
    const selected = await missionStatusIssuer(ISSUER, { ...config, read: async () => ({ issuer: ISSUER, ...signed, jwks_uri: "https://keys.as.test/status-jwks" }) });
    expect(selected.transport).toEqual(signedGet);
  });
});
