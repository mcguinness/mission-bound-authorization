/**
 * @spec status#signing-keys, status#historical-key-set (D1475): a Mission
 * Status consumer retrieves the expected issuer's current keys (its
 * `jwks_uri`) and its historical key set (its `mission_historical_jwks_uri`)
 * only from a destination it accepts, through the shared resolver
 * (`missionStatusIssuer`, `refreshingStatusKeys`): `https`, or `http` at a
 * literal loopback host where the consumer allows that for local
 * development, never a URL carrying embedded credentials, and never through
 * a redirect. The metadata URL is held to the same destinations. Issuer
 * validation, trusted key selection and the advertised algorithms are
 * unchanged.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, jwtVerify, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { missionStatusIssuer } from "../src/index.js";

const ISSUER = "https://as.test";

async function key(kid: string) {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const jwk = { ...(await exportJWK(publicKey)), kid, alg: "ES256", use: "sig" };
  const sign = () =>
    new SignJWT({ iss: ISSUER }).setProtectedHeader({ alg: "ES256", kid, typ: "mission-status-response+jwt" }).sign(privateKey);
  const signSet = (listed: Record<string, unknown>[]) =>
    new SignJWT({ keys: listed }).setProtectedHeader({ alg: "ES256", kid, typ: "jwk-set+jwt" }).setIssuer(ISSUER).setIssuedAt().sign(privateKey);
  return { kid, jwk, sign, signSet };
}

/** Signed Mission Status metadata for the expected issuer, with `extra` members set or (as `undefined`) removed. */
const metadataOf = (extra: Record<string, unknown> = {}) => ({
  issuer: ISSUER,
  mission_status_supported: true,
  mission_record_endpoint: `${ISSUER}/missions`,
  token_endpoint: `${ISSUER}/token`,
  mission_status_signing_alg_values_supported: ["ES256"],
  jwks_uri: "https://keys.as.test/status-jwks",
  ...extra,
});

describe("the issuer's current and historical key sets come only from a destination the consumer accepts (@spec status#signing-keys, status#historical-key-set, D1475)", () => {
  it("refuses at configuration, before any key retrieval, a jwks_uri or mission_historical_jwks_uri that is plain http, carries embedded credentials or is not a URL, and accepts http at a loopback host only where the consumer allows it", async () => {
    const fetched: string[] = [];
    const config = {
      kids: ["as-status"],
      algs: ["ES256"],
      fetch: async (url: string) => {
        fetched.push(url);
        return new Response(JSON.stringify({ keys: [] }));
      },
    };
    const configure = (extra: Record<string, unknown>, allowLoopbackHttp?: boolean) =>
      missionStatusIssuer(ISSUER, {
        ...config,
        read: async () => metadataOf(extra),
        ...(allowLoopbackHttp !== undefined ? { allowLoopbackHttp } : {}),
      });
    for (const member of ["jwks_uri", "mission_historical_jwks_uri"]) {
      const refused = new RegExp(`^the issuer at https://as\\.test advertises key metadata this consumer refuses: the ${member} `);
      await expect(configure({ [member]: "http://keys.as.test/set" }), member).rejects.toThrow(
        new RegExp(`${refused.source}is not an https URL$`),
      );
      await expect(configure({ [member]: "http://keys.as.test/set" }, true), member).rejects.toThrow(
        new RegExp(`${refused.source}is not an https URL or an http URL at a loopback host$`),
      );
      await expect(configure({ [member]: "https://user:secret@keys.as.test/set" }, true), member).rejects.toThrow(
        new RegExp(`${refused.source}carries embedded credentials$`),
      );
      await expect(configure({ [member]: "http://127.0.0.1:9/set" }), member).rejects.toThrow(new RegExp(`${refused.source}is not an https URL$`));
      await expect(configure({ [member]: "http://127.0.0.1:9/set" }, true), member).resolves.toBeDefined();
      await expect(configure({ [member]: "https://keys.as.test/set" }), member).resolves.toBeDefined();
    }
    await expect(configure({ jwks_uri: "not a url" })).rejects.toThrow(/refuses: the jwks_uri is not a URL$/);
    await expect(configure({ jwks_uri: undefined })).rejects.toThrow(/advertises no jwks_uri$/);
    await expect(configure({ mission_historical_jwks_uri: "not a url" })).rejects.toThrow(/mission_historical_jwks_uri that is not a URL$/);
    expect(fetched).toEqual([]);
  });

  it("reads no metadata at a location that is no accepted destination", async () => {
    const reads: string[] = [];
    const read = async (url: string) => {
      reads.push(url);
      return metadataOf();
    };
    const config = { read, kids: ["as-status"], algs: ["ES256"] };
    await expect(missionStatusIssuer(ISSUER, { ...config, location: "http://mas.example/" })).rejects.toThrow(
      /^the issuer's metadata URL is not an https URL$/,
    );
    await expect(missionStatusIssuer(ISSUER, { ...config, location: "https://user:secret@mas.example" })).rejects.toThrow(
      /^the issuer's metadata URL carries embedded credentials$/,
    );
    await expect(missionStatusIssuer(ISSUER, { ...config, location: "http://127.0.0.1:9" })).rejects.toThrow(/is not an https URL$/);
    expect(reads).toEqual([]);
    await missionStatusIssuer(ISSUER, { ...config, location: "http://127.0.0.1:9", allowLoopbackHttp: true });
    expect(reads).toEqual(["http://127.0.0.1:9/.well-known/openid-configuration"]);
  });
});

describe("no key retrieval follows a redirect (@spec status#signing-keys, status#historical-key-set, D1475)", () => {
  let server: Server;
  let origin: string;
  const seen: string[] = [];
  let routes: Record<string, (res: ServerResponse) => void | Promise<void>> = {};
  beforeAll(async () => {
    server = createServer((req: IncomingMessage, res: ServerResponse) => {
      seen.push(String(req.url));
      const route = routes[String(req.url)];
      if (!route) {
        res.writeHead(404).end();
        return;
      }
      void route(res);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  const json = (body: unknown) => (res: ServerResponse) => {
    res.writeHead(200, { "content-type": "application/json", "cache-control": "max-age=300" });
    res.end(JSON.stringify(body));
  };
  const redirect = (to: string) => (res: ServerResponse) => {
    res.writeHead(302, { location: `${origin}${to}` }).end();
  };
  /** The resolver over the default fetch, its metadata naming the listener's key sets. */
  const configure = (extra: Record<string, unknown>, kids: readonly string[]) =>
    missionStatusIssuer(ISSUER, { read: async () => metadataOf(extra), kids, algs: ["ES256"], allowLoopbackHttp: true });

  it("verifies nothing under a jwks_uri that redirects, and never requests the redirect's target, whose key set verifies when named directly", async () => {
    const status = await key("as-status");
    routes = { "/jwks": redirect("/moved-jwks"), "/moved-jwks": json({ keys: [status.jwk] }) };
    const direct = await configure({ jwks_uri: `${origin}/moved-jwks` }, ["as-status"]);
    await jwtVerify(await status.sign(), direct.keys);
    seen.length = 0;
    const redirected = await configure({ jwks_uri: `${origin}/jwks` }, ["as-status"]);
    await expect(jwtVerify(await status.sign(), redirected.keys)).rejects.toThrow(/^cannot refresh http:\/\/127\.0\.0\.1:\d+\/jwks: /);
    expect(seen).toContain("/jwks");
    expect(seen).not.toContain("/moved-jwks");
  });

  it("never retrieves a historical key set through a redirect: the target, whose set refuses a listed key when named directly, is never requested, and the consumer holds no set", async () => {
    const status = await key("as-status");
    const old = await key("as-status-old");
    const set = await status.signSet([{ ...old.jwk, revoked: { reason: "compromised", revoked_at: 1_800_000_000 } }]);
    routes = {
      "/jwks": json({ keys: [status.jwk, old.jwk] }),
      "/historical": redirect("/moved-historical"),
      "/moved-historical": (res) => {
        res.writeHead(200, { "content-type": "application/jwk-set+jwt", "cache-control": "max-age=300" });
        res.end(set);
      },
    };
    const kids = ["as-status", "as-status-old"];
    const direct = await configure({ jwks_uri: `${origin}/jwks`, mission_historical_jwks_uri: `${origin}/moved-historical` }, kids);
    await expect(jwtVerify(await old.sign(), direct.keys)).rejects.toThrow(/withdrawn as compromised/);
    expect((await direct.historical?.keys())?.map((k) => k.kid)).toEqual(["as-status-old"]);
    seen.length = 0;
    const redirected = await configure({ jwks_uri: `${origin}/jwks`, mission_historical_jwks_uri: `${origin}/historical` }, kids);
    await jwtVerify(await status.sign(), redirected.keys);
    expect(await redirected.historical?.keys()).toBeUndefined();
    expect(seen).toContain("/historical");
    expect(seen).not.toContain("/moved-historical");
  });
});
