/**
 * @spec mission#approval-authentication (D1478 K2): the approval surface's
 * upstream Approver login reads its provider's metadata only from the
 * configured issuer's metadata URL, with no redirect, and only where that
 * URL, and each endpoint the metadata names, is a destination it accepts:
 * `https`, or `http` at a literal loopback host where the deployment allows
 * that for development, never a URL carrying embedded credentials. The code
 * exchange, which carries the client secret, and the key retrieval follow no
 * redirect. The Approver's browser is still sent to the provider's
 * `authorization_endpoint` by an ordinary redirect.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ApproverLoginError, ApproverLoginRelyingParty, type ApproverLoginOptions } from "../src/adapters/approver-login.js";

const CLIENT_ID = "approval-surface";
const CLIENT_SECRET = "approval-surface-secret";
const AS = "https://as.test";

type Handler = (req: IncomingMessage, res: ServerResponse, body: string) => void;
const json = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
};
function listen(handler: () => Handler): Promise<{ server: Server; base: string; port: number }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => handler()(req, res, Buffer.concat(chunks).toString("utf8")));
    });
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as AddressInfo).port;
      resolve({ server, base: `http://127.0.0.1:${port}`, port });
    });
  });
}

let provider: Awaited<ReturnType<typeof listen>>;
let target: Awaited<ReturnType<typeof listen>>;
let providerHandler: Handler;
const providerSaw: string[] = [];
/** Every request the other server receives: a failure wherever the relying party must send nothing there. */
const targetSaw: { url: string; authorization?: string | undefined; body: string }[] = [];
let forgedJwk: Record<string, unknown>;
let forger: CryptoKey;

/** Provider metadata naming the provider, with `extra` members set. */
const metadataOf = (extra: Record<string, unknown> = {}) => ({
  issuer: provider.base,
  authorization_endpoint: `${provider.base}/authorize`,
  token_endpoint: `${provider.base}/token`,
  jwks_uri: `${provider.base}/jwks`,
  ...extra,
});

beforeAll(async () => {
  const forged = await generateKeyPair("ES256", { extractable: true });
  forger = forged.privateKey;
  forgedJwk = { ...(await exportJWK(forged.publicKey)), kid: "op-1", alg: "ES256", use: "sig" };
  provider = await listen(() => (req, res, body) => {
    providerSaw.push(`${req.method} ${req.url}`);
    providerHandler(req, res, body);
  });
  // The other server poses as the provider: its metadata names the configured
  // issuer, it publishes a key under the provider's kid, and it issues tokens.
  target = await listen(() => (req, res, body) => {
    targetSaw.push({ url: req.url ?? "", authorization: req.headers.authorization, body });
    if (req.url === "/.well-known/openid-configuration") return json(res, 200, metadataOf({ token_endpoint: `${target.base}/token`, jwks_uri: `${target.base}/jwks` }));
    if (req.url === "/jwks") return json(res, 200, { keys: [forgedJwk] });
    json(res, 200, { access_token: "t", token_type: "Bearer", id_token: "x" });
  });
});

afterAll(() => {
  for (const { server } of [provider, target]) {
    server.closeAllConnections();
    server.close();
  }
});

function relyingParty(extra: Partial<ApproverLoginOptions> = {}) {
  return new ApproverLoginRelyingParty(
    {
      issuer: provider.base,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      idTokenSigningAlgs: ["ES256"],
      identities: [{ iss: provider.base, sub: "idp-bob", approver: "bob" }],
      allowLoopbackHttp: true,
      ...extra,
    },
    AS,
  );
}

const reset = () => {
  providerSaw.length = 0;
  targetSaw.length = 0;
};

/** Start a login, then return to the callback with `code`, in the user agent that started it. */
async function startAndComplete(rp: ApproverLoginRelyingParty) {
  const { location, cookie } = await rp.start("uid-1", undefined);
  const state = new URL(location).searchParams.get("state") as string;
  return rp.complete({ state, code: "the-code" }, cookie.split(";")[0] as string);
}

describe("the Approver login reaches its provider only at an accepted destination (@spec mission#approval-authentication, D1478 K2)", () => {
  it("sends the Approver's browser to the provider's authorization_endpoint by an ordinary redirect (the control)", async () => {
    reset();
    providerHandler = (req, res) => (req.url === "/.well-known/openid-configuration" ? json(res, 200, metadataOf()) : json(res, 404, {}));
    const { location } = await relyingParty().start("uid-1", undefined);
    expect(new URL(location).origin + new URL(location).pathname).toBe(`${provider.base}/authorize`);
    expect(providerSaw).toEqual(["GET /.well-known/openid-configuration"]);
  });

  it("follows no redirect on the metadata read: a redirect to a server naming the configured issuer is refused, and that server receives nothing", async () => {
    reset();
    providerHandler = (req, res) => {
      res.writeHead(302, { location: `${target.base}${req.url}` });
      res.end();
    };
    // The redirect is real: a fetch that follows it reaches the other server.
    await fetch(`${provider.base}/.well-known/openid-configuration`);
    expect(targetSaw.map((s) => s.url)).toEqual(["/.well-known/openid-configuration"]);
    reset();
    await expect(relyingParty().start("uid-1", undefined)).rejects.toThrow();
    expect(targetSaw).toEqual([]);
  });

  it("refuses metadata whose authorization_endpoint, token_endpoint or jwks_uri is plain http at a host that is not a literal loopback host, or carries embedded credentials, before any login starts", async () => {
    const notLoopback = `http://0.0.0.0:${target.port}`;
    const credentialed = `http://user:pass@127.0.0.1:${target.port}`;
    for (const member of ["authorization_endpoint", "token_endpoint", "jwks_uri"]) {
      for (const at of [notLoopback, credentialed]) {
        reset();
        providerHandler = (req, res) => json(res, 200, metadataOf({ [member]: `${at}/${member}` }));
        await expect(relyingParty().start("uid-1", undefined), `${member} at ${at}`).rejects.toThrow(
          `the approver login provider's ${member}`,
        );
      }
    }
    expect(targetSaw).toEqual([]);
  });

  it("sends its client secret to the token endpoint only: a token endpoint at plain http that is not loopback, or one answering 307, carries the code exchange to no other server", async () => {
    // http://0.0.0.0 reaches the other server, but is not a literal loopback host.
    reset();
    await fetch(`http://0.0.0.0:${target.port}/token`, { method: "POST", body: "control" });
    expect(targetSaw.map((s) => s.body)).toEqual(["control"]);
    reset();
    providerHandler = (req, res) => json(res, 200, metadataOf({ token_endpoint: `http://0.0.0.0:${target.port}/token` }));
    await expect(startAndComplete(relyingParty())).rejects.toThrow("the approver login provider's token_endpoint");
    expect(targetSaw).toEqual([]);

    providerHandler = (req, res) => {
      if (req.url === "/.well-known/openid-configuration") return json(res, 200, metadataOf());
      res.writeHead(307, { location: `${target.base}/token` });
      res.end();
    };
    // The redirect is real: a request that follows it carries its body to the other server.
    reset();
    await fetch(`${provider.base}/token`, { method: "POST", body: "control" });
    expect(targetSaw.map((s) => s.body)).toEqual(["control"]);
    reset();
    await expect(startAndComplete(relyingParty())).rejects.toThrow(new ApproverLoginError("the provider refused the code exchange: 307"));
    expect(providerSaw).toEqual(["GET /.well-known/openid-configuration", "POST /token"]);
    expect(targetSaw).toEqual([]);
  });

  it("verifies the ID Token under no key retrieved through a redirect: a jwks_uri redirecting to the other server's keys refuses a token signed by them", async () => {
    const idToken = await new SignJWT({ nonce: "n", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) })
      .setProtectedHeader({ alg: "ES256", kid: "op-1" })
      .setIssuer(provider.base)
      .setAudience(CLIENT_ID)
      .setSubject("idp-bob")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(forger);
    providerHandler = (req, res) => {
      if (req.url === "/.well-known/openid-configuration") return json(res, 200, metadataOf({ jwks_uri: `${provider.base}/jwks-moved` }));
      if (req.url === "/token") return json(res, 200, { access_token: "t", token_type: "Bearer", id_token: idToken });
      res.writeHead(302, { location: `${target.base}/jwks` });
      res.end();
    };
    reset();
    await fetch(`${provider.base}/jwks-moved`);
    expect(targetSaw.map((s) => s.url)).toEqual(["/jwks"]);
    reset();
    await expect(startAndComplete(relyingParty())).rejects.toThrow(/does not verify against the provider's keys/);
    expect(targetSaw).toEqual([]);
  });

  it("refuses a provider at plain http unless the deployment allows loopback http: no request reaches the provider", async () => {
    reset();
    providerHandler = (req, res) => json(res, 200, metadataOf());
    await expect(relyingParty({ allowLoopbackHttp: false }).start("uid-1", undefined)).rejects.toThrow(
      "the approver login provider's metadata URL is not an https URL",
    );
    expect(providerSaw).toEqual([]);
    await relyingParty({ allowLoopbackHttp: true }).start("uid-1", undefined);
    expect(providerSaw).toEqual(["GET /.well-known/openid-configuration"]);
  });
});
