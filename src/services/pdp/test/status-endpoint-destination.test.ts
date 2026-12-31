/**
 * @spec status#mission-status-authentication, mission-base#management (D1478
 * K2): the Mission Status client sends its client assertion only to the token
 * endpoint and its endpoint token only to the record or read endpoint, each a
 * destination it accepts: `https`, or `http` at a literal loopback host where
 * the consumer allows that for local development, never a URL carrying
 * embedded credentials. A refused endpoint refuses the resolver at
 * configuration, before any request; neither request follows a redirect.
 */
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createLocalJWKSet } from "jose";
import { describe, expect, it } from "vitest";
import { MissionStatusResolver, type MissionStatusResolverOptions, type StatusTransport } from "../src/index.js";

const ISSUER = "https://as.test";
const ref = { id: "msn_destination_0001", issuer: ISSUER };
const HTTPS: StatusTransport = { kind: "signed-get", recordEndpoint: "https://as.test/missions", tokenEndpoint: "https://as.test/token" };

/** Every request the resolver makes, as its HTTP client sees it: the URL and what it would carry. */
function recordingClient() {
  const sent: { url: string; body: string; authorization: string | null }[] = [];
  const http = (async (input: string | URL | Request, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    sent.push({ url: String(input), body: typeof init?.body === "string" ? init.body : "", authorization: headers.get("authorization") });
    return new Response(JSON.stringify({ error: "invalid_client" }), { status: 401, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { sent, http };
}

function resolverWith(transport: StatusTransport, http: typeof fetch, extra: Partial<MissionStatusResolverOptions> = {}) {
  return new MissionStatusResolver({
    issuer: ISSUER,
    transport,
    audience: "https://payments.example/api",
    keys: createLocalJWKSet({ keys: [] }),
    client: { clientId: "pdp", assertion: async () => "the-client-assertion" },
    maxStaleSeconds: 300,
    timeoutMs: 1000,
    maxResponseBytes: 16 * 1024,
    fetch: http,
    ...extra,
  });
}

describe("the Mission Status client sends its credentials only to an accepted destination (@spec status#mission-status-authentication, D1478 K2)", () => {
  it("sends its client assertion to an https token endpoint (the control)", async () => {
    const { sent, http } = recordingClient();
    expect(await resolverWith(HTTPS, http).resolve(ref)).toMatchObject({ ok: false });
    expect(sent.map((s) => s.url)).toEqual(["https://as.test/token"]);
    expect(sent[0]?.body).toContain("client_assertion=the-client-assertion");
  });

  it("refuses a token, record or read endpoint that is plain http at a host that is not a literal loopback host, carries embedded credentials or is not a URL, at configuration, so nothing is sent", async () => {
    const refusals: Array<[string, StatusTransport, RegExp]> = [];
    for (const [member, bad, why] of [
      ["tokenEndpoint", "http://0.0.0.0:8080/token", /the tokenEndpoint is not an https URL/],
      ["tokenEndpoint", "http://as.test/token", /the tokenEndpoint is not an https URL/],
      ["tokenEndpoint", "https://user:pass@as.test/token", /the tokenEndpoint carries embedded credentials/],
      ["tokenEndpoint", "not a url", /the tokenEndpoint is not a URL/],
      ["recordEndpoint", "http://0.0.0.0:8080/missions", /the recordEndpoint is not an https URL/],
      ["recordEndpoint", "https://user:pass@as.test/missions", /the recordEndpoint carries embedded credentials/],
      ["readEndpoint", "http://0.0.0.0:8080/missions", /the readEndpoint is not an https URL/],
      ["readEndpoint", "https://user:pass@as.test/missions", /the readEndpoint carries embedded credentials/],
    ] as const) {
      refusals.push([`${member} ${bad}`, { ...HTTPS, [member]: bad }, why]);
    }
    for (const [label, transport, why] of refusals) {
      for (const allowLoopbackHttp of [false, true]) {
        const { sent, http } = recordingClient();
        let resolver: MissionStatusResolver | undefined;
        expect(() => {
          resolver = resolverWith(transport, http, { allowLoopbackHttp });
        }, `${label} (allowLoopbackHttp ${allowLoopbackHttp})`).toThrow(why);
        if (resolver) await resolver.resolve(ref);
        expect(sent, label).toEqual([]);
      }
    }
  });

  it("accepts http at a literal loopback host only where the consumer allows it", async () => {
    const loopback: StatusTransport = {
      kind: "signed-get",
      recordEndpoint: "http://127.0.0.1:8080/missions",
      tokenEndpoint: "http://localhost:8080/token",
      readEndpoint: "http://[::1]:8080/missions",
    };
    const { sent, http } = recordingClient();
    expect(() => resolverWith(loopback, http)).toThrow(/MissionStatusResolver: the recordEndpoint is not an https URL$/);
    expect(() => resolverWith({ ...HTTPS, tokenEndpoint: loopback.tokenEndpoint }, http)).toThrow(/the tokenEndpoint is not an https URL$/);
    expect(() => resolverWith({ ...HTTPS, readEndpoint: loopback.readEndpoint as string }, http)).toThrow(/the readEndpoint is not an https URL$/);
    expect(sent).toEqual([]);
    await resolverWith(loopback, http, { allowLoopbackHttp: true }).resolve(ref);
    expect(sent.map((s) => s.url)).toEqual(["http://localhost:8080/token"]);
  });

  it("sends its client assertion to the token endpoint only: a 307 from the token endpoint is not followed, so the assertion reaches no other server", async () => {
    const otherSaw: string[] = [];
    const listen = (handler: Parameters<typeof createServer>[1]) =>
      new Promise<{ server: Server; base: string }>((resolve) => {
        const server = createServer(handler);
        server.listen(0, "127.0.0.1", () => resolve({ server, base: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }));
      });
    const other = await listen((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        otherSaw.push(`${req.method} ${req.url} ${Buffer.concat(chunks).toString("utf8")}`);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ access_token: "from-the-other-server", token_type: "Bearer", expires_in: 60 }));
      });
    });
    const as = await listen((req, res) => {
      res.writeHead(307, { location: `${other.base}/token` });
      res.end();
    });
    try {
      // The redirect is real: a request that follows it carries its body to the other server.
      await fetch(`${as.base}/token`, { method: "POST", body: "control" });
      expect(otherSaw).toEqual(["POST /token control"]);
      otherSaw.length = 0;
      const transport: StatusTransport = { kind: "signed-get", recordEndpoint: `${as.base}/missions`, tokenEndpoint: `${as.base}/token` };
      const resolved = await resolverWith(transport, fetch, { allowLoopbackHttp: true }).resolve(ref);
      expect(resolved).toMatchObject({ ok: false });
      expect(otherSaw).toEqual([]);
    } finally {
      for (const { server } of [other, as]) {
        server.closeAllConnections();
        server.close();
      }
    }
  });
});
