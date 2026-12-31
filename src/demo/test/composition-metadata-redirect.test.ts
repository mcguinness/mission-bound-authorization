/**
 * @spec status#mission-status, mission-base#metadata (D1475 (3))
 *
 * The two separated compositions read their issuer's metadata through
 * `missionStatusIssuer` with a read of their own, which follows no redirect:
 * a well-known URL that answers 302 refuses the composition, and the
 * redirect's target is never requested, even when it would serve the
 * expected issuer's metadata.
 */

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { composeSeparatedAsNative } from "../src/as-native-separated/compose.js";
import { loadAsNativeSeparatedConfig, separatedAsIssuer } from "../src/as-native-separated/config.js";
import { loadMasPilotConfig } from "../src/mas-pilot/config.js";
import { composeSeparatedMasPilot } from "../src/mas-pilot/separated.js";
import { MemoryScopeBindingLedger } from "../src/mas-pilot/scope-binding-ledger.js";

let redirecting: Server;
let target: Server;
let redirectingBase = "";
let targetBase = "";
/** The issuer the target's metadata names: the one each composition expects. */
let named = "";
const targetHits: string[] = [];
/** What the redirecting server was asked: the positive control that the read reached it. */
const redirectHits: string[] = [];

const listen = (s: Server): Promise<string> =>
  new Promise((resolve) => s.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${(s.address() as AddressInfo).port}`)));

beforeAll(async () => {
  target = createServer((req, res) => {
    targetHits.push(req.url ?? "");
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ issuer: named, jwks_uri: `${targetBase}/jwks`, mission_status_supported: true }));
  });
  targetBase = await listen(target);
  redirecting = createServer((req, res) => {
    redirectHits.push(req.url ?? "");
    res.writeHead(302, { location: `${targetBase}${req.url ?? "/"}` });
    res.end();
  });
  redirectingBase = await listen(redirecting);
});

afterAll(() => {
  for (const s of [redirecting, target]) {
    s.closeAllConnections();
    s.close();
  }
});

describe("a composition's issuer metadata read follows no redirect (@spec status#mission-status, D1475)", () => {
  it("the separated AS-native composition refuses an issuer whose well-known URL redirects, and never requests the target", async () => {
    const shipped = loadAsNativeSeparatedConfig();
    const config = { ...shipped, authorization_server: { ...shipped.authorization_server, host: "127.0.0.1", port: Number(new URL(redirectingBase).port) } };
    named = separatedAsIssuer(config);
    targetHits.length = 0;
    redirectHits.length = 0;
    await expect(
      composeSeparatedAsNative({
        config,
        openfgaUrl: "http://unused.test",
        presharedKey: "unused",
        resourcePolicyStore: { bootstrap: "development" },
        pdpKey: {},
      }),
    ).rejects.toThrow();
    expect(redirectHits).toEqual(["/.well-known/openid-configuration"]);
    expect(targetHits).toEqual([]);
  });

  it("the separated MAS pilot refuses a MAS whose well-known URL redirects, and never requests the target", async () => {
    const config = loadMasPilotConfig();
    named = config.mission_issuer;
    targetHits.length = 0;
    redirectHits.length = 0;
    await expect(
      composeSeparatedMasPilot({
        openfga: { apiUrl: "http://unused.test", presharedKey: "unused" },
        resourcePolicyStore: { bootstrap: "development" },
        scopeBindings: new MemoryScopeBindingLedger(),
        config,
        mas: { url: redirectingBase, pdpKey: {} },
      }),
    ).rejects.toThrow();
    expect(redirectHits).toEqual(["/.well-known/openid-configuration"]);
    expect(targetHits).toEqual([]);
  });
});
