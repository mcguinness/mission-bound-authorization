/**
 * @spec runtime-oauth#token-validation (D284, D315, D332, #1105)
 *
 * #253's first runtime target, the AS-native payments composition, exactly as
 * `composeStack({ target: "as-native" })` assembles it for `pnpm as-native`:
 * the real authorization server, running the issuance profile plus exactly
 * the D332 capability set under the record policy (W2 slice 6), issues a
 * Mission-bound token over PAR, approval and the token endpoint, and the
 * client presents it over the HTTP MCP transport at the declared resource
 * audience with a DPoP proof. Under D315 that endpoint is the target's only
 * entry point: the in-process mediated channel and the MAS join route are
 * outside it.
 *
 * Two compositions run the same assertions. The first stubs only the OpenFGA
 * client, as `remote-pdp-stack.test.ts` does (the AS, kernel, PEP, PDP,
 * decision channel and Decision Evidence are real), so it runs everywhere. The
 * second ([FGA]) runs against a live OpenFGA and is skipped without one, so
 * only CI with OpenFGA exercises it. Each also has a second composition with
 * the test-only ordinary-token minting fixture on, used only by the
 * baseline-Join refusal. A further [FGA] block runs the Resource-policy
 * revocation sequence through the launcher, across a restart (#828). Every
 * composition binds the declared audience's port (4403), so none runs beside
 * a live `pnpm as-native`.
 */

import { type ChildProcess, spawn } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import { createRequire } from "node:module";
import { connect, createServer, Server as NetServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  ALL_PROVIDER_CAPABILITIES,
  ApprovalSessionStore,
  bindSigningKeyRing,
  initSigningKeyRing,
  loadSigningKeyRing,
  MissionKernel,
  type ProviderCapability,
  reconcileKernelRecovery,
  STATUS_LIST_ID,
} from "@mission/authorization-server";
import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, type MockInstance, vi } from "vitest";
import { CANONICAL_RESOURCE, DEV_SERVICE_TOKEN, MAS_JOIN, TOPOLOGY } from "@mission/demo-data";
import {
  canonicalHtu,
  createHttpMcpChannel,
  createHttpMediatedClient,
  type DpopKeys,
  dpopProofFor,
  type McpPaymentsServer,
  REFUSAL_RECORD_MEDIA_TYPE,
  type RefusalRecord,
  verifyEvidenceEnvelope,
} from "@mission/mcp-payments";
import { DOMAIN_MODEL, Fga } from "@mission/pdp";
import { ID_JAG_TYP, initRasRedemptionStore } from "@mission/ras";
import { issueMissionToken, resolveMissionApproval, type UpstreamApprovalConsole } from "../src/approval-console.js";
import { asNativeLaunchOptions, launchAsNative } from "../src/as-native.js";
import { initEvidenceKeyFile } from "../src/evidence-key-files.js";
import { ISSUANCE_ONLY_CAPABILITIES } from "../src/issuance-only.js";
import { resourcePolicyAdmin } from "../src/resource-policy-admin.js";
import { operatorBasic } from "../src/revocation-evidence.js";
import {
  clientAssertionSigner,
  type IssuedMission,
  submitMissionApproval,
  tokenGrantRequest,
} from "../src/oauth-client.js";
import { AS_NATIVE_CAPABILITIES, composeStack, type DemoStack, RAS_ISS } from "../src/stack.js";
import { FIXTURE_EXPIRES_AT } from "./relative-expiry.helper.js";

type Json = Record<string, unknown>;

/**
 * The stubbed OpenFGA client: the Mission's contextual check and the stored
 * Resource-policy check (#828) both allow, and the development seed writes
 * nowhere.
 */
const STUB_FGA = {
  checkWithContext: async () => true,
  checkStored: async () => true,
  client: { write: async () => ({}) },
  modelId: "test",
} as unknown as Fga;
const STUB_BOOTSTRAP = { fga: STUB_FGA, storeId: "test", modelId: "test" };

/** @spec runtime#idempotency (#917): each stack gets its own single-writer claim file. */
const tempClaimsFile = (): string => join(mkdtempSync(join(tmpdir(), "demo-claims-")), "claims.sqlite");
const tempReservationsFile = (): string =>
  join(mkdtempSync(join(tmpdir(), "demo-reservations-")), "write-reservations.sqlite");

const API_URL = process.env.OPENFGA_HTTP_URL ?? TOPOLOGY.openfga.url;
const KEY = process.env.OPENFGA_PRESHARED_KEY ?? TOPOLOGY.openfga.presharedKey;
const CA = process.env.OPENFGA_CA_CERT;

async function reachable(): Promise<boolean> {
  try {
    if (CA) process.env.NODE_EXTRA_CA_CERTS = CA;
    return (await fetch(`${API_URL}/healthz`, { headers: { authorization: `Bearer ${KEY}` } })).ok;
  } catch {
    return false;
  }
}
const up = await reachable();
if (!up) console.warn("OpenFGA unreachable; skipping the [FGA] as-native composition");

// Legacy mode (#2095): every issuer this file drives with the client is in the
// reference's default configuration.
const previousLegacyIssuers = process.env.MISSION_LEGACY_ISSUERS;
beforeAll(() => {
  process.env.MISSION_LEGACY_ISSUERS = [14105, 14106, 14107, 14108, 14111, 14112, 14113].map((port) => `http://localhost:${port}`).join(" ");
});
afterAll(() => {
  if (previousLegacyIssuers === undefined) delete process.env.MISSION_LEGACY_ISSUERS;
  else process.env.MISSION_LEGACY_ISSUERS = previousLegacyIssuers;
});

const AT_TYPE = "urn:ietf:params:oauth:token-type:access_token";
const TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt";
const ID_JAG_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
const ICA_TYPE = "urn:ietf:params:oauth:token-type:identity-continuation";
const CHAIN_TYPE = "urn:ietf:params:oauth:token-type:mission-delegation-chain";
const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const DEFERRED = "urn:ietf:params:oauth:grant-type:deferred";
const DISPATCH = "urn:ietf:params:oauth:grant-type:mission-dispatch";

/** The optional capabilities D332 enables beyond the always-on issuance profile, as W2 slice 6 amends it, and no others. */
const ENABLED: ReadonlySet<ProviderCapability> = new Set<ProviderCapability>([
  "introspection",
  "revocation-propagation",
  "derivation-limits",
  "transaction-authorization",
]);
/**
 * @spec mission-base#lifecycle (W2 slice 6, D1460 T-F2): the capabilities
 * whose surfaces the target serves, as the AS reports them beside its
 * configured set: the set, and RFC 7009 token revocation, which the record
 * policy serves though the set leaves it off, at which the AS accepts a
 * lineage's refresh token.
 */
const SERVED: ReadonlySet<ProviderCapability> = new Set<ProviderCapability>([...ENABLED, "token-revocation"]);
/** The record operator's identifier under the target, and the secret every launch here is given (`MISSION_RECORD_OPERATOR_SECRET`). */
const OPERATOR_ID = "as-native-record-operator";
const OPERATOR_SECRET = `as-native-record-operator-${"s".repeat(24)}`;

async function readJson(res: Response): Promise<Json> {
  const text = await res.text();
  try {
    return JSON.parse(text) as Json;
  } catch {
    return { body: text };
  }
}

/** Whether anything accepts a TCP connection at `url`'s host and port. */
function accepts(url: string): Promise<boolean> {
  const { hostname, port } = new URL(url);
  return new Promise((resolve) => {
    const socket = connect(Number(port), hostname);
    socket.once("connect", () => {
      socket.destroy();
      resolve(true);
    });
    socket.once("error", () => resolve(false));
  });
}

/** Hold `port` (on `host`, or every interface) until the returned close runs. */
async function holdPort(port: number, host?: string): Promise<() => Promise<void>> {
  const holder = createServer();
  await new Promise<void>((resolve, reject) => {
    holder.once("error", reject);
    if (host === undefined) holder.listen(port, () => resolve());
    else holder.listen(port, host, () => resolve());
  });
  return () => new Promise<void>((resolve) => holder.close(() => resolve()));
}

/**
 * Every listener the running target publishes, read from the resource's own
 * metadata: the resource endpoint, the AS, the txn-challenge discovery
 * listener and, in remote PDP mode, the PDP hop.
 */
async function publishedListeners(): Promise<string[]> {
  const meta = (await (await fetch(new URL("/.well-known/oauth-protected-resource", CANONICAL_RESOURCE))).json()) as Json;
  const statement = meta.enforcement_scope_statement as { remote_decision_channels?: { boundary: string }[] };
  const hops = (statement.remote_decision_channels ?? []).map((c) => /->\s*(\S+)/.exec(c.boundary)?.[1] as string);
  return [
    CANONICAL_RESOURCE,
    ...(meta.authorization_servers as string[]),
    new URL(meta.txn_challenge_jwks_uri as string).origin,
    ...hops,
  ];
}

/** A raw MCP `tools/call` body: a request the gate must refuse before MCP sees it. */
const toolsCall = (name: string, args: Record<string, unknown>): string =>
  JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } });
/** A raw MCP `initialize`: the request that would open a session. */
const INITIALIZE = JSON.stringify({
  jsonrpc: "2.0",
  id: 0,
  method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "as-native-test", version: "0.0.1" } },
});
const MCP_HEADERS = { "content-type": "application/json", accept: "application/json, text/event-stream" };


/** Create the recovery witness for a kernel store before its first start, as `pnpm kernel-recovery init` does (#250 step 3). */
function initKernelWitness(storeFile: string, witnessFile: string): string {
  mkdirSync(dirname(storeFile), { recursive: true });
  mkdirSync(dirname(witnessFile), { recursive: true });
  reconcileKernelRecovery({ storeFile, witnessFile, action: "init" });
  return witnessFile;
}

/** A file of one cookie-signing key, as a deployment keeps it for MISSION_COOKIE_KEYS (#2095). */
function cookieKeysFile(dir: string): string {
  const file = join(dir, "cookie-keys", "cookie.keys");
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${crypto.randomUUID()}${crypto.randomUUID()}\n`, { mode: 0o600 });
  return file;
}

describe("the as-native target excludes the MAS join route at startup (D315)", () => {
  it("fails startup, before connecting to anything, when the payments resource is configured governed", async () => {
    const bootstrap = vi.spyOn(Fga, "bootstrap").mockRejectedValue(new Error("OpenFGA was reached"));
    const attach = vi.spyOn(Fga, "attach").mockRejectedValue(new Error("OpenFGA was reached"));
    try {
      await expect(
        composeStack({
          openfgaUrl: "http://unused.test",
          presharedKey: "unused",
          target: "as-native",
          masGovernedResources: [CANONICAL_RESOURCE],
          claimsFile: tempClaimsFile(),
          writeReservationsFile: tempReservationsFile(),
          resourcePolicyStore: { bootstrap: "development" },
        }),
      ).rejects.toThrow(/mounts no MAS join route/);
      expect(bootstrap).not.toHaveBeenCalled();
      expect(attach).not.toHaveBeenCalled();
    } finally {
      bootstrap.mockRestore();
      attach.mockRestore();
    }
  });

  it("binds the HTTP MCP channel on the port it is given, and rejects rather than waits when that port is taken", async () => {
    const holder = createServer();
    await new Promise<void>((r) => holder.listen(0, "127.0.0.1", () => r()));
    const port = (holder.address() as { port: number }).port;
    try {
      // Binding happens before any request reaches the payments server.
      const stub = {} as McpPaymentsServer;
      await expect(createHttpMcpChannel(stub, { port })).rejects.toThrow(/EADDRINUSE/);
      await new Promise<void>((r) => holder.close(() => r()));
      const channel = await createHttpMcpChannel(stub, { port });
      expect(channel.url).toBe(`http://127.0.0.1:${port}/mcp`);
      await channel.close();
    } finally {
      if (holder.listening) await new Promise<void>((r) => holder.close(() => r()));
    }
  });
});

const missionIdOf = (token: string): string => (decodeJwt(token).mission as { id: string }).id;

/**
 * One as-native composition and the target's assertions on it. `live`
 * selects a live OpenFGA; otherwise only the OpenFGA client is stubbed.
 * `ordinaryTokenMinting` turns on the test-only fixture (D332), which only
 * the baseline-Join refusal uses: a composition with it on is not the
 * target's capability set.
 */
function targetFixture(opts: { live: boolean; asPort: number; ordinaryTokenMinting?: boolean }) {
  let stack: DemoStack;
  let fgaBootstrap: MockInstance | undefined;
  /** A read Mission's token: the target's ordinary client. */
  let issued: IssuedMission;
  let missionId: string;
  /** A remittance Mission's token, under its own DPoP key: a second holder. */
  let remit: IssuedMission;
  const decisions: { audience: string; permit: boolean }[] = [];
  /** The fixture's decision recorder: the stack's one PEP observer, which a test that observes too must keep calling. */
  const recordDecision: Parameters<DemoStack["onEnforce"]>[0] = (e) => {
    decisions.push({ audience: e.envelope.resource.properties.audience, permit: e.decision.decision });
  };
  const asUrl = `http://localhost:${opts.asPort}`;

  /** Evidence and decisions so far: a refusal at the gate leaves both unchanged. */
  const snapshot = () => ({
    evidence: stack.evidence.all().length,
    ledger: stack.connectors.ledgerEntries().length,
    decisions: decisions.length,
  });

  const authServer = () => {
    if (!stack.authServer) throw new Error("the as-native target runs the AS");
    return stack.authServer;
  };

  /** A real Mission-bound token: the agent's PAR, Bob's approval for Alice at the trusted console, and the token endpoint, DPoP-bound. */
  const issue = (actions: string[], constraints: Record<string, unknown>): Promise<IssuedMission> =>
    issueMissionToken(
      authServer().asUrl,
      authServer().agentClientJwk,
      {
        missionIntent: JSON.stringify({
          intent: {
            goal: "Read approved Acme invoices and send their remittance",
            target_resources: [CANONICAL_RESOURCE],
            expires_at: FIXTURE_EXPIRES_AT,
          },
        }),
        authorizationDetails: JSON.stringify([
          { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions, constraints },
        ]),
      },
      authServer().approverConsole,
    );
  const issueRead = () => issue(["payments:invoice.read"], { vendors: ["acme"] });

  /** A raw tools/call on the endpoint, outside any MCP client. */
  const post = (headers: Record<string, string>, body = toolsCall("get_invoice", { invoice_id: "inv-1" })) =>
    fetch(CANONICAL_RESOURCE, { method: "POST", headers: { ...MCP_HEADERS, ...headers }, body });

  /** The request headers a holder presents: its credential and a proof under `keys`. */
  const credentialHeaders = async (token: string, keys: DpopKeys): Promise<Record<string, string>> => ({
    authorization: `DPoP ${token}`,
    dpop: await dpopProofFor(keys, canonicalHtu(CANONICAL_RESOURCE), "POST", token),
  });

  type Answer = { status: number; body: Json };
  /** A request to the AS; the answer's body is JSON, or `{ body: text }`. */
  const send = async (path: string, init: RequestInit = {}): Promise<Answer> => {
    const res = await fetch(`${asUrl}${path}`, init);
    return { status: res.status, body: await readJson(res) };
  };
  /** A token request as `ap-agent` (private_key_jwt). */
  const token = async (params: Record<string, string>): Promise<Answer> => {
    const assertion = await clientAssertionSigner(asUrl, authServer().agentClientJwk);
    return send("/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        ...params,
        client_assertion: await assertion(),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
      }).toString(),
    });
  };
  /**
   * A client credentials request at the token endpoint for `resource`, as
   * `ap-agent` when `assertion` is given, otherwise with `headers` alone.
   */
  const clientCredentials = async (
    assertion: string | undefined,
    resource: string,
    scope = "mission:read",
    headers: Record<string, string> = {},
  ): Promise<Answer> =>
    send("/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        resource,
        scope,
        ...(assertion ? { client_assertion: assertion, client_assertion_type: CLIENT_ASSERTION_TYPE } : {}),
      }).toString(),
    });
  /** The record operator's bodyless DELETE at the Mission Record endpoint (W2 slice 6). */
  const operatorDelete = (id: string): Promise<Response> =>
    fetch(`${asUrl}/missions/${encodeURIComponent(id)}`, { method: "DELETE", headers: { authorization: operatorBasic(authServer().recordOperator) } });
  /**
   * A request at the dev lifecycle route under the composition's operator
   * token, registered explicitly with no operational grant (D1466): it
   * reaches the engine, whose served-operation check precedes authorization.
   */
  const lifecycleOn = (id: string, body: Json): Promise<Answer> =>
    send(`/missions/${id}/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": authServer().operatorServiceToken },
      body: JSON.stringify({ nonce: randomUUID(), ...body }),
    });
  const devRoute = (jkt: string): Promise<Answer> =>
    send("/dev/ordinary-token", {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": authServer().operatorServiceToken },
      body: JSON.stringify({ sub: "alice", client_id: "ap-agent", scope: "payments.read", jkt }),
    });
  const expectUnsupportedGrant = (r: Answer) => {
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe("unsupported_grant_type");
  };
  const expectOperationDisabled = (r: Answer, operation: string) => {
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.error).toBe("invalid_request");
    expect(r.body.error_description).toBe(`operation ${operation} is not enabled on this deployment`);
  };
  /** A route nothing serves: Koa's plain-text 404, not a JSON refusal from a handler. */
  const expectUnservedRoute = (r: Answer) => {
    expect(r.status, JSON.stringify(r.body)).toBe(404);
    expect(r.body.body).toBe("Not Found");
  };
  const expectUnavailable = (r: Answer) => {
    expect(r.status, JSON.stringify(r.body)).toBe(501);
    expect(r.body.error).toBe("temporarily_unavailable");
  };
  const expectAbsent = (meta: Json, ...members: string[]) => {
    for (const member of members) expect(meta, member).not.toHaveProperty(member);
  };
  const expectGrantUnregistered = (meta: Json, grant: string) =>
    expect(meta.grant_types_supported as string[], grant).not.toContain(grant);

  /**
   * One probe for each optional capability the target leaves off (D332),
   * asserting that capability's standard refusal on the running AS and the
   * absence of the metadata it would advertise: the floor's own probes
   * (`issuance-only-capabilities.test.ts`) on this target. The
   * token-exchange profiles share one gate: with none enabled the exchange
   * grant is not registered, so each profile's own request is refused
   * `unsupported_grant_type`.
   */
  const disabledProbes: Record<string, (meta: Json) => Promise<void>> = {
    "child-delegation": async (meta) => {
      expectUnsupportedGrant(
        await token({
          grant_type: TOKEN_EXCHANGE,
          subject_token: issued.accessToken,
          subject_token_type: AT_TYPE,
          requested_token_type: JWT_TYPE,
          child_actor: "subagent-invoice-extractor",
          creation_request_id: randomUUID(),
        }),
      );
      // The child's own RFC 7523 redemption grant has a gate of its own.
      expectUnsupportedGrant(await token({ grant_type: JWT_BEARER, assertion: "x.y.z" }));
      expectGrantUnregistered(meta, JWT_BEARER);
      expectAbsent(meta, "mission_child_delegation_supported");
    },
    continuation: async (meta) => {
      expectUnsupportedGrant(
        await token({
          grant_type: TOKEN_EXCHANGE,
          subject_token: "x.y.z",
          subject_token_type: ICA_TYPE,
          requested_token_type: ID_JAG_TYPE,
          audience: TOPOLOGY.issuers.ras,
          resource: TOPOLOGY.resources.saas,
        }),
      );
      expectAbsent(meta, "identity_continuation_supported", "identity_chaining_requested_token_types_supported");
    },
    "cross-org": async () =>
      expectUnsupportedGrant(
        await token({
          grant_type: TOKEN_EXCHANGE,
          subject_token: "x.y.z",
          subject_token_type: CHAIN_TYPE,
          requested_token_type: AT_TYPE,
          resource: CANONICAL_RESOURCE,
        }),
      ),
    expansion: async (meta) => {
      expectUnsupportedGrant(
        await token({
          grant_type: TOKEN_EXCHANGE,
          subject_token: issued.accessToken,
          subject_token_type: AT_TYPE,
          requested_token_type: AT_TYPE,
          creation_request_id: randomUUID(),
        }),
      );
      expectGrantUnregistered(meta, TOKEN_EXCHANGE);
    },
    deferred: async (meta) => {
      expectUnsupportedGrant(await token({ grant_type: DEFERRED, deferral_code: "x" }));
      expectGrantUnregistered(meta, DEFERRED);
    },
    templates: async (meta) => {
      expectUnsupportedGrant(await token({ grant_type: DISPATCH, template_id: "x" }));
      expectGrantUnregistered(meta, DISPATCH);
      for (const path of ["/templates", "/templates/x/lifecycle"]) {
        expectUnavailable(
          await send(path, {
            method: "POST",
            headers: { "content-type": "application/json", "x-service-token": authServer().operatorServiceToken },
            body: JSON.stringify({}),
          }),
        );
      }
    },
    containment: async () => {
      expectOperationDisabled(
        await lifecycleOn(missionId, {
          operation: "contain",
          event: {
            type: "credential_compromise",
            source: "test",
            observed_at: new Date().toISOString(),
            event_id: randomUUID(),
          },
          remove: [{ resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] }],
        }),
        "contain",
      );
      // Protected-event ingestion is the capability's second surface.
      expectUnavailable(
        await send(`/missions/${missionId}/protected-events`, {
          method: "POST",
          headers: { "content-type": "application/protected-event+jwt" },
          body: "x.y.z",
        }),
      );
    },
    discharge: async () => {
      expectOperationDisabled(
        await lifecycleOn(missionId, { operation: "discharge", entry: "e1", condition: "c1", event_id: randomUUID() }),
        "discharge",
      );
    },
    // With no Lifecycle operation enabled, no Lifecycle endpoint is served or
    // advertised, nor the signing algorithms its responses use. `revoke` is
    // no Lifecycle operation (W2 slice 7): the record `DELETE` revokes.
    "lifecycle-extended": async (meta) => {
      for (const operation of ["suspend", "resume", "complete"]) {
        expectOperationDisabled(await lifecycleOn(missionId, { operation }), operation);
      }
      const dev = await lifecycleOn(missionId, { operation: "revoke" });
      expect(dev.status, JSON.stringify(dev.body)).toBe(400);
      expect(dev.body.error).toBe("invalid_request");
      expect(dev.body.error_description).toBe("operation revoke is not supported");
      expectUnservedRoute(
        await send("/mission/lifecycle", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ mission_id: missionId, operation: "revoke", nonce: randomUUID() }).toString(),
        }),
      );
      expectAbsent(
        meta,
        "mission_lifecycle_endpoint",
        "mission_lifecycle_endpoint_auth_methods_supported",
        "mission_lifecycle_endpoint_auth_signing_alg_values_supported",
        "mission_status_signing_alg_values_supported",
      );
    },
    status: async (meta) => {
      expectUnservedRoute(
        await send(`/missions/${missionId}/status`, { headers: { "x-service-token": authServer().operatorServiceToken } }),
      );
      expectAbsent(meta, "mission_status_endpoint", "mission_status_supported");
    },
    "status-list": async () => {
      const r = await send(`/statuslist/${STATUS_LIST_ID}`);
      expect(r.status, JSON.stringify(r.body)).toBe(404);
      expect(r.body.error).toBe("not_found");
    },
    "dev-token": async () => {
      const r = await devRoute("x");
      expectUnavailable(r);
      expect(r.body).not.toHaveProperty("access_token");
    },
    oidc: async (meta) => {
      await expect(
        submitMissionApproval(asUrl, authServer().agentClientJwk, {
          scope: "openid",
          missionIntent: JSON.stringify({
            intent: {
              goal: "Read approved Acme invoices",
              target_resources: [CANONICAL_RESOURCE],
              expires_at: FIXTURE_EXPIRES_AT,
            },
          }),
        }),
      ).rejects.toThrow(/PAR failed: 400 .*"error":"invalid_scope".*OIDC is not enabled on this deployment/);
      expectUnservedRoute(await send("/me", { headers: { authorization: `Bearer ${issued.accessToken}` } }));
      expectUnservedRoute(await send("/session/end"));
      expectAbsent(meta, "userinfo_endpoint", "end_session_endpoint");
    },
  };

  /**
   * @spec txn-authorization#resource-challenge, txn-authorization#challenge-redemption:
   * a fresh, unconsumed transaction token for `send_remittance_email` on
   * `args`, under `holder`'s key (the remittance Mission's by default).
   */
  const redeemRemittanceChallenge = async (
    args: Record<string, unknown>,
    holder: IssuedMission = remit,
  ): Promise<{ challenge: string; txnToken: string }> => {
    const as = authServer();
    // 1. The gated tool over the endpoint, with the base token and the
    //    client's Accept-Txn-Challenge signal: denied, with a challenge.
    const agent = await createHttpMediatedClient(CANONICAL_RESOURCE, holder.accessToken, holder.dpopKeys, {
      "accept-txn-challenge": "?1",
    });
    let challenge: string;
    try {
      const challenged = await agent.client.callTool("send_remittance_email", args);
      expect(challenged.ok).toBe(false);
      expect(challenged.denial_reason).toBe("approval_required");
      expect(challenged.error).toBe("transaction_authorization_required");
      challenge = challenged.transaction_challenge as string;
      expect(challenge).toBeTruthy();
    } finally {
      await agent.close();
    }
    // 2. The transaction endpoint, discovered from AS metadata: the client
    //    authenticates, presents the challenge once with its Mission-bound
    //    token as the subject token, and proves the challenge's cnf key.
    const meta = (await (await fetch(`${as.asUrl}/.well-known/openid-configuration`)).json()) as Record<string, string>;
    const txnEndpoint = meta.transaction_authorization_endpoint as string;
    const assertion = await clientAssertionSigner(as.asUrl, as.agentClientJwk);
    const postTxn = async (payload: Record<string, string>) => {
      const res = await fetch(txnEndpoint, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          dpop: await dpopProofFor(holder.dpopKeys, txnEndpoint, "POST"),
        },
        body: new URLSearchParams({
          client_id: "ap-agent",
          client_assertion: await assertion(),
          client_assertion_type: CLIENT_ASSERTION_TYPE,
          ...payload,
        }).toString(),
      });
      return { status: res.status, body: (await res.json()) as Record<string, string> };
    };
    const admitted = await postTxn({
      transaction_challenge: challenge,
      subject_token: holder.accessToken,
      subject_token_type: AT_TYPE,
    });
    expect(admitted.status, JSON.stringify(admitted.body)).toBe(200);
    const handle = admitted.body.transaction_authorization_id as string;
    expect(handle).toBeTruthy();
    const pending = await postTxn({ transaction_authorization_id: handle });
    expect(pending.body.error).toBe("authorization_pending");

    // 3. Bob approves the task the AS opened on the in-process approval service.
    const task = stack.ars.pending()[0];
    if (!task) throw new Error("the transaction endpoint opened no approval task");
    await stack.ars.adjudicate(task.id, "approve", "bob");
    const granted = await postTxn({ transaction_authorization_id: handle });
    expect(granted.status, JSON.stringify(granted.body)).toBe(200);
    expect(granted.body.token_type).toBe("DPoP");
    const txnToken = granted.body.access_token as string;
    return { challenge, txnToken };
  };

  /**
   * @spec mission#approval-authentication (#1320, D496): the trusted
   * console's upstream login, and the same Approver answering the provider's
   * second factor with `secondFactor`.
   */
  const upstreamConsole = (secondFactor: "code" | "skip" = "code"): UpstreamApprovalConsole => {
    const console_ = authServer().approverConsole;
    if (!("upstream" in console_)) throw new Error("the as-native target logs its Approver in upstream");
    return { upstream: { ...console_.upstream, secondFactor } };
  };
  const provider = () => {
    const p = authServer().approverProvider;
    if (!p) throw new Error("the as-native target runs the upstream Approver login provider");
    return p;
  };
  const REMIT_INTENT = {
    missionIntent: JSON.stringify({
      intent: { goal: "Send the Acme remittance", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
    }),
    authorizationDetails: JSON.stringify([
      {
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions: ["payments:invoice.read", "payments:remittance.send"],
        constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
      },
    ]),
  };
  /**
   * A high-risk approval through the upstream login that the AS refuses:
   * it yields no code, and no Mission exists after it. Returns the refusal.
   */
  const expectHighRiskRefused = async (approver: UpstreamApprovalConsole, beforeDecision?: () => void): Promise<string> => {
    const missions = stack.kernel.allMissions().length;
    const pending = await submitMissionApproval(asUrl, authServer().agentClientJwk, REMIT_INTENT);
    beforeDecision?.();
    const refused = await resolveMissionApproval(asUrl, approver, pending, "approve").then(
      (code) => {
        throw new Error(`the approval yielded a code: ${code}`);
      },
      (e: unknown) => (e as Error).message,
    );
    expect(stack.kernel.allMissions().length).toBe(missions);
    return refused;
  };

  return {
    // @spec mission#approval-authentication (#1320, D496, #253 acceptance):
    // Bob logs in at the upstream provider with his password and the code his
    // device receives. The provider asserts mfa from that authentication; the
    // AS records the acr and auth_time of the ID Token it validates, and the
    // published floor admits the remittance.
    async upstreamMfaApproval(): Promise<void> {
      const logins = provider().logins.length;
      const established = vi.spyOn(ApprovalSessionStore.prototype, "establish");
      try {
        const issued = await issueMissionToken(asUrl, authServer().agentClientJwk, REMIT_INTENT, upstreamConsole());
        const login = provider().logins.slice(logins);
        expect(login).toEqual([{ sub: "idp-bob", factors: ["pwd", "otp"], acr: "mfa", auth_time: login[0]?.auth_time }]);
        expect(established).toHaveBeenCalledTimes(1);
        expect(established.mock.calls[0]?.[1]).toEqual({ sub: "bob", acr: "mfa", auth_time: login[0]?.auth_time, subject: "alice" });
        const id = missionIdOf(issued.accessToken);
        const record = stack.kernel.get(id);
        expect(record?.approval_basis?.consent_principal?.sub).toBe("bob");
        expect(record?.subject?.sub).toBe("alice");
        expect(record?.authority_set.flatMap((e) => e.actions)).toContain("payments:remittance.send");
      } finally {
        established.mockRestore();
      }
    },

    // A password-only login: the provider asserts pwd, and the floor refuses
    // the remittance before any Mission or code exists.
    async upstreamPasswordOnly(): Promise<void> {
      const logins = provider().logins.length;
      const refused = await expectHighRiskRefused(upstreamConsole("skip"));
      expect(refused).toMatch(/approval did not yield a code: access_denied/);
      expect(provider().logins.slice(logins).map((l) => l.acr)).toEqual(["pwd"]);
    },

    // A real mfa login that is older than the floor allows when the decision
    // is made: the AS's clock is moved past the floor's 300 s after the
    // agent's request, and the floor refuses.
    async upstreamStale(): Promise<void> {
      const logins = provider().logins.length;
      const nowDate = vi.spyOn(stack.kernel, "nowDate");
      try {
        const refused = await expectHighRiskRefused(upstreamConsole(), () =>
          nowDate.mockImplementation(() => new Date(Date.now() + 301_000)),
        );
        expect(refused).toMatch(/approval did not yield a code: access_denied/);
      } finally {
        nowDate.mockRestore();
      }
      expect(provider().logins.slice(logins).map((l) => l.acr)).toEqual(["mfa"]);
    },

    // A password-only login whose ID Token is rewritten in transit to claim
    // mfa, and re-signed under a key the provider never published: the AS
    // records no login, so the decision is unauthenticated.
    async upstreamUnverifiable(): Promise<void> {
      const logins = provider().logins.length;
      const tokenEndpoint = `${provider().issuer}/token`;
      const attacker = await generateKeyPair("ES256");
      const realFetch = globalThis.fetch;
      let rewritten = 0;
      const intercept = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
        const res = await realFetch(input, init);
        if (String(input) !== tokenEndpoint) return res;
        const body = (await res.json()) as Record<string, unknown>;
        const idToken = body.id_token as string;
        const forged = await new SignJWT({ ...decodeJwt(idToken), acr: "mfa" })
          .setProtectedHeader(decodeProtectedHeader(idToken) as { alg: string })
          .sign(attacker.privateKey);
        rewritten += 1;
        return new Response(JSON.stringify({ ...body, id_token: forged }), {
          status: res.status,
          headers: { "content-type": "application/json" },
        });
      });
      try {
        const refused = await expectHighRiskRefused(upstreamConsole("skip"));
        expect(refused).toMatch(/approver login refused: 401 .*does not verify against the provider's keys/);
      } finally {
        intercept.mockRestore();
      }
      expect(rewritten).toBe(1);
      expect(provider().logins.slice(logins).map((l) => l.acr)).toEqual(["pwd"]);
    },

    // The floor covers only high-risk authority: a password-only login
    // approves a read Mission.
    async upstreamLowRisk(): Promise<void> {
      const logins = provider().logins.length;
      const missions = stack.kernel.allMissions().length;
      const read = await issueMissionToken(
        asUrl,
        authServer().agentClientJwk,
        {
          missionIntent: JSON.stringify({
            intent: { goal: "Read approved Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
          }),
          authorizationDetails: JSON.stringify([
            { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } },
          ]),
        },
        upstreamConsole("skip"),
      );
      expect(decodeJwt(read.accessToken).mission).toBeTruthy();
      expect(stack.kernel.allMissions().length).toBe(missions + 1);
      expect(provider().logins.slice(logins).map((l) => l.acr)).toEqual(["pwd"]);
    },

    async setup(): Promise<void> {
      if (!opts.live) {
        fgaBootstrap = vi.spyOn(Fga, "bootstrap").mockResolvedValue(STUB_BOOTSTRAP);
      }
      stack = await composeStack({
        openfgaUrl: opts.live ? API_URL : "http://unused.test",
        presharedKey: opts.live ? KEY : "unused",
        ...(opts.live && CA ? { caCertPath: CA } : {}),
        target: "as-native",
        asPort: opts.asPort,
        claimsFile: tempClaimsFile(),
        writeReservationsFile: tempReservationsFile(),
        // @spec runtime#input-resource-policy (#828): a development store,
        // seeded with the demo's entitlements (Alice reads and pays Acme).
        resourcePolicyStore: { bootstrap: "development" },
        ...(opts.ordinaryTokenMinting ? { testOrdinaryTokenMinting: true } : {}),
      });
      stack.onEnforce(recordDecision);
      issued = await issueRead();
      const claims = decodeJwt(issued.accessToken);
      if (!claims.mission) throw new Error("the AS issued no Mission-bound token");
      expect(claims.aud).toBe(CANONICAL_RESOURCE);
      missionId = missionIdOf(issued.accessToken);
      remit = await issue(["payments:invoice.read", "payments:remittance.send"], {
        max_amount: { amount: "500.00", currency: "USD" },
        vendors: ["acme"],
      });
      expect(remit.dpopJkt).not.toBe(issued.dpopJkt);
    },

    async teardown(): Promise<void> {
      await stack?.resourceChannel?.close();
      await stack?.masGovernedChannel?.close();
      stack?.authServer?.closeAuthServer();
      await stack?.decisionChannel.close();
      stack?.pdpClaims.close();
      stack?.writeReservations.close();
      stack?.evidenceRetention.close();
      stack?.payments.db.close();
      stack?.kernel.db.close();
      fgaBootstrap?.mockRestore();
    },

    topology(): void {
      expect(stack.masGovernedChannel).toBeUndefined();
      expect(stack.resourceChannel?.url).toBe(CANONICAL_RESOURCE);
      expect(stack.issuer).toBe(asUrl);
    },

    async capabilitySet(): Promise<void> {
      // D332 as W2 slices 6 and 7 amend it: the floor's set plus transaction
      // authorization, and nothing else.
      // The floor keeps Introspection, Revocation propagation and Derivation
      // Limits on, as before each became a capability (#2018).
      expect([...AS_NATIVE_CAPABILITIES].sort()).toEqual([
        "derivation-limits",
        "introspection",
        "revocation-propagation",
        "transaction-authorization",
      ]);
      expect(AS_NATIVE_CAPABILITIES).toEqual(
        new Set<ProviderCapability>([...ISSUANCE_ONLY_CAPABILITIES, "transaction-authorization"]),
      );
      expect(authServer().capabilities).toEqual(AS_NATIVE_CAPABILITIES);
      // @spec mission-base#lifecycle (D1460 T-F2): the served report beside
      // the configured set, which the record policy widens by token
      // revocation alone; the endpoint below is that surface.
      expect(authServer().servedCapabilities).toEqual(SERVED);
      const meta = (await (await fetch(`${asUrl}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
      // oidc-provider always lists `implicit`; no client registers a response
      // type that uses it. The record policy adds client credentials, for the
      // record endpoint only.
      expect(meta.grant_types_supported).toEqual(["implicit", "authorization_code", "refresh_token", "client_credentials"]);
      // The record policy (W2 slice 6): the Mission Record endpoint, and the
      // RFC 7009 endpoint at which a lineage's refresh token is revoked.
      expect(meta.mission_record_endpoint).toBe(`${asUrl}/missions`);
      expect(meta.revocation_endpoint).toBe(`${asUrl}/token/revocation`);
      expect(meta.transaction_authorization_endpoint).toBe(`${asUrl}/transaction`);
      for (const member of [
        "mission_child_delegation_supported",
        "identity_continuation_supported",
        "identity_chaining_requested_token_types_supported",
        "delegated_refresh_token_profile_supported",
        "userinfo_endpoint",
        "end_session_endpoint",
        // Withdrawn by the record policy, or served by no enabled Lifecycle operation.
        "mission_bound_authorization_supported",
        "mission_lifecycle_endpoint",
        "mission_status_signing_alg_values_supported",
        // No status capability, and no Mission request member: the target is
        // reached in legacy mode.
        "mission_status_endpoint",
        "mission_status_supported",
        "mission_supported",
        "mission_intent_supported",
        "mission_approval_ceremony_supported",
        "mission_commitments_supported",
        "mission_derivation_supported",
        "mission_binding_profile_supported",
      ]) {
        expect(meta, member).not.toHaveProperty(member);
      }
      // RFC 8414 metadata carries the same surface (W2 slice 6).
      const rfc8414 = (await (await fetch(`${asUrl}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;
      for (const member of [
        "grant_types_supported",
        "mission_record_endpoint",
        "revocation_endpoint",
        "introspection_endpoint",
        "transaction_authorization_endpoint",
        "authorization_details_types_metadata_endpoint",
        "mission_max_stale_seconds",
      ]) {
        expect(meta[member], member).toBeDefined();
        expect(rfc8414[member], member).toEqual(meta[member]);
      }
      for (const member of [
        "mission_bound_authorization_supported",
        "mission_lifecycle_endpoint",
        "mission_status_signing_alg_values_supported",
        "mission_status_endpoint",
        "mission_supported",
        "mission_intent_supported",
        "mission_approval_ceremony_supported",
        "mission_commitments_supported",
        "mission_derivation_supported",
        "mission_binding_profile_supported",
      ]) {
        expect(rfc8414, member).not.toHaveProperty(member);
      }
    },

    // @spec mission-base#management, mission-base#lifecycle (W2 slice 6,
    // D1441 B): the record policy, adopted whole. Each method asserts rows of
    // the target's matrix in docs/record-policy-migration.md.
    async recordGrants(): Promise<void> {
      const sign = await clientAssertionSigner(asUrl, authServer().agentClientJwk);
      const records = `${asUrl}/missions`;
      const granted = await clientCredentials(await sign(), records, "mission:read mission:end");
      expect(granted.status, JSON.stringify(granted.body)).toBe(200);
      expect(granted.body).toMatchObject({ token_type: "Bearer", scope: "mission:read", expires_in: 300 });
      expect(granted.body.refresh_token).toBeUndefined();
      expect(await clientCredentials(await sign(), CANONICAL_RESOURCE)).toMatchObject({ status: 400, body: { error: "invalid_target" } });
      const byOperator = await clientCredentials(undefined, records, "mission:read", { authorization: operatorBasic(authServer().recordOperator) });
      expect(byOperator).toMatchObject({ status: 401, body: { error: "invalid_client" } });
    },

    async recordMissionRequest(): Promise<void> {
      const sign = await clientAssertionSigner(asUrl, authServer().agentClientJwk);
      const pushed = await send("/request", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: "ap-agent",
          response_type: "code",
          redirect_uri: "http://localhost:9999/cb",
          resource: CANONICAL_RESOURCE,
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
          authorization_details: JSON.stringify([
            { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] },
          ]),
          mission_intent: JSON.stringify({
            intent: { goal: "Read approved Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
          }),
          client_assertion: await sign(),
          client_assertion_type: CLIENT_ASSERTION_TYPE,
        }).toString(),
      });
      expect(pushed).toMatchObject({
        status: 400,
        body: { error: "invalid_request", error_description: "a Mission request requires mission_expires_in" },
      });
    },

    async recordAccess(): Promise<void> {
      const spare = await issueRead();
      const spareId = missionIdOf(spare.accessToken);
      const record = `${asUrl}/missions/${encodeURIComponent(spareId)}`;
      const sign = await clientAssertionSigner(asUrl, authServer().agentClientJwk);
      const endpointToken = String((await clientCredentials(await sign(), `${asUrl}/missions`)).body.access_token);
      const own = await send(`/missions/${encodeURIComponent(spareId)}`, {
        headers: { authorization: `Bearer ${endpointToken}`, accept: "application/json" },
      });
      expect(own.status, JSON.stringify(own.body)).toBe(200);
      expect(own.body).toMatchObject({ id: spareId, state: "active" });
      const byAgent = await fetch(record, { method: "DELETE", headers: { authorization: `Bearer ${endpointToken}` } });
      await byAgent.arrayBuffer();
      expect(byAgent.status).toBe(403);
      expect(byAgent.headers.get("www-authenticate")).toMatch(/^Bearer error="insufficient_scope", scope="mission:end"/);
      const byOperator = await fetch(record, { headers: { authorization: operatorBasic(authServer().recordOperator), accept: "application/json" } });
      await byOperator.arrayBuffer();
      expect(byOperator.status).toBe(401);
      // RFC 7009 (mission-base#lifecycle): the structured access token is not
      // revocable there, and revoking it alone would not end the Mission;
      // revoking the lineage's refresh token does.
      const revoke = async (token: string, hint: string): Promise<Answer> =>
        send("/token/revocation", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            token,
            token_type_hint: hint,
            client_assertion: await sign(),
            client_assertion_type: CLIENT_ASSERTION_TYPE,
          }).toString(),
        });
      expect(await revoke(spare.accessToken, "access_token")).toMatchObject({ status: 400, body: { error: "unsupported_token_type" } });
      expect(stack.kernel.get(spareId)?.state).toBe("active");
      const refresh = spare.artifacts.token.response.refresh_token;
      expect(typeof refresh).toBe("string");
      const ended = await revoke(String(refresh), "refresh_token");
      expect(ended.status, JSON.stringify(ended.body)).toBe(200);
      expect(stack.kernel.get(spareId)?.termination?.reason).toBe("revoked");
    },

    async disabledSurfaces(): Promise<void> {
      // A Mission of its own, so revoking it leaves the other tests' Missions active.
      const spare = await issueRead();
      const spareId = missionIdOf(spare.accessToken);
      const lifecycle = (operation: string) =>
        fetch(`${asUrl}/missions/${spareId}/lifecycle`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-service-token": authServer().operatorServiceToken },
          body: JSON.stringify({ operation, nonce: randomUUID() }),
        });
      // No token-exchange profile is enabled, so the exchange grant is not registered.
      const exchanged = await tokenGrantRequest(asUrl, authServer().agentClientJwk, spare.dpopKeys, {
        grant_type: TOKEN_EXCHANGE,
        request_refresh_token: "true",
        subject_token: spare.accessToken,
        subject_token_type: AT_TYPE,
        resource: CANONICAL_RESOURCE,
      });
      expect(exchanged.status, JSON.stringify(exchanged.body)).toBe(400);
      expect(exchanged.body.error).toBe("unsupported_grant_type");
      // `lifecycle-extended` is off: suspend is refused and the Mission stays active.
      const suspend = await lifecycle("suspend");
      const suspendBody = (await suspend.json()) as Record<string, unknown>;
      expect(suspend.status, JSON.stringify(suspendBody)).toBe(400);
      expect(suspendBody.error).toBe("invalid_request");
      expect(suspendBody.error_description).toBe("operation suspend is not enabled on this deployment");
      expect(stack.kernel.get(spareId)?.state).toBe("active");
      // Revocation is the record endpoint's (W2 slices 6 and 7): the record
      // operator revokes with the bodyless DELETE, by HTTP Basic.
      expect(authServer().recordOperator.id).toBe(OPERATOR_ID);
      const ended = await operatorDelete(spareId);
      expect(ended.status).toBe(204);
      expect(await ended.text()).toBe("");
      expect(stack.kernel.get(spareId)?.termination?.reason).toBe("revoked");
    },

    async everyDisabledCapability(): Promise<void> {
      // Exactly one probe for every optional capability the AS reports it
      // does not serve: outside the D332 set, token revocation aside, which
      // the record policy serves (recordPolicy).
      expect(Object.keys(disabledProbes).sort()).toEqual(
        ALL_PROVIDER_CAPABILITIES.filter((c) => !authServer().servedCapabilities.has(c)).sort(),
      );
      const meta = (await send("/.well-known/openid-configuration")).body;
      // Every probe runs, so a failure names each capability that answered.
      const answered: string[] = [];
      for (const [capability, probe] of Object.entries(disabledProbes)) {
        try {
          await probe(meta);
        } catch (err) {
          answered.push(`${capability}: ${(err as Error).message.split("\n")[0]}`);
        }
      }
      expect(answered).toEqual([]);
      // Every refusal came before the Mission was touched.
      expect(stack.kernel.get(missionId)?.state).toBe("active");
      expect(stack.kernel.get(missionId)?.version).toBe(1);
    },

    async devRouteAbsent(): Promise<void> {
      // The AS armed no dev ordinary-token signer (D332), as the AS reports it,
      // and the `dev-token` capability is off: two independent locks.
      expect(authServer().devOrdinaryIssuance).toBe(false);
      expect(authServer().capabilities?.has("dev-token")).toBe(false);
      const keys: DpopKeys = await generateKeyPair("ES256", { extractable: true });
      const r = await devRoute(await calculateJwkThumbprint(await exportJWK(keys.publicKey)));
      expectUnavailable(r);
      expect(r.body).not.toHaveProperty("access_token");
    },

    async noProof(): Promise<void> {
      const before = snapshot();
      const res = await post({ authorization: `DPoP ${issued.accessToken}` });
      await res.text();
      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toBe("DPoP");
      // Nor can a client without a proof initialize an MCP session.
      const init = await post({ authorization: `DPoP ${issued.accessToken}` }, INITIALIZE);
      await init.text();
      expect(init.status).toBe(401);
      expect(snapshot()).toEqual(before);
    },

    async otherKey(): Promise<void> {
      const before = snapshot();
      const otherKeys: DpopKeys = await generateKeyPair("ES256", { extractable: true });
      const res = await post(await credentialHeaders(issued.accessToken, otherKeys));
      await res.text();
      expect(res.status).toBe(401);
      // A well-formed client signing every request under the other key cannot
      // initialize a session.
      await expect(createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, otherKeys)).rejects.toThrow();
      expect(snapshot()).toEqual(before);
    },

    async baselineJoin(): Promise<void> {
      const before = snapshot();
      // This composition is the target plus the minting fixture, and only that.
      expect(authServer().capabilities).toEqual(new Set<ProviderCapability>([...ENABLED, "dev-token"]));
      expect(authServer().devOrdinaryIssuance).toBe(true);
      const keys: DpopKeys = await generateKeyPair("ES256", { extractable: true });
      const jkt = await calculateJwkThumbprint(await exportJWK(keys.publicKey));
      // Minted by the test-only fixture's dev route, which the target does not
      // serve, under the composition's operator token (D1466).
      const minted = await fetch(`${asUrl}/dev/ordinary-token`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": authServer().operatorServiceToken },
        body: JSON.stringify({ sub: "alice", client_id: "ap-agent", scope: "payments.read", jkt }),
      });
      expect(minted.status, await minted.clone().text()).toBe(200);
      const ordinary = ((await minted.json()) as { access_token: string }).access_token;
      const claims = decodeJwt(ordinary);
      expect(claims.mission).toBeUndefined();
      // The join route's own audience (#1531, D741): the payments resource is
      // Mission-governed, so the AS mints the ordinary credential only for the
      // join resource, which this target neither serves nor aliases.
      expect(claims.aud).toBe(MAS_JOIN.join_resource);
      // The baseline Join's own request shape: the credential, a valid proof
      // under its key, and the propagated reference naming a live Mission.
      const res = await post({
        ...(await credentialHeaders(ordinary, keys)),
        "mission-reference": `id="${missionId}", issuer="${stack.issuer}"`,
      });
      await res.text();
      expect(res.status).toBe(401);
      expect(stack.masGovernedChannel).toBeUndefined();
      expect(snapshot()).toEqual(before);
    },

    async permittedRead(): Promise<void> {
      const before = snapshot();
      const { client, close } = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
      try {
        const res = await client.callTool("get_invoice", { invoice_id: "inv-1" });
        expect(res.ok, JSON.stringify(res)).toBe(true);
        expect((res.result as { id?: string } | undefined)?.id).toBe("inv-1");
      } finally {
        await close();
      }
      // Exactly one PDP decision, a permit, on the declared audience, and the
      // PDP's own Decision Evidence for this Mission retained by the PEP.
      expect(decisions.slice(before.decisions)).toEqual([{ audience: CANONICAL_RESOURCE, permit: true }]);
      expect(stack.evidence.forMission(missionId).filter((e) => e.kind === "decision")).toHaveLength(1);
    },

    async successiveSessions(): Promise<void> {
      const before = snapshot();
      const read = async (client: Awaited<ReturnType<typeof createHttpMediatedClient>>["client"]) => {
        const res = await client.callTool("get_invoice", { invoice_id: "inv-1" });
        expect(res.ok, JSON.stringify(res)).toBe(true);
      };
      // One client after another: the second initializes its own session
      // once the first has closed.
      const sessionIds: (string | undefined)[] = [];
      for (let i = 0; i < 2; i++) {
        const { client, sessionId, close } = await createHttpMediatedClient(
          CANONICAL_RESOURCE,
          issued.accessToken,
          issued.dpopKeys,
        );
        sessionIds.push(sessionId);
        try {
          await read(client);
        } finally {
          await close();
        }
      }
      // And two at once, the second holder's beside the first's.
      const a = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
      const b = await createHttpMediatedClient(CANONICAL_RESOURCE, remit.accessToken, remit.dpopKeys);
      sessionIds.push(a.sessionId, b.sessionId);
      try {
        await read(a.client);
        await read(b.client);
      } finally {
        await a.close();
        await b.close();
      }
      expect(new Set(sessionIds).size).toBe(4);
      expect(sessionIds.every((id) => typeof id === "string")).toBe(true);
      expect(decisions.slice(before.decisions)).toEqual(
        Array.from({ length: 4 }, () => ({ audience: CANONICAL_RESOURCE, permit: true })),
      );
    },

    async sessionBinding(): Promise<void> {
      const owner = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
      const sessionId = owner.sessionId;
      if (!sessionId) throw new Error("the endpoint issued no MCP session id");
      const onSession = async (headers: Record<string, string>) => {
        const res = await post({ ...headers, "mcp-session-id": sessionId });
        return { status: res.status, body: (await res.json()) as Record<string, unknown> };
      };
      try {
        const before = snapshot();
        // Authentication runs on every request on the session: the holder's
        // own token with no proof, or with a proof under another key, is
        // refused 401 at the gate.
        expect((await onSession({ authorization: `DPoP ${issued.accessToken}` })).status).toBe(401);
        const otherKeys: DpopKeys = await generateKeyPair("ES256", { extractable: true });
        expect((await onSession(await credentialHeaders(issued.accessToken, otherKeys))).status).toBe(401);
        // Another holder's valid credential carrying this session id is
        // answered as for a session that does not exist.
        const intruder = await onSession(await credentialHeaders(remit.accessToken, remit.dpopKeys));
        expect(intruder.status, JSON.stringify(intruder.body)).toBe(404);
        expect((intruder.body.error as { message?: string } | undefined)?.message).toBe("Session not found");
        expect(snapshot()).toEqual(before);
        // The session still serves its holder.
        const own = await owner.client.callTool("get_invoice", { invoice_id: "inv-1" });
        expect(own.ok, JSON.stringify(own)).toBe(true);
      } finally {
        await owner.close();
      }
      // Closing the client ends the session at the server, for its holder too.
      const ended = await onSession(await credentialHeaders(issued.accessToken, issued.dpopKeys));
      expect(ended.status, JSON.stringify(ended.body)).toBe(404);
    },

    async remittanceApproval(): Promise<void> {
      const remitMissionId = missionIdOf(remit.accessToken);
      // Counted from here: an earlier test's permitted read under this Mission
      // already holds its own completed disposition (#1640).
      const earlier = stack.evidence.forMission(remitMissionId).filter((e) => e.kind === "execution").length;
      const executions = () => stack.evidence.forMission(remitMissionId).filter((e) => e.kind === "execution").slice(earlier);
      // @spec runtime#idempotency (#917): one intended execution, one key: the
      // challenged attempt and its retry under the transaction token carry the same.
      const args = { invoice_id: "inv-1", idempotency_key: `idem_${randomUUID()}` };

      // 1 to 3. The challenge over the endpoint, its redemption at the
      //    transaction endpoint, and Bob's approval of the task it opens.
      const { challenge, txnToken } = await redeemRemittanceChallenge(args);
      const challengeClaims = decodeJwt(challenge);
      expect(challengeClaims.iss).toBe(CANONICAL_RESOURCE);
      expect((challengeClaims.cnf as { jkt: string }).jkt).toBe(remit.dpopJkt);
      // The operation is the Mission's entry narrowed to the one gated action,
      // with no member of the PDP's own view (`join_delegation`).
      const operation = challengeClaims.authorization_details as Record<string, unknown>[];
      expect(operation).toHaveLength(1);
      expect(operation[0]?.actions).toEqual(["payments:remittance.send"]);
      expect(operation[0]).not.toHaveProperty("join_delegation");
      expect(executions()).toHaveLength(0);

      // 4. The retry over the endpoint, the transaction token its only
      //    credential and DPoP-bound to the same key: executed exactly once.
      const retry = await createHttpMediatedClient(CANONICAL_RESOURCE, txnToken, remit.dpopKeys);
      try {
        const executed = await retry.client.callTool("send_remittance_email", args);
        expect(executed.ok, JSON.stringify(executed)).toBe(true);
        expect(executions()).toHaveLength(1);
        const replay = await retry.client.callTool("send_remittance_email", args);
        expect(replay.ok).toBe(false);
        expect(replay.refusal_reason, JSON.stringify(replay)).toBe("duplicate_suppressed");
        expect(executions()).toHaveLength(1);
      } finally {
        await retry.close();
      }
    },

    // @spec runtime#input-authority (#253 acceptance): the transaction token is
    // the one credential this target issues narrower than its Mission. Presented
    // for any other tool, it is refused before a decision, and nothing executes.
    async narrowedTransactionToken(): Promise<void> {
      // A token of its own and never presented for its operation: a consumed
      // token is refused as a replay whatever operation it is presented for,
      // which would hide a broken operation match.
      const { txnToken } = await redeemRemittanceChallenge({ invoice_id: "inv-1", idempotency_key: `idem_${randomUUID()}` });
      const before = snapshot();
      const holder = await createHttpMediatedClient(CANONICAL_RESOURCE, txnToken, remit.dpopKeys);
      try {
        const read = await holder.client.callTool("get_invoice", { invoice_id: "inv-1" });
        expect(read.ok).toBe(false);
        expect(read.refusal_reason, JSON.stringify(read)).toBe("txn_action_mismatch");
        expect(read.result).toBeUndefined();
        const wire = await holder.client.callTool("execute_wire_transfer", { invoice_id: "inv-1", idempotency_key: `idem_${randomUUID()}` });
        expect(wire.ok).toBe(false);
        expect(wire.refusal_reason, JSON.stringify(wire)).toBe("txn_action_mismatch");
        expect(wire.result).toBeUndefined();
      } finally {
        await holder.close();
      }
      expect(decisions.length).toBe(before.decisions);
      expect(stack.connectors.ledgerEntries().length).toBe(before.ledger);
    },

    // @spec operation-profile-payments-v1 (D316), runtime#rs-runtime-profile
    // (#253 acceptance): intake refuses a request outside the tool's served
    // schema over the HTTP MCP endpoint, before any PDP call, with one Refusal
    // Record and no effect.
    async intakeRefusals(): Promise<void> {
      const refusals = () => stack.evidence.all().filter((e) => e.kind === "refusal");
      const { client, close } = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
      try {
        const cases: [string, Record<string, unknown>][] = [
          ["get_invoice", { invoice_id: "inv-1", note: "pay this" }],
          ["execute_wire_transfer", { invoice_id: "inv-1", idempotency_key: `idem_${randomUUID()}`, amount: "1.00" }],
        ];
        for (const [tool, args] of cases) {
          const before = snapshot();
          const refusalsBefore = refusals().length;
          const res = await client.callTool(tool, args);
          expect(res.ok, tool).toBe(false);
          expect(res.refusal_reason, `${tool} ${JSON.stringify(res)}`).toBe("invalid_request");
          expect(decisions.length, tool).toBe(before.decisions);
          expect(stack.connectors.ledgerEntries().length, tool).toBe(before.ledger);
          const added = refusals().slice(refusalsBefore);
          expect(added, tool).toHaveLength(1);
          expect((added[0]?.content as { denial_reason?: string }).denial_reason, tool).toBe("request_invalid");
        }
      } finally {
        await close();
      }
    },

    // @spec runtime#state-freshness (#253 acceptance): this target's declared
    // Mission-state source is the kernel's committed state, read inside each
    // request (D293), so the decision after the record operator's revocation
    // at the Mission Record endpoint refuses mission_inactive, with no effect.
    async revokedMission(): Promise<void> {
      const spare = await issueRead();
      const spareId = missionIdOf(spare.accessToken);
      const readOnce = async () => {
        const { client, close } = await createHttpMediatedClient(CANONICAL_RESOURCE, spare.accessToken, spare.dpopKeys);
        try {
          return await client.callTool("get_invoice", { invoice_id: "inv-1" });
        } finally {
          await close();
        }
      };
      expect((await readOnce()).ok).toBe(true);
      const revoke = await operatorDelete(spareId);
      expect(revoke.status).toBe(204);
      expect(stack.kernel.get(spareId)?.termination?.reason).toBe("revoked");

      const before = snapshot();
      const refused = await readOnce();
      expect(refused.ok).toBe(false);
      expect(refused.denial_reason, JSON.stringify(refused)).toBe("mission_inactive");
      expect(refused.result).toBeUndefined();
      expect(decisions.slice(before.decisions)).toEqual([{ audience: CANONICAL_RESOURCE, permit: false }]);
      const last = stack.evidence.forMission(spareId).filter((e) => e.kind === "decision").at(-1)?.content;
      expect(last).toMatchObject({ decision: "deny", denial_reason: "mission_inactive" });
      // The permitted read's completed disposition (#1640); the refused read adds none.
      expect(stack.evidence.forMission(spareId).flatMap((e) => (e.kind === "execution" ? [e.content.outcome] : []))).toEqual([
        "completed",
      ]);
    },

    // @spec runtime#compound-actions (#253 acceptance): each phase is its own
    // fresh decision, so a Mission revoked after a permitted preflight and
    // prepare refuses the commit decision mission_inactive, and no wire exists.
    async commitAfterRevoke(): Promise<void> {
      const pay = await issue(["payments:invoice.read", "payments:payment.execute"], {
        max_amount: { amount: "500.00", currency: "USD" },
        vendors: ["acme"],
      });
      const payId = missionIdOf(pay.accessToken);
      const { client, close } = await createHttpMediatedClient(CANONICAL_RESOURCE, pay.accessToken, pay.dpopKeys);
      try {
        const preflight = await client.callTool("check_transfer", { invoice_id: "inv-1" });
        expect(preflight.ok, JSON.stringify(preflight)).toBe(true);
        expect((preflight.result as { feasible?: boolean }).feasible).toBe(true);
        const prepare = await client.callTool("hold_transfer", { invoice_id: "inv-1" });
        expect(prepare.ok, JSON.stringify(prepare)).toBe(true);

        const revoke = await operatorDelete(payId);
        expect(revoke.status).toBe(204);
        expect(stack.kernel.get(payId)?.termination?.reason).toBe("revoked");

        const before = snapshot();
        const commit = await client.callTool("execute_wire_transfer", { invoice_id: "inv-1", idempotency_key: `idem_${randomUUID()}` });
        expect(commit.ok).toBe(false);
        expect(commit.denial_reason, JSON.stringify(commit)).toBe("mission_inactive");
        expect(decisions.slice(before.decisions)).toEqual([{ audience: CANONICAL_RESOURCE, permit: false }]);
        expect(stack.connectors.ledgerEntries().length).toBe(before.ledger);
        expect(stack.connectors.ledgerEntries(payId)).toHaveLength(0);
        // The preflight's and the prepare's completed dispositions (#1640); the refused commit adds none.
        expect(stack.evidence.forMission(payId).flatMap((e) => (e.kind === "execution" ? [e.content.outcome] : []))).toEqual([
          "completed",
          "completed",
        ]);
      } finally {
        await close();
      }
    },

    // @spec mission#approval-authentication (#826, #253 acceptance): on this
    // target every Mission is approved by Bob for Alice without openid. The
    // token names the Subject; the Mission record names the Approver.
    subjectAndApprover(): void {
      expect(decodeJwt(issued.accessToken).sub).toBe("alice");
      const record = stack.kernel.get(missionId);
      expect(record?.subject?.sub).toBe("alice");
      expect(record?.approval_basis?.consent_principal?.sub).toBe("bob");
    },

    // @spec runtime#execution-reverification (#253 acceptance): no
    // instantaneous revocation is claimed. A Mission revoked after its permit
    // and before the effect: the admitted wire runs to completion once, with
    // completed Execution Evidence, because the transaction tier does not
    // re-read Mission state after the decision (contract §4); the next
    // decision refuses mission_inactive.
    async runToCompletion(): Promise<void> {
      const pay = await issue(["payments:invoice.read", "payments:payment.execute"], {
        max_amount: { amount: "500.00", currency: "USD" },
        vendors: ["acme"],
      });
      const payId = missionIdOf(pay.accessToken);
      // The revocation lands inside the PEP, right after the permit and before
      // redemption, reverification and the commit.
      let revokedAfterPermit = false;
      stack.onEnforce((e) => {
        recordDecision(e);
        if (!revokedAfterPermit && e.decision.decision && e.tool === "execute_wire_transfer" && e.token.mission?.id === payId) {
          stack.kernel.transition(payId, "revoke");
          revokedAfterPermit = true;
        }
      });
      const { client, close } = await createHttpMediatedClient(CANONICAL_RESOURCE, pay.accessToken, pay.dpopKeys);
      try {
        const executed = await client.callTool("execute_wire_transfer", { invoice_id: "inv-1", idempotency_key: `idem_${randomUUID()}` });
        expect(revokedAfterPermit).toBe(true);
        expect(stack.kernel.get(payId)?.termination?.reason).toBe("revoked");
        expect(executed.ok, JSON.stringify(executed)).toBe(true);
        expect(stack.connectors.ledgerEntries(payId)).toHaveLength(1);
        const completed = stack.evidence
          .forMission(payId)
          .filter((e) => e.kind === "execution" && (e.content as { outcome?: string }).outcome === "completed");
        expect(completed).toHaveLength(1);

        const before = snapshot();
        const next = await client.callTool("get_invoice", { invoice_id: "inv-1" });
        expect(next.ok).toBe(false);
        expect(next.denial_reason, JSON.stringify(next)).toBe("mission_inactive");
        expect(decisions.slice(before.decisions)).toEqual([{ audience: CANONICAL_RESOURCE, permit: false }]);
      } finally {
        stack.onEnforce(recordDecision);
        await close();
      }
    },

    // @spec runtime-evidence#execution-evidence-object (#1104, #253
    // acceptance): the effect commits and its completed record cannot be
    // written. The caller is told the gap, not a refusal; the effect stands
    // once; nothing records it completed; and the same transaction token
    // presented again executes nothing. Settlement from the connector ledger
    // waits on the permit and lease, so the unit witnesses carry it.
    async emissionFailure(): Promise<void> {
      const holder = await issue(["payments:invoice.read", "payments:remittance.send"], {
        max_amount: { amount: "500.00", currency: "USD" },
        vendors: ["acme"],
      });
      const holderId = missionIdOf(holder.accessToken);
      const args = { invoice_id: "inv-1", idempotency_key: `idem_${randomUUID()}` };
      const { txnToken } = await redeemRemittanceChallenge(args, holder);
      const effects = () => stack.connectors.committedEffects(holderId);
      const completed = () =>
        stack.evidence
          .forMission(holderId)
          .filter((e) => e.kind === "execution" && (e.content as { outcome?: string }).outcome === "completed");
      const original = stack.evidence.recordExecution.bind(stack.evidence);
      const failing = vi.spyOn(stack.evidence, "recordExecution").mockImplementation(async (emitterId, role, input) => {
        if (role === "executor") throw new Error("completed write failed");
        return original(emitterId, role, input);
      });
      const agent = await createHttpMediatedClient(CANONICAL_RESOURCE, txnToken, holder.dpopKeys);
      try {
        const first = await agent.client.callTool("send_remittance_email", args);
        expect(first, JSON.stringify(first)).toMatchObject({ ok: false, gap: "emission_failed", result: { executed: true, invoice_id: "inv-1" } });
        expect(first.refusal_reason).toBeUndefined();
        expect(first.denial_reason).toBeUndefined();
        expect(effects()).toHaveLength(1);
        expect(completed()).toHaveLength(0);
        failing.mockRestore();

        const again = await agent.client.callTool("send_remittance_email", args);
        expect(again.ok).toBe(false);
        expect(again.refusal_reason, JSON.stringify(again)).toBe("duplicate_suppressed");
        expect(effects()).toHaveLength(1);
        expect(completed()).toHaveLength(0);
      } finally {
        failing.mockRestore();
        await agent.close();
      }
    },
  };
}

// Every composition binds the declared audience's port, and vitest runs a
// file's describe blocks one after another, each closing before the next.
const stubbed = targetFixture({ live: false, asPort: 14105 });
describe("the as-native target over HTTP MCP with DPoP, OpenFGA client stubbed (D315)", () => {
  beforeAll(stubbed.setup, 60_000);
  afterAll(stubbed.teardown);
  it("mounts no MAS join route and serves the HTTP MCP endpoint at exactly the declared resource audience", () => {
    stubbed.topology();
  });
  it("publishes credential_carried as its only Mission-establishment mode: the AS-native target serves no externally established mode (@spec runtime#mission-binding, #956)", async () => {
    const meta = (await (await fetch(new URL("/.well-known/oauth-protected-resource", CANONICAL_RESOURCE))).json()) as Json;
    const statement = meta.enforcement_scope_statement as { mediated_scope: { mission_establishment_mode: unknown } };
    expect(statement.mediated_scope.mission_establishment_mode).toBe("credential_carried");
  });
  it("runs exactly the D332 AS capability set as W2 slice 6 amends it, the issuance profile plus introspection, revocation-propagation, derivation-limits and transaction-authorization, and advertises only that surface and the record policy's", async () => {
    await stubbed.capabilitySet();
  });
  it("refuses a disabled optional surface with its standard error (token exchange, lifecycle suspend), and the record operator's DELETE revokes", async () => {
    await stubbed.disabledSurfaces();
  });
  it("record policy, grants: ap-agent's own registration takes a 300-second bearer record endpoint token, mission:read only though it asks for mission:end too, and no refresh token; any other resource is refused invalid_target; the record operator's credential obtains none (W2 slice 6)", async () => {
    await stubbed.recordGrants();
  });
  it("record policy, Mission requests: authorization_details without mission_expires_in is refused invalid_request (W2 slice 6)", async () => {
    await stubbed.recordMissionRequest();
  });
  it("record policy, access and revocation: ap-agent reads its own Mission as JSON with its endpoint token, which cannot end it (403 insufficient_scope); the operator's credential reads nothing; at the RFC 7009 endpoint ap-agent's access token is refused unsupported_token_type and the Mission stays active, and revoking its refresh token ends the Mission (W2 slice 6)", async () => {
    await stubbed.recordAccess();
  });
  it("refuses every optional AS capability outside the D332 set with its standard error, token revocation aside, which the record policy serves: one probe for each of the 13, and no Mission touched", async () => {
    await stubbed.everyDisabledCapability();
  });
  it("serves no dev ordinary-token route: the AS arms no dev ordinary issuance, and the route answers 501 temporarily_unavailable and mints nothing", async () => {
    await stubbed.devRouteAbsent();
  });
  it("refuses the AS-issued token with no DPoP proof at the HTTP gate, before the PEP: no evidence and no decision", async () => {
    await stubbed.noProof();
  });
  it("refuses a DPoP proof under a key other than the token's cnf.jkt at the HTTP gate, before the PEP: no evidence and no decision", async () => {
    await stubbed.otherKey();
  });
  it("carries the AS-issued Mission-bound token with a valid DPoP proof through mcp-payments and the PDP to one permitted read", async () => {
    await stubbed.permittedRead();
  });
  it("gives each successive and each concurrent client its own MCP session, each with a permitted read", async () => {
    await stubbed.successiveSessions();
  });
  it("binds a session to the holder that opened it: every request on it is authenticated, and another holder's credential carrying its id is answered 404 Session not found before the PEP", async () => {
    await stubbed.sessionBinding();
  });
  it("denies send_remittance_email with a transaction challenge, redeems the approval at the AS transaction endpoint, and executes the retry under the transaction token exactly once", async () => {
    await stubbed.remittanceApproval();
  });
  it("admits a high-risk approval after a fresh login at the upstream provider with Bob's password and the one-time code his device received: the provider asserts mfa, and the AS records that token's acr and auth_time (#1320)", async () => {
    await stubbed.upstreamMfaApproval();
  });
  it("refuses a high-risk approval after a password-only login at the upstream provider (acr pwd): access_denied, with no Mission and no code (#1320)", async () => {
    await stubbed.upstreamPasswordOnly();
  });
  it("refuses a high-risk approval when the upstream login is older than the floor's 300 seconds at the decision: access_denied, with no Mission and no code (#1320)", async () => {
    await stubbed.upstreamStale();
  });
  it("refuses a login whose ID Token does not verify against the upstream provider's keys, a password-only login rewritten to claim mfa: no login is recorded, and no Mission or code exists (#1320)", async () => {
    await stubbed.upstreamUnverifiable();
  });
  it("admits a low-risk approval after a password-only login at the upstream provider: the floor does not apply (#1320)", async () => {
    await stubbed.upstreamLowRisk();
  });
});

/**
 * The baseline-Join refusal, on a composition with the test-only
 * ordinary-token minting fixture on (D332). The fixture exists only to mint
 * the credential this negative presents; it proves nothing about the
 * target's enabled capabilities, which the suites without it assert.
 */
const stubbedJoin = targetFixture({ live: false, asPort: 14107, ordinaryTokenMinting: true });
describe("the as-native target with the test-only ordinary-token minting fixture, OpenFGA client stubbed (D315, D332)", () => {
  beforeAll(stubbedJoin.setup, 60_000);
  afterAll(stubbedJoin.teardown);
  it("refuses a baseline-Join credential (an AS-issued ordinary token with no mission claim) with a valid proof: no join route admits it", async () => {
    await stubbedJoin.baselineJoin();
  });
});

/**
 * The published launcher, `pnpm as-native` (D332): its configuration,
 * startup, failure handling and shutdown. The first suite drives the
 * launcher's own functions (`as-native.ts`) in process with only the OpenFGA
 * client stubbed. The second runs the server entry `scripts/as-native.mjs`
 * starts (`as-native-serve.ts`, through the same `tsx` loader) as a child
 * process against a stand-in OpenFGA, from a scratch working directory so its
 * store files stay out of the tree.
 */
const LAUNCH_AS_PORT = 14111;
/** The upstream Approver login provider's port, pinned only where a failed startup's release is probed (#1320). */
const LAUNCH_IDP_PORT = 14114;
const AUDIENCE = new URL(CANONICAL_RESOURCE);

describe("the as-native launcher in process, OpenFGA client stubbed (D332)", () => {
  let fgaBootstrap: MockInstance;
  beforeAll(() => {
    fgaBootstrap = vi.spyOn(Fga, "bootstrap").mockResolvedValue(STUB_BOOTSTRAP);
  });
  afterAll(() => fgaBootstrap.mockRestore());

  /** The launcher's own options from `env`, with only this test's AS port and store files added. */
  const launchOptions = (
    env: Record<string, string> = {},
    files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() },
  ) => ({
    ...asNativeLaunchOptions({
      ...(env.MISSION_KEY_RING ? {} : { MISSION_EPHEMERAL_KEYS: "1" }),
      ...(env.MISSION_PEP_EVIDENCE_KEYS ? {} : { MISSION_EPHEMERAL_EVIDENCE_KEYS: "1" }),
      MISSION_RECORD_OPERATOR_SECRET: OPERATOR_SECRET,
      ...env,
    }),
    asPort: LAUNCH_AS_PORT,
    ...files,
  });

  /** A key binding record for `ring`, created once in a fresh directory outside the ring's (#1815): a key ring requires one. */
  const bindingsFor = async (ring: string, issuer = `http://localhost:${LAUNCH_AS_PORT}`): Promise<string> => {
    const file = join(mkdtempSync(join(tmpdir(), "as-native-bindings-")), "key-bindings.json");
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    await bindSigningKeyRing(ring, issuer, { asToken, asStatus, asTxn, asContinuation }, file);
    return file;
  };

  /** A RAS redemption store created once in a fresh directory (#1767): a key ring requires one. */
  const rasStore = (): string => {
    const file = join(mkdtempSync(join(tmpdir(), "as-native-ras-")), "state", "ras-redemptions.sqlite");
    mkdirSync(dirname(file), { recursive: true });
    initRasRedemptionStore(file);
    return file;
  };

  it("composes exactly the target from its own configuration: the D332 capability set, no dev ordinary issuance, no MAS join route and no test fixture; it requires the record operator's secret, at least 32 characters, and never prints it", async () => {
    const operatorEnv = { MISSION_RECORD_OPERATOR_SECRET: OPERATOR_SECRET };
    expect(asNativeLaunchOptions({ MISSION_EPHEMERAL_KEYS: "1", MISSION_EPHEMERAL_EVIDENCE_KEYS: "1", ...operatorEnv })).toEqual({
      openfgaUrl: TOPOLOGY.openfga.url,
      presharedKey: TOPOLOGY.openfga.presharedKey,
      resourcePolicyStore: { bootstrap: "development" },
      signingKeys: { ephemeral: true },
      recordOperatorSecret: OPERATOR_SECRET,
      target: "as-native",
    });
    // @spec mission-base#management (W2 slice 6): no operator secret, or one
    // under 32 characters, refuses before anything connects.
    for (const secret of [undefined, "", "s".repeat(31)]) {
      expect(
        () => asNativeLaunchOptions({ MISSION_EPHEMERAL_KEYS: "1", MISSION_EPHEMERAL_EVIDENCE_KEYS: "1", ...(secret === undefined ? {} : { MISSION_RECORD_OPERATOR_SECRET: secret }) }),
        String(secret),
      ).toThrow("MISSION_RECORD_OPERATOR_SECRET must be set, at least 32 characters");
    }
    // @spec #831: a configured key ring is the AS's signing-key source.
    expect(
      asNativeLaunchOptions({
        MISSION_KEY_RING: "/var/keys/ring.json",
        MISSION_KEY_BINDINGS: "/var/bindings/key-bindings.json",
        MISSION_EPHEMERAL_EVIDENCE_KEYS: "1",
        MISSION_RAS_REDEMPTIONS: "/var/state/ras-redemptions.sqlite",
        ...operatorEnv,
      }).signingKeys,
    ).toEqual({
      ring: "/var/keys/ring.json",
      bindings: "/var/bindings/key-bindings.json",
    });
    const ca = fileURLToPath(import.meta.url);
    expect(
      asNativeLaunchOptions({
        OPENFGA_HTTP_URL: "https://fga.test:8080",
        OPENFGA_PRESHARED_KEY: "k",
        OPENFGA_CA_CERT: ca,
        MISSION_PDP_MODE: "remote",
        MISSION_EPHEMERAL_KEYS: "1",
        MISSION_EPHEMERAL_EVIDENCE_KEYS: "1",
        ...operatorEnv,
      }),
    ).toEqual({
      openfgaUrl: "https://fga.test:8080",
      presharedKey: "k",
      caCertPath: ca,
      pdpMode: "remote",
      resourcePolicyStore: { bootstrap: "development" },
      signingKeys: { ephemeral: true },
      recordOperatorSecret: OPERATOR_SECRET,
      target: "as-native",
    });
    // @spec runtime#input-resource-policy (#828): a configured store and model
    // are attached, never bootstrapped.
    expect(
      asNativeLaunchOptions({ OPENFGA_STORE_ID: "store-1", OPENFGA_MODEL_ID: "model-1", MISSION_EPHEMERAL_KEYS: "1", MISSION_EPHEMERAL_EVIDENCE_KEYS: "1", ...operatorEnv })
        .resourcePolicyStore,
    ).toEqual({
      attach: { storeId: "store-1", modelId: "model-1" },
    });
    const launched = await launchAsNative(launchOptions());
    try {
      expect(launched.stack.authServer?.capabilities).toEqual(ENABLED);
      expect(launched.stack.authServer?.servedCapabilities).toEqual(SERVED);
      expect(launched.stack.authServer?.devOrdinaryIssuance).toBe(false);
      expect(launched.stack.authServer?.recordOperator).toEqual({ id: OPERATOR_ID, secret: OPERATOR_SECRET });
      expect(launched.stack.authServer?.lifecycleConsole).toBeUndefined();
      expect(launched.stack.resourceChannel?.url).toBe(CANONICAL_RESOURCE);
      expect(launched.stack.masGovernedChannel).toBeUndefined();
      expect(launched.summary.join("\n")).not.toContain(OPERATOR_SECRET);
      expect(launched.summary).toEqual(
        expect.arrayContaining([
          "  AS capabilities    issuance profile + introspection, revocation-propagation, derivation-limits, transaction-authorization",
          "  AS served          issuance profile + transaction-authorization, token-revocation, introspection, revocation-propagation, derivation-limits",
          `  record operator    ${OPERATOR_ID}  (HTTP Basic; DELETE http://localhost:${LAUNCH_AS_PORT}/missions/{id} ends ap-agent's Missions)`,
          "  dev ordinary token not served",
          "  signing keys       ephemeral (new at every restart)",
          "  kernel store       in memory (lost at restart)",
          `  resource audience  ${CANONICAL_RESOURCE}  (HTTP MCP, DPoP verified on every request)`,
          "  MAS join route     not mounted",
          `  approver login     ${launched.stack.authServer?.approverProvider?.issuer}  (upstream OpenID Provider: password, then a one-time code for mfa)`,
        ]),
      );
    } finally {
      await launched.close();
    }
    // Nothing else launches: the test-only fixture and any other target are
    // refused before anything connects.
    fgaBootstrap.mockClear();
    await expect(launchAsNative({ ...launchOptions(), testOrdinaryTokenMinting: true })).rejects.toThrow(
      /never enables the test-only ordinary-token minting fixture/,
    );
    const { target: _target, ...noTarget } = launchOptions();
    await expect(launchAsNative(noTarget)).rejects.toThrow(/composes only the as-native target/);
    expect(fgaBootstrap).not.toHaveBeenCalled();
  });

  it("signs with a configured key ring and says so; a ring for another issuer refuses before anything connects (#831)", async () => {
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const roles = { asToken, asStatus, asTxn, asContinuation };
    const ring = join(mkdtempSync(join(tmpdir(), "as-native-ring-")), "keys", "ring.json");
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, roles);
    const launched = await launchAsNative(
      launchOptions({ MISSION_KEY_RING: ring, MISSION_KEY_BINDINGS: await bindingsFor(ring), MISSION_RAS_REDEMPTIONS: rasStore() }),
    );
    try {
      expect(launched.stack.authServer?.signingKeyMode).toBe("ring");
      expect(launched.summary).toContain("  signing keys       key ring (kept across restarts)");
    } finally {
      await launched.close();
    }
    const other = join(mkdtempSync(join(tmpdir(), "as-native-ring-")), "keys", "ring.json");
    await initSigningKeyRing(other, "https://elsewhere.example", roles);
    fgaBootstrap.mockClear();
    const unused = join(mkdtempSync(join(tmpdir(), "as-native-bindings-")), "key-bindings.json");
    await expect(launchAsNative(launchOptions({ MISSION_KEY_RING: other, MISSION_KEY_BINDINGS: unused, MISSION_RAS_REDEMPTIONS: rasStore() }))).rejects.toThrow(
      /is for issuer https:\/\/elsewhere\.example/,
    );
    expect(fgaBootstrap).not.toHaveBeenCalled();
  });

  it("keeps the kernel in the file MISSION_KERNEL_STORE names, with a key ring: a Mission issued before a restart is the same record after it (#250)", async () => {
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const dir = mkdtempSync(join(tmpdir(), "as-native-kernel-"));
    const ring = join(dir, "keys", "ring.json");
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, { asToken, asStatus, asTxn, asContinuation });
    const kernelFile = join(dir, "state", "kernel.db");
    const witnessFile = initKernelWitness(kernelFile, join(dir, "witness", "kernel.witness"));
    const env = {
      MISSION_KEY_RING: ring,
      MISSION_KEY_BINDINGS: await bindingsFor(ring),
      MISSION_KERNEL_STORE: kernelFile,
      MISSION_KERNEL_WITNESS: witnessFile,
      MISSION_COOKIE_KEYS: cookieKeysFile(dir),
      MISSION_RAS_REDEMPTIONS: rasStore(),
    };
    const files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() };

    const first = await launchAsNative(launchOptions(env, files));
    let missionId: string;
    let version: number;
    try {
      expect(first.summary).toContain(`  kernel store       ${kernelFile} (kept across restarts; recovery witness ${witnessFile})`);
      const as = first.stack.authServer;
      if (!as) throw new Error("the as-native target runs the AS");
      const issued = await issueMissionToken(
        as.asUrl,
        as.agentClientJwk,
        {
          missionIntent: JSON.stringify({
            intent: { goal: "Read the Acme invoice", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
          }),
          authorizationDetails: JSON.stringify([
            { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] },
          ]),
        },
        as.approverConsole,
      );
      missionId = (decodeJwt(issued.accessToken).mission as { id: string }).id;
      version = first.stack.kernel.get(missionId)?.version as number;
      expect(version).toBeGreaterThanOrEqual(1);
    } finally {
      await first.close();
    }
    // The launcher released the kernel's file on close.
    expect(() => first.stack.kernel.get(missionId)).toThrow();

    const second = await launchAsNative(launchOptions(env, files));
    try {
      expect(second.stack.kernel.get(missionId)).toMatchObject({ id: missionId, state: "active", version });
    } finally {
      await second.close();
    }
  });

  it("keeps the RAS's single-use claims in the file MISSION_RAS_REDEMPTIONS names, with a key ring: an ID-JAG redeemed before a restart is refused after it (#1767)", async () => {
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const roles = { asToken, asStatus, asTxn, asContinuation };
    const issuer = `http://localhost:${LAUNCH_AS_PORT}`;
    const dir = mkdtempSync(join(tmpdir(), "as-native-ras-"));
    const ring = join(dir, "keys", "ring.json");
    await initSigningKeyRing(ring, issuer, roles);
    const store = rasStore();
    const kernelFile = join(dir, "state", "kernel.db");
    const env = {
      MISSION_KEY_RING: ring, MISSION_KEY_BINDINGS: await bindingsFor(ring), MISSION_RAS_REDEMPTIONS: store,
      MISSION_KERNEL_STORE: kernelFile,
      MISSION_KERNEL_WITNESS: initKernelWitness(kernelFile, join(dir, "witness", "kernel.witness")),
      MISSION_COOKIE_KEYS: cookieKeysFile(dir),
    };
    const files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() };
    // A continuation ID-JAG under the ring's as-continuation key, the ID-JAG
    // key the ring keeps across a restart (the cross-domain key is per boot).
    const continuation = (await loadSigningKeyRing(ring, issuer, roles)).asContinuation;
    const client = await generateKeyPair("ES256");
    const jkt = await calculateJwkThumbprint(await exportJWK(client.publicKey));
    const clientId = "ledgercloud-redeemer";
    const saas = TOPOLOGY.resources.saas;
    const grant = (id: string) => {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({
        mission: {
          issuer,
          id,
          authority_hash: "sha-256:test",
          subject: { iss: issuer, sub: "alice" },
          expires_at: new Date(Date.now() + 86_400_000).toISOString(),
        },
        authorization_details: [{ type: "mission_resource_access", resource: saas, actions: ["ledger:vendor.read"] }],
        cnf: { jkt },
        client_id: clientId,
        sub: "alice-ledgercloud",
        identity_continuation_handle: "handle-1767",
      })
        .setProtectedHeader({ alg: asContinuation.alg, kid: continuation.kid, typ: ID_JAG_TYP })
        .setIssuer(issuer)
        .setAudience(RAS_ISS)
        .setIssuedAt(now)
        .setExpirationTime(now + 300)
        .setJti(`jag_${randomUUID()}`)
        .sign(continuation.privateKey);
    };
    let redeemedBefore: string;
    let neverRedeemed: string;

    const first = await launchAsNative(launchOptions(env, files));
    try {
      expect(first.summary).toContain(`  RAS redemptions    ${store} (kept across restarts)`);
      const ras = first.stack.authServer?.ras;
      if (!ras) throw new Error("the as-native target runs the RAS");
      ras.registerClient(jkt, clientId);
      const mission = first.stack.kernel.approve({
        intent: { goal: "Read vendors", target_resources: [saas], expires_at: FIXTURE_EXPIRES_AT },
        proposedAuthority: [{ type: "mission_resource_access", resource: saas, actions: ["ledger:vendor.read"] }],
        subject: { iss: issuer, sub: "alice" },
        approver: { iss: issuer, sub: "bob" },
        clientId: "ap-agent",
        approvalEventId: "apev-1767",
      });
      redeemedBefore = await grant(mission.id);
      neverRedeemed = await grant(mission.id);
      await expect(ras.redeem(redeemedBefore, jkt)).resolves.toMatchObject({ access_token: expect.any(String) });
    } finally {
      await first.close();
    }

    const second = await launchAsNative(launchOptions(env, files));
    try {
      const ras = second.stack.authServer?.ras;
      if (!ras) throw new Error("the as-native target runs the RAS");
      ras.registerClient(jkt, clientId);
      // Its key verifies after the restart; the claim the first boot kept refuses it.
      await expect(ras.redeem(redeemedBefore, jkt)).rejects.toMatchObject({ code: "invalid_grant", message: "grant replay or missing jti" });
      // A grant issued before the restart and never redeemed redeems once.
      await expect(ras.redeem(neverRedeemed, jkt)).resolves.toMatchObject({ access_token: expect.any(String) });
    } finally {
      await second.close();
    }
  });

  it("requires MISSION_RAS_REDEMPTIONS with a key ring, and refuses a missing or uninitialized store before anything listens, creating none (#1767)", async () => {
    const evidence = { MISSION_EPHEMERAL_EVIDENCE_KEYS: "1" };
    expect(() => asNativeLaunchOptions({ MISSION_KEY_RING: "/var/keys/ring.json", MISSION_KEY_BINDINGS: "/var/bindings/key-bindings.json", ...evidence })).toThrow(
      /^MISSION_KEY_RING requires MISSION_RAS_REDEMPTIONS/,
    );
    expect(() =>
      asNativeLaunchOptions({ MISSION_KEY_RING: "/var/keys/ring.json", MISSION_KEY_BINDINGS: "/var/bindings/key-bindings.json", MISSION_RAS_REDEMPTIONS: "state/ras.sqlite", ...evidence }),
    ).toThrow(
      /^MISSION_RAS_REDEMPTIONS must be an absolute path, not state\/ras\.sqlite$/,
    );
    expect(asNativeLaunchOptions({ MISSION_EPHEMERAL_KEYS: "1", ...evidence, MISSION_RECORD_OPERATOR_SECRET: OPERATOR_SECRET }).rasRedemptions).toBeUndefined();
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const dir = mkdtempSync(join(tmpdir(), "as-native-ras-"));
    const ring = join(dir, "keys", "ring.json");
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, { asToken, asStatus, asTxn, asContinuation });
    const bindings = await bindingsFor(ring);
    const missing = join(dir, "state", "ras-redemptions.sqlite");
    const empty = join(dir, "empty.sqlite");
    writeFileSync(empty, "");
    fgaBootstrap.mockClear();
    await expect(launchAsNative(launchOptions({ MISSION_KEY_RING: ring, MISSION_KEY_BINDINGS: bindings, MISSION_RAS_REDEMPTIONS: missing }))).rejects.toThrow(
      /no redemption store at .*pnpm ras-redemptions init/,
    );
    expect(existsSync(missing)).toBe(false);
    await expect(launchAsNative(launchOptions({ MISSION_KEY_RING: ring, MISSION_KEY_BINDINGS: bindings, MISSION_RAS_REDEMPTIONS: empty }))).rejects.toThrow(
      /is not a redemption store .* created: its history is lost/,
    );
    expect(fgaBootstrap).not.toHaveBeenCalled();
    // Nothing listened: the AS port is free.
    await (await holdPort(LAUNCH_AS_PORT))();
  });

  it("honors a Mission token issued before a restart of the whole target, with a key ring and a kernel file: the same token, DPoP-bound, reads after it (#1815 gap 1)", async () => {
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const dir = mkdtempSync(join(tmpdir(), "as-native-restart-"));
    const ring = join(dir, "keys", "ring.json");
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, { asToken, asStatus, asTxn, asContinuation });
    const kernelFile = join(dir, "state", "kernel.db");
    const env = {
      MISSION_KEY_RING: ring,
      MISSION_KEY_BINDINGS: await bindingsFor(ring),
      MISSION_KERNEL_STORE: kernelFile,
      MISSION_KERNEL_WITNESS: initKernelWitness(kernelFile, join(dir, "witness", "kernel.witness")),
      MISSION_COOKIE_KEYS: cookieKeysFile(dir),
      MISSION_RAS_REDEMPTIONS: rasStore(),
    };
    const files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() };
    const read = async (issued: IssuedMission) => {
      const { client, close } = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
      try {
        return await client.callTool("get_invoice", { invoice_id: "inv-1" });
      } finally {
        await close();
      }
    };

    const first = await launchAsNative(launchOptions(env, files));
    let issued: IssuedMission;
    try {
      const as = first.stack.authServer;
      if (!as) throw new Error("the as-native target runs the AS");
      issued = await issueMissionToken(
        as.asUrl,
        as.agentClientJwk,
        {
          missionIntent: JSON.stringify({
            intent: { goal: "Read the Acme invoice", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
          }),
          authorizationDetails: JSON.stringify([
            { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] },
          ]),
        },
        as.approverConsole,
      );
      const before = await read(issued);
      expect(before.ok, JSON.stringify(before)).toBe(true);
    } finally {
      await first.close();
    }

    // The whole target restarts on the same files. The launcher runs the AS,
    // the PEP and the resource in one process, so the resource cannot restart
    // alone; this is the assembled restart #1815 gap 1 falls back to.
    const second = await launchAsNative(launchOptions(env, files));
    try {
      const after = await read(issued);
      expect(after.ok, JSON.stringify(after)).toBe(true);
      expect((after.result as { id?: string } | undefined)?.id).toBe("inv-1");
    } finally {
      await second.close();
    }
  });

  // @spec runtime-evidence#pre-decision-refusal, txn-authorization#offline-verification
  // (#1337, #831, #250): with a key ring the AS's keys survive a restart, so a
  // pre-restart Mission-bound token and a pre-restart transaction token both
  // still verify; with no kernel file the Mission is gone, and the resource's
  // pending operations are in memory. Each is refused for what it names, never
  // for its signature: the Mission token unknown_mission before any decision,
  // with one verifiable signed state_unavailable Refusal Record naming no
  // Mission; the transaction token txn_unknown. Nothing executes.
  it("refuses, after a restart on the same key ring with the kernel and the pending operations in memory, a pre-restart Mission-bound token unknown_mission and a pre-restart transaction token txn_unknown, before any decision and with no effect (#1337)", { timeout: 30_000 }, async () => {
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const dir = mkdtempSync(join(tmpdir(), "as-native-restart-memory-"));
    const ring = join(dir, "keys", "ring.json");
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, { asToken, asStatus, asTxn, asContinuation });
    const env = { MISSION_KEY_RING: ring, MISSION_KEY_BINDINGS: await bindingsFor(ring), MISSION_RAS_REDEMPTIONS: rasStore() };
    const files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() };
    const remittance = { invoice_id: "inv-1", idempotency_key: `idem_${randomUUID()}` };

    const first = await launchAsNative(launchOptions(env, files));
    let issued: IssuedMission;
    let txnToken: string;
    try {
      const as = first.stack.authServer;
      if (!as) throw new Error("the as-native target runs the AS");
      issued = await issueMissionToken(
        as.asUrl,
        as.agentClientJwk,
        {
          missionIntent: JSON.stringify({
            intent: {
              goal: "Read approved Acme invoices and send their remittance",
              target_resources: [CANONICAL_RESOURCE],
              expires_at: FIXTURE_EXPIRES_AT,
            },
          }),
          authorizationDetails: JSON.stringify([
            {
              type: "mission_resource_access",
              resource: CANONICAL_RESOURCE,
              actions: ["payments:invoice.read", "payments:remittance.send"],
              constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
            },
          ]),
        },
        as.approverConsole,
      );
      // Before the restart: the Mission token reads.
      const reader = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
      try {
        const control = await reader.client.callTool("get_invoice", { invoice_id: "inv-1" });
        expect(control.ok, JSON.stringify(control)).toBe(true);
      } finally {
        await reader.close();
      }
      // And a challenged remittance yields a transaction token: the challenge,
      // the transaction endpoint, Bob's approval, then the token.
      const agent = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys, {
        "accept-txn-challenge": "?1",
      });
      let challenge: string;
      try {
        const challenged = await agent.client.callTool("send_remittance_email", remittance);
        expect(challenged.error, JSON.stringify(challenged)).toBe("transaction_authorization_required");
        challenge = challenged.transaction_challenge as string;
        expect(challenge).toBeTruthy();
      } finally {
        await agent.close();
      }
      const meta = (await (await fetch(`${as.asUrl}/.well-known/openid-configuration`)).json()) as Record<string, string>;
      const txnEndpoint = meta.transaction_authorization_endpoint as string;
      const assertion = await clientAssertionSigner(as.asUrl, as.agentClientJwk);
      const postTxn = async (payload: Record<string, string>) => {
        const res = await fetch(txnEndpoint, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            dpop: await dpopProofFor(issued.dpopKeys, txnEndpoint, "POST"),
          },
          body: new URLSearchParams({
            client_id: "ap-agent",
            client_assertion: await assertion(),
            client_assertion_type: CLIENT_ASSERTION_TYPE,
            ...payload,
          }).toString(),
        });
        return { status: res.status, body: (await res.json()) as Record<string, string> };
      };
      const admitted = await postTxn({ transaction_challenge: challenge, subject_token: issued.accessToken, subject_token_type: AT_TYPE });
      expect(admitted.status, JSON.stringify(admitted.body)).toBe(200);
      const handle = admitted.body.transaction_authorization_id as string;
      const task = first.stack.ars.pending()[0];
      if (!task) throw new Error("the transaction endpoint opened no approval task");
      await first.stack.ars.adjudicate(task.id, "approve", "bob");
      const granted = await postTxn({ transaction_authorization_id: handle });
      expect(granted.status, JSON.stringify(granted.body)).toBe(200);
      txnToken = granted.body.access_token as string;
    } finally {
      await first.close();
    }

    // The whole target restarts on the same configured files: the key ring and
    // its key binding record, the RAS redemption store, and the PDP claim and
    // write-reservation files. With no kernel file, nothing keeps the Missions,
    // and the resource's pending operations were only ever in memory.
    const second = await launchAsNative(launchOptions(env, files));
    try {
      const decisions: unknown[] = [];
      second.stack.onEnforce((e) => {
        decisions.push(e);
      });
      const refusals = () => second.stack.evidence.all().filter((e): e is RefusalRecord => e.kind === "refusal");

      // The Mission-bound token verifies, and the kernel holds no Mission for it.
      const holder = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
      try {
        const cases: [string, Record<string, unknown>, string][] = [
          ["get_invoice", { invoice_id: "inv-1" }, "payments:invoice.read"],
          ["send_remittance_email", remittance, "payments:remittance.send"],
        ];
        for (const [tool, args, action] of cases) {
          const refusalsBefore = refusals().length;
          const res = await holder.client.callTool(tool, args);
          expect(res.ok, tool).toBe(false);
          expect(res.refusal_reason, `${tool} ${JSON.stringify(res)}`).toBe("unknown_mission");
          expect(res.result, tool).toBeUndefined();
          const added = refusals().slice(refusalsBefore);
          expect(added, tool).toHaveLength(1);
          const refusal = (added[0] as RefusalRecord).content;
          expect(refusal, tool).toMatchObject({
            decision: "deny",
            denial_reason: "state_unavailable",
            audience: CANONICAL_RESOURCE,
            action: { name: action },
            emitter: { role: "pep" },
            request_digest_input: "pre_request",
          });
          // No Mission was established, so the record names none.
          expect(refusal, tool).not.toHaveProperty("mission");
          // Verified against the key set the restarted deployment publishes.
          expect(
            await verifyEvidenceEnvelope(refusal, REFUSAL_RECORD_MEDIA_TYPE, second.stack.evidenceKeySets.resolver()),
            tool,
          ).toEqual({ valid: true });
        }
      } finally {
        await holder.close();
      }

      // The transaction token verifies, and its pending operation went with the
      // process. The HTTP gate verifies a transaction credential in full before
      // any transport, so it answers 401 invalid_token, described neutrally:
      // the proof was valid, and the cause stays internal (#1970). The
      // resource's own verification names it.
      const gate = await createHttpMediatedClient(CANONICAL_RESOURCE, txnToken, issued.dpopKeys).then(
        () => "admitted",
        (e: unknown) => String(e),
      );
      expect(gate).toContain('"error":"invalid_token","error_description":"the presented credential is not valid"');
      expect(gate).not.toMatch(/txn_/);
      const htu = canonicalHtu(new URL(CANONICAL_RESOURCE));
      const verified = await second.stack.server.verifyTransactionCredential(txnToken, {
        proof: await dpopProofFor(issued.dpopKeys, htu, "POST", txnToken),
        htu,
        htm: "POST",
      });
      expect(verified).toEqual({ ok: false, refusal_reason: "txn_unknown" });
      // No decision request, and nothing executed on any connector: no wire,
      // no reversal and no remittance email.
      expect(decisions).toHaveLength(0);
      expect(second.stack.connectors.committedEffects()).toHaveLength(0);
    } finally {
      await second.close();
    }
  });

  it("refuses to start on a kernel store restored from before its recovery witness, and starts again once the witnessed store is back (#250 step 3)", async () => {
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const dir = mkdtempSync(join(tmpdir(), "as-native-kernel-"));
    const ring = join(dir, "keys", "ring.json");
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, { asToken, asStatus, asTxn, asContinuation });
    const kernelFile = join(dir, "state", "kernel.db");
    const witnessFile = initKernelWitness(kernelFile, join(dir, "witness", "kernel.witness"));
    const env = {
      MISSION_KEY_RING: ring,
      MISSION_KEY_BINDINGS: await bindingsFor(ring),
      MISSION_KERNEL_STORE: kernelFile,
      MISSION_KERNEL_WITNESS: witnessFile,
      MISSION_COOKIE_KEYS: cookieKeysFile(dir),
      MISSION_RAS_REDEMPTIONS: rasStore(),
    };
    const files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() };
    // The store's restore unit, backed up before the deployment's first run.
    const backup = join(dir, "backup.db");
    copyFileSync(kernelFile, backup);

    const first = await launchAsNative(launchOptions(env, files));
    const as = first.stack.authServer;
    if (!as) throw new Error("the as-native target runs the AS");
    await issueMissionToken(
      as.asUrl,
      as.agentClientJwk,
      {
        missionIntent: JSON.stringify({
          intent: { goal: "Read the Acme invoice", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
        }),
        authorizationDetails: JSON.stringify([
          { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] },
        ]),
      },
      as.approverConsole,
    );
    await first.close();
    const witnessed = join(dir, "witnessed.db");
    copyFileSync(kernelFile, witnessed);

    // The older store is put back in place: the deployment refuses to start on it.
    copyFileSync(backup, kernelFile);
    await expect(launchAsNative(launchOptions(env, files))).rejects.toThrow(/kernel recovery state is uncertain \(rollback\)/);
    // The witnessed store, restored, starts.
    copyFileSync(witnessed, kernelFile);
    const again = await launchAsNative(launchOptions(env, files));
    await again.close();
  });

  it("requires an explicit evidence-key choice, the key files or keys generated at each boot, and loads both files as their holders' before anything connects (#831, D901)", async () => {
    const keys = { MISSION_EPHEMERAL_KEYS: "1", MISSION_RECORD_OPERATOR_SECRET: OPERATOR_SECRET };
    const files = { MISSION_PEP_EVIDENCE_KEYS: "/keys/pep.json", MISSION_PDP_EVIDENCE_KEYS: "/keys/pdp.json" };
    const cases: [Record<string, string>, RegExp][] = [
      [keys, /^choose the evidence keys: MISSION_PEP_EVIDENCE_KEYS=<path> and MISSION_PDP_EVIDENCE_KEYS=<path>/],
      [{ ...keys, MISSION_EPHEMERAL_EVIDENCE_KEYS: "0" }, /^choose the evidence keys/],
      [{ ...keys, ...files, MISSION_EPHEMERAL_EVIDENCE_KEYS: "1" }, /^set MISSION_PEP_EVIDENCE_KEYS and MISSION_PDP_EVIDENCE_KEYS, or MISSION_EPHEMERAL_EVIDENCE_KEYS=1, not both$/],
      [{ ...keys, MISSION_PEP_EVIDENCE_KEYS: "/keys/pep.json" }, /^set both MISSION_PEP_EVIDENCE_KEYS and MISSION_PDP_EVIDENCE_KEYS, or neither$/],
      [{ ...keys, MISSION_PEP_EVIDENCE_KEYS: "keys/pep.json", MISSION_PDP_EVIDENCE_KEYS: "/keys/pdp.json" }, /^MISSION_PEP_EVIDENCE_KEYS must be an absolute path/],
    ];
    for (const [env, message] of cases) expect(() => asNativeLaunchOptions(env), JSON.stringify(env)).toThrow(message);
    expect(asNativeLaunchOptions({ ...keys, MISSION_EPHEMERAL_EVIDENCE_KEYS: "1" }).evidenceKeys).toBeUndefined();
    expect(asNativeLaunchOptions({ ...keys, ...files }).evidenceKeys).toEqual({ pep: "/keys/pep.json", pdp: "/keys/pdp.json" });

    // Both paths load, each as its holder's, before anything connects.
    const dir = mkdtempSync(join(tmpdir(), "as-native-evidence-"));
    const pep = join(dir, "pep-evidence-keys.json");
    const pdp = join(dir, "pdp-evidence-keys.json");
    initEvidenceKeyFile(pep, "pep");
    initEvidenceKeyFile(pdp, "pdp");
    const alias = join(dir, "pep-alias.json");
    symlinkSync(pep, alias);
    fgaBootstrap.mockClear();
    const refused: [Record<string, string>, RegExp][] = [
      [{ MISSION_PEP_EVIDENCE_KEYS: pep, MISSION_PDP_EVIDENCE_KEYS: join(dir, "missing.json") }, /no evidence key file at .*missing\.json/],
      [{ MISSION_PEP_EVIDENCE_KEYS: pdp, MISSION_PDP_EVIDENCE_KEYS: pep }, /holds the pdp keys, not the pep keys/],
      // One file named for both, under another path: still the PEP's.
      [{ MISSION_PEP_EVIDENCE_KEYS: pep, MISSION_PDP_EVIDENCE_KEYS: alias }, /holds the pep keys, not the pdp keys/],
    ];
    for (const [env, message] of refused) {
      await expect(launchAsNative(launchOptions(env)), JSON.stringify(env)).rejects.toThrow(message);
    }
    expect(fgaBootstrap).not.toHaveBeenCalled();
    const launched = await launchAsNative(launchOptions({ MISSION_PEP_EVIDENCE_KEYS: pep, MISSION_PDP_EVIDENCE_KEYS: pdp }));
    try {
      expect(launched.summary).toContain(`  evidence keys      key files (kept across restarts): PEP ${pep}, PDP ${pdp}`);
    } finally {
      await launched.close();
    }
    const perBoot = await launchAsNative(launchOptions());
    try {
      expect(perBoot.summary).toContain("  evidence keys      ephemeral (new at every restart)");
    } finally {
      await perBoot.close();
    }
  });

  it("requires MISSION_KEY_BINDINGS with a key ring, and refuses a ring recreated under the recorded kids before anything connects (#1815)", async () => {
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const roles = { asToken, asStatus, asTxn, asContinuation };
    const ring = join(mkdtempSync(join(tmpdir(), "as-native-ring-")), "keys", "ring.json");
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, roles);
    const bindings = await bindingsFor(ring);
    const original = readFileSync(ring, "utf8");
    const env = { MISSION_KEY_RING: ring, MISSION_KEY_BINDINGS: bindings, MISSION_RAS_REDEMPTIONS: rasStore() };
    // The ring is lost and recreated under the same configured kids.
    rmSync(ring);
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, roles);
    fgaBootstrap.mockClear();
    await expect(launchAsNative(launchOptions(env))).rejects.toThrow(/a recreated ring under recorded identifiers/);
    expect(fgaBootstrap).not.toHaveBeenCalled();
    // The original ring restored: the target starts.
    writeFileSync(ring, original, { mode: 0o600 });
    const launched = await launchAsNative(launchOptions(env));
    await launched.close();
  });

  it("refuses an unusable configuration by name, before anything connects", () => {
    const cases: [Record<string, string>, RegExp][] = [
      [{ OPENFGA_HTTP_URL: "not a url" }, /^OPENFGA_HTTP_URL is not a URL: not a url$/],
      [{ OPENFGA_HTTP_URL: "ftp://fga.test" }, /^OPENFGA_HTTP_URL is not an http or https URL: ftp:\/\/fga\.test$/],
      [{ OPENFGA_CA_CERT: "/nonexistent/openfga.crt" }, /^OPENFGA_CA_CERT names \/nonexistent\/openfga\.crt, which does not exist/],
      [{ MISSION_PDP_MODE: "bogus" }, /^MISSION_PDP_MODE must be co-resident or remote, not bogus$/],
      [{ OPENFGA_STORE_ID: "store-1" }, /^set both OPENFGA_STORE_ID and OPENFGA_MODEL_ID to attach, or neither$/],
      [{ OPENFGA_MODEL_ID: "model-1" }, /^set both OPENFGA_STORE_ID and OPENFGA_MODEL_ID to attach, or neither$/],
      // @spec #831: the deployment says where its signing keys come from.
      [{}, /choose the signing keys: MISSION_KEY_RING=<path>/],
      [{ MISSION_KEY_RING: "var/keys/ring.json" }, /MISSION_KEY_RING must be an absolute path, not var\/keys\/ring\.json/],
      [{ MISSION_KEY_RING: "/var/keys/ring.json", MISSION_EPHEMERAL_KEYS: "1" }, /MISSION_KEY_RING or MISSION_EPHEMERAL_KEYS=1, not both/],
      // @spec #1815 (D945): a ring requires its key binding record, kept apart from it.
      [{ MISSION_KEY_RING: "/var/keys/ring.json" }, /MISSION_KEY_RING requires MISSION_KEY_BINDINGS/],
      [{ MISSION_KEY_RING: "/var/keys/ring.json", MISSION_KEY_BINDINGS: "bindings/key-bindings.json" }, /MISSION_KEY_BINDINGS must be an absolute path/],
      [{ MISSION_KEY_RING: "/var/keys/ring.json", MISSION_KEY_BINDINGS: "/var/keys/key-bindings.json" }, /MISSION_KEY_BINDINGS must be outside the ring's directory/],
      // @spec #250: a kernel kept across restarts needs keys kept across them.
      [{ MISSION_EPHEMERAL_KEYS: "1", MISSION_KERNEL_STORE: "/var/state/kernel.db" }, /^MISSION_KERNEL_STORE requires MISSION_KEY_RING/],
      [{ MISSION_KEY_RING: "/var/keys/ring.json", MISSION_KEY_BINDINGS: "/var/bindings/key-bindings.json", MISSION_KERNEL_STORE: "state/kernel.db" }, /^MISSION_KERNEL_STORE must be an absolute path, not state\/kernel\.db$/],
      // @spec #250 step 3: and a recovery witness outside the store's directory.
      [{ MISSION_KEY_RING: "/var/keys/ring.json", MISSION_KEY_BINDINGS: "/var/bindings/key-bindings.json", MISSION_KERNEL_STORE: "/var/state/kernel.db" }, /^MISSION_KERNEL_STORE requires MISSION_KERNEL_WITNESS/],
      [
        { MISSION_KEY_RING: "/var/keys/ring.json", MISSION_KEY_BINDINGS: "/var/bindings/key-bindings.json", MISSION_KERNEL_STORE: "/var/state/kernel.db", MISSION_KERNEL_WITNESS: "witness/kernel.witness" },
        /^MISSION_KERNEL_WITNESS must be an absolute path, not witness\/kernel\.witness$/,
      ],
      [
        { MISSION_KEY_RING: "/var/keys/ring.json", MISSION_KEY_BINDINGS: "/var/bindings/key-bindings.json", MISSION_KERNEL_STORE: "/var/state/kernel.db", MISSION_KERNEL_WITNESS: "/var/state/kernel.witness" },
        /^MISSION_KERNEL_WITNESS must be outside the store's directory/,
      ],
    ];
    for (const [env, message] of cases) expect(() => asNativeLaunchOptions(env), JSON.stringify(env)).toThrow(message);
  });

  it("attaches to a configured Resource-policy store and model: it reads the model back and creates, writes and seeds nothing (#828)", async () => {
    const fga = await startFakeOpenFga();
    try {
      fgaBootstrap.mockClear();
      const launched = await launchAsNative(
        launchOptions({ OPENFGA_HTTP_URL: fga.url, OPENFGA_STORE_ID: FAKE_STORE_ID, OPENFGA_MODEL_ID: FAKE_MODEL_ID }),
      );
      await launched.close();
      expect(fgaBootstrap).not.toHaveBeenCalled();
      expect(fga.requests.map((r) => `${r.method} ${r.path}`)).toEqual([
        `GET /stores/${FAKE_STORE_ID}/authorization-models/${FAKE_MODEL_ID}`,
      ]);
    } finally {
      await fga.close();
    }
  });

  it("refuses startup when the AS port or the declared audience's port is taken, and keeps no port, store file or kernel file open", async () => {
    const files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() };
    // @spec #250: with a kernel kept in a file, each failed startup closes it.
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const dir = mkdtempSync(join(tmpdir(), "as-native-kernel-"));
    const ring = join(dir, "keys", "ring.json");
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, { asToken, asStatus, asTxn, asContinuation });
    const kernelFile = join(dir, "state", "kernel.db");
    const witnessFile = initKernelWitness(kernelFile, join(dir, "witness", "kernel.witness"));
    const env = {
      MISSION_KEY_RING: ring,
      MISSION_KEY_BINDINGS: await bindingsFor(ring),
      MISSION_KERNEL_STORE: kernelFile,
      MISSION_KERNEL_WITNESS: witnessFile,
      MISSION_COOKIE_KEYS: cookieKeysFile(dir),
      MISSION_RAS_REDEMPTIONS: rasStore(),
    };
    // The upstream Approver login provider starts before the AS, so a failed
    // startup releases its port too (#1320): pinned here so it can be probed.
    const provider = `http://127.0.0.1:${LAUNCH_IDP_PORT}`;
    const kernelClose = vi.spyOn(MissionKernel.prototype, "close");
    try {
      let free = await holdPort(LAUNCH_AS_PORT);
      try {
        await expect(launchAsNative({ ...launchOptions(env, files), approverIdpPort: LAUNCH_IDP_PORT })).rejects.toThrow(/EADDRINUSE/);
        expect(kernelClose).toHaveBeenCalledTimes(1);
        expect(await accepts(provider)).toBe(false);
      } finally {
        await free();
      }
      free = await holdPort(Number(AUDIENCE.port), AUDIENCE.hostname);
      try {
        await expect(launchAsNative({ ...launchOptions(env, files), approverIdpPort: LAUNCH_IDP_PORT })).rejects.toThrow(/EADDRINUSE/);
        expect(await accepts(`http://localhost:${LAUNCH_AS_PORT}`)).toBe(false);
        expect(await accepts(provider)).toBe(false);
        expect(kernelClose).toHaveBeenCalledTimes(2);
      } finally {
        await free();
      }
      // Neither failure kept a port or a single-writer store: the same configuration starts.
      const launched = await launchAsNative(launchOptions(env, files));
      await launched.close();
      expect(kernelClose).toHaveBeenCalledTimes(3);
    } finally {
      kernelClose.mockRestore();
    }
  });

  it("refuses startup when the AS cannot be built, its kernel file a directory, and keeps no listener it opened, the upstream Approver login provider's included (#1320)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "as-native-build-"));
    // Every listener this composition opens, whatever its port.
    const opened = new Set<NetServer>();
    const listen = NetServer.prototype.listen;
    const listening = vi.spyOn(NetServer.prototype, "listen").mockImplementation(function (this: NetServer, ...args: unknown[]) {
      opened.add(this);
      return listen.apply(this, args as never);
    } as never);
    try {
      await expect(
        launchAsNative({ ...launchOptions(), kernelStore: { file: dir }, approverIdpPort: LAUNCH_IDP_PORT }),
      ).rejects.toThrow(/unable to open database/);
      // The discovery listener and the provider were open when the build failed.
      expect(opened.size).toBeGreaterThanOrEqual(2);
      for (const server of opened) expect(server.listening).toBe(false);
      expect(await accepts(`http://127.0.0.1:${LAUNCH_IDP_PORT}`)).toBe(false);
    } finally {
      listening.mockRestore();
      await Promise.all(
        [...opened].filter((server) => server.listening).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))),
      );
    }
  });

  // @spec request-provenance#capture (#939 slice 2b-2, D1221): one opt-in
  // launch option configures the request intake and the AS together.
  it("reads MISSION_REQUEST_INTAKE=1 into the requestIntake option, leaves the option absent when unset, refuses any other value by name, and composes the intake with the as-native target only (#939 slice 2b-2, D1221)", async () => {
    const base = { MISSION_EPHEMERAL_KEYS: "1", MISSION_EPHEMERAL_EVIDENCE_KEYS: "1", MISSION_RECORD_OPERATOR_SECRET: OPERATOR_SECRET };
    expect(asNativeLaunchOptions({ ...base, MISSION_REQUEST_INTAKE: "1" }).requestIntake).toBe(true);
    expect(asNativeLaunchOptions(base)).not.toHaveProperty("requestIntake");
    expect(asNativeLaunchOptions({ ...base, MISSION_REQUEST_INTAKE: "" })).not.toHaveProperty("requestIntake");
    for (const value of ["0", "true", "yes", " 1"]) {
      expect(() => asNativeLaunchOptions({ ...base, MISSION_REQUEST_INTAKE: value }), value).toThrow(
        `MISSION_REQUEST_INTAKE must be 1 or unset, not ${value}`,
      );
    }
    fgaBootstrap.mockClear();
    const { target: _target, ...shared } = launchOptions({ MISSION_REQUEST_INTAKE: "1" });
    await expect(composeStack({ ...shared, withAuthServer: true })).rejects.toThrow(
      /requestIntake composes the demo request intake with the as-native target only \(D1221\)/,
    );
    expect(fgaBootstrap).not.toHaveBeenCalled();
  });

  it("starts with MISSION_REQUEST_INTAKE=1 beside MISSION_KERNEL_STORE, the type's replay store in the kernel's file, and on close releases every listener it opened, the request intake's and the upstream provider's included, and the kernel's file (D1119 Q5, #1963, D1221)", async () => {
    const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
    const dir = mkdtempSync(join(tmpdir(), "as-native-intake-kernel-"));
    const ring = join(dir, "keys", "ring.json");
    await initSigningKeyRing(ring, `http://localhost:${LAUNCH_AS_PORT}`, { asToken, asStatus, asTxn, asContinuation });
    const kernelFile = join(dir, "state", "kernel.db");
    const env = {
      MISSION_KEY_RING: ring,
      MISSION_KEY_BINDINGS: await bindingsFor(ring),
      MISSION_KERNEL_STORE: kernelFile,
      MISSION_KERNEL_WITNESS: initKernelWitness(kernelFile, join(dir, "witness", "kernel.witness")),
      MISSION_COOKIE_KEYS: cookieKeysFile(dir),
      MISSION_RAS_REDEMPTIONS: rasStore(),
      MISSION_REQUEST_INTAKE: "1",
    };
    const files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() };
    // Every listener this composition opens, whatever its port.
    const opened = new Set<NetServer>();
    const listen = NetServer.prototype.listen;
    const listening = vi.spyOn(NetServer.prototype, "listen").mockImplementation(function (this: NetServer, ...args: unknown[]) {
      opened.add(this);
      return listen.apply(this, args as never);
    } as never);
    let intakeIssuer: string | undefined;
    try {
      const launched = await launchAsNative({ ...launchOptions(env, files), approverIdpPort: LAUNCH_IDP_PORT });
      try {
        const intake = launched.stack.authServer?.requestIntake;
        expect(intake).toBeDefined();
        intakeIssuer = intake?.service.issuer as string;
        expect(launched.summary).toContain(`  kernel store       ${kernelFile} (kept across restarts; recovery witness ${env.MISSION_KERNEL_WITNESS})`);
        expect(launched.summary.some((line) => line.startsWith(`  request intake     ${intakeIssuer}/login`))).toBe(true);
        // The replay pairs and acceptance records are kept on the kernel's database, in its file.
        expect(launched.stack.kernel.db.name).toBe(kernelFile);
        expect(
          launched.stack.kernel.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'request_provenance_pairs'").get(),
        ).toEqual({ name: "request_provenance_pairs" });
        expect(await accepts(intakeIssuer)).toBe(true);
      } finally {
        await launched.close();
      }
      // The discovery listener, the request intake, the provider and the AS's own were open.
      expect(opened.size).toBeGreaterThanOrEqual(4);
      for (const server of opened) expect(server.listening).toBe(false);
      expect(await accepts(intakeIssuer as string)).toBe(false);
      expect(await accepts(`http://127.0.0.1:${LAUNCH_IDP_PORT}`)).toBe(false);
    } finally {
      listening.mockRestore();
      await Promise.all(
        [...opened].filter((server) => server.listening).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))),
      );
    }
    // Close released the kernel's file and its witness: the same configuration starts again.
    const again = await launchAsNative(launchOptions(env, files));
    try {
      expect(again.stack.authServer?.requestIntake).toBeDefined();
    } finally {
      await again.close();
    }
  });

  it("refuses startup with MISSION_REQUEST_INTAKE=1 when the AS cannot be built, its kernel file a directory, and keeps no listener it opened, the request intake's and the upstream provider's included (#939 slice 2b-2, D1221)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "as-native-intake-build-"));
    // Every listener this composition opens, whatever its port.
    const opened = new Set<NetServer>();
    const listen = NetServer.prototype.listen;
    const listening = vi.spyOn(NetServer.prototype, "listen").mockImplementation(function (this: NetServer, ...args: unknown[]) {
      opened.add(this);
      return listen.apply(this, args as never);
    } as never);
    try {
      await expect(
        launchAsNative({ ...launchOptions({ MISSION_REQUEST_INTAKE: "1" }), kernelStore: { file: dir }, approverIdpPort: LAUNCH_IDP_PORT }),
      ).rejects.toThrow(/unable to open database/);
      // The discovery listener, the request intake and the provider were open when the build failed.
      expect(opened.size).toBeGreaterThanOrEqual(3);
      for (const server of opened) expect(server.listening).toBe(false);
      expect(await accepts(`http://127.0.0.1:${LAUNCH_IDP_PORT}`)).toBe(false);
    } finally {
      listening.mockRestore();
      await Promise.all(
        [...opened].filter((server) => server.listening).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))),
      );
    }
  });

  it("closes every listener it published and releases both store files on shutdown, in co-resident and remote PDP mode", async () => {
    for (const mode of ["co-resident", "remote"] as const) {
      const files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() };
      const launched = await launchAsNative(launchOptions({ MISSION_PDP_MODE: mode }, files));
      const published = await publishedListeners();
      expect(published, mode).toHaveLength(mode === "remote" ? 4 : 3);
      // The upstream Approver login provider is a listener of the target too (#1320).
      const listeners = [...published, launched.stack.authServer?.approverProvider?.issuer as string];
      for (const url of listeners) expect(await accepts(url), `${mode} ${url}`).toBe(true);
      await launched.close();
      for (const url of listeners) expect(await accepts(url), `${mode} ${url} after close`).toBe(false);
      // The store files' single-writer locks are released too: the same files open again.
      const again = await launchAsNative(launchOptions({ MISSION_PDP_MODE: mode }, files));
      await again.close();
    }
  });

  // @spec runtime#evidence (outcome reconciliation) (#1103): `pnpm as-native`
  // runs the declared reconciler for the target's lifetime.
  it("starts the declared outcome reconciler at launch, a third of the PT15M window apart, and its first run raises no alert; close stops it before the claim domain closes, in co-resident and remote PDP mode", async () => {
    for (const mode of ["co-resident", "remote"] as const) {
      const stderr = vi.spyOn(process.stderr, "write");
      const launched = await launchAsNative(launchOptions({ MISSION_PDP_MODE: mode }));
      const stop = vi.spyOn(launched.stack.reconciler, "stop");
      const closeClaims = vi.spyOn(launched.stack.pdpClaims, "close");
      try {
        expect(launched.stack.reconciler.started, mode).toBe(true);
        expect(launched.stack.reconciler.intervalMs).toBe(5 * 60_000);
        expect(launched.summary).toContain("  reconciliation     every 300 s (window 900 s), operator alerts on stderr");
      } finally {
        await launched.close();
        stderr.mockRestore();
      }
      expect(launched.stack.reconciler.started, mode).toBe(false);
      expect(stop).toHaveBeenCalledTimes(1);
      expect(stop.mock.invocationCallOrder[0]).toBeLessThan(closeClaims.mock.invocationCallOrder[0] as number);
      // close() awaited the launch-time run, which completed every step.
      expect(stderr.mock.calls.map(([chunk]) => String(chunk)).filter((line) => line.includes("operator_alert")), mode).toEqual([]);
    }
  });
});

const FAKE_STORE_ID = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const FAKE_MODEL_ID = "01ARZ3NDEKTSV4RRFFQ69G5FAW";

/**
 * A stand-in OpenFGA, recording each request. It answers the calls a
 * development Resource-policy store makes (`Fga.bootstrap`'s store and model,
 * then the seed write) and an attach's model read, which returns the domain
 * model (#828).
 */
async function startFakeOpenFga(): Promise<{
  url: string;
  requests: { method: string; path: string; authorization: string | undefined }[];
  close: () => Promise<void>;
}> {
  const storeId = FAKE_STORE_ID;
  const requests: { method: string; path: string; authorization: string | undefined }[] = [];
  const server: HttpServer = createHttpServer((req, res) => {
    requests.push({ method: req.method ?? "", path: req.url ?? "", authorization: req.headers.authorization });
    req.resume();
    req.on("end", () => {
      const now = new Date().toISOString();
      res.setHeader("content-type", "application/json");
      if (req.method === "POST" && req.url === "/stores") {
        res.writeHead(201).end(JSON.stringify({ id: storeId, name: "mission-payments", created_at: now, updated_at: now }));
      } else if (req.method === "POST" && req.url === `/stores/${storeId}/authorization-models`) {
        res.writeHead(201).end(JSON.stringify({ authorization_model_id: FAKE_MODEL_ID }));
      } else if (req.method === "POST" && req.url === `/stores/${storeId}/write`) {
        res.writeHead(200).end(JSON.stringify({}));
      } else if (req.method === "GET" && req.url === `/stores/${storeId}/authorization-models/${FAKE_MODEL_ID}`) {
        res.writeHead(200).end(JSON.stringify({ authorization_model: { id: FAKE_MODEL_ID, ...DOMAIN_MODEL } }));
      } else {
        res.writeHead(404).end(JSON.stringify({ code: "not_found" }));
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const { port } = server.address() as { port: number };
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () => {
      server.closeAllConnections();
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

const SERVE_ENTRY = fileURLToPath(new URL("../src/as-native-serve.ts", import.meta.url));
const TSX_LOADER = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;

/** The launcher's server entry as its own process, with `env` over a clean OpenFGA and PDP configuration. */
function runLauncher(env: Record<string, string>) {
  const inherited: NodeJS.ProcessEnv = { ...process.env };
  for (const name of [
    "OPENFGA_HTTP_URL",
    "OPENFGA_PRESHARED_KEY",
    "OPENFGA_CA_CERT",
    "OPENFGA_STORE_ID",
    "OPENFGA_MODEL_ID",
    "MISSION_PDP_MODE",
    "MISSION_KEY_RING",
    "MISSION_KEY_BINDINGS",
    "MISSION_EPHEMERAL_KEYS",
    "MISSION_PEP_EVIDENCE_KEYS",
    "MISSION_PDP_EVIDENCE_KEYS",
    "MISSION_EPHEMERAL_EVIDENCE_KEYS",
    "MISSION_RAS_REDEMPTIONS",
    "MISSION_RECORD_OPERATOR_SECRET",
    "NODE_OPTIONS",
  ]) {
    delete inherited[name];
  }
  // @spec #831: ephemeral signing keys unless the case names its own source.
  const keys = env.MISSION_KEY_RING === undefined && env.MISSION_EPHEMERAL_KEYS === undefined ? { MISSION_EPHEMERAL_KEYS: "1" } : {};
  // @spec #831 (D901): per-boot evidence keys unless the case names its own.
  const evidenceKeys =
    env.MISSION_PEP_EVIDENCE_KEYS === undefined && env.MISSION_EPHEMERAL_EVIDENCE_KEYS === undefined ? { MISSION_EPHEMERAL_EVIDENCE_KEYS: "1" } : {};
  // W2 slice 6: the record operator's secret unless the case names its own.
  const operator = env.MISSION_RECORD_OPERATOR_SECRET === undefined ? { MISSION_RECORD_OPERATOR_SECRET: OPERATOR_SECRET } : {};
  const child: ChildProcess = spawn(process.execPath, ["--import", TSX_LOADER, SERVE_ENTRY], {
    cwd: mkdtempSync(join(tmpdir(), "as-native-launch-")),
    env: { ...inherited, ...keys, ...evidenceKeys, ...operator, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout?.on("data", (d: Buffer) => {
    stdout += d.toString();
  });
  child.stderr?.on("data", (d: Buffer) => {
    stderr += d.toString();
  });
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) =>
    child.once("exit", (code, signal) => resolve({ code, signal })),
  );
  const output = () => `stdout:\n${stdout}\nstderr:\n${stderr}`;
  return {
    child,
    exited,
    stdout: () => stdout,
    stderr: () => stderr,
    output,
    /** The exit, or SIGKILL once `ms` pass, so a launcher that unexpectedly starts never outlives its test. */
    settle: async (ms = 60_000) => {
      const timer = setTimeout(() => child.kill("SIGKILL"), ms);
      try {
        return await exited;
      } finally {
        clearTimeout(timer);
      }
    },
    /** Resolve once stdout holds `text`; reject if the process exits or 60 s pass first. */
    waitFor: (text: string) =>
      new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`no "${text}" within 60 s\n${output()}`)), 60_000);
        const check = () => {
          if (stdout.includes(text)) {
            clearTimeout(timer);
            resolve();
          }
        };
        child.stdout?.on("data", check);
        check();
        void exited.then(() => {
          clearTimeout(timer);
          if (!stdout.includes(text)) reject(new Error(`exited before "${text}"\n${output()}`));
        });
      }),
  };
}

/** The startup-failure contract: exit 1, one `as-native: startup failed:` line, no stack trace, never ready. */
function expectStartupFailure(
  run: ReturnType<typeof runLauncher>,
  exit: { code: number | null; signal: NodeJS.Signals | null },
  reason: RegExp,
) {
  expect(exit, run.output()).toEqual({ code: 1, signal: null });
  const lines = run.stderr().split("\n").filter((l) => l.startsWith("as-native: startup failed: "));
  expect(lines, run.output()).toHaveLength(1);
  expect(lines[0], run.output()).toMatch(reason);
  expect(run.stderr(), run.output()).not.toMatch(/^\s+at /m);
  expect(run.stdout(), run.output()).not.toContain("ready.");
}

describe("the as-native launcher process, the entry pnpm as-native runs, against a stand-in OpenFGA (D332)", () => {
  let fga: Awaited<ReturnType<typeof startFakeOpenFga>>;
  beforeAll(async () => {
    fga = await startFakeOpenFga();
  });
  afterAll(() => fga?.close());
  const asUrl = `http://localhost:${TOPOLOGY.ports.as}`;

  it("starts exactly the target and prints it, then on SIGTERM closes every listener and exits 0", async () => {
    const run = runLauncher({ OPENFGA_HTTP_URL: fga.url, OPENFGA_PRESHARED_KEY: "launch-test-key" });
    try {
      await run.waitFor("ready. Ctrl-C to stop.");
      expect(run.stdout()).toContain(`  issuer             ${asUrl}  (JWKS ${asUrl}/jwks)`);
      expect(run.stdout()).toContain("  AS capabilities    issuance profile + introspection, revocation-propagation, derivation-limits, transaction-authorization");
      expect(run.stdout()).toContain("  AS served          issuance profile + transaction-authorization, token-revocation, introspection, revocation-propagation, derivation-limits");
      expect(run.stdout()).toContain(`  record operator    ${OPERATOR_ID}  (HTTP Basic; DELETE ${asUrl}/missions/{id} ends ap-agent's Missions)`);
      expect(run.output()).not.toContain(OPERATOR_SECRET);
      expect(run.stdout()).toContain("  dev ordinary token not served");
      expect(run.stdout()).toContain(`  resource audience  ${CANONICAL_RESOURCE}  (HTTP MCP, DPoP verified on every request)`);
      expect(run.stdout()).toContain("  MAS join route     not mounted");
      expect(run.stdout()).toMatch(/  approver login     http:\/\/127\.0\.0\.1:\d+  \(upstream OpenID Provider: password, then a one-time code for mfa\)/);
      expect(run.stdout()).toContain("  reconciliation     every 300 s (window 900 s), operator alerts on stderr");
      // It connected to the configured OpenFGA under the configured key and,
      // with no store configured, bootstrapped and seeded a development
      // Resource-policy store (#828), naming it so a restart can attach.
      expect(fga.requests.map((r) => `${r.method} ${r.path} ${r.authorization}`)).toEqual([
        "POST /stores Bearer launch-test-key",
        `POST /stores/${FAKE_STORE_ID}/authorization-models Bearer launch-test-key`,
        `POST /stores/${FAKE_STORE_ID}/write Bearer launch-test-key`,
      ]);
      expect(run.stdout()).toContain(`development Resource-policy store ${FAKE_STORE_ID} model ${FAKE_MODEL_ID}`);
      // The AS it serves is the D332 surface under the record policy, with no
      // dev route, and it loads no shipped development principal (D1466): the
      // published token is refused before any route handler.
      const meta = (await (await fetch(`${asUrl}/.well-known/openid-configuration`)).json()) as Json;
      expect(meta.grant_types_supported).toEqual(["implicit", "authorization_code", "refresh_token", "client_credentials"]);
      expect(meta.transaction_authorization_endpoint).toBe(`${asUrl}/transaction`);
      const dev = await fetch(`${asUrl}/dev/ordinary-token`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
        body: JSON.stringify({ sub: "alice", client_id: "ap-agent", scope: "payments.read", jkt: "x" }),
      });
      expect(dev.status).toBe(401);
      expect(await dev.json()).toEqual({ error: "unauthorized" });
      // The endpoint at the declared audience demands DPoP.
      const gate = await fetch(CANONICAL_RESOURCE, {
        method: "POST",
        headers: MCP_HEADERS,
        body: toolsCall("get_invoice", { invoice_id: "inv-1" }),
      });
      expect(gate.status).toBe(401);
      const listeners = await publishedListeners();
      expect(listeners).toHaveLength(3);
      for (const url of listeners) expect(await accepts(url), url).toBe(true);
      run.child.kill("SIGTERM");
      expect(await run.settle(30_000), run.output()).toEqual({ code: 0, signal: null });
      for (const url of listeners) expect(await accepts(url), `${url} after exit`).toBe(false);
      expect(run.stderr()).not.toContain("failed");
    } finally {
      if (run.child.exitCode === null && run.child.signalCode === null) run.child.kill("SIGKILL");
    }
  }, 120_000);

  it("exits 1 with one startup-failure line, before anything listens, when its configuration is unusable or OpenFGA is unreachable", async () => {
    // A port that was bound a moment ago and is closed now: no OpenFGA answers there.
    const probe = createServer();
    await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", () => resolve()));
    const closed = (probe.address() as { port: number }).port;
    await new Promise<void>((resolve) => probe.close(() => resolve()));
    const cases: [Record<string, string>, RegExp][] = [
      [{ OPENFGA_HTTP_URL: fga.url, MISSION_PDP_MODE: "bogus" }, /MISSION_PDP_MODE must be co-resident or remote, not bogus$/],
      [{ OPENFGA_HTTP_URL: fga.url, OPENFGA_CA_CERT: "/nonexistent/openfga.crt" }, /OPENFGA_CA_CERT names \/nonexistent\/openfga\.crt, which does not exist/],
      [{ OPENFGA_HTTP_URL: fga.url, OPENFGA_STORE_ID: FAKE_STORE_ID }, /set both OPENFGA_STORE_ID and OPENFGA_MODEL_ID to attach, or neither$/],
      [{ OPENFGA_HTTP_URL: fga.url, MISSION_EPHEMERAL_KEYS: "0" }, /choose the signing keys: MISSION_KEY_RING=<path>/],
      [{ OPENFGA_HTTP_URL: fga.url, MISSION_RECORD_OPERATOR_SECRET: "s".repeat(31) }, /MISSION_RECORD_OPERATOR_SECRET must be set, at least 32 characters$/],
      [
        {
          OPENFGA_HTTP_URL: fga.url,
          MISSION_KEY_RING: "/nonexistent/keys/ring.json",
          MISSION_KEY_BINDINGS: "/nonexistent/bindings/key-bindings.json",
          MISSION_RAS_REDEMPTIONS: "/nonexistent/state/ras-redemptions.sqlite",
        },
        /signing key ring refused: no ring at \/nonexistent\/keys\/ring\.json/,
      ],
      [{ OPENFGA_HTTP_URL: `http://127.0.0.1:${closed}` }, /^as-native: startup failed: \S/],
    ];
    for (const [env, reason] of cases) {
      const before = fga.requests.length;
      const run = runLauncher(env);
      expectStartupFailure(run, await run.settle(), reason);
      if (env.OPENFGA_HTTP_URL === fga.url) expect(fga.requests.length, run.output()).toBe(before);
    }
    for (const url of [asUrl, CANONICAL_RESOURCE]) expect(await accepts(url), url).toBe(false);
  }, 120_000);

  it("exits 1 with one startup-failure line, and releases the AS port, when the declared audience's port is taken", async () => {
    const free = await holdPort(Number(AUDIENCE.port), AUDIENCE.hostname);
    try {
      const run = runLauncher({ OPENFGA_HTTP_URL: fga.url });
      expectStartupFailure(run, await run.settle(), /EADDRINUSE/);
      expect(await accepts(asUrl)).toBe(false);
    } finally {
      await free();
    }
  }, 120_000);
});

const dLive = up ? describe : describe.skip;
const live = targetFixture({ live: true, asPort: 14106 });
dLive("the as-native target over HTTP MCP with DPoP against a live OpenFGA (D315)", () => {
  beforeAll(live.setup, 60_000);
  afterAll(live.teardown);
  it("mounts no MAS join route and serves the HTTP MCP endpoint at exactly the declared resource audience", () => {
    live.topology();
  });
  it("runs exactly the D332 AS capability set as W2 slice 6 amends it, the issuance profile plus introspection, revocation-propagation, derivation-limits and transaction-authorization, and advertises only that surface and the record policy's", async () => {
    await live.capabilitySet();
  });
  it("refuses a disabled optional surface with its standard error (token exchange, lifecycle suspend), and the record operator's DELETE revokes", async () => {
    await live.disabledSurfaces();
  });
  it("refuses every optional AS capability outside the D332 set with its standard error, token revocation aside, which the record policy serves: one probe for each of the 13, and no Mission touched", async () => {
    await live.everyDisabledCapability();
  });
  it("serves no dev ordinary-token route: the AS arms no dev ordinary issuance, and the route answers 501 temporarily_unavailable and mints nothing", async () => {
    await live.devRouteAbsent();
  });
  it("refuses the AS-issued token with no DPoP proof at the HTTP gate, before the PEP: no evidence and no decision", async () => {
    await live.noProof();
  });
  it("refuses a DPoP proof under a key other than the token's cnf.jkt at the HTTP gate, before the PEP: no evidence and no decision", async () => {
    await live.otherKey();
  });
  it("carries the AS-issued Mission-bound token with a valid DPoP proof through mcp-payments and the PDP to one permitted read", async () => {
    await live.permittedRead();
  });
  it("gives each successive and each concurrent client its own MCP session, each with a permitted read", async () => {
    await live.successiveSessions();
  });
  it("binds a session to the holder that opened it: every request on it is authenticated, and another holder's credential carrying its id is answered 404 Session not found before the PEP", async () => {
    await live.sessionBinding();
  });
  it("denies send_remittance_email with a transaction challenge, redeems the approval at the AS transaction endpoint, and executes the retry under the transaction token exactly once", async () => {
    await live.remittanceApproval();
  });
  it("refuses an unconsumed transaction token for any other tool, a read or a wire, as txn_action_mismatch, before a decision and with no effect (#253)", async () => {
    await live.narrowedTransactionToken();
  });
  it("refuses an undeclared argument member and an authoritative member over the endpoint as invalid_request, with no PDP call, one Refusal Record each and no effect (#253)", async () => {
    await live.intakeRefusals();
  });
  it("refuses the next read mission_inactive once the record operator revokes the Mission at the Mission Record endpoint, with the PDP's deny Decision Evidence and no effect (#253)", async () => {
    await live.revokedMission();
  });
  it("refuses the fresh commit decision mission_inactive when the Mission is revoked after a permitted preflight and prepare, and no wire exists (#253)", async () => {
    await live.commitAfterRevoke();
  }, 60_000);
  it("names the Subject in the token and the Approver in the Mission record: Bob approves for Alice without openid (#253)", () => {
    live.subjectAndApprover();
  });
  it("runs an admitted wire to completion once when the Mission is revoked after its permit, with completed Execution Evidence, and refuses the next decision mission_inactive (#253)", async () => {
    await live.runToCompletion();
  }, 60_000);
  it("reports a completed record that cannot be written as an emission_failed gap, not a refusal: the effect stands once, nothing records it completed, and the same transaction token executes nothing again (#253)", async () => {
    await live.emissionFailure();
  }, 60_000);
  it("admits a high-risk approval after a fresh login at the upstream provider with Bob's password and the one-time code his device received: the provider asserts mfa, and the AS records that token's acr and auth_time (#1320)", async () => {
    await live.upstreamMfaApproval();
  });
  it("refuses a high-risk approval after a password-only login at the upstream provider (acr pwd): access_denied, with no Mission and no code (#1320)", async () => {
    await live.upstreamPasswordOnly();
  });
  it("refuses a high-risk approval when the upstream login is older than the floor's 300 seconds at the decision: access_denied, with no Mission and no code (#1320)", async () => {
    await live.upstreamStale();
  });
  it("refuses a login whose ID Token does not verify against the upstream provider's keys, a password-only login rewritten to claim mfa: no login is recorded, and no Mission or code exists (#1320)", async () => {
    await live.upstreamUnverifiable();
  });
  it("admits a low-risk approval after a password-only login at the upstream provider: the floor does not apply (#1320)", async () => {
    await live.upstreamLowRisk();
  });
});

const liveJoin = targetFixture({ live: true, asPort: 14108, ordinaryTokenMinting: true });
dLive("the as-native target with the test-only ordinary-token minting fixture against a live OpenFGA (D315, D332)", () => {
  beforeAll(liveJoin.setup, 60_000);
  afterAll(liveJoin.teardown);
  it("refuses a baseline-Join credential (an AS-issued ordinary token with no mission claim) with a valid proof: no join route admits it", async () => {
    await liveJoin.baselineJoin();
  });
});

/**
 * @spec runtime#input-resource-policy (#828, D426): the independently
 * administered Resource policy on the AS-native target, end to end. The AS
 * issues a DPoP-bound Mission token over PAR, approval and the token
 * endpoint; the client reads over HTTP MCP; the deployment's administrator
 * changes the stored entitlement with `pnpm resource-policy`'s own function,
 * from a separate OpenFGA connection; and the launcher restarts attached to
 * the same store and model, as `pnpm as-native` does with OPENFGA_STORE_ID
 * and OPENFGA_MODEL_ID. Both PDP modes; [FGA] only.
 */
const POLICY_AS_PORT = 14112;
dLive("the as-native target's Resource policy over HTTP MCP with DPoP against a live OpenFGA (@spec runtime#input-resource-policy, #828)", () => {
  const BASE_ENV = {
    OPENFGA_HTTP_URL: API_URL,
    OPENFGA_PRESHARED_KEY: KEY,
    MISSION_EPHEMERAL_KEYS: "1",
    MISSION_EPHEMERAL_EVIDENCE_KEYS: "1",
    MISSION_RECORD_OPERATOR_SECRET: OPERATOR_SECRET,
    ...(CA ? { OPENFGA_CA_CERT: CA } : {}),
  };

  /** The launcher's composition from `env`, on this block's AS port and its own store files. */
  const launch = (env: Record<string, string>) =>
    launchAsNative({
      ...asNativeLaunchOptions({ ...BASE_ENV, ...env }),
      asPort: POLICY_AS_PORT,
      claimsFile: tempClaimsFile(),
      writeReservationsFile: tempReservationsFile(),
    });

  /** Close every listener and both store files, then the in-memory stores. */
  const shutdown = async (launched: Awaited<ReturnType<typeof launchAsNative>>) => {
    await launched.close();
    launched.stack.payments.db.close();
    launched.stack.kernel.db.close();
  };

  /** A read Mission's AS-issued, DPoP-bound token for Alice, approved by Bob at the trusted console. */
  const issueRead = (stack: DemoStack): Promise<IssuedMission> => {
    const as = stack.authServer;
    if (!as) throw new Error("the as-native target runs the AS");
    return issueMissionToken(
      as.asUrl,
      as.agentClientJwk,
      {
        missionIntent: JSON.stringify({
          intent: { goal: "Read approved Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
        }),
        authorizationDetails: JSON.stringify([
          { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } },
        ]),
      },
      as.approverServiceToken,
    );
  };

  /** One get_invoice over its own HTTP MCP session, and what it left behind. */
  const read = async (stack: DemoStack, issued: IssuedMission) => {
    const executions = () => stack.evidence.all().filter((e) => e.kind === "execution").length;
    const before = executions();
    const { client, close } = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
    try {
      const res = await client.callTool("get_invoice", { invoice_id: "inv-1" });
      const decision = stack.evidence.all().filter((e) => e.kind === "decision").at(-1)?.content as Record<string, unknown> | undefined;
      return { res, decision, executed: executions() - before };
    } finally {
      await close();
    }
  };

  /** The administrator's change to Alice's read entitlement on acme, from its own connection to the attached store. */
  const administer = (op: "grant" | "revoke", stack: DemoStack, who: string[] = ["--sub", "alice", "--relation", "reader"]) =>
    resourcePolicyAdmin(
      [op, "--iss", stack.issuer, ...who, "--vendor", "acme"],
      { ...BASE_ENV, OPENFGA_STORE_ID: stack.fga.storeId, OPENFGA_MODEL_ID: stack.modelId },
      TOPOLOGY.openfga,
    );

  // A permitted read is its result, its permit and one completed Execution
  // Evidence record (§8 of the deployment contract, #1640); a refused one is
  // none of them.
  const expectPermitted = (x: Awaited<ReturnType<typeof read>>, label: string) => {
    expect(x.res.ok, `${label} ${JSON.stringify(x.res)}`).toBe(true);
    expect(x.res.result, label).toMatchObject({ id: "inv-1" });
    expect(x.decision, label).toMatchObject({ decision: "permit" });
    expect(x.executed, label).toBe(1);
  };
  const expectRefused = (x: Awaited<ReturnType<typeof read>>, label: string) => {
    expect(x.res.ok, label).toBe(false);
    expect(x.res.denial_reason, label).toBe("resource_policy");
    expect(x.res.result, label).toBeUndefined();
    expect(x.decision, label).toMatchObject({ decision: "deny", denial_reason: "resource_policy" });
    expect(x.executed, label).toBe(0);
  };

  for (const pdpMode of ["co-resident", "remote"] as const) {
    it(`an AS-issued DPoP-bound read permits; the administrator's revocation of only Alice's acme entitlement refuses the next read resource_policy with no effect; restoring it permits; and after a restart attached to the same store a revocation made before it still refuses until restored (${pdpMode})`, async () => {
      const first = await launch({ MISSION_PDP_MODE: pdpMode });
      const store = { storeId: first.stack.fga.storeId, modelId: first.stack.modelId };
      try {
        expect(first.stack.pdpMode).toBe(pdpMode);
        const issued = await issueRead(first.stack);
        expectPermitted(await read(first.stack, issued), "before revocation");
        await administer("revoke", first.stack);
        expectRefused(await read(first.stack, issued), "after revocation");
        await administer("grant", first.stack);
        expectPermitted(await read(first.stack, issued), "after restoration");
        await administer("revoke", first.stack);
      } finally {
        await shutdown(first);
      }

      const second = await launch({ MISSION_PDP_MODE: pdpMode, OPENFGA_STORE_ID: store.storeId, OPENFGA_MODEL_ID: store.modelId });
      try {
        expect({ storeId: second.stack.fga.storeId, modelId: second.stack.modelId }).toEqual(store);
        // The AS's stores are per boot, so the restarted target issues afresh.
        const issued = await issueRead(second.stack);
        expectRefused(await read(second.stack, issued), "after restart");
        await administer("grant", second.stack);
        expectPermitted(await read(second.stack, issued), "restored after restart");
      } finally {
        await shutdown(second);
      }
    }, 180_000);

    it(`an AS-issued DPoP-bound read is refused resource_policy with no effect once the administrator revokes only its client's entitlement on acme, the subject's unchanged, and permitted once it is restored (${pdpMode}) (D429)`, async () => {
      const launched = await launch({ MISSION_PDP_MODE: pdpMode });
      try {
        const issued = await issueRead(launched.stack);
        const clientId = decodeJwt(issued.accessToken).client_id;
        if (typeof clientId !== "string") throw new Error("the AS-issued token names no client");
        const client = ["--client", clientId, "--relation", "client"];
        expectPermitted(await read(launched.stack, issued), "before revocation");
        await administer("revoke", launched.stack, client);
        expectRefused(await read(launched.stack, issued), "after revoking the client");
        await administer("grant", launched.stack, client);
        expectPermitted(await read(launched.stack, issued), "after restoring the client");
      } finally {
        await shutdown(launched);
      }
    }, 180_000);
  }
});

/**
 * @spec runtime#idempotency (#918), #253 acceptance (contract §7): the
 * assembled target restarted on the same store files. Tokens and Missions do
 * not survive a restart here (keys rotate and the AS stores are per boot), so
 * no retry under the same key crosses it; what does is the PEP's durable
 * write-reservation store, which the second boot reopens with the first boot's
 * record. [FGA] only.
 */
const RESTART_AS_PORT = 14113;
dLive("the as-native target restarted on the same store files against a live OpenFGA (@spec runtime#idempotency, #253)", () => {
  const BASE_ENV = {
    OPENFGA_HTTP_URL: API_URL,
    OPENFGA_PRESHARED_KEY: KEY,
    MISSION_EPHEMERAL_KEYS: "1",
    MISSION_EPHEMERAL_EVIDENCE_KEYS: "1",
    MISSION_RECORD_OPERATOR_SECRET: OPERATOR_SECRET,
    ...(CA ? { OPENFGA_CA_CERT: CA } : {}),
  };

  /** One boot of the launcher on this block's AS port and the given store files. */
  const launch = (files: { claimsFile: string; writeReservationsFile: string }) =>
    launchAsNative({ ...asNativeLaunchOptions(BASE_ENV), asPort: RESTART_AS_PORT, ...files });

  const shutdown = async (launched: Awaited<ReturnType<typeof launchAsNative>>) => {
    await launched.close();
    launched.stack.payments.db.close();
    launched.stack.kernel.db.close();
  };

  /** A schedule Mission's AS-issued, DPoP-bound token for Alice, approved by Bob at the browser console. */
  const issueSchedule = (stack: DemoStack): Promise<IssuedMission> => {
    const as = stack.authServer;
    if (!as) throw new Error("the as-native target runs the AS");
    return issueMissionToken(
      as.asUrl,
      as.agentClientJwk,
      {
        missionIntent: JSON.stringify({
          intent: { goal: "Schedule the Acme invoice", target_resources: [CANONICAL_RESOURCE], expires_at: FIXTURE_EXPIRES_AT },
        }),
        authorizationDetails: JSON.stringify([
          {
            type: "mission_resource_access",
            resource: CANONICAL_RESOURCE,
            actions: ["payments:invoice.read", "payments:payment.schedule"],
            constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
          },
        ]),
      },
      as.approverConsole,
    );
  };

  /** One schedule_payment over its own HTTP MCP session. */
  const schedule = async (issued: IssuedMission, key: string) => {
    const { client, close } = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
    try {
      return await client.callTool("schedule_payment", { invoice_id: "inv-1", idempotency_key: key });
    } finally {
      await close();
    }
  };

  it("reopens the PEP's write reservations: a key scheduled before the restart is still recorded completed after it, and the restarted target schedules afresh (co-resident)", async () => {
    const files = { claimsFile: tempClaimsFile(), writeReservationsFile: tempReservationsFile() };
    const key = `idem_${randomUUID()}`;

    const first = await launch(files);
    try {
      const scheduled = await schedule(await issueSchedule(first.stack), key);
      expect(scheduled.ok, JSON.stringify(scheduled)).toBe(true);
      expect(first.stack.writeReservations.reservations().filter((r) => r.idempotencyKey === key && r.state === "completed")).toHaveLength(1);
    } finally {
      await shutdown(first);
    }

    const second = await launch(files);
    try {
      // The prior boot's record, read back from the same file.
      const kept = second.stack.writeReservations.reservations().filter((r) => r.idempotencyKey === key);
      expect(kept).toHaveLength(1);
      expect(kept[0]?.state).toBe("completed");
      expect(kept[0]?.result).toMatchObject({ scheduled: true, invoice_id: "inv-1" });
      // The restarted target issues and schedules afresh under a new key.
      const again = await schedule(await issueSchedule(second.stack), `idem_${randomUUID()}`);
      expect(again.ok, JSON.stringify(again)).toBe(true);
    } finally {
      await shutdown(second);
    }
  }, 180_000);
});
