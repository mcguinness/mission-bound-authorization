/**
 * @spec runtime#state-freshness, authzen#pdp-request rule 1,
 * status#mission-status-caching, status#mission-status-failures (#1101, D293,
 * D1258)
 *
 * The separated AS-native configuration end to end: the authorization server
 * runs in its own OS process (`as-process.ts`) and alone holds the Missions;
 * the payments PEP and PDP run here with no kernel and read Mission state by
 * the signed GET at the AS's Mission Record endpoint, as the client
 * `pdp_client_id` with a `mission:read` endpoint token (W2 slice 5, D1447).
 * The AS adopts the record policy whole. Missions are approved through the
 * real flow (PAR, the Approver's upstream login, the token endpoint,
 * DPoP-bound) and revoked by the record operator's `DELETE`.
 * Every refusal asserts that nothing executed and names its evidence carrier:
 * the PDP's signed Decision Evidence, or the PEP's signed Refusal Record when
 * no decision was reached.
 *
 * One controlled clock: this process's (`controlled-clock.helper.ts`) and the
 * AS process's, kept at the same offset from real time through its operator
 * channel, so the tokens it stamps and the Status it signs agree with the
 * resource's clock. The AS signs a 60 s Status window; the read classes allow
 * 300 s and the irreversible class 30 s.
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

const SEPARATED = vi.hoisted(() => {
  const ports = { as: 15201, resource: 15202, txnMetadata: 15203, idp: 15204 };
  // The payments resource's audience for this file: its own port, so the
  // co-located target's tests can hold 4403 at the same time.
  process.env.MCP_PAYMENTS_RESOURCE = `http://localhost:${ports.resource}/mcp`;
  return { ports };
});
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const { APPROVER_LOGIN_CALLBACK_PATH, bindSigningKeyRing, initSigningKeyRing, reconcileKernelRecovery } = await import(
  "@mission/authorization-server"
);
const { DEV_SERVICE_TOKEN, TOPOLOGY } = await import("@mission/demo-data");
const { canonicalHtu, CANONICAL_RESOURCE, createHttpMediatedClient, dpopProofFor } = await import("@mission/mcp-payments");
const { Fga, policyViewId, privateKeyJwtClient, RUNTIME_POSTURE, selectStatusTransport } = await import("@mission/pdp");
const { decodeJwt, generateKeyPair, importJWK, SignJWT } = await import("jose");
const { issueMissionToken } = await import("../src/approval-console.js");
const { startApproverIdp } = await import("../src/approver-idp.js");
const { clientAssertionSigner } = await import("../src/oauth-client.js");
const { deleteRecord, freshMissionNonce, operatorBasic, recordReadToken } = await import("../src/revocation-evidence.js");
const { signedStatusAs } = await import("./mas-pilot-support.js");
const { newStatusClientKey } = await import("../src/mas-pilot/mas-as.js");
const { AS_NATIVE_CAPABILITIES } = await import("../src/stack.js");
const { AS_NATIVE_SEPARATED_CAPABILITIES, SEPARATED_RECORD_OPERATOR_ID } = await import("../src/as-native-separated/as-server.js");
const { startSeparatedAsProcess } = await import("../src/as-native-separated/as-process.js");
const { composeSeparatedAsNative } = await import("../src/as-native-separated/compose.js");
const { AsNativeSeparatedConfigError, parseAsNativeSeparatedConfig, SEPARATED_STATE_SOURCE, separatedStatement } = await import(
  "../src/as-native-separated/config.js"
);

// Several cases compose the resource side again or restart the AS process, which can take longer than the default under load.
vi.setConfig({ testTimeout: 120_000 });

type SeparatedAsProcess = Awaited<ReturnType<typeof startSeparatedAsProcess>>;
type SeparatedAsNative = Awaited<ReturnType<typeof composeSeparatedAsNative>>;
type ComposeOptions = Parameters<typeof composeSeparatedAsNative>[0];
type Issued = Awaited<ReturnType<typeof issueMissionToken>>;
type Evidence = ReturnType<SeparatedAsNative["evidence"]["forMission"]>[number];

const STUB_FGA = {
  checkWithContext: async () => true,
  checkStored: async () => true,
  client: { write: async () => ({}) },
  modelId: "test",
};
const STUB_BOOTSTRAP = { fga: STUB_FGA, storeId: "test", modelId: "test" };

const AS_URL = `http://localhost:${SEPARATED.ports.as}`;
const SHAPE = {
  authorization_server: { host: "localhost", port: SEPARATED.ports.as },
  pdp_client_id: "payments-pdp",
  txn_challenge_metadata: { host: "127.0.0.1", port: SEPARATED.ports.txnMetadata },
  state_source: { placement: "pdp", timeout_ms: 2000, max_response_bytes: 65536 },
};
const CONFIG = parseAsNativeSeparatedConfig(SHAPE);
/** A second Status client the AS registers with no disclosure privilege: its reads commit no `authority_hash`. */
const PLAIN_CLIENT = "payments-pdp-plain";
/** A third Status client whose record grant covers another audience only: it is not authorized to read the payments audience. */
const ELSEWHERE_CLIENT = "payments-pdp-elsewhere";
const ELSEWHERE_AUDIENCE = "https://elsewhere.example/mcp";
/** A fourth Status client whose registration lists no grant types and holds no record grant: it can obtain no endpoint token. */
const UNLISTED_CLIENT = "payments-pdp-unlisted";
/** The AS's Mission Record endpoint. */
const RECORDS = `${AS_URL}/missions`;
/** The record operator's HTTP Basic credential at the AS (D1441 D), supplied at its start. */
const RECORD_OPERATOR = { id: "as-native-separated-record-operator", secret: `record-operator-${crypto.randomUUID()}` };
const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const READ = "payments:invoice.read";
const VENDOR_READ = "payments:vendor.read";
const EXECUTE = "payments:payment.execute";
const PAY = { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] };
const SIGNED_WINDOW_MS = 60_000;
/** This process's clock's offset from real time: the AS process runs at the same. */
const offsetFromReal = (): number => Date.now() - (performance.timeOrigin + performance.now());

const dirs: string[] = [];
const servers: Server[] = [];
let as: SeparatedAsProcess;
let asOptions: Parameters<typeof startSeparatedAsProcess>[0];
let resource: SeparatedAsNative;
let idp: Awaited<ReturnType<typeof startApproverIdp>>;
let pdpKey: ComposeOptions["pdpKey"];
let plainKey: ComposeOptions["pdpKey"];
let elsewhereKey: ComposeOptions["pdpKey"];
let unlistedKey: ComposeOptions["pdpKey"];
let agentClientJwk: Record<string, unknown>;

const tempDir = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
};

/** Advance both clocks by `ms`. */
async function advance(ms: number): Promise<void> {
  controlledClock.advance(ms);
  await as.setClockOffset(offsetFromReal());
}

function compose(overrides: Partial<ComposeOptions> = {}): Promise<SeparatedAsNative> {
  const dir = tempDir("sep-stores-");
  return composeSeparatedAsNative({
    config: CONFIG,
    openfgaUrl: "http://unused.test",
    presharedKey: "unused",
    resourcePolicyStore: { bootstrap: "development" },
    pdpKey,
    claimsFile: join(dir, "claims.sqlite"),
    writeReservationsFile: join(dir, "write-reservations.sqlite"),
    ...overrides,
  });
}

/**
 * Run `fn` against another composition of the resource side, which holds the
 * same audience and listener ports: the file's own is closed for it and
 * composed again after.
 */
async function withComposition(overrides: Partial<ComposeOptions>, fn: (alt: SeparatedAsNative) => Promise<void>): Promise<void> {
  await resource.close();
  const alt = await compose(overrides);
  try {
    await fn(alt);
  } finally {
    await alt.close();
    resource = await compose();
  }
}

/** A Mission-bound token from the AS process: the agent's PAR, Bob's upstream login and approval for Alice, the token endpoint, DPoP-bound. */
function issue(actions: string[], constraints: Record<string, unknown> = { vendors: ["acme"] }): Promise<Issued> {
  return issueMissionToken(
    AS_URL,
    agentClientJwk,
    {
      missionIntent: JSON.stringify({
        intent: {
          goal: "Read approved Acme invoices and pay them",
          target_resources: [CANONICAL_RESOURCE],
          expires_at: new Date(Date.now() + 61 * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
        },
      }),
      authorizationDetails: JSON.stringify([{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions, constraints }]),
    },
    { upstream: { account: idp.accounts.get("bob@example.com") as never, secondFactor: "code" } },
  );
}

const missionIdOf = (issued: Issued): string => (decodeJwt(issued.accessToken) as { mission: { id: string } }).mission.id;

async function callTool(issued: Issued, tool: string, args: Record<string, unknown>) {
  const { client, close } = await createHttpMediatedClient(CANONICAL_RESOURCE, issued.accessToken, issued.dpopKeys);
  try {
    return await client.callTool(tool, args);
  } finally {
    await close();
  }
}

const decisions = (r: SeparatedAsNative, missionId: string) =>
  r.evidence.forMission(missionId).filter((e): e is Extract<Evidence, { kind: "decision" }> => e.kind === "decision");
const refusals = (r: SeparatedAsNative, missionId: string) =>
  r.evidence.forMission(missionId).filter((e): e is Extract<Evidence, { kind: "refusal" }> => e.kind === "refusal");
const executions = (r: SeparatedAsNative, missionId: string) =>
  r.evidence.forMission(missionId).filter((e) => e.kind === "execution");

/** A private-key-JWT signer for a Status client's key at the AS. */
const statusClient = async (clientId: string, key: ComposeOptions["pdpKey"]) =>
  privateKeyJwtClient({ clientId, issuer: AS_URL, privateKey: (await importJWK(key, "ES256")) as CryptoKey, kid: key.kid as string });

/** A signed Status read at the AS's record endpoint, as the PDP's client, for the payments audience (D1447): the signed response. */
async function statusAsPdp(missionId: string): Promise<{ iat: number; mission: { version: number; authority_hash: string; fresh_until: string }; authorization_details: { actions: string[] }[] }> {
  const res = await signedStatusAs(AS_URL, (await statusClient(CONFIG.pdp_client_id, pdpKey)).assertion, missionId, CANONICAL_RESOURCE);
  expect(res.status, res.text).toBe(200);
  return decodeJwt(res.text) as never;
}

/**
 * A stand-in for the AS's Mission Record endpoint: it forwards each signed
 * GET, its Mission identifier and request fields rewritten by `request`,
 * after `delayMs`, and answers with what the AS answered, or with what
 * `answer` makes of it. Its URL is the record endpoint a composition
 * relocates its reads to; the endpoint token still comes from the AS.
 */
/** What each record proxy saw, by its URL: the reads that arrived and the AS's status for each it forwarded. */
const proxyLog = new Map<string, { arrived: number; upstream: number[] }>();

async function recordProxy(opts: {
  request?: (read: { missionId: string; headers: Record<string, string> }) => { missionId: string; headers: Record<string, string> };
  answer?: (upstream: { status: number; body: string }) => { status: number; contentType: string; body: string };
  delayMs?: number;
}): Promise<string> {
  const log = { arrived: 0, upstream: [] as number[] };
  const proxy = createServer((req: IncomingMessage, res: ServerResponse) => {
    req.resume();
    log.arrived += 1;
    setTimeout(async () => {
      try {
        const url = new URL(req.url ?? "/", "http://proxy");
        const headers: Record<string, string> = {};
        for (const name of ["authorization", "accept", "mission-nonce", "mission-audience"]) {
          const v = req.headers[name];
          if (typeof v === "string") headers[name] = v;
        }
        const read = { missionId: decodeURIComponent(url.pathname.slice(url.pathname.lastIndexOf("/") + 1)), headers };
        const sent = opts.request ? opts.request(read) : read;
        const upstream = await fetch(`${RECORDS}/${encodeURIComponent(sent.missionId)}`, { headers: sent.headers });
        const got = { status: upstream.status, body: await upstream.text() };
        log.upstream.push(got.status);
        const out = opts.answer
          ? opts.answer(got)
          : { status: got.status, contentType: upstream.headers.get("content-type") ?? "text/plain", body: got.body };
        res.writeHead(out.status, { "content-type": out.contentType });
        res.end(out.body);
      } catch {
        res.destroy();
      }
    }, opts.delayMs ?? 0);
  });
  servers.push(proxy);
  await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}/missions`;
  proxyLog.set(url, log);
  return url;
}

/** The AS's statuses for the reads a record proxy forwarded: a case proves its read reached the AS. */
const forwarded = (via: string): number[] => proxyLog.get(via)?.upstream ?? [];

/** Revoke a Mission at the AS: the record operator's bodyless `DELETE` (D1441 C, D1447). */
async function revoke(missionId: string): Promise<void> {
  expect(await deleteRecord(RECORDS, missionId, RECORD_OPERATOR)).toEqual({ kind: "ended" });
}

/**
 * The refusal a source that established nothing leaves: no decision, the
 * PEP's signed Refusal Record, nothing disclosed or executed. The caller is
 * told `unknown_mission` where the AS answered that it holds no such Mission
 * (or none this client may see), else `state_unavailable`; the Refusal Record
 * carries `state_unavailable` either way (view-source.ts).
 */
function expectRefusedBeforeDecision(
  r: SeparatedAsNative,
  missionId: string,
  res: { ok: boolean; result?: unknown },
  reason: "state_unavailable" | "unknown_mission" = "state_unavailable",
): void {
  expect(res, JSON.stringify(res)).toMatchObject({ ok: false, refusal_reason: reason });
  expect(res.result).toBeUndefined();
  expect(decisions(r, missionId)).toEqual([]);
  expect(refusals(r, missionId).at(-1)?.content.denial_reason).toBe("state_unavailable");
  expect(executions(r, missionId)).toEqual([]);
}

const previousLegacyIssuers = process.env.MISSION_LEGACY_ISSUERS;
beforeAll(async () => {
  // Legacy mode (#2095): under its record policy the AS still advertises no
  // Mission request member, so the client reaches it as a legacy deployment.
  process.env.MISSION_LEGACY_ISSUERS = AS_URL;
  vi.spyOn(Fga, "bootstrap").mockResolvedValue(STUB_BOOTSTRAP as never);
  const dir = tempDir("sep-as-");
  const configPath = join(dir, "as-native-separated.json");
  writeFileSync(configPath, JSON.stringify(SHAPE));
  // The AS keeps its keys and its Missions across a restart.
  const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
  const ring = join(dir, "keys", "ring.json");
  await initSigningKeyRing(ring, AS_URL, { asToken, asStatus, asTxn, asContinuation });
  // The binding record lives apart from the ring (#1815).
  const bindings = join(tempDir("sep-bindings-"), "bindings.json");
  await bindSigningKeyRing(ring, AS_URL, { asToken, asStatus, asTxn, asContinuation }, bindings);
  const kernelFile = join(dir, "state", "kernel.db");
  const witness = join(dir, "witness", "kernel.witness");
  mkdirSync(dirname(kernelFile), { recursive: true });
  mkdirSync(dirname(witness), { recursive: true });
  reconcileKernelRecovery({ storeFile: kernelFile, witnessFile: witness, action: "init" });

  idp = await startApproverIdp({
    redirectUri: `${AS_URL}${APPROVER_LOGIN_CALLBACK_PATH}`,
    accounts: [{ sub: "idp-bob", username: "bob@example.com" }],
    port: SEPARATED.ports.idp,
  });
  // The PDP's Status client registers `provenance`, so its reads commit the
  // authority_hash its committed-set proof reads (D335); the plain one does
  // not. Each reads by the signed GET (D1447): its registration lists
  // `client_credentials`, and its record grant is `mission:read` for the
  // payments audience; the third client's grant covers another audience. The
  // fourth's registration lists no grant types and it holds no record grant.
  const pdp = await newStatusClientKey(CONFIG.pdp_client_id, { disclose: ["provenance"], recordRead: { audiences: [CANONICAL_RESOURCE] } });
  const plain = await newStatusClientKey(PLAIN_CLIENT, { recordRead: { audiences: [CANONICAL_RESOURCE] } });
  const elsewhere = await newStatusClientKey(ELSEWHERE_CLIENT, { disclose: ["provenance"], recordRead: { audiences: [ELSEWHERE_AUDIENCE] } });
  const unlisted = await newStatusClientKey(UNLISTED_CLIENT);
  pdpKey = pdp.privateJwk;
  plainKey = plain.privateJwk;
  elsewhereKey = elsewhere.privateJwk;
  unlistedKey = unlisted.privateJwk;
  asOptions = {
    configPath,
    statusClients: [pdp.registration, plain.registration, elsewhere.registration, unlisted.registration],
    recordOperatorSecret: RECORD_OPERATOR.secret,
    approverLogin: {
      issuer: idp.issuer,
      clientId: idp.client.clientId,
      clientSecret: idp.client.clientSecret,
      idTokenSigningAlgs: ["ES256"],
      identities: [{ iss: idp.issuer, sub: "idp-bob", approver: "bob" }],
      acrValues: ["mfa"],
    },
    keyRing: { ring, bindings },
    kernelStore: { file: kernelFile, witness, cookieKeys: cookieKeysFile(dirname(kernelFile)) },
    clockOffsetMs: offsetFromReal(),
  };
  as = await startSeparatedAsProcess(asOptions);
  agentClientJwk = await as.agentClientJwk();
  resource = await compose();
}, 120_000);

afterAll(async () => {
  await resource?.close();
  await as?.stop();
  await idp?.close();
  for (const s of servers) {
    s.closeAllConnections();
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
  vi.restoreAllMocks();
  controlledClock.restore();
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
  if (previousLegacyIssuers === undefined) delete process.env.MISSION_LEGACY_ISSUERS;
  else process.env.MISSION_LEGACY_ISSUERS = previousLegacyIssuers;
});


/** A file of one cookie-signing key, as a deployment keeps it for MISSION_COOKIE_KEYS (#2095). */
function cookieKeysFile(dir: string): string {
  const file = join(dir, "cookie-keys", "cookie.keys");
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${crypto.randomUUID()}${crypto.randomUUID()}\n`, { mode: 0o600 });
  return file;
}

describe("the separated AS-native configuration: its declared shape (#1101, D1258)", () => {
  it("enables status beside the co-located target's capability set, which stays without it, and the AS serves and advertises signed Mission Status at its Mission Record endpoint", async () => {
    expect([...AS_NATIVE_SEPARATED_CAPABILITIES].sort()).toEqual([...AS_NATIVE_CAPABILITIES, "status"].sort());
    expect(AS_NATIVE_CAPABILITIES.has("status")).toBe(false);
    const metadata = (await (await fetch(`${AS_URL}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    expect(metadata.mission_status_supported).toBe(true);
    expect(metadata.mission_record_endpoint).toBe(RECORDS);
  });

  it("declares its state source with the PDP, and the composition holds no kernel", () => {
    expect(resource.statement.state_source).toMatchObject({ source: SEPARATED_STATE_SOURCE, placement: "pdp" });
    expect("kernel" in resource).toBe(false);
  });

  it("refuses an undeclared placement at load and a remote PDP hop at composition, before anything connects", async () => {
    expect(() => parseAsNativeSeparatedConfig({ ...SHAPE, state_source: { ...SHAPE.state_source, placement: "pep" } })).toThrow(
      AsNativeSeparatedConfigError,
    );
    expect(() => parseAsNativeSeparatedConfig({ ...SHAPE, state_source: { ...SHAPE.state_source, source: "kernel" } })).toThrow(
      AsNativeSeparatedConfigError,
    );
    await expect(compose({ pdpMode: "remote" })).rejects.toThrow("co-resident PDP only");
  });
});

describe("the separated AS-native configuration: the PDP decides on its own signed Status read (#1101)", () => {
  it("permits a read on the signed Status view: the PEP forwards no observation, the decision commits the AS's state, and the permit ends inside the signed window", async () => {
    const envelopes: { mission_state_observation?: unknown }[] = [];
    resource.onEnforce((e) => envelopes.push(e.envelope.context as never));
    const issued = await issue([READ]);
    const missionId = missionIdOf(issued);
    const res = await callTool(issued, "get_invoice", { invoice_id: "inv-1" });
    expect(res.ok, JSON.stringify(res)).toBe(true);
    // Placed with the PDP: the PEP sends no state observation.
    expect(envelopes.at(-1)?.mission_state_observation).toBeUndefined();
    const read = resource.resolver.peek({ id: missionId, issuer: AS_URL });
    expect(read?.view.state).toBe("active");
    // The decision is the AS's state: its version and authority_hash, read back directly.
    const status = await statusAsPdp(missionId);
    const decision = decisions(resource, missionId).at(-1)?.content;
    expect(decision?.decision).toBe("permit");
    expect(decision?.mission).toMatchObject({
      policy_view_id: policyViewId({ id: missionId, version: status.mission.version, authority_hash: status.mission.authority_hash } as never, STUB_BOOTSTRAP.modelId),
      authority_hash: status.mission.authority_hash,
    });
    // The signed window (60 s) is shorter than the read class's 300 s, and the permit ends inside it.
    const freshUntilMs = read?.freshUntilMs as number;
    expect(freshUntilMs - (read?.observedAtMs as number)).toBe(SIGNED_WINDOW_MS);
    expect(Date.parse(decision?.conditions?.valid_until as string)).toBeLessThanOrEqual(read?.relianceBoundMs as number);
  });

  it("decides over the Status response's audience-scoped authorization_details: an action the AS contained denies out_of_authority at the PDP though the credential still carries it, and the credential's own authority stays a separate bound", async () => {
    const issued = await issue([READ, VENDOR_READ]);
    const missionId = missionIdOf(issued);
    expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
    const status = await statusAsPdp(missionId);
    const view = resource.resolver.peek({ id: missionId, issuer: AS_URL })?.view;
    expect(view?.authority_set.flatMap((e) => e.actions)).toEqual(status.authorization_details.flatMap((e) => e.actions));
    // This capability set serves no containment; the harness applies it at the AS.
    await as.contain(missionId, [{ resource: CANONICAL_RESOURCE, actions: [READ] }]);
    await advance(SIGNED_WINDOW_MS + 1_000);
    const contained = await callTool(issued, "get_invoice", { invoice_id: "inv-1" });
    expect(contained, JSON.stringify(contained)).toMatchObject({ ok: false, denial_reason: "out_of_authority" });
    expect(contained.result).toBeUndefined();
    // The PDP decided it: the Status view no longer carries the action, so it
    // is outside the Authority Set; a contained action is offered no way back.
    expect(contained.insufficient_authorization).toBeUndefined();
    expect(decisions(resource, missionId).at(-1)?.content).toMatchObject({ decision: "deny", denial_reason: "out_of_authority" });
    expect((decodeJwt(issued.accessToken) as { authorization_details: { actions: string[] }[] }).authorization_details.flatMap((e) => e.actions)).toContain(READ);
    expect((await statusAsPdp(missionId)).authorization_details.flatMap((e) => e.actions)).not.toContain(READ);
    expect((await callTool(issued, "lookup_vendor", { vendor_id: "acme" })).ok).toBe(true);
    // An action the credential never carried is refused at the credential
    // bound, before any decision, whatever the Status view says.
    const reader = await issue([READ]);
    const readerId = missionIdOf(reader);
    const outside = await callTool(reader, "lookup_vendor", { vendor_id: "acme" });
    expect(outside).toMatchObject({ ok: false, denial_reason: "out_of_authority" });
    expect(decisions(resource, readerId)).toEqual([]);
    expect(refusals(resource, readerId).at(-1)?.content.denial_reason).toBe("credential_authority_insufficient");
  });

  it("establishes no state through a Status client the AS grants no provenance: the PDP's view must commit authority_hash, so state_unavailable before any decision", async () => {
    await withComposition({ config: { ...CONFIG, pdp_client_id: PLAIN_CLIENT }, pdpKey: plainKey }, async (alt) => {
      const issued = await issue([READ]);
      expectRefusedBeforeDecision(alt, missionIdOf(issued), await callTool(issued, "get_invoice", { invoice_id: "inv-1" }));
    });
  });

  it("relies on a cached read at its signed observation point, never re-stamped, and caps every permit on it at the same signed bound", async () => {
    const issued = await issue([READ]);
    const missionId = missionIdOf(issued);
    expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
    const first = resource.resolver.peek({ id: missionId, issuer: AS_URL });
    await advance(20_000);
    expect((await callTool(issued, "get_invoice", { invoice_id: "inv-2" })).ok).toBe(true);
    const second = resource.resolver.peek({ id: missionId, issuer: AS_URL });
    expect(second?.source).toBe("cached");
    expect(second?.observedAtMs).toBe(first?.observedAtMs);
    const permits = decisions(resource, missionId).map((d) => Date.parse(d.content.conditions?.valid_until as string));
    expect(permits).toHaveLength(2);
    for (const until of permits) expect(until).toBeLessThanOrEqual(first?.relianceBoundMs as number);
  });

  it("ages each observation against its action class's window, apart from the signed bound: past a 20 s read window the PDP reads again though the signed 60 s window has not passed (test statement)", async () => {
    const shortRead = separatedStatement({
      ...RUNTIME_POSTURE,
      state_source: {
        ...RUNTIME_POSTURE.state_source,
        per_class: {
          ...RUNTIME_POSTURE.state_source.per_class,
          consequential_read: { ...RUNTIME_POSTURE.state_source.per_class.consequential_read, max_staleness_seconds: 20 },
        },
      },
    } as never);
    await withComposition({ statement: shortRead }, async (alt) => {
      const issued = await issue([READ]);
      const missionId = missionIdOf(issued);
      expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
      const first = alt.resolver.peek({ id: missionId, issuer: AS_URL });
      await advance(10_000);
      expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
      expect(alt.resolver.peek({ id: missionId, issuer: AS_URL })?.observedAtMs).toBe(first?.observedAtMs);
      await advance(11_000);
      expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
      const reread = alt.resolver.peek({ id: missionId, issuer: AS_URL });
      expect(reread?.observedAtMs).toBeGreaterThan(first?.observedAtMs as number);
      expect((first?.freshUntilMs as number) - Date.now()).toBeGreaterThan(0);
    });
  });
});

describe("the separated AS-native configuration: revocation and suspension at the AS (#1101)", () => {
  it("observes a revocation by the record DELETE within the signed bound: relied on until its fresh_until, then mission_inactive", async () => {
    const issued = await issue([READ]);
    const missionId = missionIdOf(issued);
    expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
    await revoke(missionId);
    // Inside the signed window the earlier observation stands: the declared bound.
    expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
    await advance(SIGNED_WINDOW_MS + 1_000);
    const after = await callTool(issued, "get_invoice", { invoice_id: "inv-1" });
    expect(after).toMatchObject({ ok: false, denial_reason: "mission_inactive" });
    expect(after.result).toBeUndefined();
    expect(decisions(resource, missionId).at(-1)?.content).toMatchObject({ decision: "deny", denial_reason: "mission_inactive" });
  });

  it("observes a suspension the same way: then mission_inactive", async () => {
    const issued = await issue([READ]);
    const missionId = missionIdOf(issued);
    expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
    await as.suspend(missionId);
    await advance(SIGNED_WINDOW_MS + 1_000);
    const after = await callTool(issued, "get_invoice", { invoice_id: "inv-1" });
    expect(after).toMatchObject({ ok: false, denial_reason: "mission_inactive" });
    expect(after.result).toBeUndefined();
    expect(decisions(resource, missionId).at(-1)?.content).toMatchObject({ decision: "deny", denial_reason: "mission_inactive" });
  });

  it("refuses the commit of a Mission revoked after its prepare: the commit-phase decision reads the AS now, and nothing executes", async () => {
    const issued = await issue([READ, EXECUTE], PAY);
    const missionId = missionIdOf(issued);
    const prepare = await callTool(issued, "hold_transfer", { invoice_id: "inv-1" });
    expect(prepare.ok, JSON.stringify(prepare)).toBe(true);
    await revoke(missionId);
    const commit = await callTool(issued, "execute_wire_transfer", { invoice_id: "inv-1", idempotency_key: `idem_${crypto.randomUUID()}` });
    // A cached read would still say active; the fresh read says revoked.
    expect(commit).toMatchObject({ ok: false, denial_reason: "mission_inactive" });
    expect(decisions(resource, missionId).at(-1)?.content).toMatchObject({
      decision: "deny",
      denial_reason: "mission_inactive",
      action_phase: "commit",
    });
    expect(resource.connectors.ledgerEntries(missionId)).toHaveLength(0);
    expect(resource.connectors.committedEffects(missionId)).toEqual([]);
  });
});

describe("the separated AS-native configuration: a source that establishes nothing authorizes nothing (#1101)", () => {
  it("a Status answer for another Mission establishes no state: state_unavailable before any decision", async () => {
    const other = missionIdOf(await issue([READ]));
    const via = await recordProxy({ request: (read) => ({ ...read, missionId: other }) });
    await withComposition({ recordEndpoint: via }, async (alt) => {
      const issued = await issue([READ]);
      const missionId = missionIdOf(issued);
      expectRefusedBeforeDecision(alt, missionId, await callTool(issued, "get_invoice", { invoice_id: "inv-1" }));
    });
    expect(forwarded(via)).toContain(200);
  });

  it("a Mission the AS does not hold is unknown_mission before any decision", async () => {
    const via = await recordProxy({ request: (read) => ({ ...read, missionId: `m-${crypto.randomUUID()}` }) });
    await withComposition({ recordEndpoint: via }, async (alt) => {
      const issued = await issue([READ]);
      expectRefusedBeforeDecision(alt, missionIdOf(issued), await callTool(issued, "get_invoice", { invoice_id: "inv-1" }), "unknown_mission");
    });
    expect(forwarded(via)).toContain(404);
  });

  it("an unauthenticated read (no endpoint token) establishes no state: state_unavailable before any decision", async () => {
    const via = await recordProxy({
      request: ({ missionId, headers: { authorization: _token, ...headers } }) => ({ missionId, headers }),
    });
    await withComposition({ recordEndpoint: via }, async (alt) => {
      const issued = await issue([READ]);
      expectRefusedBeforeDecision(alt, missionIdOf(issued), await callTool(issued, "get_invoice", { invoice_id: "inv-1" }));
    });
    expect(forwarded(via)).toContain(401);
  });

  it("a client the AS has not authorized to read this audience's Status (its record grant covers another audience) gets the not-found an unknown Mission gets: unknown_mission before any decision", async () => {
    await withComposition({ config: { ...CONFIG, pdp_client_id: ELSEWHERE_CLIENT }, pdpKey: elsewhereKey }, async (alt) => {
      const issued = await issue([READ]);
      expectRefusedBeforeDecision(alt, missionIdOf(issued), await callTool(issued, "get_invoice", { invoice_id: "inv-1" }), "unknown_mission");
    });
  });

  it("a client whose registration lists no client_credentials obtains no endpoint token: state_unavailable before any decision", async () => {
    await withComposition({ config: { ...CONFIG, pdp_client_id: UNLISTED_CLIENT }, pdpKey: unlistedKey }, async (alt) => {
      const issued = await issue([READ]);
      expectRefusedBeforeDecision(alt, missionIdOf(issued), await callTool(issued, "get_invoice", { invoice_id: "inv-1" }));
    });
  });

  it("a key the AS never registered establishes no state: state_unavailable before any decision", async () => {
    const stranger = await newStatusClientKey(CONFIG.pdp_client_id);
    await withComposition({ pdpKey: stranger.privateJwk }, async (alt) => {
      const issued = await issue([READ]);
      expectRefusedBeforeDecision(alt, missionIdOf(issued), await callTool(issued, "get_invoice", { invoice_id: "inv-1" }));
    });
  });

  it("a signed Status the AS never published a key for establishes no state: state_unavailable before any decision", async () => {
    // A double that answers for the AS, signing with a key the AS never published.
    const stranger = await generateKeyPair("ES256");
    let reads = 0;
    // A signed GET: the Mission from its path segment, the nonce from its field.
    const double = createServer((req, res) => {
      reads += 1;
      req.resume();
      req.on("end", async () => {
        const url = new URL(req.url ?? "/", "http://double");
        const nonce = req.headers["mission-nonce"];
        const iat = Math.floor(Date.now() / 1000);
        const jws = await new SignJWT({
          sub: CONFIG.pdp_client_id,
          nonce: typeof nonce === "string" ? nonce : "",
          mission: {
            id: decodeURIComponent(url.pathname.slice(url.pathname.lastIndexOf("/") + 1)),
            issuer: AS_URL,
            state: "active",
            version: 1,
            authority_hash: "sha-256:x",
            fresh_until: new Date((iat + 60) * 1000).toISOString(),
          },
          authorization_details: [{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: [READ] }],
        })
          .setProtectedHeader({ alg: "ES256", kid: TOPOLOGY.keys.asStatus.kid, typ: "mission-status-response+jwt" })
          .setIssuer(AS_URL)
          .setAudience(CANONICAL_RESOURCE)
          .setIssuedAt(iat)
          .setExpirationTime(iat + 60)
          .sign(stranger.privateKey);
        res.writeHead(200, { "content-type": "application/mission-status-response+jwt" });
        res.end(jws);
      });
    });
    servers.push(double);
    await new Promise<void>((resolve) => double.listen(0, "127.0.0.1", resolve));
    await withComposition({ recordEndpoint: `http://127.0.0.1:${(double.address() as AddressInfo).port}/missions` }, async (alt) => {
      const issued = await issue([READ]);
      expectRefusedBeforeDecision(alt, missionIdOf(issued), await callTool(issued, "get_invoice", { invoice_id: "inv-1" }));
    });
    expect(reads).toBeGreaterThan(0);
  });

  it("an issuer answering unavailable or rate_limited establishes no state: state_unavailable before any decision", async () => {
    for (const [status, error] of [
      [503, "unavailable"],
      [429, "rate_limited"],
    ] as const) {
      const via = await recordProxy({ answer: () => ({ status, contentType: "application/json", body: JSON.stringify({ error }) }) });
      await withComposition({ recordEndpoint: via }, async (alt) => {
        const issued = await issue([READ]);
        expectRefusedBeforeDecision(alt, missionIdOf(issued), await callTool(issued, "get_invoice", { invoice_id: "inv-1" }));
      });
      expect(forwarded(via)).toContain(200);
    }
  });

  it("a malformed answer establishes no state: state_unavailable before any decision", async () => {
    const via = await recordProxy({ answer: () => ({ status: 200, contentType: "application/mission-status-response+jwt", body: "not.a.status" }) });
    await withComposition({ recordEndpoint: via }, async (alt) => {
      const issued = await issue([READ]);
      expectRefusedBeforeDecision(alt, missionIdOf(issued), await callTool(issued, "get_invoice", { invoice_id: "inv-1" }));
    });
    expect(forwarded(via)).toContain(200);
  });

  it("a source slower than its deadline establishes no state: state_unavailable before any decision, within the deadline", async () => {
    const via = await recordProxy({ delayMs: 1_500 });
    await withComposition({ recordEndpoint: via, config: { ...CONFIG, state_source: { ...CONFIG.state_source, timeout_ms: 300 } } }, async (alt) => {
      const issued = await issue([READ]);
      const started = performance.now();
      const res = await callTool(issued, "get_invoice", { invoice_id: "inv-1" });
      expect(performance.now() - started).toBeLessThan(1_500);
      expectRefusedBeforeDecision(alt, missionIdOf(issued), res);
    });
    expect(proxyLog.get(via)?.arrived).toBeGreaterThan(0);
  });
});

describe("the separated AS-native configuration: the credential and its presenter stay separately enforced (#1101)", () => {
  it("refuses a token presented under another holder's DPoP key though its Mission is active, before any decision", async () => {
    const issued = await issue([READ]);
    const missionId = missionIdOf(issued);
    expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
    const otherHolder = await issue([READ]);
    const before = decisions(resource, missionId).length;
    const res = await fetch(CANONICAL_RESOURCE, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `DPoP ${issued.accessToken}`,
        dpop: await dpopProofFor(otherHolder.dpopKeys, canonicalHtu(CANONICAL_RESOURCE), "POST", issued.accessToken),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_invoice", arguments: { invoice_id: "inv-1" } } }),
    });
    expect(res.status).toBe(401);
    expect(decisions(resource, missionId)).toHaveLength(before);
  });
});

describe("the separated AS-native configuration: the AS stops and starts (#1101)", () => {
  it("with the AS down, a commit decision denies stale_state though the PEP's read is within its bounds, and an expired read refuses state_unavailable; restarted on its key ring and store, it reads again", async () => {
    const issued = await issue([READ, EXECUTE], PAY);
    const missionId = missionIdOf(issued);
    expect((await callTool(issued, "get_invoice", { invoice_id: "inv-1" })).ok).toBe(true);
    await as.stop();
    try {
      // The PEP's read is still within its bounds; the PDP's commit-phase
      // read reaches no AS, so the decision has no state, and nothing the PEP
      // holds stands in for it.
      const commit = await callTool(issued, "execute_wire_transfer", { invoice_id: "inv-1", idempotency_key: `idem_${crypto.randomUUID()}` });
      expect(commit).toMatchObject({ ok: false, denial_reason: "stale_state" });
      expect(decisions(resource, missionId).at(-1)?.content).toMatchObject({ decision: "deny", denial_reason: "stale_state", action_phase: "commit" });
      // Past the signed window, nothing cached is relied on and nothing new is read.
      controlledClock.advance(SIGNED_WINDOW_MS + 1_000);
      const expired = await callTool(issued, "get_invoice", { invoice_id: "inv-1" });
      expect(expired).toMatchObject({ ok: false, refusal_reason: "state_unavailable" });
      expect(expired.result).toBeUndefined();
      expect(refusals(resource, missionId).at(-1)?.content.denial_reason).toBe("state_unavailable");
      expect(resource.connectors.ledgerEntries(missionId)).toHaveLength(0);
    } finally {
      as = await startSeparatedAsProcess({ ...asOptions, clockOffsetMs: offsetFromReal() });
      agentClientJwk = await as.agentClientJwk();
    }
    // The same keys and the same Missions: the read verifies and permits.
    const again = await callTool(issued, "get_invoice", { invoice_id: "inv-1" });
    expect(again.ok, JSON.stringify(again)).toBe(true);
  });
});

describe("the separated AS-native configuration's AS under its record policy (@spec mission-base#management, status#mission-status-authentication, W2 route retirement slice 5, D1441 B, D1447)", () => {
  /** A client credentials request at the AS's token endpoint, authenticated by `assertion`. */
  const clientCredentials = async (assertion: string, resource: string, scope = "mission:read") => {
    const res = await fetch(`${AS_URL}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials", resource, scope, client_assertion_type: CLIENT_ASSERTION_TYPE, client_assertion: assertion }),
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };
  /** A read at the record endpoint with an endpoint token, for `audience`, accepting `accept`. */
  const recordRead = (token: string, missionId: string, audience = CANONICAL_RESOURCE, accept = "application/mission-status-response+jwt") =>
    fetch(`${RECORDS}/${encodeURIComponent(missionId)}`, {
      headers: { authorization: `Bearer ${token}`, accept, "mission-nonce": freshMissionNonce(), "mission-audience": audience },
    });

  it("grants and registrations: the PDP's registration lists client_credentials, so it takes a bearer record endpoint token, mission:read only though it asks for mission:end too, and no refresh token; any other resource is refused invalid_target; a Status client whose registration lists no client_credentials is refused the grant; ap-agent takes its token; the operator's credential obtains none", async () => {
    const pdp = await statusClient(CONFIG.pdp_client_id, pdpKey);
    const granted = await clientCredentials(await pdp.assertion(), RECORDS, "mission:read mission:end");
    expect(granted).toMatchObject({ status: 200, body: { token_type: "Bearer", scope: "mission:read" } });
    expect(granted.body.refresh_token).toBeUndefined();
    expect(await clientCredentials(await pdp.assertion(), CANONICAL_RESOURCE)).toMatchObject({ status: 400, body: { error: "invalid_target" } });
    expect(await clientCredentials(await (await statusClient(UNLISTED_CLIENT, unlistedKey)).assertion(), RECORDS)).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "requested grant type is not allowed for this client" },
    });
    const agent = await clientAssertionSigner(AS_URL, agentClientJwk);
    expect(await clientCredentials(await agent(), RECORDS)).toMatchObject({ status: 200, body: { scope: "mission:read" } });
    const byOperator = await fetch(`${AS_URL}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", authorization: operatorBasic(RECORD_OPERATOR) },
      body: new URLSearchParams({ grant_type: "client_credentials", resource: RECORDS, scope: "mission:read" }),
    });
    expect(byOperator.status).toBe(401);
    expect(((await byOperator.json()) as { error?: string }).error).toBe("invalid_client");
    expect(RECORD_OPERATOR.id).toBe(SEPARATED_RECORD_OPERATOR_ID);
  });

  it("Mission requests: a PAR carrying authorization_details without mission_expires_in is refused invalid_request, and one without a Mission Intent still is; the approval flow, which carries both, issues the Mission", async () => {
    const sign = await clientAssertionSigner(AS_URL, agentClientJwk);
    const par = async (members: Record<string, string>) => {
      const res = await fetch(`${AS_URL}/request`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: "ap-agent",
          response_type: "code",
          redirect_uri: "http://localhost:9999/cb",
          resource: CANONICAL_RESOURCE,
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
          authorization_details: JSON.stringify([{ type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: [READ], constraints: { vendors: ["acme"] } }]),
          ...members,
          client_assertion: await sign(),
          client_assertion_type: CLIENT_ASSERTION_TYPE,
        }),
      });
      return { status: res.status, body: (await res.json()) as Record<string, unknown> };
    };
    const expiresAt = new Date(Date.now() + 61 * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const intent = JSON.stringify({ intent: { goal: "Read approved Acme invoices", target_resources: [CANONICAL_RESOURCE], expires_at: expiresAt } });
    expect(await par({ mission_intent: intent })).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "a Mission request requires mission_expires_in" },
    });
    expect(await par({ mission_expires_in: "3600" })).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "mission_expires_in requires a positive integer and a Mission Intent" },
    });
    const missionId = missionIdOf(await issue([READ]));
    expect(((await statusAsPdp(missionId)) as unknown as { mission: { state: string } }).mission.state).toBe("active");
  });

  it("discovery: the metadata advertises the Mission Record endpoint, mission_status_supported and its signing algorithms, and no mission_status_endpoint, so the PDP's resolver selects the signed GET; mission_bound_authorization_supported is withdrawn", async () => {
    const meta = (await (await fetch(`${AS_URL}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;
    expect(meta.issuer).toBe(AS_URL);
    expect(meta.mission_record_endpoint).toBe(RECORDS);
    expect(meta.mission_status_supported).toBe(true);
    expect(meta.mission_status_signing_alg_values_supported).toContain("ES256");
    for (const member of [
      "mission_status_endpoint",
      "mission_status_endpoint_auth_methods_supported",
      "mission_status_endpoint_auth_signing_alg_values_supported",
      "mission_bound_authorization_supported",
    ]) {
      expect(Object.hasOwn(meta, member), member).toBe(false);
    }
    expect(selectStatusTransport(meta, ["ES256"])).toEqual({ kind: "signed-get", recordEndpoint: RECORDS, tokenEndpoint: `${AS_URL}/token` });
  });

  it("record and Status access: the PDP reads another client's Mission only as the signed representation, committing authority_hash by its provenance privilege; the JSON record, an audience outside its record grant and an unknown Mission get 404, and its DELETE gets 403 insufficient_scope; ap-agent reads its own Mission as JSON", async () => {
    const missionId = missionIdOf(await issue([READ]));
    const pdp = await statusClient(CONFIG.pdp_client_id, pdpKey);
    const token = await recordReadToken(`${AS_URL}/token`, RECORDS, pdp.assertion);
    const signed = await recordRead(token, missionId);
    expect(signed.status).toBe(200);
    const payload = decodeJwt(await signed.text()) as { sub: string; aud: string; mission: { id: string; authority_hash?: string } };
    expect(payload).toMatchObject({ sub: CONFIG.pdp_client_id, aud: CANONICAL_RESOURCE, mission: { id: missionId } });
    expect(payload.mission.authority_hash).toMatch(/^sha-256:/);
    for (const refused of [
      await fetch(`${RECORDS}/${encodeURIComponent(missionId)}`, { headers: { authorization: `Bearer ${token}`, accept: "application/json" } }),
      await recordRead(token, missionId, ELSEWHERE_AUDIENCE),
      await recordRead(token, `m-${crypto.randomUUID()}`),
    ]) {
      expect(refused.status).toBe(404);
      await refused.arrayBuffer();
    }
    const ended = await fetch(`${RECORDS}/${encodeURIComponent(missionId)}`, { method: "DELETE", headers: { authorization: `Bearer ${token}` } });
    expect(ended.status).toBe(403);
    expect(ended.headers.get("www-authenticate")).toContain('error="insufficient_scope"');
    await ended.arrayBuffer();
    const agent = await clientAssertionSigner(AS_URL, agentClientJwk);
    const own = await fetch(`${RECORDS}/${encodeURIComponent(missionId)}`, {
      headers: { authorization: `Bearer ${await recordReadToken(`${AS_URL}/token`, RECORDS, agent)}`, accept: "application/json" },
    });
    expect(own.status).toBe(200);
    expect(await own.json()).toMatchObject({ id: missionId, state: "active" });
  });

  it("revocation: no Lifecycle endpoint is advertised, the RFC 7009 revocation endpoint is, and a revoke sent to the Lifecycle route answers 404; the operator's credential reads nothing; the operator's DELETE ends ap-agent's Mission, and the PDP's next signed read reports it terminated", async () => {
    const missionId = missionIdOf(await issue([READ]));
    const meta = (await (await fetch(`${AS_URL}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;
    expect(Object.hasOwn(meta, "mission_lifecycle_endpoint")).toBe(false);
    // The record policy serves RFC 7009 revocation, though `token-revocation` is off (mission-base#lifecycle).
    expect(meta.revocation_endpoint).toBe(`${AS_URL}/token/revocation`);
    const lifecycle = await fetch(`${AS_URL}/mission/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        mission_id: missionId,
        operation: "revoke",
        nonce: crypto.randomUUID(),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await (await statusClient(UNLISTED_CLIENT, unlistedKey)).assertion(),
      }),
    });
    expect(lifecycle.status).toBe(404);
    await lifecycle.arrayBuffer();
    const operatorRead = await fetch(`${RECORDS}/${encodeURIComponent(missionId)}`, { headers: { authorization: operatorBasic(RECORD_OPERATOR), accept: "application/json" } });
    expect(operatorRead.status).toBe(401);
    await operatorRead.arrayBuffer();
    expect(((await statusAsPdp(missionId)) as unknown as { mission: { state: string } }).mission.state).toBe("active");
    await revoke(missionId);
    expect(((await statusAsPdp(missionId)) as unknown as { mission: { state: string } }).mission.state).toBe("terminated");
  });

  it("startup: the AS process refuses a PDP client whose registration lacks the record grant or client_credentials, and a record operator secret under 32 characters, before it listens", async () => {
    type StatusClient = (typeof asOptions.statusClients)[number];
    const pdpWithout = (strip: (c: StatusClient) => StatusClient) =>
      asOptions.statusClients.map((c) => (c.client_id === CONFIG.pdp_client_id ? strip(c) : c));
    for (const statusClients of [pdpWithout(({ record: _record, ...c }) => c), pdpWithout(({ grant_types: _grants, ...c }) => c)]) {
      await expect(startSeparatedAsProcess({ ...asOptions, statusClients })).rejects.toThrow(
        `gives the PDP's client ${CONFIG.pdp_client_id} no record grant with client_credentials`,
      );
    }
    await expect(startSeparatedAsProcess({ ...asOptions, recordOperatorSecret: "s".repeat(31) })).rejects.toThrow(
      "AS_NATIVE_SEPARATED_RECORD_OPERATOR_SECRET must be set, at least 32 characters",
    );
  }, 90_000);

  it("legacy routes: the Status POST answers 404, to the PDP's own request included; the development Status GET answers 404 to the published development token; that token authenticates nothing at the development Lifecycle route, since the record policy loads no development principal (D1466), and the Mission stays active", async () => {
    const missionId = missionIdOf(await issue([READ]));
    const pdp = await statusClient(CONFIG.pdp_client_id, pdpKey);
    const res = await fetch(`${AS_URL}/mission/status`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        mission_id: missionId,
        audience: CANONICAL_RESOURCE,
        nonce: crypto.randomUUID(),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await pdp.assertion(),
      }),
    });
    expect(res.status).toBe(404);
    await res.arrayBuffer();
    // The retired development status route is not served, whatever the
    // credential; the published development token (svc:console's) included.
    const devGet = await fetch(`${AS_URL}/missions/${encodeURIComponent(missionId)}/status?nonce=${freshMissionNonce()}`, {
      headers: { "x-service-token": DEV_SERVICE_TOKEN },
    });
    expect(devGet.status).toBe(404);
    await devGet.arrayBuffer();
    // The record policy loads no shipped development principal (D1466), so
    // the published token authenticates nothing at the dev lifecycle route.
    const devRevoke = await fetch(`${AS_URL}/missions/${encodeURIComponent(missionId)}/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
      body: JSON.stringify({ operation: "revoke", nonce: crypto.randomUUID() }),
    });
    expect(devRevoke.status).toBe(401);
    expect(await devRevoke.json()).toEqual({ error: "unauthorized" });
    expect(((await statusAsPdp(missionId)) as unknown as { mission: { state: string } }).mission.state).toBe("active");
  });

  it("consumers: the composition refuses an AS whose metadata selects any transport but the signed GET, a legacy mission_status_endpoint alone included, before it opens a listener", async () => {
    const real = (await (await fetch(`${AS_URL}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    const legacy = createServer((req, res) => {
      req.resume();
      const at = `http://localhost:${(legacy.address() as AddressInfo).port}`;
      if (req.url?.startsWith("/.well-known/")) {
        const { mission_record_endpoint: _record, mission_status_supported: _supported, ...rest } = real;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ...rest, issuer: at, mission_status_endpoint: `${at}/mission/status` }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    servers.push(legacy);
    await new Promise<void>((resolve) => legacy.listen(0, "127.0.0.1", resolve));
    const port = (legacy.address() as AddressInfo).port;
    // The configuration's own listeners are freed first, so a composition that
    // did not refuse would open them and be caught here, not collide.
    await resource.close();
    let opened: SeparatedAsNative | undefined;
    try {
      const outcome = await compose({ config: { ...CONFIG, authorization_server: { host: "localhost", port } } }).then(
        (alt) => {
          opened = alt;
          return "opened";
        },
        (e: Error) => e.message,
      );
      expect(outcome).toMatch(/^the issuer at http:\/\/localhost:\d+ advertises no signed Mission Status$/);
    } finally {
      await opened?.close();
      resource = await compose();
    }
  });
});
