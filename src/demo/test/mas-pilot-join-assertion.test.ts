/**
 * @spec authority-server#join-assertion-request, authority-server#join-assertion-pdp,
 * authority-server#join-authzen (#1454)
 *
 * The separated MAS pilot's Join Assertion path end to end: the MAS in its own
 * process mints sender-bound Join Assertions for estate credentials (a JWT
 * validated under the estate's JWKS, an opaque token introspected as the MAS's
 * own introspection client), the PEP requests one for each joined request and
 * carries it with the credential's digest and thumbprint, and the PDP joins on
 * it. The configuration declares the requirement for `consequential_read`, so
 * a joined read is never decided under the mapping join alone.
 *
 * Each refusal asserts that nothing was disclosed or committed and names its
 * evidence carrier, the PDP's signed Decision Evidence. The PEP's requests to
 * the MAS pass through a test seam (`wrapAssertionSource`) that can substitute
 * what the MAS returned; an assertion the MAS would never mint is signed with
 * the MAS's own Status key, read from the key ring this file initializes.
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bindSigningKeyRing, initSigningKeyRing, loadSigningKeyRing } from "@mission/authorization-server";
import { TOPOLOGY } from "@mission/demo-data";
import { accessTokenHash, CANONICAL_RESOURCE, type DecisionEvidence, type JoinAssertionSource } from "@mission/mcp-payments";
import type { EvaluationRequest } from "@mission/pdp";
import { calculateJwkThumbprint, decodeJwt, exportJWK, generateKeyPair, importJWK, type JWK, type JWTPayload, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { initScopeBindingLedger, MemoryScopeBindingLedger } from "../src/mas-pilot/scope-binding-ledger.js";
import { composeMasPilot } from "../src/mas-pilot/compose.js";
import { loadMasPilotConfig, type MasPilotConfig, parseMasPilotConfig } from "../src/mas-pilot/config.js";
import { obtainEstateToken } from "../src/mas-pilot/estate-client.js";
import { launchMasPilot, masPilotLaunchOptions } from "../src/mas-pilot/launcher.js";
import { newStatusClientKey } from "../src/mas-pilot/mas-as.js";
import { type MasProcess, startMasProcess } from "../src/mas-pilot/mas-process.js";
import { composeSeparatedMasPilot, type SeparatedMasPilot } from "../src/mas-pilot/separated.js";
import { call, estateToken, INVOICES_READ, OPENFGA, openfgaReachable, READ_ACTIONS, relocateEstate, type Credential } from "./mas-pilot-support.js";
import { LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

const fgaReachable = await openfgaReachable();
const d = fgaReachable ? describe : describe.skip;

const MAS_PORT = 14905;
const MAS_URL = `http://127.0.0.1:${MAS_PORT}`;
const ESTATE_PORT = 14906;
const ENDPOINT = `${MAS_URL}/mission/join-assertion`;
const LEDGER = "https://ledger.estate.invalid/api";
const OTHER_PDP = "mas-pilot-pdp-2";
/** Enrolled for the payments scope in the PEP role alone (#1591). */
const PEP_ONLY = "mas-pilot-pep-only";
/** A registered Status client the MAS enrolls for nothing (#1591). */
const OUTSIDER = "mas-pilot-outsider";
const DELEGATE = "subagent-invoice-extractor";
/** A registered Status client enrolled for nothing, recorded as a Mission's delegate to test visibility (#1561). */
const DELEGATE_PEP = "mas-pilot-delegate-pep";
const PAYEE = "acct-acme-001";

/**
 * The separated configuration with the Join Assertion path declared: the
 * estate on its own port, the Mission issuer at the MAS, a second PDP and a
 * PEP-only client enrolled for the payments scope, the JWT bot also
 * registered for the estate's ledger, and an assertion required on every
 * joined read.
 */
function joinConfig(): MasPilotConfig {
  const base = relocateEstate(loadMasPilotConfig(), ESTATE_PORT);
  const moved = JSON.parse(JSON.stringify(base).split(JSON.stringify(base.mission_issuer).slice(1, -1)).join(MAS_URL)) as MasPilotConfig;
  return {
    ...moved,
    estate: {
      ...moved.estate,
      clients: moved.estate.clients.map((c) => (c.client_id === "estate-ap-bot-7f3" ? { ...c, resources: [...c.resources, LEDGER] } : c)),
    },
    separated_mas: {
      ...moved.separated_mas,
      port: MAS_PORT,
      enrollment: [
        ...moved.separated_mas.enrollment,
        { client_id: OTHER_PDP, roles: ["pdp"], enforcement_scopes: [CANONICAL_RESOURCE] },
        { client_id: PEP_ONLY, roles: ["pep"], enforcement_scopes: [CANONICAL_RESOURCE] },
      ],
    },
    join_assertion: { introspection_client_id: "mas-join-introspector", required: false, required_classes: ["consequential_read"], pdp_algorithms: ["ES256"] },
  };
}

const dirs: string[] = [];
let config: MasPilotConfig;
let mas: MasProcess;
let pilot: SeparatedMasPilot;
let pdpKey: JWK;
let statusKey: CryptoKey;
let statusKid: string;
/** The MAS's introspection client secret at the estate, generated for this file. */
let joinSecret: string;
const requests: EvaluationRequest[] = [];
/** What the PEP's source returned for each request, after any substitution. */
const obtained: Array<string | undefined> = [];
/** A substitution for one test: given the PEP's request and the real source, what the PEP receives. */
let substitute: ((input: Parameters<JoinAssertionSource["obtain"]>[0], real: JoinAssertionSource) => Promise<string | undefined>) | undefined;

const previousLegacyIssuers = process.env.MISSION_LEGACY_ISSUERS;
beforeAll(async () => {
  // Legacy mode (#2095): the MAS each launcher case approves at is in the
  // reference's default configuration. Its MAS process inherits the setting.
  process.env.MISSION_LEGACY_ISSUERS = [MAS_PORT + 2, MAS_PORT + 4].map((port) => `http://127.0.0.1:${port}`).join(" ");
  // The shared separated pilot needs OpenFGA. Without it every `d` block is
  // skipped and the ungated blocks build their own fixtures, so start nothing.
  if (!fgaReachable) return;
  const dir = mkdtempSync(join(tmpdir(), "mas-pilot-join-assertion-"));
  dirs.push(dir);
  const { asToken, asStatus, asTxn, asContinuation } = TOPOLOGY.keys;
  const keyRing = join(dir, "keys", "ring.json");
  const roles = { asToken, asStatus, asTxn, asContinuation };
  await initSigningKeyRing(keyRing, MAS_URL, roles);
  const keyBindings = join(mkdtempSync(join(tmpdir(), "mas-bindings-")), "key-bindings.json");
  await bindSigningKeyRing(keyRing, MAS_URL, roles, keyBindings);
  // The MAS's active Status generation, as the AS itself loads it from the ring (#831 B2).
  const { asStatus: status } = await loadSigningKeyRing(keyRing, MAS_URL, roles);
  statusKid = status.kid;
  statusKey = status.privateKey;
  config = joinConfig();
  const configPath = join(dir, "mas-pilot.json");
  writeFileSync(configPath, JSON.stringify(config));
  const pdp = await newStatusClientKey(config.separated_mas.pdp_client_id, { disclose: ["provenance"] });
  pdpKey = pdp.privateJwk;
  const pepOnly = await newStatusClientKey(PEP_ONLY);
  const outsider = await newStatusClientKey(OUTSIDER);
  const delegatePep = await newStatusClientKey(DELEGATE_PEP);
  callerKeys.set(PEP_ONLY, pepOnly.privateJwk);
  callerKeys.set(OUTSIDER, outsider.privateJwk);
  callerKeys.set(DELEGATE_PEP, delegatePep.privateJwk);
  // The MAS's introspection client secret, generated here and given to both
  // the MAS and the estate the pilot starts.
  const joinIntrospectionSecret = crypto.randomUUID();
  joinSecret = joinIntrospectionSecret;
  mas = await startMasProcess({
    configPath,
    statusClients: [pdp.registration, pepOnly.registration, outsider.registration, delegatePep.registration],
    keyRing,
    keyBindings,
    joinIntrospectionSecret,
    scopeBindings: initializedLedgerAt(join(dir, "scope-bindings.db")),
    // Delegate edges are recorded only at the MAS's operator console (#1561).
    operatorConsole: true,
  });
  pilot = await composeSeparatedMasPilot({
    openfga: OPENFGA,
    resourcePolicyStore: { bootstrap: "development" }, scopeBindings: new MemoryScopeBindingLedger(),
    observeDecisionRequest: (r) => requests.push(r),
    config,
    mas: { url: MAS_URL, pdpKey },
    joinIntrospectionSecret,
    wrapAssertionSource: (real) => ({
      obtain: async (input) => {
        const out = substitute ? await substitute(input, real) : await real.obtain(input);
        obtained.push(out);
        return out;
      },
    }),
  });
}, 120_000);

afterAll(async () => {
  await pilot?.close();
  await mas?.stop();
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
  if (previousLegacyIssuers === undefined) delete process.env.MISSION_LEGACY_ISSUERS;
  else process.env.MISSION_LEGACY_ISSUERS = previousLegacyIssuers;
});

/** A Mission the MAS approves for alice under `ap-agent`; `delegable` lets the extractor act under it. */
function approveAtMas(label: string, delegable = false): Promise<string> {
  return mas.approve({
    intent: JSON.stringify({ goal: `Join Assertion pilot: ${label}`, target_resources: [CANONICAL_RESOURCE], expires_at: LATER_EXPIRES_AT }),
    proposedAuthority: [
      {
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions: READ_ACTIONS,
        constraints: { vendors: ["acme"] },
        ...(delegable ? { delegation: { max_depth: 1, allowed_delegates: [{ sub: DELEGATE }] } } : {}),
      },
    ],
    subject: { iss: MAS_URL, sub: "alice" },
    approver: { iss: MAS_URL, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-join-assertion-${label}-${crypto.randomUUID()}`,
  });
}

/**
 * A request at the MAS's Join Assertion endpoint, as the pilot's enforcement
 * point, its client assertion audienced to the MAS's issuer identifier, as at
 * Mission Status (D685, D690), or to `aud` where a test names another.
 */
async function mintAt(
  body: Record<string, unknown>,
  aud: string = MAS_URL,
  caller: string = config.separated_mas.pdp_client_id,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(ENDPOINT, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      ...body,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: await clientAssertion(caller, aud),
    }),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** The other Status clients' private keys, by client identifier (#1591). */
const callerKeys = new Map<string, JWK>();

/**
 * @spec authority-server#join-assertion-request (#1561): record at the MAS's
 * operator console, under its bearer, that `clientId` acts under the Mission
 * on `delegatedBy`'s delegation, in the MAS's actor records.
 */
async function recordDelegate(
  missionId: string,
  clientId: string,
  delegatedBy: string,
  bearer?: string,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const opened = mas.console as NonNullable<MasProcess["console"]>;
  const res = await fetch(`${opened.url}/missions/${missionId}/delegates`, {
    method: "POST",
    headers: { authorization: `Bearer ${bearer ?? opened.token}`, "content-type": "application/json" },
    body: JSON.stringify({ client_id: clientId, delegated_by: delegatedBy }),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** A private-key JWT client assertion for `caller`, audienced to `aud`. */
async function clientAssertion(caller: string, aud: string = MAS_URL): Promise<string> {
  const key = caller === config.separated_mas.pdp_client_id ? pdpKey : (callerKeys.get(caller) as JWK);
  const iat = Math.floor(Date.now() / 1000);
  return new SignJWT({ jti: crypto.randomUUID() })
    .setProtectedHeader({ alg: "ES256", kid: key.kid as string, typ: "client-authentication+jwt" })
    .setIssuer(caller)
    .setSubject(caller)
    .setAudience(aud)
    .setIssuedAt(iat)
    .setExpirationTime(iat + 60)
    .sign((await importJWK(key, "ES256")) as CryptoKey);
}

/** A Mission Status read at the MAS as `caller`, for the payments scope: its `mission` object. */
async function statusMission(caller: string, missionId: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${MAS_URL}/mission/status`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      mission_id: missionId,
      audience: CANONICAL_RESOURCE,
      nonce: crypto.randomUUID(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: await clientAssertion(caller),
    }).toString(),
  });
  expect(res.status, `${caller} Status read`).toBe(200);
  return (decodeJwt(await res.text()) as { mission: Record<string, unknown> }).mission;
}

/** The MAS's real assertion for `accessToken`, its claims edited and re-signed with the MAS's Status key. */
async function reSigned(missionId: string, accessToken: string, edit: (claims: JWTPayload) => void): Promise<string> {
  const minted = await mintAt({ mission_id: missionId, audience: config.separated_mas.pdp_client_id, access_token: accessToken });
  const claims = decodeJwt(minted.body.assertion as string);
  edit(claims);
  return new SignJWT(claims).setProtectedHeader({ alg: "ES256", kid: statusKid, typ: "mission-join+jwt" }).sign(statusKey);
}

const decisions = (missionId: string) =>
  pilot.evidence.forMission(missionId).filter((e): e is DecisionEvidence => e.kind === "decision");

/** A read the PDP denied mission_binding_failed: nothing disclosed or committed, and its signed Decision Evidence. */
function expectJoinRefused(res: Record<string, unknown>, missionId: string, label: string): void {
  expect(res, label).toMatchObject({ ok: false, denial_reason: "mission_binding_failed" });
  expect(JSON.stringify(res), label).not.toContain(PAYEE);
  expect(pilot.connectors.committedEffects(), label).toEqual([]);
  const evidence = decisions(missionId).at(-1)?.content as Record<string, unknown> | undefined;
  expect(evidence, label).toMatchObject({ decision: "deny", denial_reason: "mission_binding_failed" });
  expect(evidence?.join_view_id, label).toBeUndefined();
}

/** An estate token for `resource`, bound to `dpopKeys` (a fresh key unless given). */
async function tokenFor(clientId: string, account: string, scope: string, resource: string, keys?: Credential["dpopKeys"]): Promise<Credential> {
  const registration = pilot.estateClients.get(clientId);
  const dpopKeys = keys ?? (await generateKeyPair("ES256", { extractable: true }));
  const result = await obtainEstateToken({
    issuer: pilot.estate.issuer,
    clientId,
    clientSecret: registration?.client_secret as string,
    redirectUri: registration?.redirect_uri as string,
    account,
    resource,
    scope,
    dpopKeys,
  });
  if (!result.ok) throw new Error(`estate token: ${JSON.stringify(result)}`);
  return { token: result.accessToken, dpopKeys };
}

const read = (credential: Credential, missionId: string) => call(pilot, credential, missionId, "get_invoice", { invoice_id: "inv-1" });

/** The live estate's own introspection answer for `token`, asked as the MAS's introspection client. */
async function estateIntrospection(token: string): Promise<{ status: number; body: Record<string, unknown> }> {
  const basic = Buffer.from(`${encodeURIComponent("mas-join-introspector")}:${encodeURIComponent(joinSecret)}`).toString("base64");
  const res = await fetch(pilot.estate.introspectionEndpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", authorization: `Basic ${basic}` },
    body: new URLSearchParams({ token, token_type_hint: "access_token" }).toString(),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

d("the separated MAS pilot's Join Assertion path (#1454)", () => {
  it("joins a JWT and an opaque estate credential on the MAS's sender-bound assertion: the PEP carries it with the credential's digest and DPoP key thumbprint, and the PDP permits a read that requires it", async () => {
    substitute = undefined;
    const missionId = await approveAtMas("positive");
    const metadata = (await (await fetch(`${MAS_URL}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    expect(metadata.mission_join_assertion_endpoint).toBe(ENDPOINT);
    for (const [clientId, format] of [
      ["estate-ap-bot-7f3", "jwt"],
      ["estate-opaque-bot-4e2", "opaque"],
    ] as const) {
      const credential = await estateToken(pilot, clientId, "u-1001", INVOICES_READ);
      // The MAS introspects first: the estate answers unsupported_token_type
      // for its JWTs, which the MAS then validates locally, and introspects
      // its opaque tokens.
      const introspection = await estateIntrospection(credential.token);
      if (format === "jwt") expect(introspection.body, format).toMatchObject({ error: "unsupported_token_type" });
      else expect(introspection.body, format).toMatchObject({ active: true });
      const res = await read(credential, missionId);
      expect(res.ok, `${format}: ${JSON.stringify(res)}`).toBe(true);
      const missionJoin = requests.at(-1)?.context.mission_join as Record<string, unknown>;
      // The assertion is the join (#1561): the PEP keeps no actor records on
      // this path and carries no depth of its own beside it.
      expect(missionJoin, format).toEqual({
        assertion: obtained.at(-1),
        token_sha256: accessTokenHash(credential.token),
        token_jkt: await calculateJwkThumbprint(await exportJWK(credential.dpopKeys.publicKey)),
      });
      const claims = decodeJwt(missionJoin.assertion as string);
      expect(claims, format).toMatchObject({
        iss: MAS_URL,
        aud: config.separated_mas.pdp_client_id,
        mission: { id: missionId, issuer: MAS_URL },
        token: { sha256: missionJoin.token_sha256, jkt: missionJoin.token_jkt },
        join: { client_id: "ap-agent", disposition: "client" },
        mapping_version: "mas-pilot-identity@3",
      });
      const evidence = decisions(missionId).at(-1)?.content as Record<string, unknown> | undefined;
      expect(evidence, format).toMatchObject({ decision: "permit" });
      expect(evidence?.join_view_id, format).toBeDefined();
    }
  });

  it("joins a delegate at the depth the MAS's actor records give, recorded at the MAS's operator console; the PEP keeps no records and carries no depth of its own, so nothing contradicts the MAS (#1561)", async () => {
    substitute = undefined;
    const missionId = await approveAtMas("delegate", true);
    // One actor-record source: the MAS's. The PEP on this path keeps none.
    expect(pilot.actorRecords).toBeUndefined();
    const credential = await estateToken(pilot, "estate-extractor-2c1", "u-1001", INVOICES_READ);
    // Unrecorded: the MAS mints nothing, so no assertion rides the request, and
    // the PDP denies the read the configuration requires one for.
    const unrecorded = await read(credential, missionId);
    expect(obtained.at(-1)).toBeUndefined();
    expect(requests.at(-1)?.context.mission_join).toEqual({});
    expectJoinRefused(unrecorded, missionId, "a delegate with no actor record at the MAS");

    expect(await recordDelegate(missionId, DELEGATE, "ap-agent")).toEqual({
      status: 201,
      body: { mission_id: missionId, client_id: DELEGATE, delegated_by: "ap-agent", depth: 1 },
    });
    const recorded = await read(credential, missionId);
    expect(recorded.ok, JSON.stringify(recorded)).toBe(true);
    expect(decodeJwt(obtained.at(-1) as string).join).toEqual({ client_id: DELEGATE, disposition: "delegate", depth: 1 });
    const carried = requests.at(-1)?.context.mission_join as Record<string, unknown>;
    expect(carried.assertion).toBe(obtained.at(-1));
    expect(carried).not.toHaveProperty("delegate_depth");

    // The MAS's records now put the extractor under a relay: depth 2, past the
    // contract's max_depth. The MAS mints nothing, and the PDP denies.
    expect((await recordDelegate(missionId, "relay-agent", "ap-agent")).status).toBe(201);
    expect((await recordDelegate(missionId, DELEGATE, "relay-agent")).body.depth).toBe(2);
    const tooDeep = await read(credential, missionId);
    expect(obtained.at(-1)).toBeUndefined();
    expect(requests.at(-1)?.context.mission_join).toEqual({});
    expectJoinRefused(tooDeep, missionId, "a delegate the MAS's records hold too deep");
  });

  it("takes the visibility set's recorded delegates from the MAS's actor records (#1561): a client recorded as a Mission's delegate may request for it, and is not_found for a Mission it is not recorded under", async () => {
    substitute = undefined;
    const recordedFor = await approveAtMas("delegate-visibility");
    const notRecordedFor = await approveAtMas("delegate-visibility-other");
    const pdpAudience = config.separated_mas.pdp_client_id;
    const token = (await estateToken(pilot, "estate-ap-bot-7f3", "u-1001", INVOICES_READ)).token;
    const asDelegate = (missionId: string) => mintAt({ mission_id: missionId, audience: pdpAudience, access_token: token }, MAS_URL, DELEGATE_PEP);
    // Enrolled for nothing and not yet recorded: outside the set.
    expect(await asDelegate(recordedFor)).toMatchObject({ status: 404, body: { error: "not_found" } });
    expect((await recordDelegate(recordedFor, DELEGATE_PEP, "ap-agent")).status).toBe(201);
    const inside = await asDelegate(recordedFor);
    expect(inside.status, JSON.stringify(inside.body)).toBe(200);
    expect(decodeJwt(inside.body.assertion as string).aud).toBe(pdpAudience);
    const elsewhere = await asDelegate(notRecordedFor);
    const unknown = await mintAt({ mission_id: "msn_unknown_0000000000000000000000", audience: pdpAudience, access_token: token });
    expect(elsewhere).toMatchObject({ status: 404, body: { error: "not_found" } });
    expect(elsewhere.body).toEqual(unknown.body);
  });

  it("records a delegate only at the authenticated operator console (#1561): no bearer is refused, an unknown Mission is not found, and the Mission's own client is never a delegate", async () => {
    const missionId = await approveAtMas("delegate-console");
    expect((await recordDelegate(missionId, DELEGATE, "ap-agent", "not-the-bearer")).status).toBe(401);
    expect((await recordDelegate("msn_unknown_0000000000000000000000", DELEGATE, "ap-agent")).status).toBe(404);
    expect((await recordDelegate(missionId, "ap-agent", "relay-agent")).status).toBe(400);
    expect((await recordDelegate(missionId, DELEGATE, "")).status).toBe(400);
    // The test-only operator channel takes no delegate (#1561).
    const reply = await new Promise<{ ok: boolean; error?: string }>((resolve) => {
      const id = 9_999_999;
      const onMessage = (raw: unknown) => {
        const msg = raw as { id: number; ok: boolean; error?: string };
        if (msg.id !== id) return;
        mas.child.off("message", onMessage);
        resolve(msg);
      };
      mas.child.on("message", onMessage);
      mas.child.send({ id, op: "actor", actor: { mission: { id: missionId, issuer: MAS_URL }, clientId: DELEGATE, delegatedBy: "ap-agent" } });
    });
    expect(reply).toMatchObject({ ok: false, error: "unknown operator message actor" });
  });

  it("denies mission_binding_failed, with nothing disclosed, an assertion for another PDP, for another token, bound to another key, expired, or with alg none", async () => {
    const missionId = await approveAtMas("refusals");
    const credential = await estateToken(pilot, "estate-ap-bot-7f3", "u-1001", INVOICES_READ);
    // Another token bound to the same key: only its digest differs.
    const other = await tokenFor("estate-ap-bot-7f3", "u-1001", INVOICES_READ, CANONICAL_RESOURCE, credential.dpopKeys);
    const otherJkt = await calculateJwkThumbprint(await exportJWK((await generateKeyPair("ES256", { extractable: true })).publicKey));
    const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
    const cases: Array<[string, NonNullable<typeof substitute>]> = [
      ["minted for another PDP", async ({ mission, accessToken }) =>
        (await mintAt({ mission_id: mission.id, audience: OTHER_PDP, access_token: accessToken })).body.assertion as string],
      ["minted for another token", (input, real) => real.obtain({ ...input, accessToken: other.token })],
      ["bound to another key", async ({ mission, accessToken }) =>
        reSigned(mission.id, accessToken, (c) => { (c.token as Record<string, unknown>).jkt = otherJkt; })],
      ["expired", async ({ mission, accessToken }) =>
        reSigned(mission.id, accessToken, (c) => { c.iat = Math.floor(Date.now() / 1000) - 120; c.exp = Math.floor(Date.now() / 1000) - 60; })],
      ["alg none", async ({ mission, accessToken }) => {
        const claims = decodeJwt(await reSigned(mission.id, accessToken, () => {}));
        return `${b64({ alg: "none", typ: "mission-join+jwt" })}.${b64(claims)}.`;
      }],
    ];
    for (const [label, swap] of cases) {
      substitute = swap;
      expectJoinRefused(await read(credential, missionId), missionId, label);
      expect((requests.at(-1)?.context.mission_join as Record<string, unknown>).assertion, label).toBe(obtained.at(-1));
    }
    // The same credential with the MAS's own assertion permits.
    substitute = undefined;
    expect((await read(credential, missionId)).ok).toBe(true);
  });

  it("denies a joined read that carries no assertion where the configuration requires one, though the mapping join alone would admit it", async () => {
    const missionId = await approveAtMas("required");
    const credential = await estateToken(pilot, "estate-ap-bot-7f3", "u-1001", INVOICES_READ);
    substitute = async () => undefined;
    const res = await read(credential, missionId);
    // The PEP keeps no actor records on this path (#1561), so it carries no depth.
    expect(requests.at(-1)?.context.mission_join).toEqual({});
    expectJoinRefused(res, missionId, "required, none carried");
    substitute = undefined;
  });

  it("takes each enrollee in its role at the live MAS (#1591, D708): a PEP-only enrollee requests for the PDP's audience but reads no Join Disclosure and is no audience; the both-roles client reads it and is one; a client enrolled for nothing is not_found and reads none", async () => {
    const missionId = await approveAtMas("roles");
    const pdpClient = config.separated_mas.pdp_client_id;
    const token = (await estateToken(pilot, "estate-ap-bot-7f3", "u-1001", INVOICES_READ)).token;
    // The PEP-only enrollee: visible as a caller, for the PDP's audience.
    const asCaller = await mintAt({ mission_id: missionId, audience: pdpClient, access_token: token }, MAS_URL, PEP_ONLY);
    expect(asCaller.status, JSON.stringify(asCaller.body)).toBe(200);
    expect(decodeJwt(asCaller.body.assertion as string).aud).toBe(pdpClient);
    // ... refused as an audience, and given no Join Disclosure.
    const asAudience = await mintAt({ mission_id: missionId, audience: PEP_ONLY, access_token: token });
    expect(asAudience).toMatchObject({ status: 403, body: { error: "join_failed" } });
    const pepView = await statusMission(PEP_ONLY, missionId);
    expect("subject" in pepView || "client_id" in pepView).toBe(false);
    // The pilot's enforcement point holds both roles: the disclosure and an audience.
    const pdpView = await statusMission(pdpClient, missionId);
    expect(pdpView).toMatchObject({ subject: { iss: MAS_URL, sub: "alice" }, client_id: "ap-agent" });
    // A registered client enrolled for nothing.
    const outside = await mintAt({ mission_id: missionId, audience: pdpClient, access_token: token }, MAS_URL, OUTSIDER);
    expect(outside).toMatchObject({ status: 404, body: { error: "not_found" } });
    const outsiderView = await statusMission(OUTSIDER, missionId);
    expect("subject" in outsiderView || "client_id" in outsiderView).toBe(false);
  });

  it("the MAS mints nothing for a token it cannot establish or that does not join: a digest it cannot resolve, a token for another resource, an unmapped or other subject, a delegate it holds no record of or holds too deep", async () => {
    substitute = undefined;
    const missionId = await approveAtMas("mas-refusals", true);
    const mission = { id: missionId, issuer: MAS_URL };
    const pdpAudience = config.separated_mas.pdp_client_id;
    const refused = async (label: string, accessToken: string) => {
      const res = await mintAt({ mission_id: missionId, audience: pdpAudience, access_token: accessToken });
      expect(res, label).toMatchObject({ status: 403, body: { error: "join_failed" } });
    };
    const bot = await estateToken(pilot, "estate-ap-bot-7f3", "u-1001", INVOICES_READ);
    expect((await mintAt({ mission_id: missionId, audience: pdpAudience, access_token: bot.token })).status).toBe(200);
    // The caller's client assertion names the MAS's issuer, never the endpoint (D685, D690).
    const endpointAud = await mintAt({ mission_id: missionId, audience: pdpAudience, access_token: bot.token }, ENDPOINT);
    expect(endpointAud, "an endpoint aud").toMatchObject({ status: 400, body: { error: "invalid_client" } });
    const digest = await mintAt({
      mission_id: missionId,
      audience: pdpAudience,
      token_sha256: accessTokenHash(bot.token),
      token_jkt: await calculateJwkThumbprint(await exportJWK(bot.dpopKeys.publicKey)),
    });
    expect(digest, "digest form").toMatchObject({ status: 403, body: { error: "join_failed" } });
    await refused("a JWT for the ledger", (await tokenFor("estate-ap-bot-7f3", "u-1001", "invoices.read", LEDGER)).token);
    await refused("an opaque token for the ledger", (await tokenFor("estate-opaque-bot-4e2", "u-1001", "invoices.read", LEDGER)).token);
    await refused("a disabled subject row", (await estateToken(pilot, "estate-ap-bot-7f3", "u-1003", INVOICES_READ)).token);
    await refused("another person", (await estateToken(pilot, "estate-ap-bot-7f3", "alice", INVOICES_READ)).token);
    const extractor = (await estateToken(pilot, "estate-extractor-2c1", "u-1001", INVOICES_READ)).token;
    await refused("a delegate with no actor record", extractor);
    expect((await recordDelegate(mission.id, "relay-agent", "ap-agent")).status).toBe(201);
    expect((await recordDelegate(mission.id, DELEGATE, "relay-agent")).status).toBe(201);
    await refused("a delegate deeper than the contract's max_depth", extractor);
    expect((await recordDelegate(mission.id, DELEGATE, "ap-agent")).status).toBe(201);
    expect((await mintAt({ mission_id: missionId, audience: pdpAudience, access_token: extractor })).status).toBe(200);
  });
});

describe("the Join Assertion path is declared, and runs only where it can (#1454)", () => {
  it("parses a declared join_assertion and refuses a malformed one; absent, the configuration declares no path", () => {
    const shipped = JSON.parse(readFileSync(new URL("../../config/mas-pilot.json", import.meta.url), "utf8")) as Record<string, unknown>;
    expect(parseMasPilotConfig(shipped).join_assertion).toBeUndefined();
    const declared = { introspection_client_id: "mas-join-introspector", required: true, required_classes: ["consequential_read"], pdp_algorithms: ["ES256"] };
    expect(parseMasPilotConfig({ ...shipped, join_assertion: declared }).join_assertion).toEqual(declared);
    expect(() => parseMasPilotConfig({ ...shipped, join_assertion: { ...declared, required: "yes" } })).toThrow(/required must be a boolean/);
    expect(() => parseMasPilotConfig({ ...shipped, join_assertion: { ...declared, introspection_client_id: "mas-gateway-introspector" } })).toThrow(
      /client of its own/,
    );
    expect(() => parseMasPilotConfig({ ...shipped, join_assertion: { ...declared, extra: 1 } })).toThrow(/unknown member extra/);
    // The PDP's own allowlist is declared: present, a non-empty list, no repeats.
    const { pdp_algorithms: _allowlist, ...noAllowlist } = declared;
    expect(() => parseMasPilotConfig({ ...shipped, join_assertion: noAllowlist })).toThrow(/missing pdp_algorithms/);
    expect(() => parseMasPilotConfig({ ...shipped, join_assertion: { ...declared, pdp_algorithms: [] } })).toThrow(/at least one algorithm/);
    expect(() => parseMasPilotConfig({ ...shipped, join_assertion: { ...declared, pdp_algorithms: ["ES256", "ES256"] } })).toThrow(/twice/);
    expect(() => parseMasPilotConfig({ ...shipped, join_assertion: { ...declared, pdp_algorithms: "ES256" } })).toThrow(/must be an array/);
  });

  it("the in-process composition refuses a configuration that declares the path, before it builds anything", async () => {
    await expect(
      composeMasPilot({ openfga: OPENFGA, resourcePolicyStore: { bootstrap: "development" }, scopeBindings: new MemoryScopeBindingLedger(), config: joinConfig() }),
    ).rejects.toThrow(/separated topology only/);
  });
});

d("the separated MAS pilot refuses a declared Join Assertion path it cannot run (#1454)", () => {
  it("refuses to compose without the MAS's introspection client secret, and the MAS process refuses a secret its configuration does not declare", async () => {
    await expect(
      composeSeparatedMasPilot({ openfga: OPENFGA, resourcePolicyStore: { bootstrap: "development" }, scopeBindings: new MemoryScopeBindingLedger(), config, mas: { url: MAS_URL, pdpKey } }),
    ).rejects.toThrow(/no secret for the MAS's introspection client/);
    // A PDP allowlist sharing no algorithm with what the MAS advertises (ES256)
    // refuses at composition, before the estate or any listener starts.
    const declared = config.join_assertion as NonNullable<MasPilotConfig["join_assertion"]>;
    await expect(
      composeSeparatedMasPilot({
        openfga: OPENFGA,
        resourcePolicyStore: { bootstrap: "development" }, scopeBindings: new MemoryScopeBindingLedger(),
        config: { ...config, join_assertion: { ...declared, pdp_algorithms: ["ES384", "none"] } },
        mas: { url: MAS_URL, pdpKey },
        joinIntrospectionSecret: joinSecret,
      }),
    ).rejects.toThrow(/no Join Assertion algorithm is both on this PDP's allowlist \[ES384, none\] and advertised by the MAS \[ES256\]/);
    const dir = mkdtempSync(join(tmpdir(), "mas-pilot-join-undeclared-"));
    dirs.push(dir);
    const { join_assertion: _declared, ...undeclared } = config;
    const configPath = join(dir, "mas-pilot.json");
    writeFileSync(configPath, JSON.stringify({ ...undeclared, separated_mas: { ...undeclared.separated_mas, port: MAS_PORT + 2 } }));
    const pdp = await newStatusClientKey(config.separated_mas.pdp_client_id);
    await expect(startMasProcess({ configPath, statusClients: [pdp.registration], joinIntrospectionSecret: "unused" })).rejects.toThrow(
      /MAS_PILOT_JOIN_INTROSPECTION_SECRET is set exactly where the configuration declares join_assertion/,
    );
  }, 60_000);
});

d("the separated launcher runs the declared Join Assertion path (#1454)", () => {
  it("generates the MAS's introspection client secret for the MAS process and the estate, and a joined read that requires an assertion permits, by JWT and by opaque credential", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mas-pilot-join-launcher-"));
    dirs.push(dir);
    const declared = joinConfig();
    const launched = relocateEstate({ ...declared, separated_mas: { ...declared.separated_mas, port: MAS_PORT + 2 } }, ESTATE_PORT + 2);
    const configPath = join(dir, "mas-pilot.json");
    writeFileSync(configPath, JSON.stringify(launched));
    const env = {
      OPENFGA_HTTP_URL: OPENFGA.apiUrl,
      OPENFGA_PRESHARED_KEY: OPENFGA.presharedKey,
      ...(OPENFGA.caCertPath ? { OPENFGA_CA_CERT: OPENFGA.caCertPath } : {}),
      MAS_PILOT_CONFIG: configPath,
      MAS_PILOT_DEVELOPMENT_STORE: "1",
      MISSION_EPHEMERAL_KEYS: "1",
    };
    // A launch that refuses to start fails here, on the assertion.
    const started = await launchMasPilot(masPilotLaunchOptions(env, "separated")).catch((e: unknown) => e);
    expect(started, String(started)).not.toBeInstanceOf(Error);
    const launch = started as Awaited<ReturnType<typeof launchMasPilot>>;
    try {
      expect(launch.summary).toContain("  Join Assertions    requested by the PEP from the MAS; required for consequential_read");
      const request = async (base: string, path: string, body: Record<string, unknown>) => {
        const res = await fetch(`${base}${path}`, {
          method: "POST",
          headers: { authorization: `Bearer ${launch.consoles.token}`, "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        return (await res.json()) as Record<string, unknown>;
      };
      const missionId = (await request(launch.consoles.mas as string, "/missions", { subject: "alice", label: "join-launcher" })).mission_id;
      for (const client of ["estate-ap-bot-7f3", "estate-opaque-bot-4e2"]) {
        const credential = await request(launch.consoles.pilot, "/estate-tokens", { client_id: client, account: "u-1001", scope: INVOICES_READ });
        const read = await request(launch.consoles.pilot, "/calls", {
          credential_id: credential.credential_id,
          mission_id: missionId,
          tool: "get_invoice",
          arguments: { invoice_id: "inv-1" },
        });
        expect(read.ok, `${client}: ${JSON.stringify(read)}`).toBe(true);
      }
    } finally {
      await launch.close();
    }
  }, 180_000);

  it("joins a delegate an operator recorded at the MAS's operator console, and denies mission_binding_failed one unrecorded or recorded too deep, in an operator launch (#1561)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mas-pilot-join-launcher-delegate-"));
    dirs.push(dir);
    const declared = joinConfig();
    const launched = relocateEstate({ ...declared, separated_mas: { ...declared.separated_mas, port: MAS_PORT + 4 } }, ESTATE_PORT + 4);
    const configPath = join(dir, "mas-pilot.json");
    writeFileSync(configPath, JSON.stringify(launched));
    const env = {
      OPENFGA_HTTP_URL: OPENFGA.apiUrl,
      OPENFGA_PRESHARED_KEY: OPENFGA.presharedKey,
      ...(OPENFGA.caCertPath ? { OPENFGA_CA_CERT: OPENFGA.caCertPath } : {}),
      MAS_PILOT_CONFIG: configPath,
      MAS_PILOT_DEVELOPMENT_STORE: "1",
      MISSION_EPHEMERAL_KEYS: "1",
    };
    const started = await launchMasPilot(masPilotLaunchOptions(env, "separated")).catch((e: unknown) => e);
    expect(started, String(started)).not.toBeInstanceOf(Error);
    const launch = started as Awaited<ReturnType<typeof launchMasPilot>>;
    try {
      // The launcher starts the MAS with no IPC channel: its console is the operator's one path.
      expect(launch.summary.join("\n")).toContain("no IPC channel");
      const consoleCall = async (base: string, method: string, path: string, body?: Record<string, unknown>) => {
        const res = await fetch(`${base}${path}`, {
          method,
          headers: { authorization: `Bearer ${launch.consoles.token}`, "content-type": "application/json" },
          ...(body ? { body: JSON.stringify(body) } : {}),
        });
        return { status: res.status, body: (await res.json()) as Record<string, unknown> };
      };
      const masConsole = launch.consoles.mas as string;
      const missionId = (await consoleCall(masConsole, "POST", "/missions", { subject: "alice", label: "join-launcher-delegate", delegate: DELEGATE }))
        .body.mission_id as string;
      const credential = (
        await consoleCall(launch.consoles.pilot, "POST", "/estate-tokens", { client_id: "estate-extractor-2c1", account: "u-1001", scope: INVOICES_READ })
      ).body;
      const readInvoice = async () =>
        (await consoleCall(launch.consoles.pilot, "POST", "/calls", {
          credential_id: credential.credential_id,
          mission_id: missionId,
          tool: "get_invoice",
          arguments: { invoice_id: "inv-1" },
        })).body;
      const unrecorded = await readInvoice();
      expect(unrecorded, JSON.stringify(unrecorded)).toMatchObject({ ok: false, denial_reason: "mission_binding_failed" });
      expect(await consoleCall(masConsole, "POST", `/missions/${missionId}/delegates`, { client_id: DELEGATE, delegated_by: "ap-agent" })).toEqual({
        status: 201,
        body: { mission_id: missionId, client_id: DELEGATE, delegated_by: "ap-agent", depth: 1 },
      });
      const recorded = await readInvoice();
      expect(recorded.ok, JSON.stringify(recorded)).toBe(true);
      expect((await consoleCall(masConsole, "POST", `/missions/${missionId}/delegates`, { client_id: "relay-agent", delegated_by: "ap-agent" })).status).toBe(201);
      expect(
        (await consoleCall(masConsole, "POST", `/missions/${missionId}/delegates`, { client_id: DELEGATE, delegated_by: "relay-agent" })).body.depth,
      ).toBe(2);
      const tooDeep = await readInvoice();
      expect(tooDeep, JSON.stringify(tooDeep)).toMatchObject({ ok: false, denial_reason: "mission_binding_failed" });
      // The PEP's retained evidence: the PDP's deny, permit, deny, in order.
      const evidence = (await consoleCall(launch.consoles.pilot, "GET", `/missions/${missionId}/evidence`)).body.records as Record<string, unknown>[];
      expect(evidence.filter((r) => r.kind === "decision").map((r) => [r.decision, r.denial_reason ?? null])).toEqual([
        ["deny", "mission_binding_failed"],
        ["permit", null],
        ["deny", "mission_binding_failed"],
      ]);
    } finally {
      await launch.close();
    }
  }, 180_000);
});

describe("the launcher refuses a Join Assertion path it cannot run, before anything connects (#1454)", () => {
  it("refuses the path in process, a running MAS's path without its secret, and a secret where none applies", () => {
    const dir = mkdtempSync(join(tmpdir(), "mas-pilot-join-launcher-refusals-"));
    dirs.push(dir);
    const declaredPath = join(dir, "declared.json");
    writeFileSync(declaredPath, JSON.stringify(joinConfig()));
    const { join_assertion: _declared, ...undeclared } = joinConfig();
    const undeclaredPath = join(dir, "undeclared.json");
    writeFileSync(undeclaredPath, JSON.stringify(undeclared));
    const store = { MAS_PILOT_DEVELOPMENT_STORE: "1" };
    const running = { MAS_PILOT_MAS_URL: MAS_URL, MAS_PILOT_PDP_KEY: JSON.stringify({ kty: "EC", kid: "k", d: "x" }) };
    expect(() => masPilotLaunchOptions({ ...store, MAS_PILOT_CONFIG: declaredPath }, "in-process")).toThrow(/separated topology only/);
    expect(() => masPilotLaunchOptions({ ...store, ...running, MAS_PILOT_CONFIG: declaredPath }, "separated")).toThrow(
      /set MAS_PILOT_JOIN_INTROSPECTION_SECRET/,
    );
    expect(
      masPilotLaunchOptions({ ...store, ...running, MAS_PILOT_CONFIG: declaredPath, MAS_PILOT_JOIN_INTROSPECTION_SECRET: "s" }, "separated")
        .joinIntrospectionSecret,
    ).toBe("s");
    for (const [label, extra] of [
      ["undeclared", { ...running, MAS_PILOT_CONFIG: undeclaredPath }],
      ["a MAS the launcher starts", { MAS_PILOT_CONFIG: declaredPath }],
    ] as const) {
      expect(() => masPilotLaunchOptions({ ...store, ...extra, MAS_PILOT_JOIN_INTROSPECTION_SECRET: "s" }, "separated"), label).toThrow(
        /applies only to a running MAS whose configuration declares join_assertion/,
      );
    }
  });
});

/** Initialize a scope binding ledger at `file` and return its path (D1019). */
function initializedLedgerAt(file: string): string {
  initScopeBindingLedger(file);
  return file;
}
