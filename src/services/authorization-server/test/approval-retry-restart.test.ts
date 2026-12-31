/**
 * @spec mission-base#approval (#2095): "A retried or duplicate delivery MUST
 * NOT create a second Mission or yield a second grant." The approval
 * interaction and the Approver's session live in process memory, so a restart
 * ends both; the approval reservation and its recorded authorization response
 * are kept on the file-backed kernel until the interaction's original
 * deadline (`outcome_expires_at`). A decision delivered again after a restart
 * creates no Mission and yields no grant:
 *
 * - delivered exactly as before, it names an Approver session the restarted AS
 *   does not hold, and is refused 401 before any decision is read;
 * - delivered again by the same Approver signed in again, with the same
 *   interaction cookies and the same body: with keys generated at each start,
 *   the earlier interaction cookie no longer verifies and the delivery is
 *   refused as an unknown interaction; with the provider's cookie-signing keys
 *   kept with the kernel (`kernelStore.cookieKeys`), it receives the first
 *   decision's recorded response, the same Location, until the original
 *   deadline and never at or after it. The code in that Location names a
 *   credential the restarted provider never held, and its redemption is
 *   refused `invalid_grant`: nothing is recreated.
 *
 * Within one process the Approver's session lapses after five minutes while
 * the interaction lasts an hour: an exact repeat after that is refused 401, and
 * the same Approver signed in again receives the first decision's response.
 *
 * Throughout, the kernel holds the one Mission the first decision created, its
 * reservation names the same grant, no credential association is added, and
 * the provider's memory holds no Grant, code or token beyond the first
 * decision's.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { type CryptoKey, importJWK, SignJWT } from "jose";
import { setStorage } from "oidc-provider/lib/adapters/memory_adapter.js";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { ApprovalSessionStore, buildAuthorizationServer, type BuiltAs, type ProviderCapability } from "../src/index.js";
import { browserApprovalHeaders, renderedRevision } from "./approval-fixture.js";

const PORT = 15991;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const PKCE_VERIFIER = "approval-retry-restart-verifier-0123456789-abcdefghijklmn";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const STATE = "client-state-for-the-retry-after-restart";
const INTENT = {
  goal: "Reconcile the Q4 invoices",
  target_resources: [RESOURCE],
  expires_at: "2027-01-01T00:00:00Z", // date-literal: controlled-clock
};
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];
/** No sweep runs on its own here: the test reads the kernel's rows as the decisions left them. */
const NO_SWEEP = { every: () => ({}), clear: () => {} };

const root = mkdtempSync(join(tmpdir(), "approval-retry-restart-"));

let as: BuiltAs | undefined;
let server: Server | undefined;
let agentKey: CryptoKey;

/**
 * Start the AS on `file` (in memory where undefined), with `sessions` as the
 * Approver sessions it holds, and the provider's cookie-signing keys kept
 * with the kernel where given, else keys generated at this start.
 */
async function boot(file: string | undefined, sessions: ApprovalSessionStore, cookieKeys?: string[]): Promise<BuiltAs> {
  const built = await buildAuthorizationServer({
    issuer: ISSUER,
    capabilities: new Set<ProviderCapability>(),
    approvalSessions: sessions,
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    ...(file ? { kernelStore: { file, ...(cookieKeys ? { cookieKeys } : {}) } } : {}),
    expirySweep: { timers: NO_SWEEP },
  });
  server = built.provider.listen(PORT);
  await new Promise<void>((r) => (server as Server).once("listening", () => r()));
  agentKey = (await importJWK(built.agentClientJwk as never, "ES256")) as CryptoKey;
  as = built;
  return built;
}

async function shutdown(): Promise<void> {
  if (!as || !server) return;
  const closing = server;
  closing.closeAllConnections();
  await new Promise<void>((r) => closing.close(() => r()));
  as.suspensionScheduler?.stop();
  as.kernel.close();
  as = undefined;
  server = undefined;
}

/**
 * A restart: the AS and its kernel close, oidc-provider's memory and the
 * Approver sessions are lost, and the next AS opens the same kernel file with
 * `memory` as its provider memory and `sessions` as its Approver sessions.
 */
async function restart(file: string, memory: Map<string, unknown>, sessions: ApprovalSessionStore, cookieKeys?: string[]): Promise<BuiltAs> {
  await shutdown();
  setStorage(memory);
  return boot(file, sessions, cookieKeys);
}

/** The grants and grant-bound credentials oidc-provider's memory adapter holds: its `Model:id` entries and `grant:` lists. */
const grantsIn = (memory: Map<string, unknown>) =>
  [...memory.keys()].filter((key) => /^(Grant|AuthorizationCode|AccessToken|RefreshToken|grant):/.test(key));

/** Each case starts from no AS and an empty provider memory. */
afterEach(async () => {
  await shutdown();
  setStorage(new Map());
});

afterAll(async () => {
  await shutdown();
  rmSync(root, { recursive: true, force: true });
  controlledClock.restore();
});

const clientAssertion = () =>
  new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);

/** Push a signed Request Object carrying the Intent, the proposal and `state`; returns its `request_uri`. */
async function push(): Promise<string> {
  const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(PKCE_VERIFIER))).toString("base64url");
  const request = await new SignJWT({
    client_id: CLIENT,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    resource: RESOURCE,
    state: STATE,
    code_challenge: challenge,
    code_challenge_method: "S256",
    mission_expires_in: 600,
    mission_intent: { intent: INTENT },
    authorization_details: READ,
  })
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("1m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
  const res = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: CLIENT, request, client_assertion: await clientAssertion(), client_assertion_type: JWT_BEARER }).toString(),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(201);
  return String(body.request_uri);
}

/** Bob, signed in now on the browser approval surface with `mfa`, approving for Alice. */
const bob = () => ({ sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) - 10, subject: "alice" });

/**
 * Bob approves for Alice in his browser approval session, on the page
 * rendered to him: the decision's exact delivery (its cookies, headers and
 * body), the same decision delivered after Bob signs in again in `sessions`
 * (the same interaction cookies and body, a new Approver session), and the
 * Location the client receives after the resume.
 */
async function approveOnce(sessions: ApprovalSessionStore): Promise<{
  uid: string;
  deliver: () => Promise<Response>;
  signedInAgain: (sessions: ApprovalSessionStore) => Promise<Response>;
  location: string;
}> {
  const jar = new Map<string, string>();
  const cookieHeader = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const authorized = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: await push() })}`, { redirect: "manual" });
  keep(authorized);
  const uid = (authorized.headers.get("location") ?? "").split("/interaction/")[1] as string;
  expect(uid).toBeTruthy();
  const interactionCookies = cookieHeader();
  const headers = { ...browserApprovalHeaders(sessions, uid, bob(), interactionCookies), "content-type": "application/json" };
  const body = JSON.stringify({ decision: "approve", render_revision: await renderedRevision(ISSUER, uid, headers) });
  const deliver = () => fetch(`${ISSUER}/interaction/${uid}/decide`, { method: "POST", redirect: "manual", headers, body });
  const signedInAgain = (again: ApprovalSessionStore) =>
    fetch(`${ISSUER}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers: { ...browserApprovalHeaders(again, uid, bob(), interactionCookies), "content-type": "application/json" },
      body,
    });
  let res = await deliver();
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  while ((res.headers.get("location") ?? "").startsWith(ISSUER)) {
    res = await fetch(res.headers.get("location") as string, { redirect: "manual", headers: { cookie: cookieHeader() } });
    keep(res);
  }
  const location = res.headers.get("location") ?? "";
  expect(new URL(location).searchParams.get("code")).toBeTruthy();
  return { uid, deliver, signedInAgain, location };
}

/** What the kernel holds for the decision on `uid`: its Missions, its reservation's grant and the credential associations. */
function kernelFacts(built: BuiltAs, uid: string) {
  const count = (sql: string, ...args: unknown[]) => (built.kernel.db.prepare(sql).get(...args) as { n: number }).n;
  return {
    missions: count("SELECT COUNT(*) AS n FROM missions"),
    mission: built.kernel.findByApprovalEvent(`apev_${uid}`)?.id,
    reservedGrant: (built.kernel.db.prepare("SELECT grant_id FROM approval_reservations WHERE approval_event_id = ?").get(`apev_${uid}`) as
      | { grant_id: string }
      | undefined)?.grant_id,
    associations: count("SELECT COUNT(*) AS n FROM mission_credential_associations"),
  };
}

/** The original deadline of the decision on `uid`: until it, its recorded authorization response is kept. */
const deadlineOf = (built: BuiltAs, uid: string) =>
  (built.kernel.db.prepare("SELECT outcome_expires_at FROM approval_reservations WHERE approval_event_id = ?").get(`apev_${uid}`) as {
    outcome_expires_at: string | null;
  }).outcome_expires_at;

/** A repeated delivery that the AS refused: no Location, and nothing of the first decision's code. */
async function expectRefused(res: Response, status: number, location: string): Promise<string> {
  const text = await res.clone().text();
  expect(res.status, text).toBe(status);
  expect(res.headers.get("location")).toBeNull();
  expect(text).not.toContain(new URL(location).searchParams.get("code") as string);
  return text;
}

/** The client redeems the code in `location` at the token endpoint. */
async function redeem(location: string): Promise<Response> {
  return fetch(`${ISSUER}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: new URL(location).searchParams.get("code") as string,
      redirect_uri: REDIRECT_URI,
      code_verifier: PKCE_VERIFIER,
      client_id: CLIENT,
      client_assertion: await clientAssertion(),
      client_assertion_type: JWT_BEARER,
    }).toString(),
  });
}

describe("a decision delivered again after a restart creates no Mission and yields no grant (@spec mission-base#approval, #2095)", () => {
  it("with keys generated at each start: an exact repeat names no Approver session and is refused 401, and the same Approver signed in again is refused as an unknown interaction, the earlier interaction cookie no longer verifying; the kernel keeps the one Mission, its reservation's grant and its associations", async () => {
    const file = join(root, "per-start-keys.db");
    const firstMemory = new Map<string, unknown>();
    setStorage(firstMemory);
    const firstSessions = new ApprovalSessionStore();
    await boot(file, firstSessions);
    const first = await approveOnce(firstSessions);
    // Control: the first decision's grant and code are in the first process's memory.
    expect(grantsIn(firstMemory).some((key) => key.startsWith("Grant:"))).toBe(true);
    expect(grantsIn(firstMemory).some((key) => key.startsWith("AuthorizationCode:"))).toBe(true);
    const before = kernelFacts(as as BuiltAs, first.uid);
    expect(before).toMatchObject({ missions: 1, associations: 1 });
    expect(before.mission).toBeTruthy();
    expect(before.reservedGrant).toBeTruthy();

    const memory = new Map<string, unknown>();
    const sessions = new ApprovalSessionStore();
    const after = await restart(file, memory, sessions);
    await expectRefused(await first.deliver(), 401, first.location);
    expect(kernelFacts(after, first.uid)).toEqual(before);
    expect(grantsIn(memory)).toEqual([]);

    expect(await expectRefused(await first.signedInAgain(sessions), 400, first.location)).toBe("invalid_request");
    expect(kernelFacts(after, first.uid)).toEqual(before);
    expect(grantsIn(memory)).toEqual([]);
  }, 20_000);

  it("with the provider's cookie-signing keys kept with the kernel: an exact repeat is refused 401; the same Approver signed in again receives the first decision's recorded response, the same Location, until the interaction's original deadline, which the restart and the replay leave unchanged, and is refused at it; the code in that Location is refused invalid_grant, as the restarted provider never held it; the kernel keeps the one Mission, its reservation's grant and its associations", async () => {
    const file = join(root, "kept-keys.db");
    const keys = [`${crypto.randomUUID()}${crypto.randomUUID()}`, `${crypto.randomUUID()}${crypto.randomUUID()}`];
    const firstMemory = new Map<string, unknown>();
    setStorage(firstMemory);
    const firstSessions = new ApprovalSessionStore();
    await boot(file, firstSessions, keys);
    const first = await approveOnce(firstSessions);
    expect(grantsIn(firstMemory).some((key) => key.startsWith("Grant:"))).toBe(true);
    expect(grantsIn(firstMemory).some((key) => key.startsWith("AuthorizationCode:"))).toBe(true);
    const before = kernelFacts(as as BuiltAs, first.uid);
    expect(before).toMatchObject({ missions: 1, associations: 1 });
    expect(before.mission).toBeTruthy();
    expect(before.reservedGrant).toBeTruthy();
    const deadline = deadlineOf(as as BuiltAs, first.uid);
    expect(deadline).toBeTruthy();

    const memory = new Map<string, unknown>();
    const sessions = new ApprovalSessionStore();
    const after = await restart(file, memory, sessions, keys);
    expect(deadlineOf(after, first.uid)).toBe(deadline);
    await expectRefused(await first.deliver(), 401, first.location);
    expect(kernelFacts(after, first.uid)).toEqual(before);
    expect(grantsIn(memory)).toEqual([]);

    const again = await first.signedInAgain(sessions);
    expect(again.status, await again.clone().text()).toBe(303);
    expect(again.headers.get("location")).toBe(first.location);
    expect(kernelFacts(after, first.uid)).toEqual(before);
    expect(deadlineOf(after, first.uid)).toBe(deadline);
    // The recorded response is replayed: no Grant or code is saved for it.
    expect(grantsIn(memory)).toEqual([]);

    const redeemed = await redeem(first.location);
    const redemption = (await redeemed.json()) as Record<string, unknown>;
    expect(redeemed.status, JSON.stringify(redemption)).toBe(400);
    expect(redemption.error).toBe("invalid_grant");
    expect(redemption.access_token).toBeUndefined();
    expect(kernelFacts(after, first.uid)).toEqual(before);
    expect(after.kernel.get(before.mission as string)?.state).toBe("active");
    expect(grantsIn(memory)).toEqual([]);

    // One second before the original deadline the response is still the first one; at the deadline it is gone.
    controlledClock.advance(Date.parse(deadline as string) - 1000 - Date.now());
    const late = await first.signedInAgain(sessions);
    expect(late.status, await late.clone().text()).toBe(303);
    expect(late.headers.get("location")).toBe(first.location);
    controlledClock.advance(1000);
    expect(await expectRefused(await first.signedInAgain(sessions), 400, first.location)).toBe("invalid_request");
    expect(kernelFacts(after, first.uid)).toEqual(before);
    expect(grantsIn(memory)).toEqual([]);
  }, 20_000);
});

describe("a decision delivered again within one process after the Approver's session lapsed creates no Mission and yields no grant (@spec mission-base#approval, #2095)", () => {
  it("an exact repeat six minutes later names a lapsed Approver session and is refused 401; the same Approver signed in again receives the first decision's response, the same Location; the kernel keeps the one Mission, its reservation's grant and its associations, and the provider's memory the first decision's one Grant", async () => {
    const file = join(root, "in-process.db");
    const memory = new Map<string, unknown>();
    setStorage(memory);
    const sessions = new ApprovalSessionStore();
    const built = await boot(file, sessions);
    const first = await approveOnce(sessions);
    const before = kernelFacts(built, first.uid);
    expect(before).toMatchObject({ missions: 1, associations: 1 });
    const grants = grantsIn(memory);
    expect(grants.filter((key) => key.startsWith("Grant:"))).toHaveLength(1);

    controlledClock.advance(6 * 60_000);
    await expectRefused(await first.deliver(), 401, first.location);
    expect(kernelFacts(built, first.uid)).toEqual(before);
    expect(grantsIn(memory)).toEqual(grants);

    const again = await first.signedInAgain(sessions);
    expect(again.status, await again.clone().text()).toBe(303);
    expect(again.headers.get("location")).toBe(first.location);
    expect(kernelFacts(built, first.uid)).toEqual(before);
    expect(grantsIn(memory)).toEqual(grants);
  }, 20_000);
});

/**
 * The Mission metadata members the layers and the Binding Profile advertise.
 * This configuration requires a Mission Intent for every Mission, so it
 * advertises them without `mission_supported` (@spec mission-base#metadata,
 * binding-profile#conformance, #2095, D1415).
 */
const MISSION_FLAGS = [
  "mission_derivation_supported",
  "mission_intent_supported",
  "mission_approval_ceremony_supported",
  "mission_commitments_supported",
  "mission_binding_profile_supported",
];

const metadata = async () => (await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;

describe("an assembly whose kernel is kept across restarts withholds the Mission metadata, as a decision delivered again after a restart receives a code the restarted provider never held (@spec mission-base#metadata, mission-base#approval, #2095)", () => {
  it("the same Mission Record assembly advertises every layer and the Binding Profile, and not mission_supported, in memory, and none of them with its kernel kept in a file and the provider's cookie-signing keys kept with it; both serve the Mission Record endpoint", async () => {
    await boot(undefined, new ApprovalSessionStore());
    const inMemory = await metadata();
    for (const flag of MISSION_FLAGS) expect(inMemory[flag], flag).toBe(true);
    expect(inMemory).not.toHaveProperty("mission_supported");
    expect(inMemory.mission_record_endpoint).toBe(`${ISSUER}/missions`);
    await shutdown();

    await boot(join(root, "kept-metadata.db"), new ApprovalSessionStore(), [`${crypto.randomUUID()}${crypto.randomUUID()}`]);
    const kept = await metadata();
    for (const flag of MISSION_FLAGS) expect(kept[flag], flag).toBeUndefined();
    expect(kept).not.toHaveProperty("mission_supported");
    expect(kept.mission_record_endpoint).toBe(`${ISSUER}/missions`);
  }, 20_000);
});
