/**
 * @spec mission-base#approval (#2095): "A retried or duplicate delivery MUST
 * NOT create a second Mission or yield a second grant." The approval
 * interaction lives in oidc-provider's memory, so a restart ends it; the
 * approval reservation and its recorded authorization response are kept on
 * the file-backed kernel. A decision delivered again after a restart, with
 * the same cookies, the same Approver session and the same rendering,
 * creates no Mission and yields no grant:
 *
 * - with keys generated at each start (no `cookieKeys`), the earlier
 *   interaction cookie no longer verifies, and the delivery is refused as an
 *   unknown interaction;
 * - with the same `cookieKeys` across the restart, the cookie verifies, and
 *   the delivery receives the first decision's recorded response, its code
 *   included, within the interaction's lifetime.
 *
 * Either way the kernel holds the one Mission the first decision created,
 * its reservation names the same grant, no credential association is added,
 * and the restarted provider's memory holds no Grant, code or token. The Approver's session store is kept across the restart, the most
 * a retry could hold.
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
const SESSIONS = new ApprovalSessionStore();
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

/** Start the AS on `file`, with `cookieKeys` where given, else keys generated at this start. */
async function boot(file: string, cookieKeys?: string[]): Promise<BuiltAs> {
  const built = await buildAuthorizationServer({
    issuer: ISSUER,
    capabilities: new Set<ProviderCapability>(),
    approvalSessions: SESSIONS,
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    kernelStore: { file },
    expirySweep: { timers: NO_SWEEP },
    ...(cookieKeys ? { cookieKeys } : {}),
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
 * A restart: the AS and its kernel close, oidc-provider's memory is lost, and
 * the next AS opens the same kernel file with `memory` as its provider
 * memory.
 */
async function restart(file: string, memory: Map<string, unknown>, cookieKeys?: string[]): Promise<BuiltAs> {
  await shutdown();
  setStorage(memory);
  return boot(file, cookieKeys);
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

/**
 * Bob approves for Alice in his browser approval session, on the page
 * rendered to him: the decision's exact delivery (its cookies, headers and
 * body), its first response, and the Location the client receives after the
 * resume.
 */
async function approveOnce(): Promise<{ uid: string; deliver: () => Promise<Response>; location: string }> {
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
  const headers = {
    ...browserApprovalHeaders(SESSIONS, uid, { sub: "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) - 10, subject: "alice" }, cookieHeader()),
    "content-type": "application/json",
  };
  const body = JSON.stringify({ decision: "approve", render_revision: await renderedRevision(ISSUER, uid, headers) });
  const deliver = () => fetch(`${ISSUER}/interaction/${uid}/decide`, { method: "POST", redirect: "manual", headers, body });
  let res = await deliver();
  expect(res.status, await res.clone().text()).toBe(303);
  keep(res);
  while ((res.headers.get("location") ?? "").startsWith(ISSUER)) {
    res = await fetch(res.headers.get("location") as string, { redirect: "manual", headers: { cookie: cookieHeader() } });
    keep(res);
  }
  const location = res.headers.get("location") ?? "";
  expect(new URL(location).searchParams.get("code")).toBeTruthy();
  return { uid, deliver, location };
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

describe("a decision delivered again after a restart creates no Mission and yields no grant (@spec mission-base#approval, #2095)", () => {
  it("with keys generated at each start, the earlier interaction cookie no longer verifies: the repeated delivery is refused as an unknown interaction, and the kernel keeps the one Mission, its reservation's grant and its associations", async () => {
    const file = join(root, "per-start-keys.db");
    const firstMemory = new Map<string, unknown>();
    setStorage(firstMemory);
    await boot(file);
    const first = await approveOnce();
    // Control: the first decision's grant and code are in the first process's memory.
    expect(grantsIn(firstMemory).some((key) => key.startsWith("Grant:"))).toBe(true);
    expect(grantsIn(firstMemory).some((key) => key.startsWith("AuthorizationCode:"))).toBe(true);
    const before = kernelFacts(as as BuiltAs, first.uid);
    expect(before).toMatchObject({ missions: 1, associations: 1 });
    expect(before.mission).toBeTruthy();
    expect(before.reservedGrant).toBeTruthy();

    const memory = new Map<string, unknown>();
    const after = await restart(file, memory);
    const repeated = await first.deliver();
    const text = await repeated.clone().text();
    expect(repeated.status, text).toBe(400);
    expect(text).toBe("invalid_request");
    expect(repeated.headers.get("location")).toBeNull();
    expect(text).not.toContain(new URL(first.location).searchParams.get("code") as string);
    expect(kernelFacts(after, first.uid)).toEqual(before);
    expect(grantsIn(memory)).toEqual([]);
  }, 20_000);

  it("with the same cookieKeys across the restart, the repeated delivery receives the first decision's recorded response, the same Location and code, and the kernel keeps the one Mission, its reservation's grant and its associations", async () => {
    const file = join(root, "shared-keys.db");
    const keys = [crypto.randomUUID(), crypto.randomUUID()];
    const firstMemory = new Map<string, unknown>();
    setStorage(firstMemory);
    await boot(file, keys);
    const first = await approveOnce();
    expect(grantsIn(firstMemory).some((key) => key.startsWith("Grant:"))).toBe(true);
    expect(grantsIn(firstMemory).some((key) => key.startsWith("AuthorizationCode:"))).toBe(true);
    const before = kernelFacts(as as BuiltAs, first.uid);
    expect(before).toMatchObject({ missions: 1, associations: 1 });
    expect(before.mission).toBeTruthy();
    expect(before.reservedGrant).toBeTruthy();

    const memory = new Map<string, unknown>();
    const after = await restart(file, memory, keys);
    const repeated = await first.deliver();
    expect(repeated.status, await repeated.clone().text()).toBe(303);
    expect(repeated.headers.get("location")).toBe(first.location);
    expect(kernelFacts(after, first.uid)).toEqual(before);
    // The recorded response is replayed: no Grant or code is saved for it.
    expect(grantsIn(memory)).toEqual([]);
  }, 20_000);
});
