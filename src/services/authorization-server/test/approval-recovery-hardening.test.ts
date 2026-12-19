/**
 * @spec mission-base#approval, commitments#approval-event (#2095): the
 * recovery of a repeated approval decision's first outcome rests on the
 * interaction's own cookies, which the AS signs, and the recorded outcome is
 * kept no longer than it can be served.
 *
 * - An `approval_event_id` exposes its interaction's uid (`apev_<uid>`). An
 *   interaction or resume cookie carrying that uid without the AS's
 *   signature, or under a signature the AS did not make for it, recovers
 *   nothing, even for the Approver session that made the first decision:
 *   the repeat is refused as an unknown interaction is and discloses nothing
 *   of the first response. The genuine signed cookie still recovers it.
 * - A request carrying a resume cookie for that uid without the AS's
 *   signature is no resume of the interaction: a genuine repeat of the
 *   decision does not wait for it, and a request naming an approval decided
 *   isolated is served with the user agent's own provider session.
 * - An interaction cookie naming another interaction's uid, unsigned or with
 *   its own interaction's signature, is refused on that interaction's page
 *   and decision, with an Approver session for that interaction.
 * - The AS sweeps recorded outcomes on a schedule: past an outcome's
 *   `outcome_expires_at`, with no request, approval or restart, one sweep
 *   erases it, and a later one deletes the lapsed reservation. Before the
 *   expiry a sweep keeps it. The sweep stops when the AS's kernel closes.
 *
 * The Mission Record configuration with no optional capability. The file
 * runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { createHmac, randomBytes } from "node:crypto";
import type { Server } from "node:http";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { type CryptoKey, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  ApprovalSessionStore,
  buildAuthorizationServer,
  type BuiltAs,
  DEFAULT_SWEEP_INTERVAL_MS,
  type ProviderCapability,
  type SweepTimers,
} from "../src/index.js";
import { RENDER_REVISION_HEADER } from "../src/adapters/approval-render-revision.js";
import { INTERACTION_TTL_S, PROVIDER_CLOCK_TOLERANCE_S } from "../src/kernel/interaction-lifetime.js";
import { DEFAULT_CLOCK_SKEW_S } from "../src/kernel/tombstones.js";
import { browserApprovalHeaders, renderedRevision } from "./approval-fixture.js";

const PORT = 15117;
const ISSUER = `http://localhost:${PORT}`;
const CLIENT = "ap-agent";
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const SESSIONS = new ApprovalSessionStore();
const NO_OPTIONAL_CAPABILITY = new Set<ProviderCapability>();
const PKCE_VERIFIER = "approval-recovery-hardening-verifier-0123456789-abcdefghij";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const STATE = "client-state-for-the-hardened-recovery";
const GOAL = "Reconcile the Q4 invoices";
const INTENT = {
  goal: GOAL,
  target_resources: [RESOURCE],
  expires_at: "2027-01-01T00:00:00Z", // date-literal: controlled-clock
};
const READ = [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }];

/** A sweep interval the AS registered on the injected facility. */
interface RegisteredSweep {
  tick: () => void;
  intervalMs: number;
  cleared: boolean;
}

/** An interval facility that records what the AS registers and runs a tick only when a test says so. */
function recordingTimers(): { timers: SweepTimers; registered: RegisteredSweep[]; tick: () => number } {
  const registered: RegisteredSweep[] = [];
  return {
    registered,
    timers: {
      every: (tick, intervalMs) => {
        const sweep = { tick, intervalMs, cleared: false };
        registered.push(sweep);
        return sweep;
      },
      clear: (handle) => {
        (handle as RegisteredSweep).cleared = true;
      },
    },
    /** One tick of every interval still armed; returns how many ran. */
    tick: () => {
      const armed = registered.filter((s) => !s.cleared);
      for (const sweep of armed) sweep.tick();
      return armed.length;
    },
  };
}

const sweeps = recordingTimers();
/** Requests held before the provider's routes, by their `x-test-hold` header, and whether each was reached. */
const holds = new Map<string, { gate: Promise<void>; reached: boolean }>();
let as: BuiltAs;
let server: Server;
let agentKey: CryptoKey;

beforeAll(async () => {
  as = await buildAuthorizationServer({
    missionRecords: {
      clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
      operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
    },
    issuer: ISSUER,
    approvalSessions: SESSIONS,
    capabilities: NO_OPTIONAL_CAPABILITY,
    expirySweep: { timers: sweeps.timers },
  });
  // A request naming a hold waits here, inside every middleware the AS
  // registered, until the test releases it.
  as.provider.use(async (ctx, next) => {
    const hold = holds.get(ctx.get("x-test-hold"));
    if (hold) {
      hold.reached = true;
      await hold.gate;
    }
    await next();
  });
  server = as.provider.listen(PORT);
  agentKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
});

afterAll(() => {
  server?.close();
  controlledClock.restore();
});

async function clientAssertion(): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(CLIENT)
    .setSubject(CLIENT)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(agentKey);
}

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
    body: new URLSearchParams({
      client_id: CLIENT,
      request,
      client_assertion: await clientAssertion(),
      client_assertion_type: JWT_BEARER,
    }).toString(),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(201);
  return String(body.request_uri);
}

/** Cookie pairs (`name=value`) of a Cookie header. */
const pairs = (header: string): string[] => header.split("; ").filter(Boolean);
const nameOf = (pair: string): string => pair.slice(0, pair.indexOf("="));
const valueOf = (header: string, name: string): string | undefined =>
  pairs(header)
    .find((p) => nameOf(p) === name)
    ?.slice(name.length + 1);

/**
 * Open a pushed request in a user agent of its own (or the one `jar` holds
 * the cookies of), where Bob (or `approver`) is logged in on the browser
 * approval surface to approve for Alice. The approval submits the page
 * rendered to him once.
 */
async function open(options: { jar?: Map<string, string>; approver?: string } = {}) {
  const jar = options.jar ?? new Map<string, string>();
  const cookieHeader = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  const keep = (res: Response) => {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = (pair as string).indexOf("=");
      jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
    }
  };
  const requestUri = await push();
  const res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri })}`, {
    redirect: "manual",
    ...(jar.size ? { headers: { cookie: cookieHeader() } } : {}),
  });
  keep(res);
  const location = res.headers.get("location") ?? "";
  expect(location, await res.text()).toMatch(/\/interaction\/[^/]+$/);
  const uid = location.split("/interaction/")[1] as string;
  /** The interaction's own cookies, as the authorization endpoint set them. */
  const interactionCookies = cookieHeader();
  /** Bob's (or `approver`'s) browser approval session on this interaction, sent with `cookies`. */
  const session = (cookies = interactionCookies) => ({
    ...browserApprovalHeaders(SESSIONS, uid, { sub: options.approver ?? "bob", acr: "mfa", auth_time: Math.floor(Date.now() / 1000) - 10, subject: "alice" }, cookies),
    "content-type": "application/json",
  });
  const bob = session();
  const rendering = await renderedRevision(ISSUER, uid, bob);
  /**
   * Deliver an approval on this interaction, as Bob unless other headers are
   * given, naming the first rendering unless another revision is given.
   */
  const approve = async (headers: Record<string, string> = bob, revision = rendering) => {
    const decided = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify({ decision: "approve", render_revision: revision }),
    });
    keep(decided);
    return decided;
  };
  /** Follow a decision's redirect through the resume: the Location the client receives. */
  const resume = async (decided: Response): Promise<string> => {
    let res = decided;
    while ((res.headers.get("location") ?? "").startsWith(ISSUER)) {
      res = await fetch(res.headers.get("location") as string, { redirect: "manual", headers: { cookie: cookieHeader() } });
      keep(res);
    }
    return res.headers.get("location") ?? "";
  };
  return { uid, interactionCookies, bob, session, approve, resume, jar };
}

/**
 * `headers` with every interaction and resume cookie replaced by `forged`:
 * the approval session's own cookie and CSRF token are kept as they are.
 */
function withInteractionCookies(headers: Record<string, string>, forged: string[]): Record<string, string> {
  const kept = pairs(headers.cookie as string).filter((p) => !nameOf(p).startsWith("_interaction"));
  return { ...headers, cookie: [...forged, ...kept].join("; ") };
}

/** A Keygrip signature (HMAC-SHA1, base64url) of `name=value` under a key the AS does not hold. */
const foreignSignature = (name: string, value: string): string =>
  createHmac("sha1", randomBytes(32)).update(`${name}=${value}`).digest("base64url");

/** A 400 `invalid_request`, as oidc-provider answers a decision on an interaction it does not find. */
async function expectUnknownInteraction(res: Response, label: string): Promise<void> {
  const body = await res.clone().text();
  expect(res.status, `${label}: ${res.status} ${res.headers.get("location") ?? ""} ${body.slice(0, 200)}`).toBe(400);
  expect(body, label).toBe("invalid_request");
}

/** Nothing of a first response: no Location, and no header or body naming its code, `state` or `redirect_uri`. */
async function expectNothingOf(res: Response, code: string, label: string): Promise<void> {
  expect(res.headers.get("location"), label).toBeNull();
  const disclosed = [...res.headers.entries()].map(([k, v]) => `${k}: ${v}`).join("\n") + (await res.clone().text());
  for (const secret of [code, STATE, REDIRECT_URI]) expect(disclosed, label).not.toContain(secret);
}

const codeOf = (location: string): string | null => new URL(location).searchParams.get("code");

/** The recorded outcome columns of an approval event's row; undefined when it has no row. */
const outcomeRow = (approvalEventId: string) =>
  as.kernel.db
    .prepare("SELECT grant_id, created_at, outcome_json, outcome_expires_at FROM approval_reservations WHERE approval_event_id = ?")
    .get(approvalEventId) as
    | { grant_id: string; created_at: string; outcome_json: string | null; outcome_expires_at: string | null }
    | undefined;

describe("knowledge of an approval_event_id authorizes no recovery of the first decision's outcome on the Mission Record configuration (@spec mission-base#approval, #2095)", () => {
  it("the Approver session that made the first approval, repeating it with interaction and resume cookies naming the uid its Mission's approval_event_id exposes, unsigned or under a signature the AS did not make for them, is refused 400 invalid_request as an unknown interaction with nothing of the first response; the genuine signed cookies still recover it", async () => {
    const flow = await open();
    const other = await open();
    // The authorization endpoint signs both cookies: each travels with its signature.
    for (const name of ["_interaction", "_interaction_resume"]) {
      expect(valueOf(flow.interactionCookies, name), name).toBe(flow.uid);
      expect(valueOf(flow.interactionCookies, `${name}.sig`), `${name}.sig`).toEqual(expect.any(String));
    }
    const location = await flow.resume(await flow.approve());
    const code = codeOf(location) as string;
    expect(code, location).toEqual(expect.any(String));

    // The uid as the Mission's approval_event_id exposes it.
    const grantId = ((await as.provider.AuthorizationCode.find(code)) as unknown as { grantId: string }).grantId;
    const approvalEventId = as.kernel.findByGrant(grantId)?.approval_event_id as string;
    expect(approvalEventId.startsWith("apev_"), approvalEventId).toBe(true);
    const uid = approvalEventId.slice("apev_".length);
    expect(uid).toBe(flow.uid);

    const forgeries: Record<string, string[]> = {
      unsigned: [`_interaction=${uid}`, `_interaction_resume=${uid}`],
      "signed under a key the AS does not hold": [
        `_interaction=${uid}`,
        `_interaction.sig=${foreignSignature("_interaction", uid)}`,
        `_interaction_resume=${uid}`,
        `_interaction_resume.sig=${foreignSignature("_interaction_resume", uid)}`,
      ],
      "carrying another interaction's genuine signatures": [
        `_interaction=${uid}`,
        `_interaction.sig=${valueOf(other.interactionCookies, "_interaction.sig")}`,
        `_interaction_resume=${uid}`,
        `_interaction_resume.sig=${valueOf(other.interactionCookies, "_interaction_resume.sig")}`,
      ],
    };
    for (const [how, forged] of Object.entries(forgeries)) {
      const repeated = await flow.approve(withInteractionCookies(flow.bob, forged));
      await expectUnknownInteraction(repeated, how);
      await expectNothingOf(repeated, code, how);
    }

    // The genuine signed cookies, with the same session, recover the first response.
    const genuine = await flow.approve(flow.bob);
    expect(genuine.status, await genuine.clone().text()).toBe(303);
    expect(genuine.headers.get("location")).toBe(location);
  });
});

describe("a resume cookie the AS did not sign registers no resume of its interaction (@spec mission-base#approval, #2095)", () => {
  it("while a request carrying an unsigned resume cookie for the uid an approval_event_id exposes is in flight, the Approver's repeated approval with the genuine signed cookies receives the first Location without waiting for that request", async () => {
    const flow = await open();
    const location = await flow.resume(await flow.approve());
    expect(codeOf(location), location).toEqual(expect.any(String));
    let release!: () => void;
    const hold = { gate: new Promise<void>((r) => (release = r)), reached: false };
    holds.set("forged-resume", hold);
    const inFlight = fetch(`${ISSUER}/jwks`, { headers: { cookie: `_interaction_resume=${flow.uid}`, "x-test-hold": "forged-resume" } });
    try {
      for (let i = 0; i < 400 && !hold.reached; i++) await new Promise((r) => setTimeout(r, 5));
      expect(hold.reached, "the forged request did not reach the hold").toBe(true);
      const repeated = flow.approve(flow.bob);
      const first = await Promise.race([repeated, new Promise<"waiting">((r) => setTimeout(() => r("waiting"), 1_500))]);
      expect(first, "the repeat waited on a request whose resume cookie the AS did not sign").not.toBe("waiting");
      const answered = first as Response;
      expect(answered.status, await answered.clone().text()).toBe(303);
      expect(answered.headers.get("location")).toBe(location);
    } finally {
      release();
      holds.delete("forged-resume");
      await inFlight;
    }
  });

  it("a request carrying the user agent's provider session and an unsigned resume cookie naming an approval decided isolated and not yet resumed is served with that session, which its response keeps; the genuine resume then completes the approval and the user agent keeps its session", async () => {
    // Alice's own approval leaves this user agent her provider session.
    const first = await open({ approver: "alice" });
    expect(codeOf(await first.resume(await first.approve()))).toEqual(expect.any(String));
    const session = first.jar.get("_session") as string;
    expect(session, "the approval left no provider session").toEqual(expect.any(String));
    const signature = first.jar.get("_session.sig") as string;
    expect(signature, "the provider session cookie is unsigned").toEqual(expect.any(String));
    // Bob approves in the same user agent, whose session belongs to another account: decided isolated, not yet resumed.
    const pending = await open({ jar: first.jar });
    const decided = await pending.approve();
    expect(decided.status, await decided.clone().text()).toBe(303);
    const stored = (await as.provider.Interaction.find(pending.uid)) as unknown as { result?: Record<string, unknown> } | undefined;
    expect(stored?.result?.mission_headless_approval, "the approval was not decided isolated").toBe(true);

    // A new authorization request in this user agent, with an unsigned resume cookie naming the pending approval.
    const requestUri = await push();
    const res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: CLIENT, request_uri: requestUri })}`, {
      redirect: "manual",
      headers: { cookie: [`_session=${session}`, `_session.sig=${signature}`, `_interaction_resume=${pending.uid}`].join("; ") },
    });
    const setCookies = res.headers.getSetCookie();
    expect(res.status, await res.text()).toBe(303);
    expect(
      setCookies.some((line) => line.startsWith(`_session=${session};`)),
      `the response does not keep the user agent's session:\n${setCookies.join("\n")}`,
    ).toBe(true);
    const opened = (res.headers.get("location") ?? "").split("/interaction/")[1] as string;
    const interaction = (await as.provider.Interaction.find(opened)) as unknown as { session?: { uid?: string } } | undefined;
    const sessionUid = ((await as.provider.Session.find(session)) as unknown as { uid?: string } | undefined)?.uid;
    expect(sessionUid).toEqual(expect.any(String));
    expect(interaction?.session?.uid, "the new interaction was opened without the user agent's session").toBe(sessionUid);

    // The genuine resume completes the isolated approval; the user agent keeps its session.
    const location = await pending.resume(decided);
    expect(codeOf(location), location).toEqual(expect.any(String));
    expect(pending.jar.get("_session")).toBe(session);
    expect(await as.provider.Session.find(session)).toBeDefined();
  });
});

describe("an interaction cookie for another interaction's uid is refused on the interaction routes the AS serves (@spec mission-base#approval, #2095)", () => {
  it("a user agent holding its own interaction's signed cookies and presenting an interaction cookie for another interaction's uid, unsigned or with its own interaction's signature, is refused that interaction's approval page and decision with an Approver session for it, and nothing is created; the other interaction's own cookies render and approve it", async () => {
    const mine = await open();
    const target = await open();
    const forgeries: Record<string, string[]> = {
      unsigned: [`_interaction=${target.uid}`],
      "with its own interaction's signature": [
        `_interaction=${target.uid}`,
        `_interaction.sig=${valueOf(mine.interactionCookies, "_interaction.sig")}`,
      ],
    };
    for (const [how, forged] of Object.entries(forgeries)) {
      // Bob's approval session for the target interaction, with the forged interaction cookie.
      const headers = withInteractionCookies(target.session(mine.interactionCookies), forged);
      const { "content-type": _type, ...rendering } = headers;
      const page = await fetch(`${ISSUER}/interaction/${target.uid}`, { headers: rendering });
      const html = await page.text();
      expect(page.status, `${how}: ${html.slice(0, 300)}`).toBe(400);
      expect(page.headers.get(RENDER_REVISION_HEADER), how).toBeNull();
      expect(html, how).not.toContain(GOAL);
      expect(html, how).not.toContain('value="approve"');

      const decided = await target.approve(headers);
      await expectUnknownInteraction(decided, how);
      expect(decided.headers.get("location"), how).toBeNull();
      expect(as.kernel.findByApprovalEvent(`apev_${target.uid}`), how).toBeUndefined();
    }

    // The target interaction's own signed cookies render it and approve it.
    const page = await fetch(`${ISSUER}/interaction/${target.uid}`, {
      headers: (({ "content-type": _type, ...rendering }) => rendering)(target.bob),
    });
    expect(page.status).toBe(200);
    expect(await page.text()).toContain(GOAL);
    const revision = page.headers.get(RENDER_REVISION_HEADER) as string;
    expect(revision).toEqual(expect.any(String));
    const location = await target.resume(await target.approve(target.bob, revision));
    expect(codeOf(location), location).toEqual(expect.any(String));
    expect(as.kernel.findByApprovalEvent(`apev_${target.uid}`)).toBeDefined();
  });
});

describe("the scheduled sweep removes a recorded authorization response once it expires, with no request, approval or restart (@spec mission-base#approval, #2095)", () => {
  it("one sweep tick before the outcome's expiry keeps it; past its outcome_expires_at, with no request, approval or restart, one tick of the sweep the AS scheduled erases it from approval_reservations, and past the reservation's retention one tick deletes the row", async () => {
    const flow = await open();
    const location = await flow.resume(await flow.approve());
    const approvalEventId = `apev_${flow.uid}`;
    const recorded = outcomeRow(approvalEventId);
    expect(recorded?.outcome_json, "no outcome was recorded").toContain(codeOf(location) as string);
    const expiresAt = Date.parse(recorded?.outcome_expires_at as string);
    expect(expiresAt).toBeGreaterThan(Date.now());

    // Before the expiry, a tick keeps the outcome.
    const before = sweeps.tick();
    expect(outcomeRow(approvalEventId)?.outcome_json, `${before} sweep(s) ran`).toBe(recorded?.outcome_json);
    expect(as.kernel.approvalOutcome(approvalEventId)?.response).toEqual({ status: 303, location });

    // Past the expiry: no request, approval or restart, one tick.
    controlledClock.advance(expiresAt - Date.now() + 1_000);
    const past = sweeps.tick();
    const swept = outcomeRow(approvalEventId);
    expect(swept?.outcome_json ?? null, `${past} sweep(s) ran; the expired outcome is still stored`).toBeNull();
    expect(swept?.outcome_expires_at ?? null).toBeNull();
    expect(as.kernel.approvalOutcome(approvalEventId)).toBeUndefined();
    // The reservation keeps its own retention.
    expect(swept?.grant_id, "the reservation went with its outcome").toEqual(expect.any(String));

    // Past the reservation's retention (the interaction lifetime and the
    // declared clock skew after it was made), one tick deletes the row.
    const retainedUntil = Date.parse(swept?.created_at as string) + (INTERACTION_TTL_S + Math.max(DEFAULT_CLOCK_SKEW_S, PROVIDER_CLOCK_TOLERANCE_S)) * 1000;
    controlledClock.advance(retainedUntil - Date.now() + 1_000);
    sweeps.tick();
    expect(outcomeRow(approvalEventId), "the lapsed reservation is still stored").toBeUndefined();

    // The sweep the AS armed: one interval, at the default period.
    expect(sweeps.registered.map((s) => s.intervalMs)).toEqual([DEFAULT_SWEEP_INTERVAL_MS]);
  });

  it("the sweep's interval is cleared when the AS's kernel closes, so no sweep runs on a closed database", async () => {
    const own = recordingTimers();
    const closing = await buildAuthorizationServer({
      missionRecords: {
        clients: [{ id: CLIENT, scopes: ["mission:read", "mission:end"], audiences: [RESOURCE] }],
        operators: [{ id: "stop", secret: crypto.randomUUID(), owners: [CLIENT] }],
      },
      issuer: "http://localhost:15118",
      approvalSessions: new ApprovalSessionStore(),
      capabilities: NO_OPTIONAL_CAPABILITY,
      expirySweep: { intervalMs: 5_000, timers: own.timers },
    });
    expect(own.registered.map((s) => ({ intervalMs: s.intervalMs, cleared: s.cleared }))).toEqual([{ intervalMs: 5_000, cleared: false }]);
    closing.kernel.close();
    expect(own.registered.map((s) => s.cleared), "the sweep is still armed on a closed kernel").toEqual([true]);
    expect(own.tick()).toBe(0);
  });

  it("past a retained credential association's audit horizon, with no request, write or restart, one tick of the sweep the AS scheduled deletes it, and keeps one inside its horizon (@spec mission-base#gating, #2095)", () => {
    const store = as.kernel.credentialAssociations;
    const retention = as.kernel.tombstones.horizons().audit_retention_seconds;
    const nowS = Math.floor(Date.now() / 1000);
    const association = { kind: "refresh_token" as const, grantId: "grant-sweep", clientId: CLIENT, spent: false };
    const lapsing = `sweep-lapsing-${crypto.randomUUID()}`;
    const kept = `sweep-kept-${crypto.randomUUID()}`;
    store.record(lapsing, { ...association, exp: nowS + 60 });
    store.record(kept, { ...association, exp: nowS + 3_600 });

    // Inside both horizons a tick keeps both.
    sweeps.tick();
    expect(store.find(lapsing)).toBeDefined();
    expect(store.find(kept)).toBeDefined();

    // Past the first horizon only: no request, write or restart, one tick.
    controlledClock.advance((nowS + 60 + retention) * 1000 - Date.now() + 1_000);
    sweeps.tick();
    expect(store.find(lapsing), "the association past its horizon is still stored").toBeUndefined();
    expect(store.find(kept), "the sweep deleted an association inside its horizon").toBeDefined();
  });
});
