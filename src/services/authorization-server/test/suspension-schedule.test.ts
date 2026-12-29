/**
 * @spec status#lifecycle-authorization, status#mission-lifecycle-endpoint,
 * status#idempotency, status#legal-transitions, status#state-machine,
 * status#mission-status-response (#1002, D285, D331, D416): the suspension
 * schedule (`suspend_until`, `on_expiry`) on the advertised Mission Lifecycle
 * endpoint, and the scheduler that applies it.
 *
 * Every deadline runs on a controlled clock: the kernel's clock and the
 * scheduler's timers are one {@link ControlledClock}, so a test moves time and
 * delivers each timer whose time comes, in deadline order, or moves time
 * without delivering any.
 *
 * Covered:
 *  - authorization at commit: a suspend-only caller cannot arm or replace a
 *    resume schedule, including on another party's suspended Mission, and the
 *    refusal changes nothing; a caller holding suspend but not revoke
 *    authorization cannot arm or replace a revoke schedule (#1535); the
 *    deployment's direct-resume authorization is the resume schedule's bar,
 *    under either deployment choice, and the record DELETE's authorization
 *    for that Mission is the revoke schedule's, since `revoke` is no
 *    Lifecycle operation (D1460), so a composition without the record policy
 *    arms no revoke schedule (W2 slice 7);
 *  - observation is the Mission's own client's signed Mission Status read
 *    at the Mission Record endpoint, and a manual revocation is the record
 *    policy's operator DELETE (W2, D1441);
 *  - the committing party, replacement, omission, the incomplete pair, and the
 *    members the Status response reports;
 *  - deadlines: applied without a further request, after the committing
 *    party's grant is withdrawn, never from a superseded schedule, never on a
 *    terminated Mission, and never at or after `expires_at`;
 *  - one transition under duplicate delivery, and a deadline serialized with a
 *    manual transition;
 *  - restart recovery on the file-backed store;
 *  - the scheduler is off where schedules are not adopted or `suspend` is not
 *    served.
 */

import { mkdtempSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AUTHORITY_SOURCES, CANONICAL_RESOURCE, DERIVATION_POLICY } from "@mission/demo-data";
import { type CryptoKey, decodeJwt, generateKeyPair, importJWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  type AuthorityEntry,
  type BuiltAs,
  buildAuthorizationServer,
  createChildMission,
  type LifecycleCommit,
  LifecycleConflictError,
  MISSION_LIFECYCLE_SCOPE,
  MISSION_RESUME_SCOPE,
  MissionKernel,
  type MissionRecord,
  type ScheduleTimers,
  SuspensionScheduler,
  validateMissionIntent,
} from "../src/index.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import {
  CLIENT_ASSERTION_TYPE,
  decodeStatusResponse,
  type LifecycleAnswer,
  type LifecycleTestClient,
  lifecycleClientAssertion,
  lifecycleRequest,
  newLifecycleClient,
} from "./lifecycle-endpoint.helper.js";

const PORT = 14836;
const ISSUER = `http://localhost:${PORT}`;
const PLAIN_PORT = 14837;
const PLAIN_ISSUER = `http://localhost:${PLAIN_PORT}`;
const RESTART_ISSUER = "http://localhost:14838";
const UNKNOWN = "msn_unknown_0000000000000000000000";
/** Every Mission here is ap-agent's: it reads them by the signed GET under the record policy. */
const OWNER = "ap-agent";
/** The record policy's operator for ap-agent's Missions: a revocation is its DELETE. */
const STOP = { id: "sched-stop", secret: crypto.randomUUID() };
const CHILD_CLIENT = "subagent-invoice-extractor";

/**
 * The kernel's clock and the scheduler's timers in one: `advance` moves time
 * and awaits each timer delivery whose time comes, in deadline order; `skip`
 * moves time and delivers nothing, as when a deadline passes before its
 * timer runs. With `ignoreClears`, a cancelled timer still fires, as one whose
 * cancellation never reached it would.
 */
class ControlledClock implements ScheduleTimers {
  at: Date;
  ignoreClears = false;
  private seq = 0;
  private readonly pending = new Map<number, { dueMs: number; callback: () => Promise<unknown> }>();

  constructor(start: Date) {
    this.at = start;
  }

  readonly now = (): Date => this.at;

  set(callback: () => Promise<unknown>, delayMs: number): unknown {
    this.seq += 1;
    this.pending.set(this.seq, { dueMs: this.at.getTime() + delayMs, callback });
    return this.seq;
  }

  clear(handle: unknown): void {
    if (!this.ignoreClears) this.pending.delete(handle as number);
  }

  skip(ms: number): void {
    this.at = new Date(this.at.getTime() + ms);
  }

  async advance(ms: number): Promise<void> {
    const target = this.at.getTime() + ms;
    for (;;) {
      let next: [number, { dueMs: number; callback: () => Promise<unknown> }] | undefined;
      for (const entry of this.pending) {
        if (entry[1].dueMs <= target && (!next || entry[1].dueMs < next[1].dueMs)) next = entry;
      }
      if (!next) break;
      this.pending.delete(next[0]);
      if (next[1].dueMs > this.at.getTime()) this.at = new Date(next[1].dueMs);
      await next[1].callback();
    }
    this.at = new Date(target);
  }
}

const clock = new ControlledClock(new Date(Math.floor(Date.now() / 1000) * 1000));
/** An RFC 3339 instant `seconds` from the controlled clock's now. */
const at = (seconds: number, c: ControlledClock = clock): string =>
  new Date(c.at.getTime() + seconds * 1000).toISOString();

let as: BuiltAs;
let server: Server;
let plain: BuiltAs;
let plainServer: Server;
/** Holds `mission_lifecycle` alone: on a deployment requiring `mission_resume`, a suspend-only caller. */
let suspender: LifecycleTestClient;
/** Holds `mission_lifecycle` and `mission_resume`. */
let operator: LifecycleTestClient;
/** Holds both too, and is a different acting party; its grants can be withdrawn. */
let deputy: LifecycleTestClient;
/** Holds both, under a policy authorizing `suspend` and `resume` but not `revoke`. */
let nonRevoker: LifecycleTestClient;
/**
 * The Missions' own client at the Lifecycle endpoint: `mission_lifecycle`,
 * and the record policy's `mission:end` with exclusive control, so it holds
 * the record DELETE's authorization for its own Missions (D1460).
 */
let owner: LifecycleTestClient;
/** The record DELETE's authorization for its own Missions, and a Lifecycle policy without `suspend`. */
let ender: LifecycleTestClient;
/** `mission_lifecycle`, and the record policy's `mission:end` without exclusive control. */
let uncontrolled: LifecycleTestClient;
const deputyGrants: string[] = [MISSION_LIFECYCLE_SCOPE, MISSION_RESUME_SCOPE];
/** On the deployment where `mission_lifecycle` alone authorizes `resume`. */
let plainOperator: LifecycleTestClient;
let approvals = 0;

const proposal = (): AuthorityEntry[] => [
  { type: "mission_resource_access", resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] },
];

function approveOn(kernel: MissionKernel, issuer: string, expiresAt: string, clientId = OWNER): MissionRecord {
  approvals += 1;
  return kernel.approve({
    intent: validateMissionIntent(
      JSON.stringify({ goal: "Reconcile the ledger", target_resources: [CANONICAL_RESOURCE], expires_at: expiresAt }),
      { now: kernel.nowDate() },
    ),
    proposedAuthority: proposal(),
    subject: { iss: issuer, sub: "alice" },
    approver: { iss: issuer, sub: "bob" },
    clientId,
    approvalEventId: `apev-sched-${approvals}`,
  });
}

const approve = (expiresAt = at(30 * 86400), clientId = OWNER): MissionRecord => approveOn(as.kernel, ISSUER, expiresAt, clientId);

const nonce = (): string => `nonce-sched-${crypto.randomUUID()}`;

/** A Lifecycle request under an assertion dated by the controlled clock. */
async function op(
  client: LifecycleTestClient,
  members: Record<string, string>,
  issuer = ISSUER,
): Promise<LifecycleAnswer> {
  const assertion = await lifecycleClientAssertion(issuer, client, { now: Math.floor(clock.at.getTime() / 1000) });
  return lifecycleRequest(issuer, client, { nonce: nonce(), ...members }, assertion);
}

let ownerKey: CryptoKey;

/** The owner's endpoint token with `mission:read`, by the client credentials grant. */
async function ownerToken(): Promise<string> {
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
    .setIssuer(OWNER)
    .setSubject(OWNER)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(ownerKey);
  const res = await fetch(`${ISSUER}/token`, {
    method: "POST",
    body: new URLSearchParams({ grant_type: "client_credentials", resource: `${ISSUER}/missions`, scope: "mission:read", client_assertion: assertion, client_assertion_type: CLIENT_ASSERTION_TYPE }),
  });
  const body = (await res.json()) as Record<string, unknown>;
  expect(res.status, JSON.stringify(body)).toBe(200);
  return String(body.access_token);
}

/**
 * @spec mission-base#management, status#mission-status-response (W2, D1441):
 * the owner's signed Mission Status read at the Mission Record endpoint, as
 * the wire carries it, any status code.
 */
async function statusRead(id: string): Promise<{ status: number; text: string }> {
  const res = await fetch(`${ISSUER}/missions/${encodeURIComponent(id)}`, {
    headers: {
      authorization: `Bearer ${await ownerToken()}`,
      accept: "application/mission-status-response+jwt",
      "mission-nonce": crypto.randomUUID().replaceAll("-", ""),
    },
  });
  return { status: res.status, text: await res.text() };
}

/** The `mission` member of the owner's signed Mission Status read. */
async function status(id: string): Promise<Record<string, unknown>> {
  const res = await statusRead(id);
  expect(res.status, res.text).toBe(200);
  return (decodeJwt(res.text) as Record<string, unknown>).mission as Record<string, unknown>;
}

/** The operator's record DELETE of `id`: a revocation. */
async function revoke(id: string): Promise<number> {
  const res = await fetch(`${ISSUER}/missions/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: { authorization: `Basic ${Buffer.from(`${STOP.id}:${STOP.secret}`).toString("base64")}` },
  });
  return res.status;
}

/** The stored row, read without the expiry clock: what committed, and nothing a read applied. */
function stored(kernel: MissionKernel, id: string): { state: string; version: number; termination?: string } {
  const row = kernel.db.prepare("SELECT state, version, termination_json FROM missions WHERE id = ?").get(id) as {
    state: string;
    version: number;
    termination_json: string | null;
  };
  return {
    state: row.state,
    version: row.version,
    ...(row.termination_json ? { termination: (JSON.parse(row.termination_json) as { reason: string }).reason } : {}),
  };
}

/** Every lifecycle commit the kernel emitted for `id`, in commit order. */
function events(kernel: MissionKernel, id: string): LifecycleCommit[] {
  return (
    kernel.db.prepare("SELECT commit_json FROM lifecycle_events WHERE mission_id = ? ORDER BY seq").all(id) as Array<{
      commit_json: string;
    }>
  ).map((r) => JSON.parse(r.commit_json) as LifecycleCommit);
}

function scheduler(): NonNullable<BuiltAs["suspensionScheduler"]> {
  const s = as.suspensionScheduler;
  if (!s) throw new Error("the suspension scheduler is not running");
  return s;
}

beforeAll(async () => {
  suspender = await newLifecycleClient("sched-suspender");
  operator = await newLifecycleClient("sched-operator");
  deputy = await newLifecycleClient("sched-deputy");
  nonRevoker = await newLifecycleClient("sched-non-revoker");
  plainOperator = await newLifecycleClient("sched-plain-operator");
  ender = await newLifecycleClient("sched-ender");
  uncontrolled = await newLifecycleClient("sched-uncontrolled");
  // A record policy client takes its endpoint token by the client credentials
  // grant; `uncontrolled`, without exclusive control, renews its Missions by
  // refresh tokens.
  ender.metadata.grant_types = ["client_credentials"];
  uncontrolled.metadata.grant_types = ["client_credentials", "refresh_token"];
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    testClients: [suspender.metadata, operator.metadata, deputy.metadata, nonRevoker.metadata, ender.metadata, uncontrolled.metadata],
    lifecycleClientGrants: {
      [OWNER]: [MISSION_LIFECYCLE_SCOPE],
      [ender.clientId]: { grants: [MISSION_LIFECYCLE_SCOPE, MISSION_RESUME_SCOPE], operations: ["resume"] },
      [uncontrolled.clientId]: [MISSION_LIFECYCLE_SCOPE],
      [suspender.clientId]: [MISSION_LIFECYCLE_SCOPE],
      [operator.clientId]: [MISSION_LIFECYCLE_SCOPE, MISSION_RESUME_SCOPE],
      [deputy.clientId]: deputyGrants,
      [nonRevoker.clientId]: {
        grants: [MISSION_LIFECYCLE_SCOPE, MISSION_RESUME_SCOPE],
        operations: ["suspend", "resume"],
      },
    },
    // D1460: Missions of `ender` and `uncontrolled` too, under the sources ap-agent's come from.
    authoritySources: {
      ...AUTHORITY_SOURCES,
      entries: AUTHORITY_SOURCES.entries.map((e) =>
        e.clients.includes(OWNER) ? { ...e, clients: [...e.clients, ender.clientId, uncontrolled.clientId] } : e,
      ),
    },
    distinctResumeGrant: true,
    suspensionSchedules: { timers: clock },
    now: clock.now,
    // W2 (D1441): the owner observes by the signed GET, and an operator revokes by DELETE.
    // D1460: the owner, and `ender`, hold the client-wide DELETE authorization for their own Missions.
    missionRecords: {
      clients: [
        { id: OWNER, scopes: ["mission:read", "mission:end"], exclusiveControl: true },
        { id: ender.clientId, scopes: ["mission:end"], exclusiveControl: true },
        { id: uncontrolled.clientId, scopes: ["mission:end"] },
      ],
      // D1482: the operator also ends the Child Missions of `CHILD_CLIENT`.
      operators: [{ ...STOP, owners: [OWNER, CHILD_CLIENT] }],
    },
    missionStatusRateLimit: { requests: 100_000, windowSeconds: 60 },
  });
  server = as.provider.listen(PORT);
  await new Promise<void>((r) => server.once("listening", () => r()));
  ownerKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  owner = { clientId: OWNER, kid: "ap-agent-auth", alg: "ES256", privateKey: ownerKey, metadata: {} };
  // The deployment that departs from the distinct-resume SHOULD: `mission_lifecycle` authorizes `resume`.
  plain = await buildAuthorizationServer({
    issuer: PLAIN_ISSUER,
    testClients: [plainOperator.metadata],
    lifecycleClientGrants: { [plainOperator.clientId]: [MISSION_LIFECYCLE_SCOPE] },
    suspensionSchedules: { timers: clock },
    now: clock.now,
  });
  plainServer = plain.provider.listen(PLAIN_PORT);
  await new Promise<void>((r) => plainServer.once("listening", () => r()));
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  await new Promise<void>((r) => plainServer.close(() => r()));
});

describe("suspension schedule authorization at commit (@spec status#lifecycle-authorization, #1002)", () => {
  it("refuses a suspend-only caller a resume schedule, armed on an active Mission or set or replaced on a Mission another party suspended, as an unknown Mission, leaving state, version, schedule and committing party unchanged", async () => {
    const resumeSchedule = { operation: "suspend", suspend_until: at(60), on_expiry: "resume" };
    // On an active Mission.
    const active = approve();
    const activeBefore = as.kernel.get(active.id);
    const armed = await op(suspender, { mission_id: active.id, ...resumeSchedule });
    expect(armed.status, armed.text).toBe(404);
    // On a Mission the operator suspended without a schedule.
    const unscheduled = approve();
    expect((await op(operator, { mission_id: unscheduled.id, operation: "suspend" })).status).toBe(200);
    const unscheduledBefore = as.kernel.get(unscheduled.id);
    const set = await op(suspender, { mission_id: unscheduled.id, ...resumeSchedule });
    expect(set.status, set.text).toBe(404);
    // Replacing the owner's revoke schedule with a near-term resume.
    const scheduled = approve();
    const committed = await op(owner, {
      mission_id: scheduled.id,
      operation: "suspend",
      suspend_until: at(600),
      on_expiry: "revoke",
    });
    expect(committed.status, committed.text).toBe(200);
    const scheduledBefore = as.kernel.get(scheduled.id);
    expect(scheduledBefore?.schedule?.committing_party).toBe(OWNER);
    const eventsBefore = events(as.kernel, scheduled.id).length;
    const replaced = await op(suspender, { mission_id: scheduled.id, ...resumeSchedule });
    expect(replaced.status, replaced.text).toBe(404);

    expect(as.kernel.get(active.id)).toEqual(activeBefore);
    expect(as.kernel.get(unscheduled.id)).toEqual(unscheduledBefore);
    expect(as.kernel.get(unscheduled.id)?.schedule).toBeUndefined();
    expect(as.kernel.get(scheduled.id)).toEqual(scheduledBefore);
    expect(events(as.kernel, scheduled.id)).toHaveLength(eventsBefore);
    // The not-found shape of an unauthorized lifecycle request: the unknown Mission's answer.
    const unknown = await op(suspender, { mission_id: UNKNOWN, ...resumeSchedule });
    expect(unknown.status).toBe(404);
    const shape = (a: LifecycleAnswer) => ({ ...a.json, nonce: undefined });
    for (const refused of [armed, set, replaced]) {
      expect(refused.json?.error).toBe("not_found");
      expect(shape(refused)).toEqual(shape(unknown));
    }
  });

  it("commits a resume schedule for a caller holding the deployment's direct-resume authorization, also on another party's suspension, and a revoke schedule for a caller holding the direct-revoke authorization (#1535)", async () => {
    const m = approve();
    const res = await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" });
    expect(res.status, res.text).toBe(200);
    expect(decodeStatusResponse(res.text).mission).toMatchObject({ state: "suspended", on_expiry: "resume" });
    const record = as.kernel.get(m.id) as MissionRecord;
    expect(record.schedule).toEqual({
      suspend_until: expect.any(String),
      on_expiry: "resume",
      committing_party: operator.clientId,
      generation: record.version,
    });
    const other = approve();
    expect((await op(suspender, { mission_id: other.id, operation: "suspend" })).status).toBe(200);
    const onOther = await op(operator, { mission_id: other.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" });
    expect(onOther.status, onOther.text).toBe(200);
    expect(as.kernel.get(other.id)?.schedule).toMatchObject({ on_expiry: "resume", committing_party: operator.clientId });
    // D1460: under the record policy the direct revocation is the record
    // DELETE, so the revoke schedule's caller is the Mission's own client,
    // holding `mission:end` and exclusive control beside its `suspend`.
    const revoke = approve();
    const revokeRes = await op(owner, {
      mission_id: revoke.id,
      operation: "suspend",
      suspend_until: at(60),
      on_expiry: "revoke",
    });
    expect(revokeRes.status, revokeRes.text).toBe(200);
    expect(as.kernel.get(revoke.id)?.schedule).toMatchObject({ on_expiry: "revoke", committing_party: OWNER });
  });

  it("refuses a caller holding suspend but not revoke authorization a revoke schedule, armed on an active Mission or replacing another party's schedule, as an unknown Mission, leaving state, version, schedule and committing party unchanged, while it may still schedule a resume (#1535)", async () => {
    const revokeSchedule = { operation: "suspend", suspend_until: at(60), on_expiry: "revoke" };
    // W2 (D1441): no composition serves a direct Lifecycle revoke, whoever
    // asks (a revocation is the record DELETE); the revoke schedule's bar is
    // that DELETE's authorization for the Mission (D1460).
    const direct = approve();
    for (const caller of [nonRevoker, operator]) {
      const directRes = await op(caller, { mission_id: direct.id, operation: "revoke" });
      expect(directRes.status, directRes.text).toBe(400);
      expect(directRes.json?.error).toBe("invalid_request");
    }
    expect(stored(as.kernel, direct.id).state).toBe("active");
    // Arming on an active Mission.
    const active = approve();
    const activeBefore = as.kernel.get(active.id);
    const armed = await op(nonRevoker, { mission_id: active.id, ...revokeSchedule });
    expect(armed.status, armed.text).toBe(404);
    expect(as.kernel.get(active.id)).toEqual(activeBefore);
    // Replacing the operator's resume schedule.
    const scheduled = approve();
    expect(
      (await op(operator, { mission_id: scheduled.id, operation: "suspend", suspend_until: at(600), on_expiry: "resume" }))
        .status,
    ).toBe(200);
    const scheduledBefore = as.kernel.get(scheduled.id);
    const eventsBefore = events(as.kernel, scheduled.id).length;
    const replaced = await op(nonRevoker, { mission_id: scheduled.id, ...revokeSchedule });
    expect(replaced.status, replaced.text).toBe(404);
    expect(as.kernel.get(scheduled.id)).toEqual(scheduledBefore);
    expect(as.kernel.get(scheduled.id)?.schedule).toMatchObject({ on_expiry: "resume", committing_party: operator.clientId });
    expect(events(as.kernel, scheduled.id)).toHaveLength(eventsBefore);
    const unknown = await op(nonRevoker, { mission_id: UNKNOWN, ...revokeSchedule });
    const shape = (a: LifecycleAnswer) => ({ ...a.json, nonce: undefined });
    for (const refused of [armed, replaced]) {
      expect(refused.json?.error).toBe("not_found");
      expect(shape(refused)).toEqual(shape(unknown));
    }
    // Its suspend and resume authorizations stand: it schedules a resume.
    const resumes = await op(nonRevoker, { mission_id: active.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" });
    expect(resumes.status, resumes.text).toBe(200);
    expect(as.kernel.get(active.id)?.schedule).toMatchObject({ on_expiry: "resume", committing_party: nonRevoker.clientId });
    // A caller holding both authorizations replaces the schedule with a revoke.
    const both = await op(owner, { mission_id: scheduled.id, ...revokeSchedule });
    expect(both.status, both.text).toBe(200);
    expect(as.kernel.get(scheduled.id)?.schedule).toMatchObject({ on_expiry: "revoke", committing_party: OWNER });
  });

  it("holds a revoke schedule under the record policy to the record DELETE's authorization for that Mission beside suspend: the Mission's own client holding mission:end and exclusive control arms and replaces one; a caller lacking either, another client's Mission, and the recorded pair sent again without it are refused as an unknown Mission, leaving state, version, schedule and committing party unchanged (D1460)", async () => {
    const revokeSchedule = () => ({ operation: "suspend", suspend_until: at(60), on_expiry: "revoke" });
    const shape = (a: LifecycleAnswer) => ({ ...a.json, nonce: undefined });
    const unknown = await op(owner, { mission_id: UNKNOWN, ...revokeSchedule() });
    expect(unknown.status).toBe(404);
    const refusedUnchanged = async (caller: LifecycleTestClient, id: string, label: string) => {
      const before = as.kernel.get(id);
      const eventsBefore = events(as.kernel, id).length;
      const res = await op(caller, { mission_id: id, ...revokeSchedule() });
      expect(res.status, `${label}: ${res.text}`).toBe(404);
      expect(shape(res), label).toEqual(shape(unknown));
      expect(as.kernel.get(id), label).toEqual(before);
      expect(events(as.kernel, id), label).toHaveLength(eventsBefore);
    };
    // Unauthorized: `suspend` without the DELETE's authorization, by a bare
    // `mission_lifecycle` grant, which reaches every Mission, or by the
    // Mission's own client holding `mission:end` without exclusive control.
    const own = approve();
    await refusedUnchanged(suspender, own.id, "bare mission_lifecycle");
    const uncontrolledOwn = approve(undefined, uncontrolled.clientId);
    await refusedUnchanged(uncontrolled, uncontrolledOwn.id, "mission:end without exclusive control");
    // The DELETE's authorization without `suspend`.
    const enderOwn = approve(undefined, ender.clientId);
    await refusedUnchanged(ender, enderOwn.id, "no suspend authorization");
    // Cross-owner: the owner's ending authorization reaches its own Missions
    // only, whether the other client's Mission records an ending authorization
    // naming that client or renews by refresh tokens and records none.
    await refusedUnchanged(owner, enderOwn.id, "another client's Mission");
    await refusedUnchanged(owner, uncontrolledOwn.id, "another client's Mission that renews by refresh tokens");
    // Authorized: the Mission's own client holding both arms one.
    const armed = await op(owner, { mission_id: own.id, ...revokeSchedule() });
    expect(armed.status, armed.text).toBe(200);
    expect(as.kernel.get(own.id)?.schedule).toMatchObject({ on_expiry: "revoke", committing_party: OWNER });
    // The recorded pair sent again is a suspend carrying on_expiry, authorized the same way.
    await refusedUnchanged(suspender, own.id, "the recorded pair sent again");
    // Replacement of another party's resume schedule on the owner's Mission.
    const scheduled = approve();
    const resumeSchedule = { operation: "suspend", suspend_until: at(600), on_expiry: "resume" };
    expect((await op(operator, { mission_id: scheduled.id, ...resumeSchedule })).status).toBe(200);
    for (const [caller, label] of [
      [suspender, "replacing, bare mission_lifecycle"],
      [nonRevoker, "replacing, a Lifecycle policy without revoke"],
      [uncontrolled, "replacing, another client without exclusive control"],
    ] as const) {
      await refusedUnchanged(caller, scheduled.id, label);
    }
    expect(as.kernel.get(scheduled.id)?.schedule).toMatchObject({ on_expiry: "resume", committing_party: operator.clientId });
    // Cross-owner replacement: another client's Mission under another party's resume schedule.
    const otherScheduled = approve(undefined, ender.clientId);
    expect((await op(operator, { mission_id: otherScheduled.id, ...resumeSchedule })).status).toBe(200);
    await refusedUnchanged(owner, otherScheduled.id, "replacing on another client's Mission");
    expect(as.kernel.get(otherScheduled.id)?.schedule).toMatchObject({ on_expiry: "resume", committing_party: operator.clientId });
    // The Mission's own client replaces it, and the replacement records its own committing party.
    const replaced = await op(owner, { mission_id: scheduled.id, ...revokeSchedule() });
    expect(replaced.status, replaced.text).toBe(200);
    expect(as.kernel.get(scheduled.id)?.schedule).toMatchObject({ on_expiry: "revoke", committing_party: OWNER });
  });

  it("arms no revoke schedule without the record policy, whose DELETE is the one revocation: the composition refuses its lifecycle operator a revoke schedule as an unknown Mission, leaving state, version, schedule and events unchanged, and arms that operator's resume schedule (D1460, W2 slice 7)", async () => {
    const shape = (a: LifecycleAnswer) => ({ ...a.json, nonce: undefined });
    const revokeSchedule = { operation: "suspend", suspend_until: at(60), on_expiry: "revoke" };
    const unknown = await op(plainOperator, { mission_id: UNKNOWN, ...revokeSchedule }, PLAIN_ISSUER);
    expect(unknown.status, unknown.text).toBe(404);
    const p = approveOn(plain.kernel, PLAIN_ISSUER, at(30 * 86400));
    const before = plain.kernel.get(p.id);
    const eventsBefore = events(plain.kernel, p.id).length;
    const refused = await op(plainOperator, { mission_id: p.id, ...revokeSchedule }, PLAIN_ISSUER);
    expect(refused.status, refused.text).toBe(404);
    expect(shape(refused)).toEqual(shape(unknown));
    expect(plain.kernel.get(p.id)).toEqual(before);
    expect(events(plain.kernel, p.id)).toHaveLength(eventsBefore);
    const resume = await op(plainOperator, { mission_id: p.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" }, PLAIN_ISSUER);
    expect(resume.status, resume.text).toBe(200);
    expect(plain.kernel.get(p.id)?.schedule).toMatchObject({ on_expiry: "resume", committing_party: plainOperator.clientId });
  });

  it("holds scheduling to the deployment's direct-resume authorization: where resume needs mission_resume, a suspend-only caller can neither resume nor schedule a resume; where mission_lifecycle authorizes resume, it authorizes the schedule", async () => {
    const m = approve();
    expect((await op(operator, { mission_id: m.id, operation: "suspend" })).status).toBe(200);
    const direct = await op(suspender, { mission_id: m.id, operation: "resume" });
    expect(direct.status, direct.text).toBe(404);
    expect(stored(as.kernel, m.id).state).toBe("suspended");
    expect((await op(operator, { mission_id: m.id, operation: "resume" })).status).toBe(200);
    expect(stored(as.kernel, m.id).state).toBe("active");

    const p = approveOn(plain.kernel, PLAIN_ISSUER, at(30 * 86400));
    const scheduled = await op(
      plainOperator,
      { mission_id: p.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" },
      PLAIN_ISSUER,
    );
    expect(scheduled.status, scheduled.text).toBe(200);
    expect(plain.kernel.get(p.id)?.schedule).toMatchObject({ on_expiry: "resume", committing_party: plainOperator.clientId });
    expect((await op(plainOperator, { mission_id: p.id, operation: "resume" }, PLAIN_ISSUER)).status).toBe(200);
    expect(stored(plain.kernel, p.id).state).toBe("active");
  });
});

describe("suspension schedule record (@spec status#lifecycle-authorization, status#idempotency, status#mission-status-response, #1002)", () => {
  it("records each committed schedule's committing party, and an authorized replacement updates the pair and its committing party, emits the change and reports the new values", async () => {
    const m = approve();
    const first = await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" });
    expect(first.status, first.text).toBe(200);
    const armed = as.kernel.get(m.id) as MissionRecord;
    expect(armed.schedule).toMatchObject({ on_expiry: "resume", committing_party: operator.clientId, generation: armed.version });
    const until = at(120);
    const second = await op(owner, { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: "revoke" });
    expect(second.status, second.text).toBe(200);
    const reported = decodeStatusResponse(second.text).mission;
    expect(reported).toMatchObject({ state: "suspended", suspend_until: until, on_expiry: "revoke", version: armed.version + 1 });
    expect(as.kernel.get(m.id)?.schedule).toEqual({
      suspend_until: until,
      on_expiry: "revoke",
      committing_party: OWNER,
      generation: armed.version + 1,
    });
    const emitted = events(as.kernel, m.id);
    expect(emitted.at(-2)).toMatchObject({
      prior_state: "active",
      state: "suspended",
      on_expiry: "resume",
      schedule_committing_party: operator.clientId,
    });
    expect(emitted.at(-1)).toMatchObject({
      prior_state: "suspended",
      state: "suspended",
      version: armed.version + 1,
      suspend_until: until,
      on_expiry: "revoke",
      schedule_committing_party: OWNER,
    });
    // Arming where none is recorded is a replacement too.
    const bare = approve();
    expect((await op(suspender, { mission_id: bare.id, operation: "suspend" })).status).toBe(200);
    const bareVersion = stored(as.kernel, bare.id).version;
    const set = await op(owner, { mission_id: bare.id, operation: "suspend", suspend_until: until, on_expiry: "revoke" });
    expect(set.status, set.text).toBe(200);
    expect(as.kernel.get(bare.id)?.schedule).toMatchObject({ committing_party: OWNER, generation: bareVersion + 1 });
    expect(events(as.kernel, bare.id).at(-1)).toMatchObject({ prior_state: "suspended", state: "suspended", on_expiry: "revoke" });
  });

  it("leaves the recorded schedule and its committing party unchanged on a suspend omitting both members, whoever sends it, and on the recorded pair sent again; the deadline still applies", async () => {
    const m = approve();
    const until = at(60);
    expect(
      (await op(owner, { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: "revoke" })).status,
    ).toBe(200);
    const armed = as.kernel.get(m.id);
    const emitted = events(as.kernel, m.id).length;
    const omitted = await op(suspender, { mission_id: m.id, operation: "suspend" });
    expect(omitted.status, omitted.text).toBe(200);
    expect(decodeStatusResponse(omitted.text).mission).toMatchObject({ suspend_until: until, on_expiry: "revoke" });
    // The same deadline in another RFC 3339 spelling is the recorded pair.
    const same = await op(owner, {
      mission_id: m.id,
      operation: "suspend",
      suspend_until: until.replace(".000Z", "+00:00"),
      on_expiry: "revoke",
    });
    expect(same.status, same.text).toBe(200);
    expect(as.kernel.get(m.id)).toEqual(armed);
    expect(events(as.kernel, m.id)).toHaveLength(emitted);
    await clock.advance(60_000);
    expect(stored(as.kernel, m.id)).toMatchObject({ state: "terminated", termination: "revoked" });
  });

  it("refuses either schedule member alone against a suspended Mission with a recorded schedule invalid_request, changing neither its state nor its schedule", async () => {
    const m = approve();
    expect(
      (await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(600), on_expiry: "resume" })).status,
    ).toBe(200);
    const before = as.kernel.get(m.id);
    for (const members of [{ suspend_until: at(900) }, { on_expiry: "revoke" }]) {
      const refused = await op(operator, { mission_id: m.id, operation: "suspend", ...members });
      expect(refused.status, `${JSON.stringify(members)}: ${refused.text}`).toBe(400);
      expect(refused.json?.error).toBe("invalid_request");
    }
    expect(as.kernel.get(m.id)).toEqual(before);
  });

  it("reports suspend_until and on_expiry in the signed Mission Status Response exactly while the Mission is suspended under a deadline", async () => {
    const m = approve();
    const hasSchedule = (mission: Record<string, unknown>) =>
      Object.hasOwn(mission, "suspend_until") || Object.hasOwn(mission, "on_expiry");
    expect(hasSchedule(await status(m.id))).toBe(false);
    expect((await op(operator, { mission_id: m.id, operation: "suspend" })).status).toBe(200);
    expect(hasSchedule(await status(m.id))).toBe(false);
    const until = at(600);
    expect(
      (await op(owner, { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: "revoke" })).status,
    ).toBe(200);
    expect(await status(m.id)).toMatchObject({ state: "suspended", suspend_until: until, on_expiry: "revoke" });
    expect((await op(operator, { mission_id: m.id, operation: "resume" })).status).toBe(200);
    const resumed = await status(m.id);
    expect(resumed.state).toBe("active");
    expect(hasSchedule(resumed)).toBe(false);
  });

  it("refuses, as this deployment's choice, a suspend_until already passed invalid_request, before any change", async () => {
    const m = approve();
    const before = as.kernel.get(m.id);
    for (const until of [at(0), at(-1)]) {
      const refused = await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: "resume" });
      expect(refused.status, refused.text).toBe(400);
      expect(refused.json?.error).toBe("invalid_request");
    }
    expect(as.kernel.get(m.id)).toEqual(before);
  });
});

describe("suspension schedule deadlines (@spec status#mission-lifecycle-endpoint, status#legal-transitions, status#state-machine, #1002)", () => {
  it("applies on_expiry when suspend_until passes, without a further request: resume returns the Mission to active and revoke terminates it revoked, each transition emitted once", async () => {
    const r = approve();
    const v = approve();
    expect((await op(operator, { mission_id: r.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" })).status).toBe(200);
    expect((await op(owner, { mission_id: v.id, operation: "suspend", suspend_until: at(30), on_expiry: "revoke" })).status).toBe(200);
    const rSuspended = stored(as.kernel, r.id);
    const vSuspended = stored(as.kernel, v.id);
    await clock.advance(29_000);
    expect(stored(as.kernel, r.id)).toEqual(rSuspended);
    expect(stored(as.kernel, v.id)).toEqual(vSuspended);
    await clock.advance(1_000);
    // No request in between: the stored rows are what the timers committed.
    expect(stored(as.kernel, r.id)).toEqual({ state: "active", version: rSuspended.version + 1 });
    expect(stored(as.kernel, v.id)).toEqual({ state: "terminated", version: vSuspended.version + 1, termination: "revoked" });
    expect(as.kernel.get(r.id)?.schedule).toBeUndefined();
    expect(events(as.kernel, r.id).filter((e) => e.prior_state === "suspended" && e.state === "active")).toHaveLength(1);
    expect(events(as.kernel, r.id).at(-1)).toMatchObject({ prior_state: "suspended", state: "active", version: rSuspended.version + 1 });
    expect(events(as.kernel, v.id).filter((e) => e.state === "terminated")).toHaveLength(1);
    expect(events(as.kernel, v.id).at(-1)).toMatchObject({
      prior_state: "suspended",
      state: "terminated",
      termination: { reason: "revoked" },
    });
    expect((await status(r.id)).state).toBe("active");
    expect(await status(v.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
  });

  it("applies a resume schedule at its deadline after the committing party's lifecycle grants are withdrawn", async () => {
    const m = approve();
    const committed = await op(deputy, { mission_id: m.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" });
    expect(committed.status, committed.text).toBe(200);
    const withdrawn = deputyGrants.splice(0);
    try {
      // The withdrawal is in force: the deputy can no longer resume directly.
      const refused = await op(deputy, { mission_id: m.id, operation: "resume" });
      expect(refused.status, refused.text).toBe(404);
      expect(stored(as.kernel, m.id).state).toBe("suspended");
      await clock.advance(30_000);
      expect(stored(as.kernel, m.id).state).toBe("active");
    } finally {
      deputyGrants.push(...withdrawn);
    }
  });

  it("never applies a superseded schedule: after a direct resume and a new suspend, or an authorized replacement, the original deadline leaves the Mission suspended with its current schedule and committing party", async () => {
    // Cancellation is never what protects a later suspension: every superseded timer still fires.
    clock.ignoreClears = true;
    try {
      const arm = async (id: string, client: LifecycleTestClient, seconds: number, onExpiry: string) => {
        const res = await op(client, { mission_id: id, operation: "suspend", suspend_until: at(seconds), on_expiry: onExpiry });
        expect(res.status, res.text).toBe(200);
        return as.kernel.get(id)?.schedule?.generation as number;
      };
      // Resumed, then suspended again with no schedule.
      const a = approve();
      const aOld = await arm(a.id, operator, 30, "resume");
      expect((await op(operator, { mission_id: a.id, operation: "resume" })).status).toBe(200);
      expect((await op(deputy, { mission_id: a.id, operation: "suspend" })).status).toBe(200);
      // Resumed, then suspended again under a later schedule.
      const b = approve();
      const bOld = await arm(b.id, operator, 30, "resume");
      expect((await op(operator, { mission_id: b.id, operation: "resume" })).status).toBe(200);
      await arm(b.id, owner, 600, "revoke");
      // Replaced by an authorized caller.
      const c = approve();
      const cOld = await arm(c.id, operator, 30, "resume");
      await arm(c.id, owner, 600, "revoke");
      const before = [a, b, c].map((m) => as.kernel.get(m.id));
      await clock.advance(31_000);
      for (const [i, m] of [a, b, c].entries()) {
        expect(stored(as.kernel, m.id).state, m.id).toBe("suspended");
        expect(as.kernel.get(m.id), m.id).toEqual(before[i]);
      }
      expect(as.kernel.get(a.id)?.schedule).toBeUndefined();
      expect(as.kernel.get(b.id)?.schedule).toMatchObject({ on_expiry: "revoke", committing_party: OWNER });
      expect(as.kernel.get(c.id)?.schedule).toMatchObject({ on_expiry: "revoke", committing_party: OWNER });
      // A late duplicate of each superseded timer changes nothing either.
      for (const [m, generation] of [
        [a, aOld],
        [b, bOld],
        [c, cOld],
      ] as const) {
        expect(await scheduler().deliver({ missionId: m.id, generation })).toBe("superseded");
      }
      expect([a, b, c].map((m) => as.kernel.get(m.id))).toEqual(before);
      // A stale delivery acts on nothing even while the current schedule is
      // due: only the current generation's own delivery applies it.
      const d = approve();
      const dOld = await arm(d.id, operator, 40, "resume");
      const dCurrent = await arm(d.id, owner, 45, "revoke");
      clock.skip(46_000);
      expect(await scheduler().deliver({ missionId: d.id, generation: dOld })).toBe("superseded");
      expect(stored(as.kernel, d.id).state).toBe("suspended");
      expect(await scheduler().deliver({ missionId: d.id, generation: dCurrent })).toBe("applied");
      expect(stored(as.kernel, d.id)).toMatchObject({ state: "terminated", termination: "revoked" });
    } finally {
      clock.ignoreClears = false;
    }
  });

  it("changes nothing when the deadline passes for a Mission revoked or completed since its schedule was armed", async () => {
    clock.ignoreClears = true;
    try {
      const terminal: Array<[MissionRecord, string]> = [
        [approve(), "revoke"],
        [approve(), "complete"],
      ];
      const generations: number[] = [];
      for (const [m, operation] of terminal) {
        expect((await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" })).status).toBe(200);
        generations.push(as.kernel.get(m.id)?.schedule?.generation as number);
        if (operation === "revoke") expect(await revoke(m.id)).toBe(204);
        else expect((await op(operator, { mission_id: m.id, operation })).status).toBe(200);
      }
      const before = terminal.map(([m]) => ({ record: as.kernel.get(m.id), emitted: events(as.kernel, m.id).length }));
      await clock.advance(31_000);
      for (const [i, [m]] of terminal.entries()) {
        expect(await scheduler().deliver({ missionId: m.id, generation: generations[i] as number })).toBe("superseded");
        expect(as.kernel.get(m.id)).toEqual(before[i]?.record);
        expect(events(as.kernel, m.id)).toHaveLength(before[i]?.emitted as number);
      }
      expect(stored(as.kernel, terminal[0]?.[0].id as string)).toMatchObject({ state: "terminated", termination: "revoked" });
      expect(stored(as.kernel, terminal[1]?.[0].id as string)).toMatchObject({ state: "terminated", termination: "completed" });
    } finally {
      clock.ignoreClears = false;
    }
  });

  it("changes nothing when the deadline passes for a Child Mission terminated parent_terminated by its parent's revocation", async () => {
    const childClock = new ControlledClock(new Date(clock.at.getTime()));
    childClock.ignoreClears = true;
    const resource = DERIVATION_POLICY.ceiling[0].resource as string;
    const entry = (actions: string[]): AuthorityEntry[] => [
      {
        type: "mission_resource_access",
        resource,
        actions,
        constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
      },
    ];
    let childScheduler: SuspensionScheduler | undefined;
    const kernel = new MissionKernel({
      issuer: "https://as.test",
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["parent-agent"], ["bob"]),
      statusKey: (await generateKeyPair("ES256")).privateKey,
      statusKid: "as-status",
      now: childClock.now,
      actorProfiles: aiAgents("child-agent"),
      onLifecycleCommit: (c) => childScheduler?.onLifecycleCommit(c),
    });
    childScheduler = new SuspensionScheduler(kernel, { timers: childClock });
    const expiresAt = at(30 * 86400, childClock);
    const parent = kernel.approve({
      intent: kernel.validateIntent(JSON.stringify({ goal: "Pay Acme", target_resources: [resource], expires_at: expiresAt })),
      proposedAuthority: entry(["payments:invoice.read", "payments:payment.execute"]),
      subject: { iss: "https://as.test", sub: "alice" },
      approver: { iss: "https://as.test", sub: "bob" },
      clientId: "parent-agent",
      approvalEventId: "apev-sched-parent",
    });
    const child = createChildMission(kernel, {
      parentId: parent.id,
      intent: kernel.validateIntent(
        JSON.stringify({ goal: "Read Acme invoices", target_resources: [resource], expires_at: expiresAt }),
      ),
      proposedAuthority: entry(["payments:invoice.read"]),
      childActor: { sub: "child-agent", sub_profile: "ai_agent" },
    }).child;
    kernel.transition(child.id, "suspend", {
      schedule: { suspend_until: at(30, childClock), on_expiry: "resume", committing_party: "svc:ops" },
    });
    const generation = kernel.get(child.id)?.schedule?.generation as number;
    kernel.transition(parent.id, "revoke");
    const terminated = kernel.get(child.id);
    expect(terminated).toMatchObject({ state: "terminated", termination: { reason: "parent_terminated" } });
    await childClock.advance(31_000);
    expect(await childScheduler.deliver({ missionId: child.id, generation })).toBe("superseded");
    expect(kernel.get(child.id)).toEqual(terminated);
    kernel.db.close();
  });

  it("lets expiry govern a deadline at or after expires_at: the Mission is terminated expired at expires_at and never observed active or revoked from its schedule", async () => {
    const missions: MissionRecord[] = [];
    for (const [later, onExpiry] of [
      [false, "resume"],
      [false, "revoke"],
      [true, "resume"],
      [true, "revoke"],
    ] as const) {
      const m = approve(at(120));
      const until = later ? at(180) : m.expires_at;
      const caller = onExpiry === "revoke" ? owner : operator;
      const res = await op(caller, { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: onExpiry });
      expect(res.status, res.text).toBe(200);
      missions.push(m);
    }
    const expiresAt = Date.parse(missions[0]?.expires_at as string);
    const observed = new Map<string, string[]>(missions.map((m) => [m.id, []]));
    const observe = async () => {
      for (const m of missions) {
        const s = await status(m.id);
        const reason = (s.termination as { reason?: string } | undefined)?.reason;
        observed.get(m.id)?.push(reason ? `${s.state}:${reason}` : String(s.state));
      }
    };
    // Across the boundary: before it, at it, at the later deadline, and after.
    for (const stepTo of [expiresAt - 1000, expiresAt, expiresAt + 60_000, expiresAt + 61_000]) {
      await clock.advance(stepTo - clock.at.getTime());
      await observe();
    }
    for (const m of missions) {
      expect(observed.get(m.id), m.id).toEqual(["suspended", "terminated:expired", "terminated:expired", "terminated:expired"]);
      expect(stored(as.kernel, m.id)).toMatchObject({ state: "terminated", termination: "expired" });
      const emitted = events(as.kernel, m.id);
      expect(emitted.some((e) => e.state === "active" && e.prior_state === "suspended")).toBe(false);
      expect(emitted.filter((e) => e.state === "terminated").map((e) => e.termination?.reason)).toEqual(["expired"]);
      expect(emitted.at(-1)?.termination?.terminated_at).toBe(m.expires_at);
    }
  });

  it("lets expiry govern a deadline before expires_at whose delivery comes only after expires_at: the Mission is terminated expired, never resumed", async () => {
    const m = approve(at(120));
    expect((await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" })).status).toBe(200);
    const generation = as.kernel.get(m.id)?.schedule?.generation as number;
    // No delivery and no read until both instants have passed, as across a process outage.
    clock.skip(121_000);
    expect(await scheduler().deliver({ missionId: m.id, generation })).toBe("ended");
    expect(stored(as.kernel, m.id)).toMatchObject({ state: "terminated", termination: "expired" });
    expect(events(as.kernel, m.id).some((e) => e.state === "active" && e.prior_state === "suspended")).toBe(false);
  });

  it("decides a revoke deadline before expires_at by its schedule, whenever delivered: delivered only after expires_at, it ends the Mission revoked at the deadline, as an on-time delivery does, and neither is rewritten (D1486)", async () => {
    // Delivered late: the Mission is past expires_at when the timer first runs.
    const late = approve(at(120));
    const lateDeadline = at(60);
    expect((await op(owner, { mission_id: late.id, operation: "suspend", suspend_until: lateDeadline, on_expiry: "revoke" })).status).toBe(200);
    const lateGeneration = as.kernel.get(late.id)?.schedule?.generation as number;
    // Delivered on time: the revocation commits at its deadline, before expires_at.
    const onTime = approve(at(120));
    expect((await op(owner, { mission_id: onTime.id, operation: "suspend", suspend_until: at(60), on_expiry: "revoke" })).status).toBe(200);
    const onTimeGeneration = as.kernel.get(onTime.id)?.schedule?.generation as number;
    clock.skip(60_000);
    expect(await scheduler().deliver({ missionId: onTime.id, generation: onTimeGeneration })).toBe("applied");
    expect(stored(as.kernel, onTime.id)).toMatchObject({ state: "terminated", termination: "revoked" });
    const revoked = as.kernel.get(onTime.id);
    clock.skip(61_000);
    expect(await scheduler().deliver({ missionId: late.id, generation: lateGeneration })).toBe("applied");
    expect(stored(as.kernel, late.id)).toMatchObject({ state: "terminated", termination: "revoked" });
    expect(await status(late.id)).toMatchObject({
      state: "terminated",
      termination: { reason: "revoked", terminated_at: lateDeadline },
    });
    const lateEnded = events(as.kernel, late.id).filter((e) => e.state === "terminated");
    expect(lateEnded.map((e) => [e.termination?.reason, e.termination?.terminated_at])).toEqual([["revoked", lateDeadline]]);
    // Past expires_at, the committed revocation keeps its reason.
    expect(await status(onTime.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    expect(as.kernel.get(onTime.id)).toEqual(revoked);
  });

  it("commits one transition under duplicate deliveries of the same timer", async () => {
    const m = approve();
    expect((await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" })).status).toBe(200);
    const generation = as.kernel.get(m.id)?.schedule?.generation as number;
    const suspendedAt = stored(as.kernel, m.id).version;
    clock.skip(30_000);
    const delivery = { missionId: m.id, generation };
    const outcomes = await Promise.all([scheduler().deliver(delivery), scheduler().deliver(delivery)]);
    expect([...outcomes].sort()).toEqual(["applied", "superseded"]);
    expect(await scheduler().deliver(delivery)).toBe("superseded");
    await clock.advance(0);
    expect(stored(as.kernel, m.id)).toEqual({ state: "active", version: suspendedAt + 1 });
    expect(events(as.kernel, m.id).filter((e) => e.version > suspendedAt)).toHaveLength(1);
  });

  it("serializes a deadline with a manual transition: whichever commits first decides, and the other acts on the state it left", async () => {
    // The manual revocation (the operator's DELETE) lands first; the deadline
    // then finds no current schedule.
    const first = approve();
    expect((await op(operator, { mission_id: first.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" })).status).toBe(200);
    expect(await revoke(first.id)).toBe(204);
    const revoked = stored(as.kernel, first.id);
    // The deadline passes before its timer runs; a manual resume then reads the
    // record through the expiry clock, which applies the due revoke first.
    const raced = approve();
    expect((await op(owner, { mission_id: raced.id, operation: "suspend", suspend_until: at(30), on_expiry: "revoke" })).status).toBe(200);
    const racedGeneration = as.kernel.get(raced.id)?.schedule?.generation as number;
    // The timer applies the resume first; a manual resume is then a conflict,
    // and a new suspension is its own.
    const timed = approve();
    expect((await op(operator, { mission_id: timed.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" })).status).toBe(200);
    const timedGeneration = as.kernel.get(timed.id)?.schedule?.generation as number;
    clock.skip(30_000);
    expect(await scheduler().deliver({ missionId: timed.id, generation: timedGeneration })).toBe("applied");
    const late = await op(operator, { mission_id: raced.id, operation: "resume" });
    expect(late.status, late.text).toBe(409);
    expect(late.json?.error).toBe("conflict");
    expect(stored(as.kernel, raced.id)).toMatchObject({ state: "terminated", termination: "revoked" });
    expect(await scheduler().deliver({ missionId: raced.id, generation: racedGeneration })).toBe("superseded");
    expect((await op(operator, { mission_id: timed.id, operation: "resume" })).status).toBe(409);
    expect((await op(deputy, { mission_id: timed.id, operation: "suspend" })).status).toBe(200);
    await clock.advance(0);
    expect(await scheduler().deliver({ missionId: timed.id, generation: timedGeneration })).toBe("superseded");
    expect(stored(as.kernel, timed.id).state).toBe("suspended");
    expect(stored(as.kernel, first.id)).toEqual(revoked);
  });

  it("applies a due schedule on the next read of the record, before its timer is delivered, and the Status operation reports the committed transition", async () => {
    const m = approve();
    expect((await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" })).status).toBe(200);
    const suspendedAt = stored(as.kernel, m.id).version;
    clock.skip(30_000);
    expect(stored(as.kernel, m.id).state).toBe("suspended");
    expect(await status(m.id)).toMatchObject({ state: "active", version: suspendedAt + 1 });
    expect(stored(as.kernel, m.id)).toEqual({ state: "active", version: suspendedAt + 1 });
    await clock.advance(0);
    expect(stored(as.kernel, m.id).version).toBe(suspendedAt + 1);
  });

  it("records a revoke schedule's deadline as its termination time, whether the timer or a later read applies it (@spec status#mission-lifecycle-endpoint, #1535 finding 11)", async () => {
    const terminatedAt = (id: string): string | undefined => {
      const row = as.kernel.db.prepare("SELECT termination_json FROM missions WHERE id = ?").get(id) as {
        termination_json: string | null;
      };
      return row.termination_json ? (JSON.parse(row.termination_json) as { terminated_at?: string }).terminated_at : undefined;
    };
    const timed = approve();
    const timedUntil = at(30);
    expect((await op(owner, { mission_id: timed.id, operation: "suspend", suspend_until: timedUntil, on_expiry: "revoke" })).status).toBe(200);
    await clock.advance(30_000);
    expect(stored(as.kernel, timed.id).termination).toBe("revoked");
    expect(terminatedAt(timed.id)).toBe(timedUntil);

    const late = approve();
    const lateUntil = at(30);
    expect((await op(owner, { mission_id: late.id, operation: "suspend", suspend_until: lateUntil, on_expiry: "revoke" })).status).toBe(200);
    // The timer is not delivered: a read ten minutes after the deadline applies it.
    clock.skip(630_000);
    expect(await status(late.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked" } });
    expect(terminatedAt(late.id)).toBe(lateUntil);
    await clock.advance(0);
  });

  it("replays an accepted schedule's original response to an identical retransmit after its deadline, while a new request with that deadline is refused (@spec status#mission-lifecycle-endpoint, status#idempotency, #1535 finding 11)", async () => {
    const m = approve();
    const n = nonce();
    const until = at(30);
    const members = { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: "resume", nonce: n };
    const accepted = await op(operator, members);
    expect(accepted.status, accepted.text).toBe(200);
    await clock.advance(31_000);
    expect(stored(as.kernel, m.id).state).toBe("active");
    const retransmit = await op(operator, members);
    expect(retransmit.status, retransmit.text).toBe(200);
    expect(retransmit.text).toBe(accepted.text);
    const fresh = await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: "resume" });
    expect(fresh.status, fresh.text).toBe(400);
    expect(fresh.json?.error).toBe("invalid_request");
    expect(stored(as.kernel, m.id).state).toBe("active");
  });
});

describe("suspension schedule effects (@spec status#mission-lifecycle-endpoint, control-plane#fanout, #1002)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** A provider grant bound to `missionId`, as the authorization code's redemption binds one. */
  async function boundGrant(missionId: string): Promise<string> {
    const grant = new as.provider.Grant({ accountId: "bob", clientId: "ap-agent" });
    const grantId = await grant.save();
    as.kernel.bindGrant(missionId, grantId);
    return grantId;
  }

  /** The grant-cleanup deliveries owed for `missionId`'s commits. */
  function cleanup(missionId: string): Array<{ disposition: string; attempts: number }> {
    return as.kernel.db
      .prepare(
        `SELECT d.disposition AS disposition, d.attempts AS attempts
           FROM lifecycle_deliveries d JOIN lifecycle_events e ON e.seq = d.seq
          WHERE e.mission_id = ? AND d.subscriber = 'scheduled-termination-grant-destroy'
          ORDER BY d.seq`,
      )
      .all(missionId) as Array<{ disposition: string; attempts: number }>;
  }

  it("destroys the Mission's OAuth grant after a scheduled revocation that a Status read committed before the timer ran", async () => {
    const m = approve();
    const grantId = await boundGrant(m.id);
    expect((await op(owner, { mission_id: m.id, operation: "suspend", suspend_until: at(30), on_expiry: "revoke" })).status).toBe(200);
    clock.skip(30_000);
    expect((await status(m.id)).state).toBe("terminated");
    // The read's commit cancelled the timer; the cleanup follows the committed event.
    await clock.advance(0);
    await as.kernel.drainLifecycleOutbox();
    expect(await as.provider.Grant.find(grantId)).toBeUndefined();
    expect(cleanup(m.id)).toEqual([{ disposition: "accepted", attempts: 1 }]);
  });

  it("destroys the Mission's OAuth grant after a scheduled revocation that its timer committed, and leaves it after a scheduled resume", async () => {
    const revoked = approve();
    const revokedGrant = await boundGrant(revoked.id);
    const resumed = approve();
    const resumedGrant = await boundGrant(resumed.id);
    expect((await op(owner, { mission_id: revoked.id, operation: "suspend", suspend_until: at(30), on_expiry: "revoke" })).status).toBe(200);
    expect((await op(operator, { mission_id: resumed.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" })).status).toBe(200);
    await clock.advance(30_000);
    expect(stored(as.kernel, revoked.id)).toMatchObject({ state: "terminated", termination: "revoked" });
    expect(await as.provider.Grant.find(revokedGrant)).toBeUndefined();
    expect(cleanup(revoked.id)).toEqual([{ disposition: "accepted", attempts: 1 }]);
    expect(stored(as.kernel, resumed.id).state).toBe("active");
    expect(await as.provider.Grant.find(resumedGrant)).toBeDefined();
    expect(cleanup(resumed.id)).toEqual([]);
  });

  it("keeps a failed grant cleanup pending and completes it on the next drain after its backoff", async () => {
    const m = approve();
    const grantId = await boundGrant(m.id);
    expect((await op(owner, { mission_id: m.id, operation: "suspend", suspend_until: at(30), on_expiry: "revoke" })).status).toBe(200);
    vi.spyOn(as.provider.Grant, "find").mockRejectedValueOnce(new Error("injected: grant store unavailable"));
    await clock.advance(30_000);
    expect(stored(as.kernel, m.id)).toMatchObject({ state: "terminated", termination: "revoked" });
    expect(cleanup(m.id)).toEqual([{ disposition: "pending", attempts: 1 }]);
    vi.restoreAllMocks();
    expect(await as.provider.Grant.find(grantId)).toBeDefined();
    await clock.advance(1_000);
    await as.kernel.drainLifecycleOutbox();
    expect(await as.provider.Grant.find(grantId)).toBeUndefined();
    expect(cleanup(m.id)).toEqual([{ disposition: "accepted", attempts: 2 }]);
  });
});

describe("suspension scheduler deployment (@spec status#mission-lifecycle-endpoint, control-plane#serialization, #1002)", () => {
  const dirs: string[] = [];
  afterAll(() => {
    for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
  });

  it("re-arms each persisted schedule at boot on the file-backed store: one whose deadline passed while the process was down applies before the assembly serves, a later one at its deadline", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mission-schedule-"));
    dirs.push(dir);
    const file = join(dir, "kernel.db");
    const down = new ControlledClock(new Date(clock.at.getTime()));
    const first = await buildAuthorizationServer({
      issuer: RESTART_ISSUER,
      kernelStore: { file },
      suspensionSchedules: { timers: down },
      now: down.now,
    });
    const passed = approveOn(first.kernel, RESTART_ISSUER, at(30 * 86400, down));
    const later = approveOn(first.kernel, RESTART_ISSUER, at(30 * 86400, down));
    first.kernel.transition(passed.id, "suspend", {
      schedule: { suspend_until: at(60, down), on_expiry: "resume", committing_party: "svc:ops" },
    });
    first.kernel.transition(later.id, "suspend", {
      schedule: { suspend_until: at(600, down), on_expiry: "revoke", committing_party: "svc:ops" },
    });
    const laterGeneration = first.kernel.get(later.id)?.schedule?.generation;
    first.suspensionScheduler?.stop();
    first.kernel.db.close();

    // Down for two minutes: the first deadline passes with no process to apply it.
    const up = new ControlledClock(new Date(down.at.getTime() + 120_000));
    const second = await buildAuthorizationServer({
      issuer: RESTART_ISSUER,
      kernelStore: { file },
      suspensionSchedules: { timers: up },
      now: up.now,
    });
    try {
      expect(stored(second.kernel, passed.id).state).toBe("active");
      expect(events(second.kernel, passed.id).at(-1)).toMatchObject({ prior_state: "suspended", state: "active" });
      expect(second.suspensionScheduler?.armedGenerations().get(later.id)).toBe(laterGeneration);
      expect(stored(second.kernel, later.id).state).toBe("suspended");
      await up.advance(480_000);
      expect(stored(second.kernel, later.id)).toMatchObject({ state: "terminated", termination: "revoked" });
    } finally {
      second.suspensionScheduler?.stop();
      second.kernel.db.close();
    }
  });

  it("runs no scheduler where schedules are not adopted or suspend is not served", async () => {
    const off = await buildAuthorizationServer({ issuer: "http://localhost:14839" });
    expect(off.suspensionScheduler).toBeUndefined();
    const noSuspend = await buildAuthorizationServer({
      issuer: "http://localhost:14839",
      suspensionSchedules: { timers: new ControlledClock(new Date()) },
      capabilities: new Set(["oidc", "containment"]),
    });
    expect(noSuspend.suspensionScheduler).toBeUndefined();
    expect(as.suspensionScheduler).toBeDefined();
  });
});

describe("a due schedule whose transition cannot be persisted (@spec status#mission-lifecycle-endpoint, status#mission-status-errors, #1659 D771)", () => {
  /** The next state write fails in storage, as a disk error would. */
  function failNextWrite(): void {
    const kernel = as.kernel as unknown as { setState: (...args: unknown[]) => unknown };
    vi.spyOn(kernel, "setState").mockImplementationOnce(() => {
      throw new Error("SQLITE_IOERR: disk I/O error");
    });
  }

  it("answers a Status read unavailable (503) while a due resume cannot be written, never the stored suspended state, and active once the write succeeds", async () => {
    const m = approve();
    expect((await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" })).status).toBe(200);
    const suspended = stored(as.kernel, m.id);
    clock.skip(30_000);
    failNextWrite();
    const failed = await statusRead(m.id);
    expect(failed.status, failed.text).toBe(503);
    expect(JSON.parse(failed.text)).toMatchObject({ error: "unavailable" });
    expect(failed.text).not.toContain("suspended");
    expect(stored(as.kernel, m.id)).toEqual(suspended);
    expect(await status(m.id)).toMatchObject({ state: "active", version: suspended.version + 1 });
    await clock.advance(0);
  });

  it("answers a Status read unavailable (503) while a due revoke cannot be written, then terminated revoked at its deadline once the write succeeds", async () => {
    const m = approve();
    const until = at(30);
    expect((await op(owner, { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: "revoke" })).status).toBe(200);
    const suspended = stored(as.kernel, m.id);
    clock.skip(30_000);
    failNextWrite();
    const failed = await statusRead(m.id);
    expect(failed.status, failed.text).toBe(503);
    expect(stored(as.kernel, m.id)).toEqual(suspended);
    expect(await status(m.id)).toMatchObject({
      state: "terminated",
      termination: { reason: "revoked", terminated_at: until },
    });
    await clock.advance(0);
  });

  it("commits a due revoke deadline before a record DELETE answers: 503 while it cannot be written, then 204 with the Mission terminated revoked at its deadline, as the schedule's (D1482)", async () => {
    const m = approve();
    const until = at(30);
    expect((await op(owner, { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: "revoke" })).status).toBe(200);
    const suspended = stored(as.kernel, m.id);
    clock.skip(30_000);
    failNextWrite();
    expect(await revoke(m.id)).toBe(503);
    expect(stored(as.kernel, m.id)).toEqual(suspended);
    expect(await revoke(m.id)).toBe(204);
    expect(as.kernel.get(m.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: until } });
    expect(as.kernel.transitionAttributions(m.id).at(-1)).toMatchObject({ operation: "revoke", cause: "schedule" });
    await clock.advance(0);
  });

  it("decides a record DELETE at one instant: a revoke deadline it observes before expires_at commits revoked at the deadline, as the schedule's, though expires_at passes before the commit (D1482)", async () => {
    const until = at(30);
    const m = approve(new Date(Date.parse(until) + 2).toISOString());
    expect((await op(owner, { mission_id: m.id, operation: "suspend", suspend_until: until, on_expiry: "revoke" })).status).toBe(200);
    clock.skip(30_001);
    // Time passes between the DELETE's read of the record and its commit: past expires_at.
    const read = as.kernel.observedRecord.bind(as.kernel);
    const spy = vi.spyOn(as.kernel, "observedRecord").mockImplementationOnce((id: string) => {
      const record = read(id);
      clock.skip(2);
      return record;
    });
    try {
      expect(await revoke(m.id)).toBe(204);
    } finally {
      spy.mockRestore();
    }
    expect(as.kernel.get(m.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: until } });
    expect(as.kernel.transitionAttributions(m.id).at(-1)).toMatchObject({ operation: "revoke", cause: "schedule" });
    await clock.advance(0);
  });

  it("reports the state another request committed when the due write loses the race, never unavailable", async () => {
    const m = approve();
    expect((await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(30), on_expiry: "resume" })).status).toBe(200);
    const suspended = stored(as.kernel, m.id);
    clock.skip(30_000);
    const kernel = as.kernel as unknown as { setState: (...args: unknown[]) => unknown };
    vi.spyOn(kernel, "setState").mockImplementationOnce(() => {
      // Another request commits the due resume first; this write then loses
      // the compare-and-set.
      as.kernel.materializeExpiry(m.id);
      throw new LifecycleConflictError(`stale lifecycle version for ${m.id}`);
    });
    const read = await statusRead(m.id);
    expect(read.status, read.text).toBe(200);
    expect((decodeJwt(read.text) as Record<string, unknown>).mission).toMatchObject({
      state: "active",
      version: suspended.version + 1,
    });
    expect(events(as.kernel, m.id).filter((e) => e.prior_state === "suspended" && e.state === "active")).toHaveLength(1);
    await clock.advance(0);
  });
});

describe("a Lifecycle request is one decision (D1482, D1484 item 2)", () => {
  it("decides a Lifecycle request at one instant: the suspend it commits before expires_at is the state its signed response reports, though expires_at passes before the observation is taken (D1482, D1484 item 2)", async () => {
    const m = approve(at(10));
    const before = stored(as.kernel, m.id);
    // Time passes between the request's transition and the observation it reports: past expires_at.
    const transition = as.kernel.transition.bind(as.kernel);
    const spy = vi.spyOn(as.kernel, "transition").mockImplementationOnce((...args: Parameters<MissionKernel["transition"]>) => {
      const record = transition(...args);
      clock.skip(20_000);
      return record;
    });
    const decidedAt = clock.at.getTime();
    let answer: LifecycleAnswer;
    try {
      answer = await op(owner, { mission_id: m.id, operation: "suspend" });
      expect(spy).toHaveBeenCalledTimes(1);
    } finally {
      spy.mockRestore();
    }
    expect(answer.status, answer.text).toBe(200);
    const reported = decodeStatusResponse(answer.text);
    expect(reported.mission).toMatchObject({ state: "suspended", version: before.version + 1 });
    // The observation is dated at the decision, not at the later clock.
    expect(reported.payload.iat).toBe(Math.floor(decidedAt / 1000));
    expect(stored(as.kernel, m.id)).toEqual({ state: "suspended", version: before.version + 1 });
    expect(events(as.kernel, m.id).at(-1)).toMatchObject({ prior_state: "active", state: "suspended" });
    await clock.advance(0);
  });
});

/**
 * @spec status#lifecycle-authorization, mission-base#management (D1478 K5):
 * the kernel records the authenticated acting party of each committed
 * `suspend`, `resume` and `complete` at the Lifecycle endpoint and of each
 * committed record `DELETE`, in the transaction that commits it, beyond the
 * replay window and across a restart. A request that commits nothing records
 * nothing. A scheduled transition records the schedule as its cause and the
 * party that committed the schedule as the one that authorized it. No
 * response discloses the record.
 */
describe("the acting party of each committed transition is recorded with the commit (@spec status#lifecycle-authorization, mission-base#management, D1478 K5)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** Fail the next attribution insert once, as a storage fault would; the returned probe says whether it fired. */
  function failNextAttribution(): () => boolean {
    const db = as.kernel.db;
    const prepare = db.prepare.bind(db);
    let failed = false;
    vi.spyOn(db, "prepare").mockImplementation(((sql: string) => {
      if (!failed && sql.includes("INSERT INTO mission_transition_attributions")) {
        failed = true;
        throw new Error("SQLITE_IOERR: disk I/O error");
      }
      return prepare(sql);
    }) as typeof db.prepare);
    return () => failed;
  }

  /** The owner's endpoint token with `mission:end`, by the client credentials grant. */
  async function ownerEndToken(): Promise<string> {
    const assertion = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
      .setIssuer(OWNER)
      .setSubject(OWNER)
      .setAudience(ISSUER)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(ownerKey);
    const res = await fetch(`${ISSUER}/token`, {
      method: "POST",
      body: new URLSearchParams({ grant_type: "client_credentials", resource: `${ISSUER}/missions`, scope: "mission:end", client_assertion: assertion, client_assertion_type: CLIENT_ASSERTION_TYPE }),
    });
    const body = (await res.json()) as Record<string, unknown>;
    expect(res.status, JSON.stringify(body)).toBe(200);
    return String(body.access_token);
  }

  /** The owner's own record DELETE of `id`, by its endpoint token. */
  async function ownerRevoke(id: string): Promise<number> {
    const res = await fetch(`${ISSUER}/missions/${encodeURIComponent(id)}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${await ownerEndToken()}` },
    });
    return res.status;
  }

  const requested = (version: number, operation: string, id: string, kind: string) => ({
    version,
    operation,
    cause: "request",
    actingParty: { id, kind },
  });

  it("records the authenticated acting party of each committed suspend, resume and complete, and of the operator's and the client's record DELETE, under the version each committed", async () => {
    const m = approve();
    expect((await op(deputy, { mission_id: m.id, operation: "suspend" })).status).toBe(200);
    expect((await op(operator, { mission_id: m.id, operation: "resume" })).status).toBe(200);
    expect((await op(owner, { mission_id: m.id, operation: "complete" })).status).toBe(200);
    expect(as.kernel.transitionAttributions(m.id)).toMatchObject([
      requested(m.version + 1, "suspend", deputy.clientId, "client"),
      requested(m.version + 2, "resume", operator.clientId, "client"),
      requested(m.version + 3, "complete", OWNER, "client"),
    ]);
    const byOperator = approve();
    expect(await revoke(byOperator.id)).toBe(204);
    expect(as.kernel.transitionAttributions(byOperator.id)).toMatchObject([requested(byOperator.version + 1, "revoke", STOP.id, "operator")]);
    const byClient = approve();
    expect(await ownerRevoke(byClient.id)).toBe(204);
    expect(as.kernel.transitionAttributions(byClient.id)).toMatchObject([requested(byClient.version + 1, "revoke", OWNER, "client")]);
    for (const a of [...as.kernel.transitionAttributions(m.id), ...as.kernel.transitionAttributions(byOperator.id)]) {
      expect(a.committedAt).toBe(clock.at.toISOString());
    }
  });

  it("ends a Mission whose parent cannot be read by its authorized record DELETE, revoked as the operator's, and refuses a Lifecycle suspend of it 503, writing nothing (D1482)", async () => {
    const parent = approve();
    const child = createChildMission(as.kernel, {
      parentId: parent.id,
      intent: validateMissionIntent(
        JSON.stringify({ goal: "Reconcile one ledger", target_resources: [CANONICAL_RESOURCE], expires_at: at(30 * 86400) }),
        { now: as.kernel.nowDate() },
      ),
      proposedAuthority: proposal(),
      childActor: { sub: CHILD_CLIENT, sub_profile: "ai_agent" },
    }).child;
    const setParent = (sets: string, ...args: unknown[]) =>
      as.kernel.db.prepare(`UPDATE missions SET ${sets} WHERE id = ?`).run(...args, parent.id);
    setParent("state = 'terminated', termination_json = ?", "{not json");
    try {
      const before = stored(as.kernel, child.id);
      const suspended = await op(operator, { mission_id: child.id, operation: "suspend" });
      expect(suspended.status, JSON.stringify(suspended)).toBe(503);
      expect(stored(as.kernel, child.id)).toEqual(before);
      expect(await revoke(child.id)).toBe(204);
      expect(as.kernel.transitionAttributions(child.id)).toMatchObject([requested(child.version + 1, "revoke", STOP.id, "operator")]);
    } finally {
      setParent("state = 'active', termination_json = NULL");
    }
    expect(as.kernel.currentRecord(child.id)).toMatchObject({
      state: "terminated",
      termination: { reason: "revoked", terminated_at: clock.at.toISOString() },
    });
  });

  it("keeps the original attribution through a retry, a repeated operation by another party, a repeated DELETE, and a retry after the replay window has passed", async () => {
    const m = approve();
    const fixed = nonce();
    const suspendOnce = async () =>
      lifecycleRequest(
        ISSUER,
        deputy,
        { nonce: fixed, mission_id: m.id, operation: "suspend" },
        await lifecycleClientAssertion(ISSUER, deputy, { now: Math.floor(clock.at.getTime() / 1000) }),
      );
    expect((await suspendOnce()).status).toBe(200);
    const original = as.kernel.transitionAttributions(m.id);
    expect(original).toMatchObject([requested(m.version + 1, "suspend", deputy.clientId, "client")]);
    // A retry within the window replays; another party's suspend is idempotent.
    expect((await suspendOnce()).status).toBe(200);
    expect((await op(operator, { mission_id: m.id, operation: "suspend" })).status).toBe(200);
    expect(as.kernel.transitionAttributions(m.id)).toEqual(original);
    // Past the replay window the retained response is gone; the retry is
    // answered afresh, commits nothing, and the attribution stands.
    clock.skip(601_000);
    const retained = as.kernel.db
      .prepare("SELECT expires_at FROM lifecycle_responses WHERE mission_id = ? AND nonce = ?")
      .get(m.id, fixed) as { expires_at: number };
    expect(retained.expires_at).toBeLessThan(clock.at.getTime());
    expect((await suspendOnce()).status).toBe(200);
    expect(stored(as.kernel, m.id)).toMatchObject({ state: "suspended", version: m.version + 1 });
    expect(as.kernel.transitionAttributions(m.id)).toEqual(original);

    const ended = approve();
    expect(await revoke(ended.id)).toBe(204);
    expect(await revoke(ended.id)).toBe(204);
    expect(await ownerRevoke(ended.id)).toBe(204);
    expect(as.kernel.transitionAttributions(ended.id)).toMatchObject([requested(ended.version + 1, "revoke", STOP.id, "operator")]);
    expect(as.kernel.transitionAttributions(ended.id)).toHaveLength(1);
  });

  it("records a scheduled transition as the schedule's, authorized by the party that committed the schedule, apart from the acting party of each request; a replacement records its own acting party", async () => {
    const m = approve();
    expect((await op(deputy, { mission_id: m.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" })).status).toBe(200);
    expect((await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(120), on_expiry: "resume" })).status).toBe(200);
    await clock.advance(121_000);
    expect(stored(as.kernel, m.id)).toMatchObject({ state: "active", version: m.version + 3 });
    expect(as.kernel.transitionAttributions(m.id)).toEqual([
      expect.objectContaining(requested(m.version + 1, "suspend", deputy.clientId, "client")),
      expect.objectContaining(requested(m.version + 2, "suspend", operator.clientId, "client")),
      { version: m.version + 3, operation: "resume", cause: "schedule", authorizedBy: operator.clientId, committedAt: expect.any(String) },
    ]);
  });

  it("commits the attribution with the transition: when it cannot be written, neither the Lifecycle transition nor the record DELETE commits, and the retry records it", async () => {
    const m = approve();
    let fired = failNextAttribution();
    const refused = await op(deputy, { mission_id: m.id, operation: "suspend" });
    vi.restoreAllMocks();
    expect(fired()).toBe(true);
    expect(refused.status, refused.text).toBe(503);
    expect(JSON.parse(refused.text)).toMatchObject({ error: "unavailable" });
    expect(stored(as.kernel, m.id)).toMatchObject({ state: "active", version: m.version });
    expect(events(as.kernel, m.id).filter((e) => e.state === "suspended")).toEqual([]);
    expect(as.kernel.transitionAttributions(m.id)).toEqual([]);
    expect((await op(deputy, { mission_id: m.id, operation: "suspend" })).status).toBe(200);
    expect(as.kernel.transitionAttributions(m.id)).toMatchObject([requested(m.version + 1, "suspend", deputy.clientId, "client")]);

    const r = approve();
    fired = failNextAttribution();
    const deleted = await revoke(r.id);
    vi.restoreAllMocks();
    expect(fired()).toBe(true);
    expect(deleted).toBe(503);
    expect(stored(as.kernel, r.id)).toMatchObject({ state: "active", version: r.version });
    expect(as.kernel.transitionAttributions(r.id)).toEqual([]);
    expect(await revoke(r.id)).toBe(204);
    expect(as.kernel.transitionAttributions(r.id)).toMatchObject([requested(r.version + 1, "revoke", STOP.id, "operator")]);
  });

  it("commits a schedule's replacement and a due schedule's transition with their attributions: when the attribution cannot be written, the replacement is refused and the due transition is retried, neither committing until it records (D1478 K5, re-review)", async () => {
    const m = approve();
    expect((await op(deputy, { mission_id: m.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" })).status).toBe(200);
    const first = [expect.objectContaining(requested(m.version + 1, "suspend", deputy.clientId, "client"))];
    // A replacing suspend whose attribution fails commits no replacement.
    let fired = failNextAttribution();
    const replacing = await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(120), on_expiry: "resume" });
    vi.restoreAllMocks();
    expect(fired()).toBe(true);
    expect(replacing.status, replacing.text).toBe(503);
    expect(JSON.parse(replacing.text)).toMatchObject({ error: "unavailable" });
    expect(stored(as.kernel, m.id)).toMatchObject({ state: "suspended", version: m.version + 1 });
    expect(as.kernel.get(m.id)?.schedule).toMatchObject({ committing_party: deputy.clientId });
    expect(as.kernel.transitionAttributions(m.id)).toEqual(first);
    expect((await op(operator, { mission_id: m.id, operation: "suspend", suspend_until: at(120), on_expiry: "resume" })).status).toBe(200);
    const second = [...first, expect.objectContaining(requested(m.version + 2, "suspend", operator.clientId, "client"))];
    expect(as.kernel.transitionAttributions(m.id)).toEqual(second);
    // The due schedule's transition, its attribution failing once, commits nothing; the retry commits both.
    fired = failNextAttribution();
    await clock.advance(120_000);
    vi.restoreAllMocks();
    expect(fired()).toBe(true);
    expect(stored(as.kernel, m.id)).toMatchObject({ state: "suspended", version: m.version + 2 });
    expect(as.kernel.transitionAttributions(m.id)).toEqual(second);
    await clock.advance(1_000);
    expect(stored(as.kernel, m.id)).toMatchObject({ state: "active", version: m.version + 3 });
    expect(as.kernel.transitionAttributions(m.id)).toEqual([
      ...second,
      { version: m.version + 3, operation: "resume", cause: "schedule", authorizedBy: operator.clientId, committedAt: expect.any(String) },
    ]);
  });

  it("discloses no attribution: the Mission's own signed and JSON reads name none of the parties that acted on it, and its committed lifecycle events carry no attribution", async () => {
    const m = approve();
    expect((await op(deputy, { mission_id: m.id, operation: "suspend", suspend_until: at(60), on_expiry: "resume" })).status).toBe(200);
    expect((await op(operator, { mission_id: m.id, operation: "resume" })).status).toBe(200);
    // D1480 KF3: a narrowing's acting party is internal too.
    const CONTAINER = "svc:contain-desk";
    as.kernel.contain(m.id, {
      event: { type: "manual_review", source: "svc:siem", observed_at: clock.at.toISOString(), event_id: `ev-disclose-${m.id}` },
      remove: [{ resource: CANONICAL_RESOURCE, actions: ["payments:invoice.read"] }],
      actingParty: { id: CONTAINER, kind: "client" },
    });
    expect(await revoke(m.id)).toBe(204);
    expect(as.kernel.transitionAttributions(m.id).map((a) => a.operation)).toEqual(["suspend", "resume", "contain", "revoke"]);
    const signed = await statusRead(m.id);
    expect(signed.status).toBe(200);
    const json = await fetch(`${ISSUER}/missions/${encodeURIComponent(m.id)}`, {
      headers: { authorization: `Bearer ${await ownerToken()}`, accept: "application/json" },
    });
    expect(json.status).toBe(200);
    const reads = [JSON.stringify(decodeJwt(signed.text)), await json.text()];
    for (const party of [deputy.clientId, operator.clientId, STOP.id, CONTAINER]) {
      for (const read of reads) expect(read).not.toContain(party);
    }
    // The committed events keep the schedule's committing party, as they did
    // before; the attribution of each commit stays in its own table.
    const events = as.kernel.db.prepare("SELECT commit_json FROM lifecycle_events WHERE mission_id = ?").all(m.id) as Array<{ commit_json: string }>;
    // Every commit after the activation has its attribution.
    expect(events.map((e) => (JSON.parse(e.commit_json) as { version: number }).version)).toEqual([
      m.version,
      ...as.kernel.transitionAttributions(m.id).map((a) => a.version),
    ]);
    for (const { commit_json } of events) {
      expect(commit_json).not.toContain(CONTAINER);
      expect(commit_json).not.toContain(STOP.id);
      for (const member of ["acting_party", "actingParty", "authorized_by", "authorizedBy", "cause"]) {
        expect(Object.keys(JSON.parse(commit_json) as object)).not.toContain(member);
      }
    }
  });

  it("keeps each attribution across a restart on the file-backed store", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mission-attribution-"));
    const file = join(dir, "kernel.db");
    const issuer = "http://localhost:14841";
    const down = new ControlledClock(new Date(clock.at.getTime()));
    try {
      const first = await buildAuthorizationServer({ issuer, kernelStore: { file }, suspensionSchedules: { timers: down }, now: down.now });
      const m = approveOn(first.kernel, issuer, at(30 * 86400, down));
      first.kernel.transition(m.id, "suspend", {
        schedule: { suspend_until: at(60, down), on_expiry: "resume", committing_party: "svc:ops" },
        actingParty: { id: "svc:ops", kind: "service-principal" },
      });
      await down.advance(61_000);
      first.kernel.transition(m.id, "revoke", { actingParty: { id: "rec-op", kind: "operator" } });
      const before = first.kernel.transitionAttributions(m.id);
      expect(before.map((a) => [a.operation, a.cause])).toEqual([
        ["suspend", "request"],
        ["resume", "schedule"],
        ["revoke", "request"],
      ]);
      first.suspensionScheduler?.stop();
      first.kernel.db.close();
      const second = await buildAuthorizationServer({ issuer, kernelStore: { file }, suspensionSchedules: { timers: down }, now: down.now });
      try {
        expect(second.kernel.transitionAttributions(m.id)).toEqual(before);
      } finally {
        second.suspensionScheduler?.stop();
        second.kernel.db.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  /**
   * Both tables in the shape D1478 K5 created, with a lineage revocation
   * recorded before its source was.
   */
  const earlierTables = (requestedAt: string): string => `
    BEGIN;
    CREATE TABLE attributions_k5 (
      mission_id TEXT NOT NULL,
      version INTEGER NOT NULL,
      operation TEXT NOT NULL,
      cause TEXT NOT NULL CHECK (cause IN ('request', 'schedule')),
      acting_party TEXT,
      acting_party_kind TEXT,
      authorized_by TEXT,
      committed_at TEXT NOT NULL,
      PRIMARY KEY (mission_id, version),
      CHECK (
        (cause = 'request' AND acting_party IS NOT NULL AND acting_party_kind IS NOT NULL AND authorized_by IS NULL) OR
        (cause = 'schedule' AND acting_party IS NULL AND acting_party_kind IS NULL AND authorized_by IS NOT NULL)
      )
    ) STRICT;
    INSERT INTO attributions_k5 SELECT * FROM mission_transition_attributions;
    DROP TABLE mission_transition_attributions;
    ALTER TABLE attributions_k5 RENAME TO mission_transition_attributions;
    DROP TABLE lineage_revocations;
    CREATE TABLE lineage_revocations (grant_id TEXT PRIMARY KEY, requested_at TEXT NOT NULL) STRICT;
    INSERT INTO lineage_revocations VALUES ('grant-before-d1480', '${requestedAt}');
    COMMIT;
  `;

  it("opens a store created with the earlier attribution and lineage revocation tables, keeping every row, and records the causes and accountable parties D1480 adds (D1480 KF1, KF3)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mission-attribution-migrate-"));
    const file = join(dir, "kernel.db");
    const issuer = "http://localhost:14842";
    const down = new ControlledClock(new Date(clock.at.getTime()));
    try {
      const first = await buildAuthorizationServer({ issuer, kernelStore: { file }, suspensionSchedules: { timers: down }, now: down.now });
      const m = approveOn(first.kernel, issuer, at(30 * 86400, down));
      first.kernel.transition(m.id, "suspend", { actingParty: { id: "svc:ops", kind: "service-principal" } });
      const before = first.kernel.transitionAttributions(m.id);
      expect(before).toHaveLength(1);
      // Put both tables back in the shape D1478 K5 created, with a lineage
      // revocation recorded before its source was.
      const db = first.kernel.db;
      db.exec(earlierTables(down.at.toISOString()));
      const tableSql = (d: typeof db) =>
        (d.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'mission_transition_attributions'").get() as { sql: string }).sql;
      expect(tableSql(db)).not.toContain("'reuse'");
      expect(() =>
        db.prepare("INSERT INTO mission_transition_attributions VALUES (?, 99, 'revoke', 'reuse', NULL, NULL, NULL, ?)").run(m.id, down.at.toISOString()),
      ).toThrow(/CHECK/);
      first.suspensionScheduler?.stop();
      db.close();
      const second = await buildAuthorizationServer({ issuer, kernelStore: { file }, suspensionSchedules: { timers: down }, now: down.now });
      try {
        const d = second.kernel.db;
        expect(second.kernel.transitionAttributions(m.id)).toEqual(before);
        expect(tableSql(d)).toContain("'reuse'");
        expect(d.prepare("SELECT name FROM sqlite_master WHERE name LIKE 'mission_transition_attributions%'").all()).toEqual([
          { name: "mission_transition_attributions" },
        ]);
        expect(d.prepare("SELECT * FROM lineage_revocations").all()).toEqual([
          { grant_id: "grant-before-d1480", requested_at: down.at.toISOString(), cause: null, operation: null, acting_party: null, acting_party_kind: null },
        ]);
        // The rebuilt table admits what the earlier one refused: a reuse, and
        // a request with the party accountable for the approval decision.
        const committedAt = down.at.toISOString();
        d.prepare("INSERT INTO mission_transition_attributions VALUES (?, 98, 'revoke', 'reuse', NULL, NULL, NULL, ?)").run(m.id, committedAt);
        d.prepare("INSERT INTO mission_transition_attributions VALUES (?, 99, 'supersede', 'request', 'ap-agent', 'client', ?, ?)").run(
          m.id,
          JSON.stringify({ iss: issuer, sub: "bob" }),
          committedAt,
        );
        expect(second.kernel.transitionAttributions(m.id)).toEqual([
          ...before,
          { version: 98, operation: "revoke", cause: "reuse", committedAt },
          {
            version: 99,
            operation: "supersede",
            cause: "request",
            actingParty: { id: "ap-agent", kind: "client" },
            authorizedBy: JSON.stringify({ iss: issuer, sub: "bob" }),
            committedAt,
          },
        ]);
        // ... and still refuses a reuse that names a party.
        expect(() =>
          d.prepare("INSERT INTO mission_transition_attributions VALUES (?, 100, 'revoke', 'reuse', 'x', 'client', NULL, ?)").run(m.id, committedAt),
        ).toThrow(/CHECK/);
      } finally {
        second.suspensionScheduler?.stop();
        second.kernel.db.close();
      }
      // A second open leaves the rebuilt table as it is.
      const third = await buildAuthorizationServer({ issuer, kernelStore: { file }, suspensionSchedules: { timers: down }, now: down.now });
      try {
        expect(third.kernel.transitionAttributions(m.id)).toHaveLength(3);
      } finally {
        third.suspensionScheduler?.stop();
        third.kernel.db.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rebuilds the earlier attribution table in one transaction: after an open whose copy fails, the next open rebuilds it keeping every row (D1480 KF1, KF3)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mission-attribution-rebuild-fault-"));
    const file = join(dir, "kernel.db");
    const issuer = "http://localhost:14843";
    const down = new ControlledClock(new Date(clock.at.getTime()));
    try {
      const first = await buildAuthorizationServer({ issuer, kernelStore: { file }, suspensionSchedules: { timers: down }, now: down.now });
      const m = approveOn(first.kernel, issuer, at(30 * 86400, down));
      first.kernel.transition(m.id, "suspend", { actingParty: { id: "svc:ops", kind: "service-principal" } });
      const before = first.kernel.transitionAttributions(m.id);
      expect(before).toHaveLength(1);
      first.kernel.db.exec(earlierTables(down.at.toISOString()));
      const prototype = Object.getPrototypeOf(first.kernel.db) as { exec(sql: string): unknown };
      first.suspensionScheduler?.stop();
      first.kernel.db.close();
      // The copy of the prior rows fails once, after the table was renamed
      // and its replacement created.
      const exec = prototype.exec;
      let fired = false;
      const spy = vi.spyOn(prototype, "exec").mockImplementation(function (this: unknown, sql: string) {
        if (!fired && sql.startsWith("INSERT INTO mission_transition_attributions (") && sql.includes("mission_transition_attributions_prior")) {
          fired = true;
          throw new Error("SQLITE_IOERR: disk I/O error");
        }
        return exec.call(this, sql);
      });
      try {
        await expect(
          buildAuthorizationServer({ issuer, kernelStore: { file }, suspensionSchedules: { timers: down }, now: down.now }),
        ).rejects.toThrow(/disk I\/O error/);
      } finally {
        spy.mockRestore();
      }
      expect(fired).toBe(true);
      const second = await buildAuthorizationServer({ issuer, kernelStore: { file }, suspensionSchedules: { timers: down }, now: down.now });
      try {
        const d = second.kernel.db;
        expect(second.kernel.transitionAttributions(m.id)).toEqual(before);
        expect(
          (d.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'mission_transition_attributions'").get() as { sql: string }).sql,
        ).toContain("'reuse'");
        expect(d.prepare("SELECT name FROM sqlite_master WHERE name LIKE 'mission_transition_attributions%'").all()).toEqual([
          { name: "mission_transition_attributions" },
        ]);
      } finally {
        second.suspensionScheduler?.stop();
        second.kernel.db.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

/**
 * @spec status#mission-lifecycle-endpoint (D1486, D1484 item 1): a current
 * `revoke` schedule whose deadline precedes `expires_at` ends the Mission
 * `revoked` at `suspend_until`, however late the AS first processes or
 * persists it. Observed before `expires_at` with its write failing, observed
 * with no commit at all, and never decided before a restart past
 * `expires_at`: each recovers `revoked` at the deadline, never `expired`, so
 * an observation the release fence reported before expiry is the ending
 * later recorded.
 */
describe("a scheduled revocation is decided by its committed schedule, whenever first processed (D1486, D1484 item 1)", () => {
  const dirs: string[] = [];
  afterAll(() => {
    for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
  });
  const boot = (file: string, c: ControlledClock) =>
    buildAuthorizationServer({ issuer: RESTART_ISSUER, kernelStore: { file }, suspensionSchedules: { timers: c }, now: c.now });
  async function setup() {
    const dir = mkdtempSync(join(tmpdir(), "mission-item1-"));
    dirs.push(dir);
    const file = join(dir, "kernel.db");
    const c = new ControlledClock(new Date(clock.at.getTime()));
    const first = await boot(file, c);
    const expires = at(600, c);
    const deadline = at(60, c);
    const m = approveOn(first.kernel, RESTART_ISSUER, expires);
    first.kernel.transition(m.id, "suspend", { schedule: { suspend_until: deadline, on_expiry: "revoke", committing_party: "svc:ops" } });
    return { file, c, first, m, deadline };
  }
  async function reopenAfterExpiry(file: string, c: ControlledClock) {
    const up = new ControlledClock(new Date(c.at.getTime() + 600_000));
    return boot(file, up);
  }
  it("observed revoked before expires_at, its write failing, then reopened after expires_at: revoked at the deadline", async () => {
    const { file, c, first, m, deadline } = await setup();
    c.skip(61_000);
    expect(first.kernel.observedForRelease(m.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: deadline } });
    first.kernel.db.exec("CREATE TRIGGER item1_block BEFORE UPDATE OF state ON missions WHEN NEW.state = 'terminated' BEGIN SELECT RAISE(ABORT, 'disk'); END");
    expect(() => first.kernel.materializeExpiry(m.id)).toThrow();
    first.kernel.db.exec("DROP TRIGGER item1_block");
    first.suspensionScheduler?.stop();
    first.kernel.db.close();
    const second = await reopenAfterExpiry(file, c);
    try {
      expect(second.kernel.get(m.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: deadline } });
    } finally {
      second.suspensionScheduler?.stop();
      second.kernel.db.close();
    }
  });
  it("observed revoked before expires_at with nothing committed before the process stops, then reopened after expires_at: revoked at the deadline", async () => {
    const { file, c, first, m, deadline } = await setup();
    c.skip(61_000);
    expect(first.kernel.observedForRelease(m.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: deadline } });
    first.suspensionScheduler?.stop();
    first.kernel.db.close();
    const second = await reopenAfterExpiry(file, c);
    try {
      expect(second.kernel.get(m.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: deadline } });
    } finally {
      second.suspensionScheduler?.stop();
      second.kernel.db.close();
    }
  });
  it("never decided between the deadline and expires_at, first processed after a restart past expires_at: revoked at the deadline", async () => {
    const { file, c, first, m, deadline } = await setup();
    first.suspensionScheduler?.stop();
    first.kernel.db.close();
    const second = await reopenAfterExpiry(file, c);
    try {
      expect(second.kernel.get(m.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: deadline } });
    } finally {
      second.suspensionScheduler?.stop();
      second.kernel.db.close();
    }
  });
});
