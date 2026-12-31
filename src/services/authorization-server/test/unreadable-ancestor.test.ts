/**
 * @spec mission-base#gating, child-delegation#child-state (#2095, D1378 ruling 5)
 *
 * An ancestor whose stored lifecycle cannot be read establishes no state. The
 * kernel reads such a row as its sentinel (`terminated` with reason
 * {@link UNKNOWN_TERMINATION_REASON}), and a descendant under it reads as that
 * sentinel too, never as `parent_terminated`: the token endpoint answers it
 * 503 `temporarily_unavailable` with neither Mission member, keeps the grant,
 * and nothing commits a termination for it. A descendant's own termination or
 * own expiry still comes first. Once the ancestor reads again, the
 * descendant follows its state: active continues, terminated ends the
 * descendant `parent_terminated`.
 *
 * Kernel witnesses run on an injected fixed clock; the endpoint witnesses run
 * on the controlled clock (D1091) against an AS on port 15937.
 */

import { type Server } from "node:http";
import { CANONICAL_RESOURCE, DERIVATION_POLICY } from "@mission/demo-data";
import { decodeJwt, exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ACCESS_TOKEN_TOKEN_TYPE,
  JWT_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
} from "../src/adapters/continuation-grant.js";
import { gateErrorToMissionError, unreadableLifecycle } from "../src/adapters/provider.js";
import {
  ApprovalSessionStore,
  type AuthorityEntry,
  buildAuthorizationServer,
  type BuiltAs,
  createChildMission,
  GateError,
  type LifecycleCommit,
  MissionKernel,
  type MissionRecord,
  MissionStateUnavailableError,
  readStatus,
  readStatusBit,
  STATUS_INVALID,
  STATUS_SUSPENDED,
  STATUS_UNAVAILABLE,
  STATUS_VALID,
  statusListUri,
  UNKNOWN_TERMINATION_REASON,
  verifyStatusListToken,
} from "../src/index.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { floorApprovalHeaders, renderedRevision, TEST_APPROVAL_PRINCIPALS } from "./approval-fixture.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { asTokenSigningKeyPair } from "./subject-possession.helper.js";

/**
 * The controlled clock every component of the endpoint AS reads, installed
 * before any import runs (#249, D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

const PARENT_EXP = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const SENTINEL = { reason: UNKNOWN_TERMINATION_REASON };

/** A raw write that makes a Mission's stored lifecycle unreadable: a malformed `termination_json`. */
const MALFORMED_TERMINATION = "{not json";

// ---------------------------------------------------------------------------
// Kernel witnesses: observe, applyExpiry, the gates and the cascade.
// ---------------------------------------------------------------------------

describe("a descendant of an ancestor whose stored lifecycle cannot be read reads as unreadable and is never ended by it (@spec mission-base#gating, child-delegation#child-state, #2095, D1378)", () => {
  const ISS = "https://as.test";
  const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
  const T0 = "2026-11-02T12:00:00Z";
  const proposed = (actions: string[]): AuthorityEntry[] => [
    {
      type: "mission_resource_access",
      resource: RESOURCE,
      actions,
      constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
    },
  ];

  let key: CryptoKey;
  let publicKey: CryptoKey;
  let kernel: MissionKernel;
  let clock: Date;
  let commits: LifecycleCommit[];
  let seq = 0;

  beforeAll(async () => {
    ({ privateKey: key, publicKey } = await generateKeyPair("ES256"));
  });

  beforeEach(() => {
    clock = new Date(T0);
    commits = [];
    kernel = new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["parent-agent"], ["bob"]),
      statusKey: key,
      statusKid: "as-status",
      now: () => clock,
      actorProfiles: aiAgents("child-agent", "grandchild-agent"),
      onLifecycleCommit: (c) => commits.push(c),
    });
  });

  const intentOf = (expiresAt: string, goal = "Pay Acme invoices for Q4") =>
    kernel.validateIntent(JSON.stringify({ goal, target_resources: [RESOURCE], expires_at: expiresAt }));

  const approve = (): MissionRecord =>
    kernel.approve({
      intent: intentOf(PARENT_EXP),
      proposedAuthority: proposed(["payments:invoice.read", "payments:payment.execute"]),
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "parent-agent",
      approvalEventId: `apev-unreadable-${seq++}`,
    });

  const childOf = (parentId: string, sub = "child-agent", expiresAt = PARENT_EXP): MissionRecord =>
    createChildMission(kernel, {
      parentId,
      intent: intentOf(expiresAt, "Read Acme invoices"),
      proposedAuthority: proposed(["payments:invoice.read"]),
      childActor: { sub, sub_profile: "ai_agent" },
    }).child;

  const unreadable = (id: string) =>
    kernel.db
      .prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?")
      .run(MALFORMED_TERMINATION, id);
  const readable = (id: string) =>
    kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(id);
  /** The row as stored: the lifecycle columns and the count, read raw. */
  const storedRow = (id: string) =>
    kernel.db
      .prepare("SELECT state, termination_json, version, derivation_count FROM missions WHERE id = ?")
      .get(id) as Record<string, unknown>;
  const gateReason = (fn: () => unknown): string => {
    try {
      fn();
    } catch (e) {
      expect(e).toBeInstanceOf(GateError);
      return (e as GateError).reason;
    }
    throw new Error("expected a gate refusal");
  };

  it("a child and a grandchild observe as unreadable, never parent_terminated, and neither applyExpiry, the gates nor a cascade writes or emits anything for them", () => {
    const parent = approve();
    const child = childOf(parent.id);
    const grandchild = childOf(child.id, "grandchild-agent");
    const childRow = storedRow(child.id);
    const grandchildRow = storedRow(grandchild.id);
    unreadable(parent.id);
    commits = [];

    // Observing: the sentinel, bare, on every descendant.
    expect(kernel.observe(kernel.get(child.id) as MissionRecord)).toMatchObject({ state: "terminated", termination: SENTINEL });
    expect(kernel.observe(kernel.get(child.id) as MissionRecord).termination).toEqual(SENTINEL);
    expect(kernel.observe(kernel.get(grandchild.id) as MissionRecord).termination).toEqual(SENTINEL);
    expect(kernel.observedForRelease(child.id)?.termination).toEqual(SENTINEL);
    expect(unreadableLifecycle(kernel.observedRecord(child.id))).toBe(true);
    expect(gateErrorToMissionError("mission_not_active", kernel.observedRecord(child.id))).toBeUndefined();

    // Committing: the expiry clock returns the observation and persists none of it.
    expect(kernel.applyExpiry(kernel.get(child.id) as MissionRecord).termination).toEqual(SENTINEL);
    expect(kernel.applyExpiry(kernel.get(grandchild.id) as MissionRecord).termination).toEqual(SENTINEL);
    expect(gateReason(() => kernel.gateActive(child.id))).toBe("mission_not_active");
    expect(gateReason(() => kernel.gateDerivation(grandchild.id))).toBe("mission_not_active");
    // A cascade recovered for the unreadable parent has no termination to carry.
    kernel.cascadeChildren(parent.id);
    expect(storedRow(child.id)).toEqual(childRow);
    expect(storedRow(grandchild.id)).toEqual(grandchildRow);
    expect(childRow).toMatchObject({ state: "active", termination_json: null, derivation_count: 0 });
    expect(commits).toEqual([]);
  });

  it("builds no signed observation while a lifecycle cannot be read: the Mission's own, and a child's and a grandchild's under it, refuse unavailable and write nothing; once it reads again the same calls sign the established state (D1486 item 2)", async () => {
    const parent = approve();
    const child = childOf(parent.id);
    const grandchild = childOf(child.id, "grandchild-agent");
    const ids = [parent.id, child.id, grandchild.id];
    unreadable(parent.id);
    const rows = ids.map(storedRow);
    commits = [];
    for (const id of ids) {
      expect(() => kernel.statusObservation(id, { requester: "svc:reader" }), id).toThrow(MissionStateUnavailableError);
      await expect(kernel.signedStatus(id, { requester: "svc:reader" }), id).rejects.toThrow(MissionStateUnavailableError);
    }
    expect(ids.map(storedRow)).toEqual(rows);
    expect(commits).toEqual([]);
    readable(parent.id);
    for (const id of ids) {
      const payload = decodeJwt(await kernel.signedStatus(id, { requester: "svc:reader" }));
      expect(payload.mission, id).toMatchObject({ id, state: "active" });
      expect(payload.mission, id).not.toHaveProperty("termination");
    }
  });

  it("once the parent reads again the child follows it: active continues, and a recorded termination ends the child parent_terminated", () => {
    const parent = approve();
    const child = childOf(parent.id);
    unreadable(parent.id);
    expect(kernel.applyExpiry(kernel.get(child.id) as MissionRecord).termination).toEqual(SENTINEL);

    readable(parent.id);
    expect(kernel.observe(kernel.get(child.id) as MissionRecord).state).toBe("active");
    expect(kernel.gateDerivation(child.id).state).toBe("active");
    expect(kernel.get(child.id)?.derivation_count).toBe(1);

    // The parent then reads as terminated (recorded without its cascade).
    const parentTermination = { reason: "revoked", terminated_at: "2026-11-02T12:30:00Z", version: parent.version + 1 };
    kernel.db
      .prepare("UPDATE missions SET state = 'terminated', termination_json = ?, version = ? WHERE id = ?")
      .run(JSON.stringify(parentTermination), parent.version + 1, parent.id);
    clock = new Date("2026-11-02T12:45:00Z");
    commits = [];
    const ended = kernel.applyExpiry(kernel.get(child.id) as MissionRecord);
    const projected = {
      reason: "parent_terminated",
      parent: parent.id,
      terminated_at: parentTermination.terminated_at,
      origin: parent.id,
      origin_reason: "revoked",
    };
    expect(ended.state).toBe("terminated");
    expect(kernel.get(child.id)?.termination).toEqual({ ...projected, version: (kernel.get(child.id)?.version as number) });
    expect(kernel.get(child.id)?.state).toBe("terminated");
    expect(commits.map((c) => c.id)).toContain(child.id);
  });

  it("a child's own termination, and its own expiry, come first under an unreadable parent; the expiry commits", () => {
    const parent = approve();
    const revoked = childOf(parent.id);
    const expiring = childOf(parent.id, "child-agent", "2026-11-02T13:00:00Z");
    kernel.transition(revoked.id, "revoke");
    unreadable(parent.id);
    clock = new Date("2026-11-02T14:00:00Z");

    expect(kernel.observe(kernel.get(revoked.id) as MissionRecord).termination?.reason).toBe("revoked");
    expect(kernel.observe(kernel.get(expiring.id) as MissionRecord).termination).toEqual({
      reason: "expired",
      terminated_at: expiring.expires_at,
    });
    const committed = kernel.applyExpiry(kernel.get(expiring.id) as MissionRecord);
    expect(committed.termination?.reason).toBe("expired");
    expect(kernel.get(expiring.id)).toMatchObject({ state: "terminated", termination: { reason: "expired" } });
  });

  // -------------------------------------------------------------------------
  // The Status List (D1488 item 1): 0x03 where the state cannot be
  // established, 0x01 wherever a stored row establishes termination.
  // -------------------------------------------------------------------------

  /** A raw write of the lifecycle columns, as a damaged or foreign store might hold them. */
  const storeLifecycle = (id: string, state: string, terminationJson: string | null) =>
    kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, terminationJson, id);
  /** An enrolled Mission: active, then on the list. */
  const enrolled = (m: MissionRecord): { id: string; idx: number } => ({ id: m.id, idx: kernel.participateInStatusList(m.id) });
  /** The published bit of each enrolled index, as one enumeration. */
  const bits = (): Map<number, number> => new Map(kernel.statusListEntries().map((e) => [e.idx, e.bit]));
  const bitOf = (m: { idx: number }) => bits().get(m.idx);
  const REVOKED = JSON.stringify({ reason: "revoked", terminated_at: "2026-11-02T11:30:00Z", version: 2 });

  it("publishes 0x03 for a Mission whose lifecycle cannot be established, its own or an ancestor's, and an unrelated Mission keeps 0x00 in the same signed token (@spec status-list#status-list Mapping, D1488)", async () => {
    const unrelated = enrolled(approve());
    const corrupt = enrolled(approve());
    const activeBeside = enrolled(approve());
    const suspendedBeside = enrolled(approve());
    const parent = enrolled(approve());
    const child = enrolled(childOf(parent.id));
    const grandchild = enrolled(childOf(child.id, "grandchild-agent"));
    storeLifecycle(corrupt.id, "corrupt", null);
    storeLifecycle(activeBeside.id, "active", MALFORMED_TERMINATION);
    storeLifecycle(suspendedBeside.id, "suspended", "[]");
    storeLifecycle(parent.id, "corrupt", null);
    const rows = [corrupt, activeBeside, suspendedBeside, parent, child, grandchild].map((m) => storedRow(m.id));
    commits = [];

    const token = await verifyStatusListToken(await kernel.publishStatusList(), publicKey as never, {
      uri: statusListUri(ISS),
      now: clock,
    });
    for (const m of [corrupt, activeBeside, suspendedBeside, parent, child, grandchild]) {
      expect(readStatusBit(token, m.idx), m.id).toBe(STATUS_UNAVAILABLE);
      expect(readStatus(token, m.idx, clock), m.id).toBe("non-active");
    }
    expect(readStatusBit(token, unrelated.idx)).toBe(STATUS_VALID);
    expect(readStatus(token, unrelated.idx, clock)).toBe("active");
    // Publishing establishes no transition: no row changes and no commit runs.
    expect([corrupt, activeBeside, suspendedBeside, parent, child, grandchild].map((m) => storedRow(m.id))).toEqual(rows);
    expect(commits).toEqual([]);
  });

  it("keeps 0x01 wherever a stored row establishes termination: an unfamiliar reason, an unreadable or missing termination record, a legacy terminal value, and every descendant of such a row (@spec status-list#status-list Mapping, D1488)", () => {
    const unfamiliar = enrolled(approve());
    const malformed = enrolled(approve());
    const missing = enrolled(approve());
    const legacy = enrolled(approve());
    const child = enrolled(childOf(malformed.id));
    const grandchild = enrolled(childOf(child.id, "grandchild-agent"));
    const besideUnderTerminated = enrolled(childOf(missing.id));
    const corruptUnderLegacy = enrolled(childOf(legacy.id));
    storeLifecycle(unfamiliar.id, "terminated", JSON.stringify({ reason: "retired_by_policy", terminated_at: "2026-11-02T11:00:00Z" }));
    storeLifecycle(malformed.id, "terminated", MALFORMED_TERMINATION);
    storeLifecycle(missing.id, "terminated", null);
    storeLifecycle(legacy.id, "revoked", null);
    storeLifecycle(besideUnderTerminated.id, "active", MALFORMED_TERMINATION);
    storeLifecycle(corruptUnderLegacy.id, "corrupt", null);
    // The kernel still reports no reason for the unreadable ones: the list conveys state alone.
    expect(kernel.observe(kernel.get(child.id) as MissionRecord).termination).toEqual(SENTINEL);
    expect(kernel.observe(kernel.get(malformed.id) as MissionRecord).termination).toEqual(SENTINEL);
    expect(kernel.observe(kernel.get(corruptUnderLegacy.id) as MissionRecord).termination).toEqual(SENTINEL);

    const published = bits();
    for (const m of [unfamiliar, malformed, missing, legacy, child, grandchild, besideUnderTerminated, corruptUnderLegacy]) {
      expect(published.get(m.idx), m.id).toBe(STATUS_INVALID);
    }
  });

  it("keeps 0x01 where termination is established by an ending no row has committed: an unreadable Mission past its expires_at or with an accepted revocation, a child under it, and a descendant under an unreadable parent whose own parent's revocation deadline has passed; before each ending, 0x03 (@spec status-list#status-list Mapping, D1488)", () => {
    const holder = approve();
    const corruptExpiring = enrolled(childOf(holder.id, "child-agent", "2026-11-02T13:00:00Z"));
    const besideExpiring = enrolled(childOf(holder.id, "child-agent", "2026-11-02T13:00:00Z"));
    const revocable = enrolled(approve());
    const underRevocable = enrolled(childOf(revocable.id));
    kernel.bindGrant(revocable.id, "grant-of-an-unreadable-mission");
    const grandparent = approve(); // never on the list, so the list's own decisions commit nothing for it
    const parent = enrolled(childOf(grandparent.id));
    const child = enrolled(childOf(parent.id, "grandchild-agent"));
    kernel.transition(grandparent.id, "suspend", {
      schedule: { suspend_until: "2026-11-02T12:30:00Z", on_expiry: "revoke", committing_party: "svc:ops" },
    });
    expect(kernel.get(child.id)?.state).toBe("suspended");
    storeLifecycle(corruptExpiring.id, "corrupt", null);
    storeLifecycle(besideExpiring.id, "active", MALFORMED_TERMINATION);
    storeLifecycle(revocable.id, "corrupt", null);
    storeLifecycle(parent.id, "corrupt", null);
    const all = [corruptExpiring, besideExpiring, revocable, underRevocable, parent, child];

    // Before any ending: unavailable.
    const before = bits();
    for (const m of all) expect(before.get(m.idx), m.id).toBe(STATUS_UNAVAILABLE);

    // An accepted revocation of the unreadable Mission's grant lineage ends it, and its child.
    kernel.requestLineageRevocation("grant-of-an-unreadable-mission", {
      cause: "request",
      operation: "token-revocation",
      actingParty: { id: "parent-agent", kind: "client" },
    });
    const revoked = bits();
    expect([revoked.get(revocable.idx), revoked.get(underRevocable.idx)]).toEqual([STATUS_INVALID, STATUS_INVALID]);
    for (const m of [corruptExpiring, besideExpiring, parent, child]) expect(revoked.get(m.idx), m.id).toBe(STATUS_UNAVAILABLE);

    // Past the grandparent's revocation deadline and the two Missions' expires_at, though nothing committed either.
    clock = new Date("2026-11-02T14:00:00Z");
    const ended = bits();
    for (const m of all) expect(ended.get(m.idx), m.id).toBe(STATUS_INVALID);
    expect(storedRow(grandparent.id)).toMatchObject({ state: "suspended" });
    expect(storedRow(corruptExpiring.id)).toMatchObject({ state: "corrupt" });

    // Repaired to the states they held before the damage, each reads terminated, so the bit never reverts.
    storeLifecycle(corruptExpiring.id, "active", null);
    storeLifecycle(besideExpiring.id, "active", null);
    storeLifecycle(revocable.id, "active", null);
    storeLifecycle(parent.id, "suspended", null);
    for (const m of all) expect(kernel.observe(kernel.get(m.id) as MissionRecord).state, m.id).toBe("terminated");
    const repaired = bits();
    for (const m of all) expect(repaired.get(m.idx), m.id).toBe(STATUS_INVALID);
  });

  it("an ancestor above the unreadable row decides by what the kernel reads of it: a readable termination stored beside active is terminated, 0x01; a revocation accepted at or after its descendant's expires_at proves nothing before it, 0x03; an ancestor that cannot be hydrated stops no list and proves nothing beyond its terminal stored state, legacy included (D1488)", () => {
    const unrelated = enrolled(approve());
    // A readable termination stored beside `active` on the grandparent: the kernel reads it terminated.
    const inconsistent = approve();
    const underInconsistent = enrolled(childOf(inconsistent.id));
    const belowInconsistent = enrolled(childOf(underInconsistent.id, "grandchild-agent"));
    // An unreadable Mission whose revocation was accepted only after its expires_at, read on an earlier clock.
    const late = enrolled(childOf(approve().id, "child-agent", "2026-11-02T13:00:00Z"));
    kernel.bindGrant(late.id, "grant-accepted-late");
    // A grandparent whose authority column cannot be parsed, off the list.
    const damagedAbove = approve();
    const underDamaged = enrolled(childOf(damagedAbove.id));
    const belowDamaged = enrolled(childOf(underDamaged.id, "grandchild-agent"));
    // A grandparent stored with a legacy terminal value whose authority column cannot be parsed either.
    const legacyDamaged = approve();
    const underLegacyDamaged = enrolled(childOf(legacyDamaged.id));
    const belowLegacyDamaged = enrolled(childOf(underLegacyDamaged.id, "grandchild-agent"));

    storeLifecycle(inconsistent.id, "active", JSON.stringify({ reason: "revoked", terminated_at: "2026-11-02T11:00:00Z" }));
    storeLifecycle(underInconsistent.id, "corrupt", null);
    storeLifecycle(late.id, "corrupt", null);
    clock = new Date("2026-11-02T13:30:00Z");
    kernel.requestLineageRevocation("grant-accepted-late", {
      cause: "request",
      operation: "token-revocation",
      actingParty: { id: "child-agent", kind: "client" },
    });
    clock = new Date("2026-11-02T12:30:00Z");
    kernel.db.prepare("UPDATE missions SET authority_set_json = ? WHERE id = ?").run("{not json", damagedAbove.id);
    storeLifecycle(underDamaged.id, "corrupt", null);
    storeLifecycle(legacyDamaged.id, "revoked", null);
    kernel.db.prepare("UPDATE missions SET authority_set_json = ? WHERE id = ?").run("{not json", legacyDamaged.id);
    storeLifecycle(underLegacyDamaged.id, "corrupt", null);

    let published: Map<number, number> = new Map();
    expect(() => {
      published = bits();
    }).not.toThrow();
    expect([published.get(underInconsistent.idx), published.get(belowInconsistent.idx)]).toEqual([STATUS_INVALID, STATUS_INVALID]);
    expect(published.get(late.idx)).toBe(STATUS_UNAVAILABLE);
    expect([published.get(underDamaged.idx), published.get(belowDamaged.idx)]).toEqual([STATUS_UNAVAILABLE, STATUS_UNAVAILABLE]);
    expect([published.get(underLegacyDamaged.idx), published.get(belowLegacyDamaged.idx)]).toEqual([STATUS_INVALID, STATUS_INVALID]);
    expect(published.get(unrelated.idx)).toBe(STATUS_VALID);
  });

  it("recovers from 0x03 to each known state once the Mission's own lifecycle reads again: active 0x00, suspended 0x02, terminated 0x01 (D1488)", () => {
    const m = enrolled(approve());
    const unrelated = enrolled(approve());
    const recoveries: Array<[string, string | null, number]> = [
      ["active", null, STATUS_VALID],
      ["suspended", null, STATUS_SUSPENDED],
      ["terminated", REVOKED, STATUS_INVALID],
    ];
    for (const [state, termination, bit] of recoveries) {
      storeLifecycle(m.id, "corrupt", null);
      expect(bitOf(m), state).toBe(STATUS_UNAVAILABLE);
      storeLifecycle(m.id, state, termination);
      expect(bitOf(m), state).toBe(bit);
      expect(bitOf(unrelated), state).toBe(STATUS_VALID);
    }
  });

  it("recovers from 0x03 under an unreadable parent to the state the descendant then reads: active 0x00, its suspension hold 0x02, and parent_terminated 0x01 once the parent reads terminated (D1488)", () => {
    const parent = enrolled(approve());
    const child = enrolled(childOf(parent.id));

    storeLifecycle(parent.id, "corrupt", null);
    expect([bitOf(parent), bitOf(child)]).toEqual([STATUS_UNAVAILABLE, STATUS_UNAVAILABLE]);
    storeLifecycle(parent.id, "active", null);
    expect([bitOf(parent), bitOf(child)]).toEqual([STATUS_VALID, STATUS_VALID]);

    // The parent's suspension holds the child suspended; the hold outlasts the damage.
    kernel.transition(parent.id, "suspend");
    expect(kernel.get(child.id)?.state).toBe("suspended");
    storeLifecycle(parent.id, "corrupt", null);
    expect([bitOf(parent), bitOf(child)]).toEqual([STATUS_UNAVAILABLE, STATUS_UNAVAILABLE]);
    storeLifecycle(parent.id, "suspended", null);
    expect([bitOf(parent), bitOf(child)]).toEqual([STATUS_SUSPENDED, STATUS_SUSPENDED]);

    storeLifecycle(parent.id, "corrupt", null);
    expect([bitOf(parent), bitOf(child)]).toEqual([STATUS_UNAVAILABLE, STATUS_UNAVAILABLE]);
    storeLifecycle(parent.id, "terminated", REVOKED);
    expect([bitOf(parent), bitOf(child)]).toEqual([STATUS_INVALID, STATUS_INVALID]);
    expect(kernel.get(child.id)?.termination).toMatchObject({ reason: "parent_terminated", origin_reason: "revoked" });
  });
});

// ---------------------------------------------------------------------------
// Endpoint witnesses: the child's JWT-bearer redemption at /token.
// ---------------------------------------------------------------------------

const PORT = 15937;
const ISSUER = `http://localhost:${PORT}`;
const REDIRECT_URI = "http://localhost:9999/cb";
const RESOURCE = CANONICAL_RESOURCE;
const CHILD_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const FLOOR_SESSIONS = new ApprovalSessionStore();

type DpopKeys = { privateKey: CryptoKey; publicKey: CryptoKey };
let as: BuiltAs;
let asServer: Server;
let clientKey: CryptoKey;
let dpopKeys: DpopKeys;
let childClientKey: CryptoKey;
let childDpopKeys: DpopKeys;

function signedAssertion(kid: string, client: string, key: CryptoKey): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid })
    .setIssuer(client)
    .setSubject(client)
    .setAudience(ISSUER)
    .setIssuedAt()
    .setExpirationTime("2m")
    .setJti(crypto.randomUUID())
    .sign(key);
}

async function proofWith(keys: DpopKeys, extra: Record<string, unknown>): Promise<string> {
  return new SignJWT({ htu: `${ISSUER}/token`, htm: "POST", ...extra })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await exportJWK(keys.publicKey) })
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(keys.privateKey);
}

/** POST /token as `client` with private_key_jwt and DPoP, with the dpop-nonce retry. */
async function tokenAs(
  who: { kid: string; client: string; key: CryptoKey; dpop: DpopKeys },
  params: Record<string, string>,
): Promise<Response> {
  const send = async (extra: Record<string, unknown> = {}): Promise<Response> =>
    fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: await proofWith(who.dpop, extra) },
      body: new URLSearchParams({
        ...params,
        client_assertion: await signedAssertion(who.kid, who.client, who.key),
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }).toString(),
    });
  let res = await send();
  const nonce = res.headers.get("dpop-nonce");
  if (res.status === 400 && nonce) res = await send({ nonce });
  return res;
}
const agent = () => ({ kid: "ap-agent-auth", client: "ap-agent", key: clientKey, dpop: dpopKeys });
const childActor = () => ({
  kid: "subagent-invoice-extractor-auth",
  client: "subagent-invoice-extractor",
  key: childClientKey,
  dpop: childDpopKeys,
});

function cookieHeader(jar: Map<string, string>): string {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
}
function storeCookies(res: Response, jar: Map<string, string>): void {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const eq = (pair as string).indexOf("=");
    jar.set((pair as string).slice(0, eq), (pair as string).slice(eq + 1));
  }
}

const constraints = { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] };

/** PAR, approval and code redemption: an active Parent Mission and its access token. */
async function issueParentMission(): Promise<{ missionId: string; accessToken: string }> {
  const jar = new Map<string, string>();
  const verifier = "unreadable-ancestor-verifier-0123456789-0123456789";
  const challenge = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
  ).toString("base64url");
  const par = await fetch(`${ISSUER}/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: "ap-agent",
      response_type: "code",
      redirect_uri: REDIRECT_URI,
      resource: RESOURCE,
      code_challenge: challenge,
      code_challenge_method: "S256",
      login_hint: "alice",
      mission_intent: JSON.stringify({
        intent: { goal: "Pay Acme invoices and send remittance", target_resources: [RESOURCE], expires_at: PARENT_EXP },
      }),
      authorization_details: JSON.stringify([
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:invoice.read", "payments:remittance.send"],
          constraints,
        },
      ]),
      client_assertion: await signedAssertion("ap-agent-auth", "ap-agent", clientKey),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).toString(),
  });
  const { request_uri } = (await par.json()) as { request_uri: string };
  let res = await fetch(`${ISSUER}/auth?${new URLSearchParams({ client_id: "ap-agent", request_uri })}`, {
    redirect: "manual",
  });
  storeCookies(res, jar);
  let location = res.headers.get("location") as string;
  const uid = location.split("/interaction/")[1] as string;
  const decideHeaders = { ...floorApprovalHeaders(FLOOR_SESSIONS, uid, cookieHeader(jar)), "content-type": "application/json" };
  const render_revision = await renderedRevision(ISSUER, uid, decideHeaders);
  res = await fetch(`${ISSUER}/interaction/${uid}/decide`, {
    method: "POST",
    redirect: "manual",
    headers: decideHeaders,
    body: JSON.stringify({ decision: "approve", render_revision }),
  });
  storeCookies(res, jar);
  location = res.headers.get("location") as string;
  while (location?.startsWith(ISSUER)) {
    res = await fetch(location, { redirect: "manual", headers: { cookie: cookieHeader(jar) } });
    storeCookies(res, jar);
    location = res.headers.get("location") as string;
  }
  const code = new URL(location).searchParams.get("code") as string;
  const tok = await tokenAs(agent(), {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
    resource: RESOURCE,
  });
  const body = (await tok.json()) as { access_token: string };
  expect(tok.status, JSON.stringify(body)).toBe(200);
  const claims = decodeJwt(body.access_token) as { mission: { id: string } };
  return { missionId: claims.mission.id, accessToken: body.access_token };
}

/** A Child Mission under a fresh parent, created through the RFC 8693 exchange, and its child-bound assertion. */
async function freshChild(): Promise<{ parentId: string; missionId: string; assertion: string }> {
  const p = await issueParentMission();
  const res = await tokenAs(agent(), {
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: p.accessToken,
    subject_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    requested_token_type: JWT_TOKEN_TYPE,
    creation_request_id: crypto.randomUUID(),
    login_hint: "alice",
    mission_intent: JSON.stringify({
      intent: { goal: "Extract Acme invoices", target_resources: [RESOURCE], expires_at: PARENT_EXP },
    }),
    authorization_details: JSON.stringify([
      { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints },
    ]),
    child_actor: JSON.stringify({ sub: "subagent-invoice-extractor", sub_profile: "ai_agent" }),
    parent: p.missionId,
  });
  const body = (await res.json()) as { mission_id?: string; access_token?: string };
  expect(res.status, JSON.stringify(body)).toBe(200);
  return { parentId: p.missionId, missionId: body.mission_id as string, assertion: body.access_token as string };
}

const redeemChild = async (assertion: string) => {
  const res = await tokenAs(childActor(), { grant_type: CHILD_GRANT_TYPE, assertion });
  return { status: res.status, retryAfter: res.headers.get("retry-after"), body: (await res.json()) as Record<string, unknown> };
};
/** The row as stored: the lifecycle columns and the count (the redemption binds a Grant before its gate). */
const storedRow = (id: string) =>
  as.kernel.db
    .prepare("SELECT state, termination_json, version, derivation_count FROM missions WHERE id = ?")
    .get(id) as Record<string, unknown>;
const makeUnreadable = (id: string) =>
  as.kernel.db
    .prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?")
    .run(MALFORMED_TERMINATION, id);
const makeReadable = (id: string) =>
  as.kernel.db.prepare("UPDATE missions SET state = 'active', termination_json = NULL WHERE id = ?").run(id);

beforeAll(async () => {
  const asSigning = await asTokenSigningKeyPair();
  as = await buildAuthorizationServer({
    issuer: ISSUER,
    allowHeadlessAdjudication: true,
    serviceTokenPrincipals: TEST_APPROVAL_PRINCIPALS,
    approvalSessions: FLOOR_SESSIONS,
    testTokenSigningJwk: (await exportJWK(asSigning.privateKey)) as JWK,
  });
  asServer = as.provider.listen(PORT);
  clientKey = (await importJWK(as.agentClientJwk as never, "ES256")) as CryptoKey;
  dpopKeys = await generateKeyPair("ES256", { extractable: true });
  childClientKey = (await importJWK(as.childClientJwk as never, "ES256")) as CryptoKey;
  childDpopKeys = await generateKeyPair("ES256", { extractable: true });
});

afterAll(() => {
  asServer?.close();
  controlledClock.restore();
});

describe("the child's JWT-bearer redemption under a parent whose stored lifecycle cannot be read (@spec mission-base#gating, child-delegation#child-state, #2095, D1378)", () => {
  it("is refused 503 temporarily_unavailable with Retry-After and neither Mission member, the Child Mission's stored lifecycle and count unchanged; once the parent reads again the same assertion redeems", async () => {
    const child = await freshChild();
    const before = storedRow(child.missionId);
    makeUnreadable(child.parentId);
    let refused: Awaited<ReturnType<typeof redeemChild>>;
    try {
      refused = await redeemChild(child.assertion);
    } finally {
      makeReadable(child.parentId);
    }
    expect(refused.status, JSON.stringify(refused.body)).toBe(503);
    expect(refused.body.error).toBe("temporarily_unavailable");
    expect(refused.retryAfter).toMatch(/^[1-9][0-9]*$/);
    expect(refused.body).not.toHaveProperty("mission_error");
    expect(refused.body).not.toHaveProperty("mission_refusal");
    expect(refused.body).not.toHaveProperty("access_token");
    expect(storedRow(child.missionId)).toEqual(before);
    expect(before).toMatchObject({ state: "active", termination_json: null, derivation_count: 0 });

    const redeemed = await redeemChild(child.assertion);
    expect(redeemed.status, JSON.stringify(redeemed.body)).toBe(200);
    expect(redeemed.body.access_token).toEqual(expect.any(String));
    expect(as.kernel.get(child.missionId)?.derivation_count).toBe(1);
  });

  it("once the parent reads again as terminated, the same assertion is refused invalid_grant with mission_error parent_terminated and the child is recorded parent_terminated", async () => {
    const child = await freshChild();
    const before = storedRow(child.missionId);
    makeUnreadable(child.parentId);
    const transient = await redeemChild(child.assertion);
    expect(transient.status, JSON.stringify(transient.body)).toBe(503);
    expect(storedRow(child.missionId)).toEqual(before);

    // The parent's row reads again, recorded `terminated` without its cascade,
    // so only the child's observation can end it.
    const parent = as.kernel.db.prepare("SELECT version FROM missions WHERE id = ?").get(child.parentId) as { version: number };
    const terminatedAt = new Date().toISOString();
    as.kernel.db
      .prepare("UPDATE missions SET state = 'terminated', termination_json = ?, version = ? WHERE id = ?")
      .run(
        JSON.stringify({ reason: "revoked", terminated_at: terminatedAt, version: parent.version + 1 }),
        parent.version + 1,
        child.parentId,
      );
    const ended = await redeemChild(child.assertion);
    expect(ended.status, JSON.stringify(ended.body)).toBe(400);
    expect(ended.body.error).toBe("invalid_grant");
    expect(ended.body.mission_error).toBe("parent_terminated");
    expect(ended.body).not.toHaveProperty("mission_refusal");
    expect(ended.body).not.toHaveProperty("access_token");
    expect(as.kernel.get(child.missionId)).toMatchObject({
      state: "terminated",
      termination: {
        reason: "parent_terminated",
        parent: child.parentId,
        terminated_at: terminatedAt,
        origin: child.parentId,
        origin_reason: "revoked",
      },
    });
  });
});
