/**
 * @spec mission-base#lifecycle, status#mission-lifecycle-endpoint, status#legal-transitions,
 * child-delegation#child-state, child-delegation#cascade (#2095, D1482)
 *
 * One ending precedence for every decision. Among the endings that apply to a
 * Mission and that no commit has applied (its own expiry, an accepted
 * revocation of its lineage made before `expires_at`, a due `on_expiry=revoke`
 * schedule decided before `expires_at`, and an ancestor's ending), the earliest
 * effective instant wins; equal instants go to expiry, then the revocation,
 * then the schedule, then the ancestor. A recorded termination never changes;
 * one decision takes one instant; an unreadable ancestor establishes no
 * ending; a pending ending outranks a projected suspension. Every case runs
 * under a controlled clock, and the result does not depend on which Mission of
 * a lineage is decided first or by which path.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DERIVATION_POLICY } from "@mission/demo-data";
import { withTransaction } from "@mission/store";
import { type CryptoKey, generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  type AuthorityEntry,
  createChildMission,
  GateError,
  MissionKernel,
  type MissionRecord,
  MissionStateUnavailableError,
  readStatusBit,
  StaleVersionError,
  STATUS_SUSPENDED,
  statusListUri,
  stateToBit,
  type Termination,
  verifyStatusListToken,
} from "../src/index.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";

const ISS = "https://as.test";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const T0 = Date.parse("2026-07-01T00:00:00.000Z");
const FAR = "2027-01-01T00:00:00.000Z";
/** The instant `s` seconds after T0. */
const at = (s: number) => new Date(T0 + s * 1000).toISOString();

let key: CryptoKey;
let publicKey: CryptoKey;
beforeAll(async () => {
  ({ privateKey: key, publicKey } = await generateKeyPair("ES256"));
});
const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

/** A controlled clock; with `tick` set, each reading advances it that many milliseconds. */
class Clock {
  t = T0;
  tick = 0;
  set(s: number): void {
    this.t = T0 + s * 1000;
  }
  now = (): Date => {
    const d = new Date(this.t);
    this.t += this.tick;
    return d;
  };
}

const proposed = (actions: string[]): AuthorityEntry[] => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions,
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

let seq = 0;
const world = (file?: string, clock = new Clock()) => {
  const kernel = new MissionKernel({
    issuer: ISS,
    policy: DERIVATION_POLICY as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["parent-agent"], ["bob"]),
    statusKey: key,
    statusKid: "as-status",
    now: clock.now,
    actorProfiles: aiAgents("child-agent", "grandchild-agent"),
    ...(file ? { store: { file } } : {}),
  });
  const intentOf = (expiresAt: string, goal: string) =>
    kernel.validateIntent(JSON.stringify({ goal, target_resources: [RESOURCE], expires_at: expiresAt }));
  const approve = (expiresAt = FAR): MissionRecord =>
    kernel.approve({
      intent: intentOf(expiresAt, "Pay Acme invoices for Q3"),
      proposedAuthority: proposed(["payments:invoice.read", "payments:payment.execute"]),
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "parent-agent",
      approvalEventId: `apev-prec-${seq++}`,
    });
  const childOf = (parentId: string, sub = "child-agent", expiresAt = FAR): MissionRecord =>
    createChildMission(kernel, {
      parentId,
      intent: intentOf(expiresAt, "Read Acme invoices"),
      proposedAuthority: proposed(["payments:invoice.read"]),
      childActor: { sub, sub_profile: "ai_agent" },
    }).child;
  const scheduleRevoke = (id: string, deadline: string, party: string) =>
    kernel.transition(id, "suspend", { schedule: { suspend_until: deadline, on_expiry: "revoke", committing_party: party } });
  const report = (grantId: string, client: string) =>
    kernel.requestLineageRevocation(grantId, { cause: "request", operation: "token-revocation", actingParty: { id: client, kind: "client" } });
  const failTerminationWrites = () =>
    kernel.db.exec(
      `CREATE TRIGGER fail_termination BEFORE UPDATE OF state ON missions WHEN NEW.state = 'terminated'
       BEGIN SELECT RAISE(ABORT, 'injected materialization failure'); END;`,
    );
  const restoreTerminationWrites = () => kernel.db.exec("DROP TRIGGER fail_termination");
  const staged = (grantId: string) =>
    (kernel.db.prepare("SELECT COUNT(*) AS n FROM lineage_revocations WHERE grant_id = ?").get(grantId) as { n: number }).n;
  const events = (id: string) =>
    (kernel.db.prepare("SELECT commit_json FROM lifecycle_events WHERE mission_id = ? ORDER BY seq").all(id) as Array<{ commit_json: string }>).map(
      (e) => JSON.parse(e.commit_json) as { state: string; prior_state?: string },
    );
  return { kernel, clock, approve, childOf, scheduleRevoke, report, failTerminationWrites, restoreTerminationWrites, staged, events };
};
type World = ReturnType<typeof world>;

/** Each role's termination with Mission identifiers replaced by role names, and without `version` when asked. */
const describeRoles = (
  roles: Record<string, string>,
  read: (id: string) => MissionRecord | undefined,
  keepVersion: boolean,
): Record<string, { state: string | undefined; termination?: Record<string, unknown> }> => {
  const byId = new Map(Object.entries(roles).map(([role, id]) => [id, role]));
  return Object.fromEntries(
    Object.entries(roles).map(([role, id]) => {
      const record = read(id);
      const t = record?.termination as (Termination & Record<string, unknown>) | undefined;
      let termination: Record<string, unknown> | undefined;
      if (t) {
        termination = { ...t };
        for (const member of ["parent", "origin", "carried_to", "successor"]) {
          const value = termination[member];
          if (typeof value === "string" && byId.has(value)) termination[member] = byId.get(value);
        }
        if (!keepVersion) delete termination.version;
      }
      return [role, { state: record?.state, ...(termination ? { termination } : {}) }];
    }),
  );
};
/** Each role's attribution of the commit that ended it. */
const endingAttributions = (w: World, roles: Record<string, string>) =>
  Object.fromEntries(
    Object.entries(roles).map(([role, id]) => {
      const version = w.kernel.get(id)?.termination?.version;
      return [role, w.kernel.transitionAttributions(id).filter((a) => a.version === version)];
    }),
  );

/**
 * A three-generation lineage with three endings pending at once: the child's
 * own revocation schedule (deadline `childDeadline`), the parent's
 * (`parentDeadline`), and the grandchild's accepted revocation at 10 s.
 */
const lineage = (childDeadline: number, parentDeadline: number, file?: string) => {
  const w = world(file);
  const parent = w.approve();
  const child = w.childOf(parent.id);
  const grandchild = w.childOf(child.id, "grandchild-agent");
  w.kernel.bindGrant(grandchild.id, `g-${grandchild.id}`);
  w.scheduleRevoke(child.id, at(childDeadline), "svc:child-ops");
  w.scheduleRevoke(parent.id, at(parentDeadline), "svc:parent-ops");
  w.clock.set(10);
  w.report(`g-${grandchild.id}`, "grandchild-agent");
  const roles = { parent: parent.id, child: child.id, grandchild: grandchild.id };
  const generation = (id: string) => w.kernel.get(id)?.schedule?.generation as number;
  return { w, roles, generation: { parent: generation(parent.id), child: generation(child.id) } };
};

type Scenario = ReturnType<typeof lineage>;
/** Every way a decision at 60 s can first reach the lineage. */
const ENTRIES: Array<[string, (s: Scenario) => void]> = [
  ...(
    [
      ["parent", "child", "grandchild"],
      ["parent", "grandchild", "child"],
      ["child", "parent", "grandchild"],
      ["child", "grandchild", "parent"],
      ["grandchild", "parent", "child"],
      ["grandchild", "child", "parent"],
    ] as const
  ).map(
    (order): [string, (s: Scenario) => void] => [
      `reads ${order.join(", ")}`,
      (s) => {
        for (const role of order) s.w.kernel.currentRecord(s.roles[role]);
      },
    ],
  ),
  ["the child's timer", (s) => s.w.kernel.fireSchedule(s.roles.child, s.generation.child)],
  ["the parent's timer", (s) => s.w.kernel.fireSchedule(s.roles.parent, s.generation.parent)],
  ["a release check on the grandchild", (s) => s.w.kernel.observedForRelease(s.roles.grandchild)],
  ["an issuance gate on the grandchild", (s) => expect(() => s.w.kernel.gateActive(s.roles.grandchild)).toThrow(GateError)],
  ["a Status read of the child", (s) => void s.w.kernel.statusObservation(s.roles.child, { requester: "svc:reader" })],
  [
    "an introspection of the grandchild",
    (s) => void s.w.kernel.introspectionProjection(s.w.kernel.get(s.roles.grandchild) as MissionRecord, { disclose: new Set() }),
  ],
];

/** Decide `scenario` through `entry` at 60 s: what every read sees then, and what the sweep commits. */
const decide = (s: Scenario, entry: (s: Scenario) => void) => {
  s.w.clock.set(60);
  entry(s);
  const observed = describeRoles(s.roles, (id) => s.w.kernel.observedRecord(id), false);
  for (const id of Object.values(s.roles)) s.w.kernel.currentRecord(id);
  return {
    observed,
    committed: describeRoles(s.roles, (id) => s.w.kernel.get(id), true),
    attributions: endingAttributions(s.w, s.roles),
  };
};

describe("the earliest ending wins, whichever Mission of the lineage is decided first and by whichever path (D1482)", () => {
  it("an earlier child deadline than its parent's: the child ends at its own deadline, as its schedule's, and the grandchild's earlier revocation stands", () => {
    const results = ENTRIES.map(([name, entry]) => [name, decide(lineage(20, 40), entry)] as const);
    const [, first] = results[0] as (typeof results)[number];
    expect(first.committed).toMatchObject({
      parent: { state: "terminated", termination: { reason: "revoked", terminated_at: at(40) } },
      child: { state: "terminated", termination: { reason: "revoked", terminated_at: at(20) } },
      grandchild: { state: "terminated", termination: { reason: "revoked", terminated_at: at(10) } },
    });
    expect(first.attributions).toEqual({
      parent: [expect.objectContaining({ operation: "revoke", cause: "schedule", authorizedBy: "svc:parent-ops" })],
      child: [expect.objectContaining({ operation: "revoke", cause: "schedule", authorizedBy: "svc:child-ops" })],
      grandchild: [
        expect.objectContaining({ operation: "token-revocation", cause: "request", actingParty: { id: "grandchild-agent", kind: "client" } }),
      ],
    });
    for (const [name, result] of results) expect({ name, ...result }).toEqual({ name, ...first });
    // What every read reports before the sweep is what the sweep commits.
    for (const [, result] of results) {
      for (const role of ["parent", "child", "grandchild"] as const) {
        const { version: _v, ...committed } = result.committed[role]?.termination ?? {};
        expect(result.observed[role]?.termination).toEqual(committed);
      }
    }
  });

  it("an earlier parent deadline than its child's: the child ends parent_terminated at the parent's deadline, unattributed, and the grandchild's earlier revocation still stands", () => {
    const results = ENTRIES.map(([name, entry]) => [name, decide(lineage(40, 20), entry)] as const);
    const [, first] = results[0] as (typeof results)[number];
    expect(first.committed).toMatchObject({
      parent: { state: "terminated", termination: { reason: "revoked", terminated_at: at(20) } },
      child: {
        state: "terminated",
        termination: { reason: "parent_terminated", terminated_at: at(20), parent: "parent", origin: "parent", origin_reason: "revoked" },
      },
      grandchild: { state: "terminated", termination: { reason: "revoked", terminated_at: at(10) } },
    });
    expect(first.attributions).toEqual({
      parent: [expect.objectContaining({ operation: "revoke", cause: "schedule", authorizedBy: "svc:parent-ops" })],
      child: [],
      grandchild: [expect.objectContaining({ operation: "token-revocation", cause: "request" })],
    });
    for (const [name, result] of results) expect({ name, ...result }).toEqual({ name, ...first });
    for (const [, result] of results) {
      for (const role of ["parent", "child", "grandchild"] as const) {
        const { version: _v, ...committed } = result.committed[role]?.termination ?? {};
        expect(result.observed[role]?.termination).toEqual(committed);
      }
    }
  });
});

/**
 * Two children under one parent, each with a child of its own, created in
 * `order` (a Mission's children are read in creation order): the parent's
 * revocation schedule falls due at 40 s, child A's own at 20 s, child B
 * expires at 30 s, grandchild GB's revocation is accepted at 10 s, and
 * grandchild GA has no ending of its own.
 */
const siblings = (order: readonly ["A", "B"] | readonly ["B", "A"]) => {
  const w = world();
  const parent = w.approve();
  const make = { A: () => w.childOf(parent.id), B: () => w.childOf(parent.id, "child-agent", at(30)) };
  const kids = {} as Record<"A" | "B", MissionRecord>;
  for (const k of order) kids[k] = make[k]();
  const grand = {} as Record<"A" | "B", MissionRecord>;
  for (const k of order) grand[k] = w.childOf(kids[k].id, "grandchild-agent");
  w.kernel.bindGrant(grand.B.id, `g-${grand.B.id}`);
  w.scheduleRevoke(kids.A.id, at(20), "svc:a-ops");
  w.scheduleRevoke(parent.id, at(40), "svc:parent-ops");
  w.clock.set(10);
  w.report(`g-${grand.B.id}`, "grandchild-agent");
  const roles = { parent: parent.id, A: kids.A.id, B: kids.B.id, GA: grand.A.id, GB: grand.B.id };
  const generation = (id: string) => w.kernel.get(id)?.schedule?.generation as number;
  return { w, roles, generation: { parent: generation(parent.id), A: generation(kids.A.id) } };
};

type Siblings = ReturnType<typeof siblings>;
type SiblingRole = keyof Siblings["roles"];
const SIBLING_ROLES: readonly SiblingRole[] = ["parent", "A", "B", "GA", "GB"];
/** Reads in every rotation of the roles, both ways round, then every other path. */
const SIBLING_ENTRIES: Array<[string, (s: Siblings) => void]> = [
  ...[...SIBLING_ROLES.keys()].flatMap((i) => {
    const rotated = [...SIBLING_ROLES.slice(i), ...SIBLING_ROLES.slice(0, i)];
    return [rotated, [...rotated].reverse()];
  }).map((order): [string, (s: Siblings) => void] => [
    `reads ${order.join(", ")}`,
    (s) => {
      for (const role of order) s.w.kernel.currentRecord(s.roles[role]);
    },
  ]),
  ["A's timer", (s) => s.w.kernel.fireSchedule(s.roles.A, s.generation.A)],
  ["the parent's timer", (s) => s.w.kernel.fireSchedule(s.roles.parent, s.generation.parent)],
  ["a release check on GA", (s) => s.w.kernel.observedForRelease(s.roles.GA)],
  ["an issuance gate on GB", (s) => expect(() => s.w.kernel.gateActive(s.roles.GB)).toThrow(GateError)],
  ["a Status read of B", (s) => void s.w.kernel.statusObservation(s.roles.B, { requester: "svc:reader" })],
  [
    "an introspection of GA",
    (s) => void s.w.kernel.introspectionProjection(s.w.kernel.get(s.roles.GA) as MissionRecord, { disclose: new Set() }),
  ],
];

/** Decide `scenario` through `entry` at 60 s: what every read sees then, and what the sweep commits. */
const decideSiblings = (s: Siblings, entry: (s: Siblings) => void) => {
  s.w.clock.set(60);
  entry(s);
  const observed = describeRoles(s.roles, (id) => s.w.kernel.observedRecord(id), false);
  for (const id of Object.values(s.roles)) s.w.kernel.currentRecord(id);
  return {
    observed,
    committed: describeRoles(s.roles, (id) => s.w.kernel.get(id), true),
    attributions: endingAttributions(s.w, s.roles),
  };
};

describe("the order in which a lineage's siblings are created or walked changes no ending (D1482)", () => {
  it("two children, each with a child, created in either order and decided by any path: each Mission ends by its own earliest ending, with the same time and attribution", () => {
    const results = (["A", "B"] as const).flatMap((firstCreated) => {
      const order = firstCreated === "A" ? (["A", "B"] as const) : (["B", "A"] as const);
      return SIBLING_ENTRIES.map(([name, entry]) => [`${firstCreated} created first; ${name}`, decideSiblings(siblings(order), entry)] as const);
    });
    const [, first] = results[0] as (typeof results)[number];
    expect(first.committed).toMatchObject({
      parent: { state: "terminated", termination: { reason: "revoked", terminated_at: at(40) } },
      A: { state: "terminated", termination: { reason: "revoked", terminated_at: at(20) } },
      B: { state: "terminated", termination: { reason: "expired", terminated_at: at(30) } },
      GA: {
        state: "terminated",
        termination: { reason: "parent_terminated", terminated_at: at(20), parent: "A", origin: "A", origin_reason: "revoked" },
      },
      GB: { state: "terminated", termination: { reason: "revoked", terminated_at: at(10) } },
    });
    expect(first.attributions).toEqual({
      parent: [expect.objectContaining({ operation: "revoke", cause: "schedule", authorizedBy: "svc:parent-ops" })],
      A: [expect.objectContaining({ operation: "revoke", cause: "schedule", authorizedBy: "svc:a-ops" })],
      B: [],
      GA: [],
      GB: [
        expect.objectContaining({ operation: "token-revocation", cause: "request", actingParty: { id: "grandchild-agent", kind: "client" } }),
      ],
    });
    expect(results).toHaveLength(2 * SIBLING_ENTRIES.length);
    for (const [name, result] of results) expect({ name, ...result }).toEqual({ name, ...first });
    for (const [, result] of results) {
      for (const role of SIBLING_ROLES) {
        const { version: _v, ...committed } = result.committed[role]?.termination ?? {};
        expect(result.observed[role]?.termination).toEqual(committed);
      }
    }
  });
});

describe("equal effective instants follow the reference order: expiry, then the accepted revocation, then the schedule, then the ancestor (D1482)", () => {
  it("equal deadlines: the child's own schedule outranks its parent's ending at the same instant, as its schedule's", () => {
    const results = ENTRIES.map(([name, entry]) => [name, decide(lineage(20, 20), entry)] as const);
    const [, first] = results[0] as (typeof results)[number];
    expect(first.committed).toMatchObject({
      parent: { termination: { reason: "revoked", terminated_at: at(20) } },
      child: { termination: { reason: "revoked", terminated_at: at(20) } },
      grandchild: { termination: { reason: "revoked", terminated_at: at(10) } },
    });
    expect(first.attributions.child).toEqual([expect.objectContaining({ cause: "schedule", authorizedBy: "svc:child-ops" })]);
    for (const [name, result] of results) expect({ name, ...result }).toEqual({ name, ...first });
  });

  it("a revocation reported at the instant of expires_at gives way to expiry: nothing is staged, and the Mission ends expired", () => {
    const w = world();
    const m = w.approve(at(20));
    w.kernel.bindGrant(m.id, "expiry-tie");
    w.clock.set(20);
    w.report("expiry-tie", "parent-agent");
    expect(w.staged("expiry-tie")).toBe(0);
    expect(w.kernel.get(m.id)?.termination).toMatchObject({ reason: "expired", terminated_at: at(20) });
    expect(endingAttributions(w, { m: m.id }).m).toEqual([]);
  });

  it("a report at the instant of the Mission's own deadline outranks the schedule: revoked at that instant, as the reporter's", () => {
    const w = world();
    const m = w.approve();
    w.kernel.bindGrant(m.id, "own-tie");
    w.scheduleRevoke(m.id, at(20), "svc:ops");
    w.clock.set(20);
    w.report("own-tie", "parent-agent");
    expect(w.kernel.observedRecord(m.id)?.termination).toEqual({ reason: "revoked", terminated_at: at(20) });
    w.clock.set(30);
    const ended = w.kernel.currentRecord(m.id) as MissionRecord;
    expect(ended).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: at(20) } });
    expect(endingAttributions(w, { m: m.id }).m).toEqual([
      expect.objectContaining({ operation: "token-revocation", cause: "request", actingParty: { id: "parent-agent", kind: "client" } }),
    ]);
    expect(w.kernel.get(m.id)?.schedule).toBeUndefined();
  });

  it("a child's revocation reported at the instant of its parent's outranks the parent's ending", () => {
    const w = world();
    const parent = w.approve();
    const child = w.childOf(parent.id);
    w.kernel.bindGrant(parent.id, "tie-parent");
    w.kernel.bindGrant(child.id, "tie-child");
    w.clock.set(5);
    w.kernel.requestLineageRevocation("tie-parent", { cause: "reuse", operation: "revoke" });
    w.report("tie-child", "child-agent");
    expect(w.staged("tie-child")).toBe(1);
    w.clock.set(30);
    w.kernel.currentRecord(parent.id);
    expect(w.kernel.get(parent.id)?.termination).toMatchObject({ reason: "revoked", terminated_at: at(5) });
    expect(w.kernel.get(child.id)?.termination).toMatchObject({ reason: "revoked", terminated_at: at(5) });
    expect(endingAttributions(w, { child: child.id }).child).toEqual([
      expect.objectContaining({ operation: "token-revocation", cause: "request", actingParty: { id: "child-agent", kind: "client" } }),
    ]);
  });

  it("a child whose expires_at equals its parent's due revocation deadline ends expired, not parent_terminated", () => {
    const w = world();
    const parent = w.approve();
    const child = w.childOf(parent.id, "child-agent", at(20));
    w.scheduleRevoke(parent.id, at(20), "svc:ops");
    w.clock.set(30);
    expect(w.kernel.observedRecord(child.id)?.termination).toEqual({ reason: "expired", terminated_at: at(20) });
    w.kernel.currentRecord(parent.id);
    expect(w.kernel.get(child.id)?.termination).toMatchObject({ reason: "expired", terminated_at: at(20) });
  });
});

describe("carryover decides each row with the same precedence (child-delegation#carryover, D1482)", () => {
  it("a row whose own revocation fell due before the carried cascade ends revoked at its deadline, as its schedule's, even when its expires_at passed between that deadline and the cascade (D1486); one whose expires_at passed before its deadline ends expired; one whose deadline is later ends parent_terminated at the cascade", () => {
    const w = world();
    const parent = w.approve();
    const due = w.childOf(parent.id);
    const lapsed = w.childOf(parent.id, "child-agent", at(25));
    const later = w.childOf(parent.id);
    const overtaken = w.childOf(parent.id, "child-agent", at(25));
    w.scheduleRevoke(due.id, at(20), "svc:due");
    w.scheduleRevoke(overtaken.id, at(20), "svc:overtaken");
    w.scheduleRevoke(lapsed.id, at(28), "svc:lapsed");
    w.scheduleRevoke(later.id, at(40), "svc:later");
    w.clock.set(30);
    const cascade = { terminatedAt: at(30), origin: parent.id, originReason: "superseded" };
    const [d, l, n, o] = withTransaction(w.kernel.db, () =>
      [due, lapsed, later, overtaken].map((c) =>
        w.kernel.carryTerminalInCallerTx(w.kernel.get(c.id) as MissionRecord, { cascade }),
      ),
    );
    expect(d?.termination).toMatchObject({ reason: "revoked", terminated_at: at(20) });
    expect(o?.termination).toMatchObject({ reason: "revoked", terminated_at: at(20) });
    expect(l?.termination).toMatchObject({ reason: "expired", terminated_at: at(25) });
    expect(n?.termination).toMatchObject({ reason: "parent_terminated", terminated_at: at(30), origin: parent.id, origin_reason: "superseded" });
    expect(endingAttributions(w, { due: due.id, lapsed: lapsed.id, later: later.id, overtaken: overtaken.id })).toEqual({
      due: [expect.objectContaining({ operation: "revoke", cause: "schedule", authorizedBy: "svc:due" })],
      lapsed: [],
      later: [],
      overtaken: [expect.objectContaining({ operation: "revoke", cause: "schedule", authorizedBy: "svc:overtaken" })],
    });
    for (const c of [due, lapsed, later, overtaken]) expect(w.kernel.get(c.id)?.schedule).toBeUndefined();
  });
});

describe("one decision takes one instant, so a deadline crossed while it runs changes nothing (D1482)", () => {
  it("a revocation reported one millisecond before expires_at, on a clock that advances at every reading, ends the Mission revoked at the report's instant", () => {
    const clock = new Clock();
    const w = world(undefined, clock);
    const m = w.approve(at(60));
    w.kernel.bindGrant(m.id, "cross-report");
    clock.t = Date.parse(at(60)) - 1;
    clock.tick = 1;
    w.report("cross-report", "parent-agent");
    // As the provider's revokeLineage does: a refused commit leaves the
    // decision to the record.
    try {
      w.kernel.transition(m.id, "revoke");
    } catch {}
    clock.tick = 0;
    const ended = w.kernel.get(m.id) as MissionRecord;
    expect(ended.termination).toMatchObject({ reason: "revoked", terminated_at: new Date(Date.parse(at(60)) - 1).toISOString() });
    expect(endingAttributions(w, { m: m.id }).m).toEqual([expect.objectContaining({ cause: "request", operation: "token-revocation" })]);
  });

  it("a revoke decided one millisecond before expires_at, on a clock that advances at every reading, ends revoked before expires_at", () => {
    const clock = new Clock();
    const w = world(undefined, clock);
    const m = w.approve(at(60));
    clock.t = Date.parse(at(60)) - 1;
    clock.tick = 1;
    try {
      w.kernel.transition(m.id, "revoke", { actingParty: { id: "rec-op", kind: "operator" } });
    } catch {}
    clock.tick = 0;
    expect(w.kernel.get(m.id)?.termination).toMatchObject({
      reason: "revoked",
      terminated_at: new Date(Date.parse(at(60)) - 1).toISOString(),
    });
  });
});

describe("an unreadable ancestor establishes no ending and prevents none (D1482)", () => {
  it("a child's own due revocation commits at its deadline, as its schedule's, while its parent cannot be read; a sibling with no ending of its own reads unreadable and nothing is written", () => {
    const w = world();
    const parent = w.approve();
    const child = w.childOf(parent.id);
    const sibling = w.childOf(parent.id);
    w.kernel.bindGrant(child.id, "unreadable-child");
    w.scheduleRevoke(child.id, at(20), "svc:child-ops");
    const setParent = (sets: string, ...args: unknown[]) =>
      w.kernel.db.prepare(`UPDATE missions SET ${sets} WHERE id = ?`).run(...args, parent.id);
    setParent("state = 'terminated', termination_json = ?", "{not json");
    w.clock.set(30);
    expect(w.kernel.observedRecord(child.id)?.termination).toEqual({ reason: "revoked", terminated_at: at(20) });
    w.report("unreadable-child", "child-agent");
    expect(w.staged("unreadable-child")).toBe(0);
    const ended = w.kernel.get(child.id) as MissionRecord;
    expect(ended).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: at(20) } });
    expect(endingAttributions(w, { child: child.id }).child).toEqual([
      expect.objectContaining({ operation: "revoke", cause: "schedule", authorizedBy: "svc:child-ops" }),
    ]);
    const siblingVersion = w.kernel.get(sibling.id)?.version;
    expect(w.kernel.currentRecord(sibling.id)?.termination).toEqual({ reason: "unknown" });
    expect(w.kernel.get(sibling.id)).toMatchObject({ state: "active", version: siblingVersion });
    setParent("state = 'active', termination_json = NULL");
    expect(w.kernel.get(child.id)?.termination).toEqual(ended.termination);
  });

  it("an authorized revoke of a Mission whose parent cannot be read commits revoked at the decision, as its requester's, and stands once the parent reads again; a suspend, a complete or a contain is refused as unavailable and writes nothing, as is a revoke of the Mission whose own lifecycle cannot be read", () => {
    const w = world();
    const parent = w.approve();
    const child = w.childOf(parent.id);
    const sibling = w.childOf(parent.id);
    const setParent = (sets: string, ...args: unknown[]) =>
      w.kernel.db.prepare(`UPDATE missions SET ${sets} WHERE id = ?`).run(...args, parent.id);
    setParent("state = 'terminated', termination_json = ?", "{not json");
    w.clock.set(30);
    const actingParty = { id: "svc:ops", kind: "service-principal" as const };
    const before = w.kernel.get(sibling.id);
    // The stored version reads whatever the ancestor: a stale guard is refused first.
    const stale = (before?.version ?? 0) + 1;
    expect(() => w.kernel.transition(sibling.id, "suspend", { actingParty, expectedVersion: stale })).toThrow(StaleVersionError);
    expect(() =>
      w.kernel.contain(sibling.id, {
        event: { type: "content.tainted_read", source: "svc:soc", observed_at: at(30), event_id: "ev-unreadable-stale" },
        remove: [{ resource: RESOURCE, actions: ["payments:invoice.read"] }],
        actingParty,
        expectedVersion: stale,
      }),
    ).toThrow(StaleVersionError);
    expect(() => w.kernel.transition(sibling.id, "suspend", { actingParty })).toThrow(MissionStateUnavailableError);
    expect(() => w.kernel.transition(sibling.id, "complete", { actingParty })).toThrow(MissionStateUnavailableError);
    expect(() =>
      w.kernel.contain(sibling.id, {
        event: { type: "content.tainted_read", source: "svc:soc", observed_at: at(30), event_id: "ev-unreadable-parent" },
        remove: [{ resource: RESOURCE, actions: ["payments:invoice.read"] }],
        actingParty,
      }),
    ).toThrow(MissionStateUnavailableError);
    expect(w.kernel.get(sibling.id)).toEqual(before);
    const row = () => w.kernel.db.prepare("SELECT state, termination_json, version FROM missions WHERE id = ?").get(parent.id);
    const unreadable = row();
    expect(() => w.kernel.transition(parent.id, "revoke", { actingParty })).toThrow(MissionStateUnavailableError);
    expect(row()).toEqual(unreadable);
    expect(w.kernel.transitionAttributions(parent.id)).toEqual([]);
    expect(w.kernel.transition(child.id, "revoke", { actingParty })).toMatchObject({
      state: "terminated",
      termination: { reason: "revoked", terminated_at: at(30) },
    });
    expect(endingAttributions(w, { child: child.id }).child).toEqual([
      expect.objectContaining({ operation: "revoke", cause: "request", actingParty }),
    ]);
    setParent("state = 'active', termination_json = NULL");
    expect(w.kernel.currentRecord(child.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: at(30) } });
  });
});

describe("an ancestor's termination recorded without its time took effect before the decision that reads it (D1482)", () => {
  it("a revocation reported for a child whose parent is recorded terminated with no time stages nothing: the child ends parent_terminated, its time unknown, unattributed; a sibling's own schedule due before the decision still wins", () => {
    const w = world();
    const parent = w.approve();
    const child = w.childOf(parent.id);
    const sibling = w.childOf(parent.id);
    w.kernel.bindGrant(child.id, "untimed-child");
    w.scheduleRevoke(sibling.id, at(20), "svc:sibling-ops");
    w.kernel.db
      .prepare("UPDATE missions SET state = 'terminated', termination_json = ? WHERE id = ?")
      .run(JSON.stringify({ reason: "revoked", version: parent.version + 1 }), parent.id);
    w.clock.set(30);
    w.report("untimed-child", "child-agent");
    expect(w.staged("untimed-child")).toBe(0);
    const ended = w.kernel.get(child.id);
    expect(ended).toMatchObject({
      state: "terminated",
      termination: { reason: "parent_terminated", parent: parent.id, origin: parent.id, origin_reason: "revoked" },
    });
    expect(ended?.termination).not.toHaveProperty("terminated_at");
    expect(endingAttributions(w, { child: child.id }).child).toEqual([]);
    expect(w.kernel.currentRecord(sibling.id)?.termination).toMatchObject({ reason: "revoked", terminated_at: at(20) });
    expect(endingAttributions(w, { sibling: sibling.id }).sibling).toEqual([
      expect.objectContaining({ operation: "revoke", cause: "schedule", authorizedBy: "svc:sibling-ops" }),
    ]);
  });
});

describe("a status list, its token and a subject's listing are each one decision (D1482)", () => {
  const DEADLINE = Date.parse(at(20));
  /** A lineage on the list whose parent's revoke deadline is one millisecond away, and a clock that advances a millisecond at each reading. */
  const crossing = () => {
    const w = world();
    const parent = w.approve();
    const child = w.childOf(parent.id);
    const parentIdx = w.kernel.participateInStatusList(parent.id);
    const childIdx = w.kernel.participateInStatusList(child.id);
    w.scheduleRevoke(parent.id, at(20), "svc:parent-ops");
    w.clock.t = DEADLINE - 1;
    w.clock.tick = 1;
    return { w, parent, child, parentIdx, childIdx };
  };

  it("enumerating the list reads every Mission at the instant before a deadline the enumeration crosses: parent and child read as they did, and nothing is written", () => {
    const { w, parent, child, parentIdx, childIdx } = crossing();
    const before = [w.kernel.get(parent.id), w.kernel.get(child.id)];
    const bits = new Map(w.kernel.statusListEntries().map((e) => [e.idx, e.bit]));
    expect(bits.get(parentIdx)).toBe(STATUS_SUSPENDED);
    expect(bits.get(childIdx)).toBe(stateToBit((before[1] as MissionRecord).state));
    expect([w.kernel.get(parent.id), w.kernel.get(child.id)]).toEqual(before);
  });

  it("a published token's issue time and its bits are one decision: issued before the deadline, it carries the suspension, not the revocation", async () => {
    const { w, child, parentIdx, childIdx } = crossing();
    const childBit = stateToBit((w.kernel.get(child.id) as MissionRecord).state);
    const jws = await w.kernel.publishStatusList();
    w.clock.tick = 0;
    const token = await verifyStatusListToken(jws, publicKey as never, { uri: statusListUri(ISS), now: new Date(DEADLINE - 1) });
    expect(token.iat).toBe(Math.floor((DEADLINE - 1) / 1000));
    expect(readStatusBit(token, parentIdx)).toBe(STATUS_SUSPENDED);
    expect(readStatusBit(token, childIdx)).toBe(childBit);
  });

  it("a subject's Missions are listed at one instant: two that expire together are both active, or neither", () => {
    const w = world();
    const first = w.approve(at(20));
    const second = w.approve(at(20));
    w.clock.t = DEADLINE - 1;
    w.clock.tick = 1;
    expect(w.kernel.activeMissionsForSubject("alice").map((m) => m.id)).toEqual([first.id, second.id]);
    w.clock.t = DEADLINE;
    w.clock.tick = 0;
    expect(w.kernel.activeMissionsForSubject("alice")).toEqual([]);
  });
});

describe("a pending ending outranks a projected suspension (D1482)", () => {
  it("a child whose revocation is pending is not suspended with its parent: the revocation commits instead, with its source, and the parent's resume restores nothing", () => {
    const w = world();
    const parent = w.approve();
    const child = w.childOf(parent.id);
    w.kernel.bindGrant(child.id, "pending-child");
    w.report("pending-child", "child-agent");
    w.clock.set(10);
    w.kernel.transition(parent.id, "suspend");
    expect(w.kernel.get(child.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: at(0) } });
    expect(w.kernel.get(child.id)?.projected_from).toBeUndefined();
    expect(w.events(child.id).map((e) => e.state)).toEqual(["active", "terminated"]);
    expect(endingAttributions(w, { child: child.id }).child).toEqual([
      expect.objectContaining({ cause: "request", actingParty: { id: "child-agent", kind: "client" } }),
    ]);
    const ended = w.kernel.get(child.id) as MissionRecord;
    w.kernel.transition(parent.id, "resume");
    expect(w.kernel.get(child.id)).toMatchObject({ state: "terminated", version: ended.version, termination: ended.termination });
  });

  it("while its ending cannot be written, the child is still not suspended: it keeps its stored state, reads revoked, and commits at the next read", () => {
    const w = world();
    const parent = w.approve();
    const child = w.childOf(parent.id);
    w.kernel.bindGrant(child.id, "pending-child-2");
    w.report("pending-child-2", "child-agent");
    const before = w.kernel.get(child.id) as MissionRecord;
    w.clock.set(10);
    w.failTerminationWrites();
    w.kernel.transition(parent.id, "suspend");
    expect(w.kernel.get(child.id)).toMatchObject({ state: "active", version: before.version });
    expect(w.kernel.observedRecord(child.id)?.termination).toEqual({ reason: "revoked", terminated_at: at(0) });
    w.restoreTerminationWrites();
    expect(w.kernel.currentRecord(child.id)?.termination).toMatchObject({ reason: "revoked", terminated_at: at(0) });
    expect(w.events(child.id).map((e) => e.state)).toEqual(["active", "terminated"]);
  });
});

describe("a pending ending is not undone by a parent's resume (D1482)", () => {
  it("a revocation reported for a child already suspended with its parent, while no ending can be written, keeps the child from being restored: it reads revoked, stays unrestored, and commits revoked at the next read", () => {
    const w = world();
    const parent = w.approve();
    const child = w.childOf(parent.id);
    w.kernel.bindGrant(child.id, "projected-child");
    w.kernel.transition(parent.id, "suspend");
    expect(w.kernel.get(child.id)).toMatchObject({ state: "suspended", projected_from: "active" });
    w.clock.set(10);
    w.failTerminationWrites();
    w.report("projected-child", "child-agent");
    expect(w.staged("projected-child")).toBe(1);
    w.clock.set(20);
    w.kernel.transition(parent.id, "resume");
    expect(w.kernel.get(child.id)?.state).toBe("suspended");
    expect(w.kernel.observedRecord(child.id)?.termination).toEqual({ reason: "revoked", terminated_at: at(10) });
    w.restoreTerminationWrites();
    expect(w.kernel.currentRecord(child.id)?.termination).toMatchObject({ reason: "revoked", terminated_at: at(10) });
    expect(w.events(child.id).map((e) => e.state)).toEqual(["active", "suspended", "terminated"]);
    expect(endingAttributions(w, { child: child.id }).child).toEqual([
      expect.objectContaining({ operation: "token-revocation", cause: "request", actingParty: { id: "child-agent", kind: "client" } }),
    ]);
  });
});

describe("a child's own expiry during its parent's suspension, unless it ended earlier (@spec child-delegation#child-state, D1488)", () => {
  it("a child held suspended whose expires_at passes during the suspension ends expired at its expires_at; a sibling whose revocation was accepted before its expires_at ends revoked at that instant, though its expires_at passed too; the parent's resume restores neither", () => {
    const w = world();
    const parent = w.approve();
    const expiring = w.childOf(parent.id, "child-agent", at(100));
    const revoked = w.childOf(parent.id, "child-agent", at(100));
    w.kernel.bindGrant(revoked.id, "held-then-revoked");
    w.kernel.transition(parent.id, "suspend");
    for (const child of [expiring, revoked]) expect(w.kernel.get(child.id)).toMatchObject({ state: "suspended", projected_from: "active" });
    // The revocation is accepted before expires_at; its write fails, so it is pending when expires_at passes.
    w.clock.set(10);
    w.failTerminationWrites();
    w.report("held-then-revoked", "child-agent");
    expect(w.staged("held-then-revoked")).toBe(1);
    w.clock.set(200);
    expect(w.kernel.observedRecord(expiring.id)?.termination).toEqual({ reason: "expired", terminated_at: at(100) });
    expect(w.kernel.observedRecord(revoked.id)?.termination).toEqual({ reason: "revoked", terminated_at: at(10) });
    w.restoreTerminationWrites();
    w.kernel.transition(parent.id, "resume");
    expect(w.kernel.get(parent.id)?.state).toBe("active");
    expect(w.kernel.get(expiring.id)).toMatchObject({ state: "terminated", termination: { reason: "expired", terminated_at: at(100) } });
    expect(w.kernel.get(revoked.id)).toMatchObject({ state: "terminated", termination: { reason: "revoked", terminated_at: at(10) } });
  });
});

describe("late delivery: a revocation deadline before expires_at decides the ending however late it is first decided (status#mission-lifecycle-endpoint, D1486, D1482)", () => {
  it("a revocation deadline before expires_at, first decided after it, ends the Mission revoked at the deadline, and its child, with the same expires_at, parent_terminated at that deadline", () => {
    const w = world();
    const m = w.approve(at(60));
    const child = w.childOf(m.id, "child-agent", at(60));
    w.scheduleRevoke(m.id, at(20), "svc:ops");
    w.clock.set(90);
    const cascaded = { reason: "parent_terminated", terminated_at: at(20), parent: m.id, origin: m.id, origin_reason: "revoked" };
    expect(w.kernel.observedRecord(child.id)?.termination).toEqual(cascaded);
    expect(w.kernel.currentRecord(m.id)?.termination).toMatchObject({ reason: "revoked", terminated_at: at(20) });
    expect(w.kernel.get(child.id)?.termination).toMatchObject(cascaded);
  });

  it("a revocation deadline whose write failed before expires_at, retried after it, ends revoked at the deadline, as an accepted revocation in the same place keeps revoked", () => {
    const w = world();
    const scheduled = w.approve(at(60));
    const reported = w.approve(at(60));
    w.kernel.bindGrant(reported.id, "late-report");
    w.scheduleRevoke(scheduled.id, at(20), "svc:ops");
    w.clock.set(30);
    w.failTerminationWrites();
    expect(() => w.kernel.currentRecord(scheduled.id)).toThrow(MissionStateUnavailableError);
    w.report("late-report", "parent-agent");
    expect(w.kernel.currentRecord(reported.id)?.termination).toEqual({ reason: "revoked", terminated_at: at(30) });
    w.restoreTerminationWrites();
    w.clock.set(90);
    expect(w.kernel.currentRecord(scheduled.id)?.termination).toMatchObject({ reason: "revoked", terminated_at: at(20) });
    expect(w.kernel.currentRecord(reported.id)?.termination).toMatchObject({ reason: "revoked", terminated_at: at(30) });
  });
});

describe("restart and retry after a failed transition write (D1482)", () => {
  it("a decision refused because the parent's due schedule cannot be written commits, after a restart, exactly what the same decision commits when nothing fails", () => {
    const dir = mkdtempSync(join(tmpdir(), "mission-precedence-"));
    dirs.push(dir);
    const clean = decide(lineage(40, 20), (s) => s.w.kernel.currentRecord(s.roles.grandchild));

    const file = join(dir, "kernel.db");
    const failed = lineage(40, 20, file);
    failed.w.clock.set(60);
    failed.w.failTerminationWrites();
    // The child's earliest ending is its parent's: the parent's due schedule
    // is decided first, and its write fails.
    expect(() => failed.w.kernel.currentRecord(failed.roles.child)).toThrow(MissionStateUnavailableError);
    expect(failed.w.kernel.get(failed.roles.parent)?.state).toBe("suspended");
    failed.w.restoreTerminationWrites();
    failed.w.kernel.close();

    const restarted = world(file);
    restarted.clock.set(60);
    const retried = { w: restarted, roles: failed.roles, generation: failed.generation };
    expect(decide(retried, (s) => s.w.kernel.currentRecord(s.roles.grandchild))).toEqual(clean);
    restarted.kernel.close();
  });
});
