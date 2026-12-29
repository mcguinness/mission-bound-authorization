/**
 * @spec draft-mcguinness-oauth-mission-status (#completion, #terminal-when,
 * #discharge, #discharge-commit, #condition-selectors, #discharge-operation,
 * #discharge-authority, #discharge-anti-oracle, #discharge-idempotency,
 * #discharge-result, #visibility, #idempotency)
 *
 * Entry DISCHARGE: the fifth lifecycle-endpoint operation (issue #287
 * residual). It changes no Mission state; it latches one entry's
 * `terminal_when` completion so the entry stops deriving while the Mission
 * stays `active`. Covered here, kernel-level and over real HTTP:
 *
 *  - `terminal_when` derivation (union, dedup, reproducible order), the subset
 *    rule (a child cannot drop a parent condition), and the fail-closed
 *    `discharge_authority` value resolution at every point a condition can
 *    first enter an immutable record entry;
 *  - the monotonic equivalence-class latch: duplicate entries discharge as ONE
 *    transition with ONE version increment; `already_discharged` for a sibling
 *    condition and for the same condition under a different `event_id`;
 *    `terminal_noop` after a terminal state; `suspended` still narrows;
 *  - the anti-oracle collapse (six cases, one identical `not_found` body) and
 *    the normative validation ORDER (a terminal Mission is never a
 *    selector-existence oracle);
 *  - the two idempotency identities: `nonce` (verbatim replay of the stored
 *    signed response; `invalid_request` on a divergent retry) and `event_id`
 *    (fresh envelope with the ORIGINAL versions on a new nonce, `conflict` on a
 *    divergent fingerprint, independent assertion against another target);
 *  - authority: `mission_discharge` is distinct and `mission_lifecycle` never
 *    implies it;
 *  - visibility: a discharged entry is omitted from the signed Status
 *    `authorization_details` and from derivation, including a Child Mission's;
 *  - atomicity under a concurrency race, and evidence members that are neither
 *    dereferenced nor authorization input.
 */

import { createHash } from "node:crypto";
import { type Server } from "node:http";
import { AUTHORITY_ENTRY_TYP, computeAnchor, type JsonValue } from "@mission/core";
import { CANONICAL_RESOURCE, DEV_SERVICE_TOKEN, TOPOLOGY } from "@mission/demo-data";
import { openStore } from "@mission/store";
import { createRemoteJWKSet, decodeJwt, importJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  ALL_PROVIDER_CAPABILITIES,
  type AuthorityEntry,
  type BuiltAs,
  buildAuthorizationServer,
  ChildDelegationError,
  conditionDigest,
  createChildMission,
  type DischargeAuthorityMapping,
  type DischargeAuthorityPolicy,
  DischargeConflictError,
  DischargeNotFoundError,
  DischargeSelectorStore,
  entryDigest,
  ExpansionDeferralStore,
  GateError,
  isSubsetEntry,
  type LifecycleCommit,
  MISSION_DISCHARGE_SCOPE,
  MISSION_LIFECYCLE_SCOPE,
  MISSION_RESUME_SCOPE,
  MISSION_STATUS_SCOPE,
  MissionKernel,
  type MissionRecord,
  MissionStateUnavailableError,
  validateMissionIntent,
} from "../src/index.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { verifyStatusResponse } from "./discharge-consumer.helper.js";
import { LIFECYCLE_ENDPOINT_PATH } from "../src/adapters/lifecycle-endpoint.js";
import { type SwitchedAs, startAs } from "./capability-switch.helper.js";
import { type LifecycleTestClient, lifecycleAt, newLifecycleClient } from "./lifecycle-endpoint.helper.js";
import { FIXTURE_EXPIRES_AT, daysFromNow } from "./relative-expiry.helper.js";

const ISS = "https://as.discharge.test";
const RES = "https://payments.test/mcp";
const NOW = new Date("2026-08-20T12:00:00Z");
const EXPIRES_AT = FIXTURE_EXPIRES_AT;

const CLOSE_EVENT = "accounting-period-closed";
const CLOSE_POLICY = "close-management-2026-q3";
const AUDIT_EVENT = "audit-window-closed";

/** The close-management system's workload identity, and nobody else. */
const DISCHARGE_AUTHORITY: DischargeAuthorityPolicy = {
  policies: {
    [CLOSE_POLICY]: {
      mapping_id: "close-management",
      mapping_version: "1",
      event_types: [CLOSE_EVENT],
      principals: ["svc:close-management", "svc:console"],
    },
  },
  baseline: {
    [AUDIT_EVENT]: {
      mapping_id: "audit-baseline",
      mapping_version: "1",
      principals: ["svc:close-management", "svc:console"],
    },
  },
};

const CEILING: AuthorityEntry[] = [
  {
    type: "mission_resource_access",
    resource: RES,
    actions: ["payments:invoice.read", "payments:journal.write"],
    delegation: { max_depth: 1, children: { max_children: 2, allowed_child_actors: [{ sub: "sub-agent" }] } },
  },
];

const POLICY = { policy_version: "discharge-v1", ceiling: CEILING };

const intent = (goal = "Reconcile Q3 payables") =>
  validateMissionIntent(JSON.stringify({ goal, target_resources: [RES], expires_at: EXPIRES_AT }));

/** A write entry discharged when the Q3 close is finalized, plus a live read entry. */
const proposal = (): AuthorityEntry[] => [
  { type: "mission_resource_access", resource: RES, actions: ["payments:invoice.read"] },
  {
    type: "mission_resource_access",
    resource: RES,
    actions: ["payments:journal.write"],
    constraints: { terminal_when: [{ event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY }] },
  },
];

interface Harness {
  kernel: MissionKernel;
  commits: LifecycleCommit[];
}

function makeKernel(overrides: Partial<Parameters<typeof newKernel>[0]> = {}): Harness {
  return newKernel({ dischargeAuthority: DISCHARGE_AUTHORITY, ...overrides });
}

function newKernel(opts: {
  dischargeAuthority?: DischargeAuthorityPolicy;
  dischargeEventRetentionSeconds?: number;
}): Harness {
  const commits: LifecycleCommit[] = [];
  const kernel = new MissionKernel({
    issuer: ISS,
    policy: POLICY as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(POLICY.ceiling, ["ap-agent"], ["bob"]),
    statusKey: {} as never,
    statusKid: "as-status",
    now: () => NOW,
    actorProfiles: aiAgents("sub-agent"),
    onLifecycleCommit: (c) => commits.push(c),
    ...(opts.dischargeAuthority ? { dischargeAuthority: opts.dischargeAuthority } : {}),
    ...(opts.dischargeEventRetentionSeconds !== undefined
      ? { dischargeEventRetentionSeconds: opts.dischargeEventRetentionSeconds }
      : {}),
  });
  return { kernel, commits };
}

let approvals = 0;
function approve(kernel: MissionKernel, entries: AuthorityEntry[] = proposal()): MissionRecord {
  approvals += 1;
  return kernel.approve({
    intent: intent(),
    proposedAuthority: entries,
    subject: { iss: ISS, sub: "alice" },
    approver: { iss: ISS, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-dis-${approvals}`,
  });
}

/** The issuer's own view of a record: each approved entry, its own origin. */
const recordView = (record: MissionRecord) =>
  record.authority_set.map((entry) => ({ entry, origins: [entry] }));

/** The write entry (the one carrying terminal_when) and its selectors. */
function selectorsFor(record: MissionRecord, action = "payments:journal.write") {
  const entry = record.authority_set.find((e) => e.actions.includes(action));
  if (!entry) throw new Error(`no entry for ${action}`);
  const condition = entry.constraints?.terminal_when?.[0];
  if (!condition) throw new Error("entry carries no terminal_when");
  return {
    entry,
    entry_digest: entryDigest(record.issuer, entry),
    condition_digest: conditionDigest(condition),
    event_type: condition.event_type,
  };
}

describe("terminal_when: derivation, subset rule, and selector resolution", () => {
  it("derives the union of ceiling and proposal conditions, deduplicated and order-stable", () => {
    const { kernel } = makeKernel();
    const ceilingWithCondition: AuthorityEntry[] = [
      {
        ...(CEILING[0] as AuthorityEntry),
        constraints: { terminal_when: [{ event_type: AUDIT_EVENT }] },
      },
    ];
    const local = new MissionKernel({
      issuer: ISS,
      policy: { policy_version: "u", ceiling: ceilingWithCondition } as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(ceilingWithCondition, ["ap-agent"], ["bob"]),
      statusKey: {} as never,
      statusKid: "as-status",
      now: () => NOW,
      dischargeAuthority: DISCHARGE_AUTHORITY,
    });
    const derived = local.derive(intent(), [
      {
        type: "mission_resource_access",
        resource: RES,
        actions: ["payments:journal.write"],
        constraints: {
          terminal_when: [
            { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY },
            { event_type: AUDIT_EVENT },
          ],
        },
      },
    ]);
    const conditions = derived[0]?.constraints?.terminal_when;
    // Union: the ceiling's condition survives a proposal that also names it,
    // deduplicated by canonical bytes; the proposal's extra condition is added.
    expect(conditions).toEqual([
      { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY },
      { event_type: AUDIT_EVENT },
    ]);
    // Sorted by canonical bytes, so a re-derivation reproduces the same array.
    expect(local.derive(intent(), [
      {
        type: "mission_resource_access",
        resource: RES,
        actions: ["payments:journal.write"],
        constraints: { terminal_when: [{ event_type: AUDIT_EVENT }, { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY }] },
      },
    ])[0]?.constraints?.terminal_when).toEqual(conditions);
    expect(kernel.derive(intent(), proposal())[1]?.constraints?.terminal_when).toEqual([
      { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY },
    ]);
  });

  it("refuses a value carrying two identical conditions", () => {
    const { kernel } = makeKernel();
    expect(() =>
      kernel.derive(intent(), [
        {
          type: "mission_resource_access",
          resource: RES,
          actions: ["payments:journal.write"],
          constraints: {
            terminal_when: [
              { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY },
              { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY },
            ],
          },
        },
      ]),
    ).toThrow(/two identical conditions/);
  });

  it("the subset rule: a candidate may add conditions but never drop or alter one", () => {
    const parentEntry = proposal()[1] as AuthorityEntry;
    const dropped: AuthorityEntry = {
      type: "mission_resource_access",
      resource: RES,
      actions: ["payments:journal.write"],
    };
    const altered: AuthorityEntry = {
      ...dropped,
      constraints: { terminal_when: [{ event_type: CLOSE_EVENT }] },
    };
    const added: AuthorityEntry = {
      ...dropped,
      constraints: {
        terminal_when: [
          { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY },
          { event_type: AUDIT_EVENT },
        ],
      },
    };
    expect(isSubsetEntry(dropped, parentEntry)).toBe(false);
    expect(isSubsetEntry(altered, parentEntry)).toBe(false); // discharge_authority removed
    expect(isSubsetEntry(added, parentEntry)).toBe(true);
  });

  it("fails closed when a discharge_authority value maps to nothing, at approval and at child creation", () => {
    // No policy configured at all: the condition cannot enter a record.
    const { kernel: unconfigured } = newKernel({});
    expect(() => approve(unconfigured)).toThrow(/maps to no discharge-authority mapping/);
    // A condition with no selector needs a baseline mapping for its event type.
    const { kernel } = makeKernel();
    expect(() =>
      approve(kernel, [
        {
          type: "mission_resource_access",
          resource: RES,
          actions: ["payments:journal.write"],
          constraints: { terminal_when: [{ event_type: "never-registered" }] },
        },
      ]),
    ).toThrow(/no baseline discharge-authority mapping/);
    // And at child creation, where a derived entry ADDS a condition after
    // activation: insertRecord is the single record funnel, so it is checked
    // there too, not only at initial approval.
    const parent = approve(kernel);
    expect(() =>
      createChildMission(kernel, {
        parentId: parent.id,
        intent: intent("Post journal entries for the child"),
        proposedAuthority: [
          {
            type: "mission_resource_access",
            resource: RES,
            actions: ["payments:journal.write"],
            constraints: {
              terminal_when: [
                { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY },
                { event_type: "unapproved-fallback", discharge_authority: "not-registered" },
              ],
            },
          },
        ],
        childActor: { sub: "sub-agent", sub_profile: "ai_agent" },
      }),
    ).toThrow(/maps to no discharge-authority mapping/);
  });
});

describe("the discharge latch: outcomes, versions, and visibility", () => {
  it("discharges the entry once: the Mission stays active, the entry stops deriving", () => {
    const { kernel, commits } = makeKernel();
    const record = approve(kernel);
    const s = selectorsFor(record);
    expect(kernel.effectiveAuthoritySet(record)).toHaveLength(2);

    const { record: after, result } = kernel.discharge(record.id, {
      authority: "svc:close-management",
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_type: s.event_type,
      event_id: "close-2026-q3",
    });
    expect(result).toEqual({
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_id: "close-2026-q3",
      outcome: "discharged",
      prior_version: 1,
      new_version: 2,
    });
    // No Mission-state transition: `state` is unchanged, `version` incremented.
    expect(after.state).toBe("active");
    expect(after.version).toBe(2);
    const commit = commits.at(-1);
    expect(commit?.prior_state).toBe("active");
    expect(commit?.state).toBe("active");
    expect(commit?.authority_changed).toBe(true);
    // The entry no longer derives; the other entry is untouched.
    expect(kernel.effectiveAuthoritySet(after).map((e) => e.actions)).toEqual([
      ["payments:invoice.read"],
    ]);
  });

  it("the Discharge Result pairs prior_version with new_version, on the first commit and on an event replay, and never carries current_version (@spec discharge#discharge-result, #705)", () => {
    const { kernel } = makeKernel();
    const record = approve(kernel);
    const s = selectorsFor(record);
    const request = {
      authority: "svc:close-management",
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_type: s.event_type,
      event_id: "close-705",
    };
    const first = kernel.discharge(record.id, request).result;
    expect(first).toMatchObject({ outcome: "discharged", prior_version: 1, new_version: 2 });
    expect(first).not.toHaveProperty("current_version");
    // The replayed event reports the versions the ORIGINAL commit produced,
    // read back from the event store under the same member names.
    const replay = kernel.discharge(record.id, request).result;
    expect(replay).toMatchObject({ outcome: "discharged", prior_version: 1, new_version: 2 });
    expect(replay).not.toHaveProperty("current_version");
    expect(kernel.get(record.id)?.version).toBe(2);
  });

  it("already_discharged for a sibling condition and for a different event_id, with no re-latch", () => {
    const { kernel } = makeKernel();
    const record = approve(kernel, [
      {
        type: "mission_resource_access",
        resource: RES,
        actions: ["payments:journal.write"],
        constraints: {
          terminal_when: [
            { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY },
            { event_type: AUDIT_EVENT },
          ],
        },
      },
    ]);
    const entry = record.authority_set[0] as AuthorityEntry;
    const digest = entryDigest(record.issuer, entry);
    const conditions = entry.constraints?.terminal_when ?? [];
    const first = conditions.find((c) => c.event_type === CLOSE_EVENT);
    const sibling = conditions.find((c) => c.event_type === AUDIT_EVENT);
    const base = { authority: "svc:close-management", entry_digest: digest };
    const one = kernel.discharge(record.id, {
      ...base,
      condition_digest: conditionDigest(first as never),
      event_type: CLOSE_EVENT,
      event_id: "occurrence-1",
    });
    expect(one.result.outcome).toBe("discharged");
    expect(one.record.version).toBe(2);

    // A SIBLING condition against the already-latched entry.
    const two = kernel.discharge(record.id, {
      ...base,
      condition_digest: conditionDigest(sibling as never),
      event_type: AUDIT_EVENT,
      event_id: "occurrence-2",
    });
    expect(two.result.outcome).toBe("already_discharged");
    expect(two.result.prior_version).toBe(2);
    expect(two.result.new_version).toBe(2);

    // The SAME condition under a different event_id.
    const three = kernel.discharge(record.id, {
      ...base,
      condition_digest: conditionDigest(first as never),
      event_type: CLOSE_EVENT,
      event_id: "occurrence-3",
    });
    expect(three.result.outcome).toBe("already_discharged");
    expect(kernel.get(record.id)?.version).toBe(2); // never incremented again
    expect(kernel.get(record.id)?.discharged).toHaveLength(1);
  });

  it("one entry_digest discharges every byte-identical entry as ONE transition", () => {
    const { kernel, commits } = makeKernel();
    const duplicate = proposal()[1] as AuthorityEntry;
    // Two byte-identical recorded entries (the equivalence class).
    const record = approve(kernel, [duplicate, duplicate]);
    expect(record.authority_set).toHaveLength(2);
    const s = selectorsFor(record);
    const before = commits.length;
    const { record: after } = kernel.discharge(record.id, {
      authority: "svc:close-management",
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_type: s.event_type,
      event_id: "close-dup",
    });
    expect(after.version).toBe(2); // exactly one increment
    expect(commits.length - before).toBe(1); // exactly one notification
    expect(after.discharged).toHaveLength(1);
    expect(kernel.effectiveAuthoritySet(after)).toEqual([]); // both entries gone
  });

  it("applies while suspended, and is a terminal_noop after a terminal state", () => {
    const { kernel } = makeKernel();
    const suspended = approve(kernel);
    const s = selectorsFor(suspended);
    kernel.transition(suspended.id, "suspend");
    const held = kernel.discharge(suspended.id, {
      authority: "svc:close-management",
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_type: s.event_type,
      event_id: "close-while-suspended",
    });
    expect(held.result.outcome).toBe("discharged");
    expect(held.record.state).toBe("suspended");
    expect(kernel.effectiveAuthoritySet(held.record).map((e) => e.actions)).toEqual([
      ["payments:invoice.read"],
    ]);

    const revoked = approve(kernel);
    const rs = selectorsFor(revoked);
    kernel.transition(revoked.id, "revoke");
    const noop = kernel.discharge(revoked.id, {
      authority: "svc:close-management",
      entry_digest: rs.entry_digest,
      condition_digest: rs.condition_digest,
      event_type: rs.event_type,
      event_id: "close-after-revoke",
    });
    expect(noop.result.outcome).toBe("terminal_noop");
    expect(noop.result.prior_version).toBe(noop.result.new_version);
    expect(kernel.get(revoked.id)?.discharged).toBeUndefined();
    expect(kernel.get(revoked.id)?.version).toBe(2); // the revoke's own increment only
  });

  it("gates derivation and refuses a Child Mission naming the discharged entry", () => {
    const { kernel } = makeKernel();
    const parent = approve(kernel);
    const s = selectorsFor(parent);
    // A child justified by the write entry, created while it still derives.
    const child = createChildMission(kernel, {
      parentId: parent.id,
      intent: intent("Post journal entries"),
      proposedAuthority: [
        {
          type: "mission_resource_access",
          resource: RES,
          actions: ["payments:journal.write"],
          constraints: { terminal_when: [{ event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY }] },
        },
      ],
      childActor: { sub: "sub-agent", sub_profile: "ai_agent" },
    });
    expect(kernel.gateDerivation(child.child.id).id).toBe(child.child.id);

    kernel.discharge(parent.id, {
      authority: "svc:close-management",
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_type: s.event_type,
      event_id: "close-child-prop",
    });

    // The parent's latch propagated entry-wise: the existing child can no longer
    // derive the discharged authority, even though both Missions stay active.
    const childAfter = kernel.get(child.child.id) as MissionRecord;
    expect(childAfter.state).toBe("active");
    expect(kernel.effectiveAuthoritySet(childAfter)).toEqual([]);
    expect(() => kernel.gateDerivation(childAfter.id)).toThrow(GateError);

    // And a NEW child naming the discharged entry is refused: child creation is
    // proven against the parent's EFFECTIVE set.
    expect(() =>
      createChildMission(kernel, {
        parentId: parent.id,
        intent: intent("Post journal entries after the close"),
        proposedAuthority: [
          {
            type: "mission_resource_access",
            resource: RES,
            actions: ["payments:journal.write"],
            constraints: { terminal_when: [{ event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY }] },
          },
        ],
        childActor: { sub: "sub-agent", sub_profile: "ai_agent" },
      }),
    ).toThrow(ChildDelegationError);
  });
});

// ---------------------------------------------------------------------------
// Propagation by recorded justification, downward only (#898 fix 2).
// ---------------------------------------------------------------------------

/** A ceiling admitting two child generations, so recursion is observable. */
const DEEP_CEILING: AuthorityEntry[] = [
  {
    type: "mission_resource_access",
    resource: RES,
    actions: ["payments:invoice.read", "payments:journal.write"],
    delegation: {
      max_depth: 1,
      children: {
        max_children: 5,
        max_child_depth: 2,
        allowed_child_actors: [{ sub: "sub-agent" }, { sub: "sub-agent-2" }],
      },
    },
  },
];

function deepKernel(): MissionKernel {
  const policy = { policy_version: "discharge-deep-v1", ceiling: DEEP_CEILING };
  return new MissionKernel({
    issuer: ISS,
    policy: policy as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(policy.ceiling, ["ap-agent"], ["bob"]),
    statusKey: {} as never,
    statusKid: "as-status",
    now: () => NOW,
    actorProfiles: aiAgents("sub-agent", "sub-agent-2"),
    dischargeAuthority: DISCHARGE_AUTHORITY,
  });
}

const CLOSE_CONDITION = { event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY };

/** One entry on RES for `actions`, completing on the close condition. */
const closing = (actions: string[]): AuthorityEntry => ({
  type: "mission_resource_access",
  resource: RES,
  actions,
  constraints: { terminal_when: [{ ...CLOSE_CONDITION }] },
});

/** Discharge the record entry carrying `action` on `record`, as the close authority. */
function dischargeEntry(kernel: MissionKernel, record: MissionRecord, action: string, eventId: string) {
  const s = selectorsFor(record, action);
  return kernel.discharge(record.id, {
    authority: "svc:close-management",
    entry_digest: s.entry_digest,
    condition_digest: s.condition_digest,
    event_type: s.event_type,
    event_id: eventId,
  });
}

describe("discharge propagation by recorded justification, downward only (#898 fix 2)", () => {
  it("reaches a child entry only through its recorded justification, never a parent entry with an identical condition", () => {
    const kernel = deepKernel();
    // E1 and E2 carry byte-identical conditions on the SAME resource.
    const parent = approve(kernel, [closing(["payments:invoice.read"]), closing(["payments:journal.write"])]);
    const [e1, e2] = parent.authority_set as [AuthorityEntry, AuthorityEntry];
    expect(conditionDigest(e1.constraints?.terminal_when?.[0] as never)).toBe(
      conditionDigest(e2.constraints?.terminal_when?.[0] as never),
    );
    // The child entry is a subset of E2 only, so E2 is its recorded justification.
    const child = createChildMission(kernel, {
      parentId: parent.id,
      intent: intent("Post journal entries"),
      proposedAuthority: [closing(["payments:journal.write"])],
      childActor: { sub: "sub-agent", sub_profile: "ai_agent" },
    }).child;
    const childEntry = child.authority_set[0] as AuthorityEntry;
    expect(isSubsetEntry(childEntry, e1)).toBe(false);
    expect(isSubsetEntry(childEntry, e2)).toBe(true);
    // A grandchild justified by the child's entry: recursion follows justification.
    const grandchild = createChildMission(kernel, {
      parentId: child.id,
      intent: intent("Post one journal entry"),
      proposedAuthority: [closing(["payments:journal.write"])],
      childActor: { sub: "sub-agent-2", sub_profile: "ai_agent" },
    }).child;

    // Discharging E1 fires the identical condition on the same resource, but
    // E1 justifies nothing in the child: neither descendant is reached.
    expect(dischargeEntry(kernel, parent, "payments:invoice.read", "close-e1").result.outcome).toBe(
      "discharged",
    );
    expect((kernel.get(child.id) as MissionRecord).discharged).toBeUndefined();
    expect((kernel.get(grandchild.id) as MissionRecord).discharged).toBeUndefined();
    expect(kernel.effectiveAuthoritySet(kernel.get(child.id) as MissionRecord)).toHaveLength(1);
    expect(kernel.gateDerivation(child.id).id).toBe(child.id);
    expect(kernel.gateDerivation(grandchild.id).id).toBe(grandchild.id);

    // Discharging E2, the recorded justification, reaches the child entry and,
    // recursively, the grandchild entry the discharge has already reached.
    dischargeEntry(kernel, parent, "payments:journal.write", "close-e2");
    const childAfter = kernel.get(child.id) as MissionRecord;
    expect(childAfter.discharged?.map((d) => d.entry_digest)).toEqual([entryDigest(ISS, childEntry)]);
    expect(kernel.effectiveAuthoritySet(childAfter)).toEqual([]);
    const grandAfter = kernel.get(grandchild.id) as MissionRecord;
    expect(grandAfter.discharged).toHaveLength(1);
    expect(kernel.effectiveAuthoritySet(grandAfter)).toEqual([]);
    // Observed at the derivation gate the token endpoint calls.
    expect(() => kernel.gateDerivation(child.id)).toThrow(GateError);
    expect(() => kernel.gateDerivation(grandchild.id)).toThrow(GateError);
  });

  it("never discharges a parent's or a sibling's entry because a child entry was discharged", () => {
    const kernel = deepKernel();
    const parent = approve(kernel, [closing(["payments:journal.write"])]);
    const spawn = (goal: string) =>
      createChildMission(kernel, {
        parentId: parent.id,
        intent: intent(goal),
        proposedAuthority: [closing(["payments:journal.write"])],
        childActor: { sub: "sub-agent", sub_profile: "ai_agent" },
      }).child;
    const first = spawn("Post the first ten journal entries");
    const sibling = spawn("Post the next ten journal entries");
    const parentVersion = (kernel.get(parent.id) as MissionRecord).version;
    const siblingVersion = (kernel.get(sibling.id) as MissionRecord).version;

    // The child completes ITS share of the work...
    expect(dischargeEntry(kernel, first, "payments:journal.write", "child-done").result.outcome).toBe(
      "discharged",
    );
    expect(kernel.effectiveAuthoritySet(kernel.get(first.id) as MissionRecord)).toEqual([]);
    // ...which completes neither the parent's entry nor the sibling's.
    const parentAfter = kernel.get(parent.id) as MissionRecord;
    const siblingAfter = kernel.get(sibling.id) as MissionRecord;
    expect(parentAfter.discharged).toBeUndefined();
    expect(parentAfter.version).toBe(parentVersion);
    expect(kernel.effectiveAuthoritySet(parentAfter)).toHaveLength(1);
    expect(siblingAfter.discharged).toBeUndefined();
    expect(siblingAfter.version).toBe(siblingVersion);
    expect(kernel.effectiveAuthoritySet(siblingAfter)).toHaveLength(1);
    // Both still derive at the gate the token endpoint calls; the child does not.
    expect(kernel.gateDerivation(parent.id).id).toBe(parent.id);
    expect(kernel.gateDerivation(sibling.id).id).toBe(sibling.id);
    expect(() => kernel.gateDerivation(first.id)).toThrow(GateError);
  });
});

describe("a discharge decided while a lifecycle cannot be read (@spec mission-base#gating, discharge#discharge-commit, D1482, D1484 item 12)", () => {
  it("is refused unavailable, recording nothing, while the parent or the Mission itself cannot be read, never terminal_noop; once both read again the same occurrence discharges", () => {
    const kernel = deepKernel();
    const parent = approve(kernel, [closing(["payments:invoice.read"]), closing(["payments:journal.write"])]);
    const child = createChildMission(kernel, {
      parentId: parent.id,
      intent: intent("Post journal entries"),
      proposedAuthority: [closing(["payments:journal.write"])],
      childActor: { sub: "sub-agent", sub_profile: "ai_agent" },
    }).child;
    const setLifecycle = (id: string, state: string, termination: string | null) =>
      kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, termination, id);
    const row = (id: string) =>
      kernel.db.prepare("SELECT state, termination_json, version, discharged_json FROM missions WHERE id = ?").get(id);
    const occurrences = () => (kernel.db.prepare("SELECT COUNT(*) AS n FROM discharge_events").get() as { n: number }).n;
    const recorded = occurrences();
    const before = row(child.id);

    // The parent cannot be read: no ending is established, so none is acknowledged.
    setLifecycle(parent.id, "terminated", "{not json");
    // An authority the target does not authorize still learns nothing: not found, before the lifecycle.
    const s = selectorsFor(child, "payments:journal.write");
    expect(() =>
      kernel.discharge(child.id, {
        authority: "svc:unmapped-source",
        entry_digest: s.entry_digest,
        condition_digest: s.condition_digest,
        event_type: s.event_type,
        event_id: "close-unreadable",
      }),
    ).toThrow(DischargeNotFoundError);
    expect(() => dischargeEntry(kernel, child, "payments:journal.write", "close-unreadable")).toThrow(MissionStateUnavailableError);
    expect(row(child.id)).toEqual(before);
    expect(occurrences()).toBe(recorded);

    // The Mission's own stored lifecycle cannot be read.
    setLifecycle(parent.id, "active", null);
    setLifecycle(child.id, "terminated", "{not json");
    expect(() => dischargeEntry(kernel, child, "payments:journal.write", "close-unreadable")).toThrow(MissionStateUnavailableError);
    expect(occurrences()).toBe(recorded);

    // Both read again: the same occurrence is decided fresh and latches.
    setLifecycle(child.id, "active", null);
    expect(dischargeEntry(kernel, child, "payments:journal.write", "close-unreadable").result.outcome).toBe("discharged");
    expect((kernel.get(child.id) as MissionRecord).discharged?.map((d) => d.event_id)).toEqual(["close-unreadable"]);
    expect(occurrences()).toBe(recorded + 1);
  });
});

describe("a discharge propagated to a Child Mission whose lifecycle cannot be read (@spec discharge#discharge-commit, D1482, D1484 item 12)", () => {
  it("is refused unavailable as a whole, the parent's latch and the occurrence rolled back, never skipping the child as ended; once the child reads again the same occurrence latches parent and child", () => {
    const kernel = deepKernel();
    const parent = approve(kernel, [closing(["payments:invoice.read"]), closing(["payments:journal.write"])]);
    const child = createChildMission(kernel, {
      parentId: parent.id,
      intent: intent("Post journal entries"),
      proposedAuthority: [closing(["payments:journal.write"])],
      childActor: { sub: "sub-agent", sub_profile: "ai_agent" },
    }).child;
    const setLifecycle = (id: string, state: string, termination: string | null) =>
      kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, termination, id);
    const row = (id: string) =>
      kernel.db.prepare("SELECT state, termination_json, version, discharged_json FROM missions WHERE id = ?").get(id);
    const occurrences = () => (kernel.db.prepare("SELECT COUNT(*) AS n FROM discharge_events").get() as { n: number }).n;
    const recorded = occurrences();
    const parentBefore = row(parent.id);

    setLifecycle(child.id, "terminated", "{not json");
    expect(() => dischargeEntry(kernel, parent, "payments:journal.write", "close-child-unreadable")).toThrow(MissionStateUnavailableError);
    expect(row(parent.id)).toEqual(parentBefore);
    expect(occurrences()).toBe(recorded);

    setLifecycle(child.id, "active", null);
    expect(dischargeEntry(kernel, parent, "payments:journal.write", "close-child-unreadable").result.outcome).toBe("discharged");
    expect((kernel.get(parent.id) as MissionRecord).discharged?.map((d) => d.event_id)).toEqual(["close-child-unreadable"]);
    expect((kernel.get(child.id) as MissionRecord).discharged?.map((d) => d.event_id)).toEqual(["close-child-unreadable"]);
    expect(kernel.effectiveAuthoritySet(kernel.get(child.id) as MissionRecord)).toEqual([]);
  });

  it("a Child Mission whose lifecycle cannot be read and holds no entry the discharge reaches blocks nothing: the parent latches and the child is untouched (D1484 item 12, re-check)", () => {
    const kernel = deepKernel();
    const parent = approve(kernel, [closing(["payments:invoice.read"]), closing(["payments:journal.write"])]);
    const child = createChildMission(kernel, {
      parentId: parent.id,
      intent: intent("Read invoices"),
      proposedAuthority: [closing(["payments:invoice.read"])],
      childActor: { sub: "sub-agent", sub_profile: "ai_agent" },
    }).child;
    kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run("terminated", "{not json", child.id);
    const row = (id: string) =>
      kernel.db.prepare("SELECT state, termination_json, version, discharged_json FROM missions WHERE id = ?").get(id);
    const childBefore = row(child.id);
    let decided: ReturnType<typeof dischargeEntry> | undefined;
    expect(() => {
      decided = dischargeEntry(kernel, parent, "payments:journal.write", "close-unrelated-child");
    }).not.toThrow();
    expect(decided?.result.outcome).toBe("discharged");
    expect((kernel.get(parent.id) as MissionRecord).discharged?.map((d) => d.event_id)).toEqual(["close-unrelated-child"]);
    expect(row(child.id)).toEqual(childBefore);
  });
});

describe("a discharge propagated past one level of Child Missions while a lifecycle cannot be read (@spec discharge#discharge-commit, D1484 item 12, D1486)", () => {
  const setLifecycle = (kernel: MissionKernel, id: string, state: string, termination: string | null) =>
    kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, termination, id);
  const row = (kernel: MissionKernel, id: string) =>
    kernel.db.prepare("SELECT state, termination_json, version, discharged_json FROM missions WHERE id = ?").get(id) as {
      version: number;
    };
  const occurrences = (kernel: MissionKernel) =>
    (kernel.db.prepare("SELECT COUNT(*) AS n FROM discharge_events").get() as { n: number }).n;
  const lineage = (kernel: MissionKernel, grandchildActions: string[]) => {
    const parent = approve(kernel, [closing(["payments:invoice.read"]), closing(["payments:journal.write"])]);
    const child = createChildMission(kernel, {
      parentId: parent.id,
      intent: intent("Read invoices and post journal entries"),
      proposedAuthority: [closing(["payments:invoice.read"]), closing(["payments:journal.write"])],
      childActor: { sub: "sub-agent", sub_profile: "ai_agent" },
    }).child;
    const grandchild = createChildMission(kernel, {
      parentId: child.id,
      intent: intent("One step of the close"),
      proposedAuthority: [closing(grandchildActions)],
      childActor: { sub: "sub-agent-2", sub_profile: "ai_agent" },
    }).child;
    return { parent, child, grandchild };
  };

  it("a grandchild that the discharge reaches through a readable child refuses it as a whole, nothing latched at any level and no occurrence; once the grandchild reads again the same occurrence latches each Mission exactly once, and a repeat replays it and changes nothing", () => {
    const kernel = deepKernel();
    const { parent, child, grandchild } = lineage(kernel, ["payments:journal.write"]);
    const ids = [parent.id, child.id, grandchild.id];
    const recorded = occurrences(kernel);
    setLifecycle(kernel, grandchild.id, "terminated", "{not json");
    const before = ids.map((id) => row(kernel, id));
    expect(() => dischargeEntry(kernel, parent, "payments:journal.write", "close-grandchild")).toThrow(MissionStateUnavailableError);
    expect(ids.map((id) => row(kernel, id))).toEqual(before);
    expect(occurrences(kernel)).toBe(recorded);

    setLifecycle(kernel, grandchild.id, "active", null);
    const readable = ids.map((id) => row(kernel, id));
    const first = dischargeEntry(kernel, parent, "payments:journal.write", "close-grandchild").result;
    expect(first.outcome).toBe("discharged");
    const after = ids.map((id) => row(kernel, id));
    for (const [i, id] of ids.entries()) {
      expect((kernel.get(id) as MissionRecord).discharged?.map((d) => d.event_id), id).toEqual(["close-grandchild"]);
      expect(after[i]?.version, id).toBe((readable[i]?.version as number) + 1);
    }
    expect(kernel.effectiveAuthoritySet(kernel.get(grandchild.id) as MissionRecord)).toEqual([]);
    expect(occurrences(kernel)).toBe(recorded + 1);

    // The same occurrence again replays its recorded result and changes nothing.
    expect(dischargeEntry(kernel, parent, "payments:journal.write", "close-grandchild").result).toEqual(first);
    expect(ids.map((id) => row(kernel, id))).toEqual(after);
    expect(occurrences(kernel)).toBe(recorded + 1);
  });

  it("a grandchild whose lifecycle cannot be read and holds nothing the discharge reaches blocks nothing: the parent and the child latch, and the grandchild is untouched", () => {
    const kernel = deepKernel();
    const { parent, child, grandchild } = lineage(kernel, ["payments:invoice.read"]);
    setLifecycle(kernel, grandchild.id, "terminated", "{not json");
    const grandchildBefore = row(kernel, grandchild.id);
    let decided: ReturnType<typeof dischargeEntry> | undefined;
    expect(() => {
      decided = dischargeEntry(kernel, parent, "payments:journal.write", "close-unrelated-grandchild");
    }).not.toThrow();
    expect(decided?.result.outcome).toBe("discharged");
    for (const id of [parent.id, child.id]) {
      expect((kernel.get(id) as MissionRecord).discharged?.map((d) => d.event_id), id).toEqual(["close-unrelated-grandchild"]);
    }
    expect(row(kernel, grandchild.id)).toEqual(grandchildBefore);
  });
});

describe("condition selector mapping for a projected entry (#898 fix 1)", () => {
  /** A + B carry the same condition; A is [read, write], B is [read]. */
  const siblings = (kernel: MissionKernel): MissionRecord =>
    approve(kernel, [closing(["payments:invoice.read", "payments:journal.write"]), closing(["payments:invoice.read"])]);

  it("maps a contained projection to the record entry it came from, never to a discharged sibling with the same bytes", () => {
    const { kernel } = makeKernel();
    const record = siblings(kernel);
    const [a, b] = record.authority_set as [AuthorityEntry, AuthorityEntry];
    // B completes; then A's write action is contained, so A's remaining
    // projection has exactly B's original bytes.
    kernel.discharge(record.id, {
      authority: "svc:close-management",
      entry_digest: entryDigest(ISS, b),
      condition_digest: conditionDigest(CLOSE_CONDITION),
      event_type: CLOSE_EVENT,
      event_id: "close-b",
    });
    expect(kernel.dischargedEntryDigests(kernel.get(record.id) as MissionRecord)).toEqual([entryDigest(ISS, b)]);
    kernel.contain(record.id, {
      event: { type: "anomaly.detected", source: "svc:soc", observed_at: NOW.toISOString(), event_id: "contain-a-write" },
      remove: [{ resource: RES, actions: ["payments:journal.write"] }],
    });
    const fresh = kernel.get(record.id) as MissionRecord;
    // The token carried the whole approved set; its projection is A's live part.
    const projected = kernel.projectCredentialWithOrigin(fresh, fresh.authority_set);
    expect(projected).toHaveLength(1);
    expect(entryDigest(ISS, (projected[0] as { entry: AuthorityEntry }).entry)).toBe(entryDigest(ISS, b));
    const selectors = kernel.dischargeSelectorsFor(fresh, projected);
    expect(selectors.map((s) => [s.entry, s.condition])).toEqual([[0, 0]]);
    const selector = (selectors[0] as { selector: string }).selector;
    // The selector names A, the entry the projection was derived from...
    expect(kernel.dischargeSelectors.resolve(selector)).toEqual({
      mission_id: record.id,
      entry_digest: entryDigest(ISS, a),
      condition_digest: conditionDigest(CLOSE_CONDITION),
    });
    // ...so submitting it discharges A, which is still live.
    const { result } = kernel.discharge(record.id, {
      authority: "svc:close-management",
      condition_selector: selector,
      event_type: CLOSE_EVENT,
      event_id: "close-a",
    });
    expect(result.outcome).toBe("discharged");
    expect(kernel.effectiveAuthoritySet(kernel.get(record.id) as MissionRecord)).toEqual([]);
  });

  it("gives a projected entry folded from two different record entries no selector", () => {
    const { kernel } = makeKernel();
    const record = siblings(kernel);
    // A narrowed credential [read]: its intersection with A and with B is the
    // same fragment, so its origin is ambiguous.
    const projected = kernel.projectCredentialWithOrigin(record, [closing(["payments:invoice.read"])]);
    expect(projected).toHaveLength(1);
    expect((projected[0] as { origins: unknown[] }).origins).toHaveLength(2);
    expect(kernel.dischargeSelectorsFor(record, projected)).toEqual([]);
    // A credential carrying A's actions projects two distinct fragments, each
    // from one entry: [read, write] from A and [read] from B.
    const wide = kernel.projectCredentialWithOrigin(record, [
      closing(["payments:invoice.read", "payments:journal.write"]),
    ]);
    const targets = kernel
      .dischargeSelectorsFor(record, wide)
      .map((s) => [s.entry, kernel.dischargeSelectors.resolve(s.selector)?.entry_digest]);
    expect(targets).toEqual(
      record.authority_set.map((e, i) => [i, entryDigest(ISS, e)]),
    );
    expect(wide.map((p) => p.entry.actions)).toEqual([
      ["payments:invoice.read", "payments:journal.write"],
      ["payments:invoice.read"],
    ]);
  });
});

// ---------------------------------------------------------------------------
// The lifecycle endpoint, over real HTTP.
// ---------------------------------------------------------------------------

describe("review hardening: mapping pinning and terminal idempotency", () => {
  it("pins the approved mapping at record creation: a later policy edit never re-points who may discharge", () => {
    // A LIVE policy object the deployment later edits in place: "version 2"
    // re-points the selector at a different principal AFTER approval.
    const livePolicy: DischargeAuthorityPolicy = JSON.parse(JSON.stringify(DISCHARGE_AUTHORITY));
    const { kernel } = makeKernel({ dischargeAuthority: livePolicy });
    const record = approve(kernel);
    const s = selectorsFor(record);
    (livePolicy.policies as Record<string, DischargeAuthorityMapping>)[CLOSE_POLICY] = {
      mapping_id: "close-management",
      mapping_version: "2",
      event_types: [CLOSE_EVENT],
      principals: ["svc:intruder"],
    };
    // The principal the EDITED policy names may not discharge the
    // already-approved entry (premature authority retirement)...
    expect(() =>
      kernel.discharge(record.id, {
        authority: "svc:intruder",
        entry_digest: s.entry_digest,
        condition_digest: s.condition_digest,
        event_type: s.event_type,
        event_id: "pin-intruder-1",
      }),
    ).toThrow(DischargeNotFoundError);
    // ...and the pin retains the approved identifier, version, and content,
    // so the originally admitted principal still may.
    expect(kernel.dischargePins.find(record.id, s.entry_digest, s.condition_digest)).toMatchObject({
      mapping_id: "close-management",
      mapping_version: "1",
    });
    const { result } = kernel.discharge(record.id, {
      authority: "svc:close-management",
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_type: s.event_type,
      event_id: "pin-original-1",
    });
    expect(result.outcome).toBe("discharged");
  });

  it("terminal_noop records through the event store: same-fingerprint replay returns it, divergent re-assertion conflicts", () => {
    const { kernel } = makeKernel();
    const record = approve(kernel);
    const s = selectorsFor(record);
    kernel.transition(record.id, "revoke");
    const req = {
      authority: "svc:close-management",
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_type: s.event_type,
      event_id: "terminal-idem-1",
    };
    const first = kernel.discharge(record.id, { ...req });
    expect(first.result.outcome).toBe("terminal_noop");
    // Same tuple, same fingerprint (an at-least-once retry under a fresh
    // HTTP nonce lands here): the STORED outcome and versions, no rework.
    const replay = kernel.discharge(record.id, { ...req });
    expect(replay.result).toEqual(first.result);
    // Same tuple, different fingerprint: a divergent re-assertion of the
    // occurrence is a conflict, never a second terminal_noop.
    expect(() =>
      kernel.discharge(record.id, { ...req, evidence_ref: "https://evidence.test/divergent" }),
    ).toThrow(DischargeConflictError);
  });
});

// The Commitments draft's Test Vectors appendix: the issuer, the Approved
// Authority, and the entry commitment over its second entry, byte for byte.
const COMMITMENTS_VECTOR_ISS = "https://as.example.com";
const COMMITMENTS_VECTOR_AUTHORITY = [
  {
    type: "payment_initiation",
    actions: ["initiate", "status"],
    locations: ["https://pay.example.com"],
    instructedAmount: { currency: "EUR", amount: "123.50" },
  },
  { type: "account_information", actions: ["read"], locations: ["https://bank.example.com"] },
];
const COMMITMENTS_VECTOR_ENTRY_BYTES =
  '{"iss":"https://as.example.com","typ":"mission-authority-entry","value":{"actions":["read"],"locations":["https://bank.example.com"],"type":"account_information"}}';
const COMMITMENTS_VECTOR_ENTRY_COMMITMENT = "sha-256:ux5wiHfA9kf19LqMASpI4oRUiK-LogZ5twwjKC95WXE";

describe("the entry commitment the authorization server computes (@spec commitments#entry-commitment, #2095)", () => {
  it("reproduces the Commitments draft's entry commitment vector through the server's entryDigest: typ mission-authority-entry, iss the issuer, value the recorded entry (@spec commitments#entry-commitment, #2095)", () => {
    // The draft's canonical bytes digest to the draft's value, independent of
    // any canonicalizer.
    expect(`sha-256:${createHash("sha256").update(COMMITMENTS_VECTOR_ENTRY_BYTES, "utf8").digest("base64url")}`).toBe(
      COMMITMENTS_VECTOR_ENTRY_COMMITMENT,
    );
    // The function the server selects and cites entries with yields the same
    // value over the second entry, exactly as recorded.
    const second = COMMITMENTS_VECTOR_AUTHORITY[1] as unknown as AuthorityEntry;
    expect(entryDigest(COMMITMENTS_VECTOR_ISS, second)).toBe(COMMITMENTS_VECTOR_ENTRY_COMMITMENT);
    // The other entry, or the same entry under another issuer, commits differently.
    const first = COMMITMENTS_VECTOR_AUTHORITY[0] as unknown as AuthorityEntry;
    expect(entryDigest(COMMITMENTS_VECTOR_ISS, first)).not.toBe(COMMITMENTS_VECTOR_ENTRY_COMMITMENT);
    expect(entryDigest("https://other-as.example.com", second)).not.toBe(COMMITMENTS_VECTOR_ENTRY_COMMITMENT);
  });
});

const PORT = 14545;
const ISSUER = `http://localhost:${PORT}`;
/** A caller holding `mission_lifecycle` and NOTHING else. */
const LIFECYCLE_ONLY_TOKEN = "dev-lifecycle-only-token";
/** A caller holding `mission_discharge` that no condition's mapping admits. */
const UNMAPPED_SOURCE_TOKEN = "dev-unmapped-source-token";
/** A caller the mapping admits, holding `mission_discharge` through a grant list a test withdraws and restores. */
const WITHDRAWABLE_DISCHARGE_TOKEN = "dev-withdrawable-discharge-token";
const withdrawableDischargeScopes: string[] = [MISSION_DISCHARGE_SCOPE];
/**
 * Callers the mapping admits, each holding `mission_discharge` and the
 * `provenance` disclosure privilege: with the Status read grant covering every
 * Mission, without the read grant, and with a read grant whose coverage names
 * another client's Missions only (D1463).
 */
const AUDIT_DISCHARGE_TOKEN = "dev-audit-discharge-token";
const AUDIT_UNREAD_DISCHARGE_TOKEN = "dev-audit-unread-discharge-token";
const AUDIT_UNCOVERED_DISCHARGE_TOKEN = "dev-audit-uncovered-discharge-token";
const ENDPOINT_AUTHORITY: DischargeAuthorityPolicy = {
  policies: {
    [CLOSE_POLICY]: {
      mapping_id: "close-management",
      mapping_version: "1",
      event_types: [CLOSE_EVENT],
      // svc:console is the shipped dev token's principal; svc:lifecycle-only is
      // deliberately NOT admitted here either, so its refusal is attributable to
      // the missing SCOPE as well as to the mapping.
      principals: [
        "svc:console",
        "svc:withdrawable-discharger",
        "svc:audit-discharger",
        "svc:audit-unread-discharger",
        "svc:audit-uncovered-discharger",
      ],
    },
  },
};

let as: BuiltAs;
let server: Server;
let endpointApprovals = 0;

const endpointProposal = (): AuthorityEntry[] => [
  {
    type: "mission_resource_access",
    resource: CANONICAL_RESOURCE,
    actions: ["payments:invoice.read"],
  },
  {
    type: "mission_resource_access",
    resource: CANONICAL_RESOURCE,
    actions: ["payments:remittance.send"],
    constraints: { terminal_when: [{ event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY }] },
  },
];

const endpointIntent = () =>
  validateMissionIntent(
    JSON.stringify({
      goal: "Send remittances for the Q3 close",
      target_resources: [CANONICAL_RESOURCE],
      expires_at: EXPIRES_AT,
    }),
  );

function approveOnAs(entries: AuthorityEntry[] = endpointProposal()): MissionRecord {
  endpointApprovals += 1;
  return as.kernel.approve({
    intent: endpointIntent(),
    proposedAuthority: entries,
    subject: { iss: ISSUER, sub: "alice" },
    approver: { iss: ISSUER, sub: "bob" },
    clientId: "ap-agent",
    approvalEventId: `apev-dis-http-${endpointApprovals}`,
  });
}

/**
 * Each caller is a registered Lifecycle client at the advertised endpoint,
 * named as its former service-token principal: a deployment with the record
 * policy does not serve the development route (D1468).
 */
const CALLERS: ReadonlyArray<readonly [string, string]> = [
  [DEV_SERVICE_TOKEN, "svc:console"],
  [LIFECYCLE_ONLY_TOKEN, "svc:lifecycle-only"],
  [UNMAPPED_SOURCE_TOKEN, "svc:unmapped-source"],
  [WITHDRAWABLE_DISCHARGE_TOKEN, "svc:withdrawable-discharger"],
  [AUDIT_DISCHARGE_TOKEN, "svc:audit-discharger"],
  [AUDIT_UNREAD_DISCHARGE_TOKEN, "svc:audit-unread-discharger"],
  [AUDIT_UNCOVERED_DISCHARGE_TOKEN, "svc:audit-uncovered-discharger"],
];
const callerClients = new Map<string, LifecycleTestClient>();

const lifecycle = (
  missionId: string,
  body: unknown,
  token: string | null = DEV_SERVICE_TOKEN,
): Promise<Response> => {
  const client = token === null ? null : callerClients.get(token);
  if (client === undefined) throw new Error(`no Lifecycle client stands for ${token}`);
  return lifecycleAt(ISSUER, client, missionId, body);
};

let nonces = 0;
const freshNonce = (): string => `nonce-dis-${(nonces += 1)}`;

/** A well-formed discharge body for the completing entry of `record`. */
function dischargeBody(
  record: MissionRecord,
  over: Record<string, unknown> = {},
  action = "payments:remittance.send",
): Record<string, unknown> {
  const s = selectorsFor(record, action);
  return {
    operation: "discharge",
    mission_id: record.id,
    nonce: freshNonce(),
    entry_digest: s.entry_digest,
    condition_digest: s.condition_digest,
    event_type: s.event_type,
    event_id: `close-${record.id.slice(-6)}`,
    ...over,
  };
}

/** The decoded `discharge_result` of a 200 signed response. */
async function dischargeResultOf(res: Response): Promise<Record<string, unknown>> {
  const payload = decodeJwt(await res.text()) as Record<string, unknown>;
  return payload.discharge_result as Record<string, unknown>;
}

describe("the discharge operation on the lifecycle endpoint", () => {
  beforeAll(async () => {
    for (const [token, clientId] of CALLERS) callerClients.set(token, await newLifecycleClient(clientId));
    as = await buildAuthorizationServer({
      issuer: ISSUER,
      allowHeadlessAdjudication: true,
      dischargeAuthority: ENDPOINT_AUTHORITY,
      testClients: [...callerClients.values()].map((c) => c.metadata),
      // W2 (D1441): ap-agent reads its Missions by the signed GET at the
      // Mission Record endpoint, in place of the development Status route.
      missionRecords: {
        clients: [{ id: "ap-agent", scopes: ["mission:read"], audiences: [CANONICAL_RESOURCE] }],
        operators: [{ id: "discharge-stop", secret: crypto.randomUUID(), owners: ["ap-agent"] }],
      },
      // The owner reads its Missions' audience projection, which needs the
      // Status read grant beside its record grant (D1460 R-F1).
      // Each Lifecycle client holds the grants its former service token carried.
      lifecycleClientGrants: {
        "ap-agent": [MISSION_STATUS_SCOPE],
        "svc:console": [MISSION_LIFECYCLE_SCOPE, MISSION_RESUME_SCOPE, MISSION_DISCHARGE_SCOPE, MISSION_STATUS_SCOPE],
        "svc:lifecycle-only": [MISSION_LIFECYCLE_SCOPE],
        // Holds the discharge grant, but no condition's mapping admits it.
        "svc:unmapped-source": [MISSION_DISCHARGE_SCOPE],
        "svc:withdrawable-discharger": withdrawableDischargeScopes,
        "svc:audit-discharger": { grants: [MISSION_DISCHARGE_SCOPE, MISSION_STATUS_SCOPE], disclose: ["provenance"] },
        "svc:audit-unread-discharger": { grants: [MISSION_DISCHARGE_SCOPE], disclose: ["provenance"] },
        "svc:audit-uncovered-discharger": {
          grants: [MISSION_DISCHARGE_SCOPE, MISSION_STATUS_SCOPE],
          disclose: ["provenance"],
          missions: { clients: ["another-client"] },
        },
      },
    });
    server = as.provider.listen(PORT);
  });
  afterAll(() => {
    server?.close();
  });

  it("discharges over HTTP, returning the signed discharge_result beside `mission`", async () => {
    const record = approveOnAs();
    const s = selectorsFor(record, "payments:remittance.send");
    const body = dischargeBody(record);
    const res = await lifecycle(record.id, body);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/mission-status-response+jwt");
    expect(res.headers.get("cache-control")).toBe("no-store");
    const payload = decodeJwt(await res.text()) as Record<string, unknown>;
    expect(payload.discharge_result).toEqual({
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_id: body.event_id,
      outcome: "discharged",
      prior_version: 1,
      new_version: 2,
    });
    // A sibling of `mission`, which reports the UNCHANGED state and the new version.
    expect(payload.mission).toMatchObject({ id: record.id, state: "active", version: 2 });
    // @spec status#mission-status-response (#1682): the discharging client
    // holds no disclosure privilege, so the envelope omits `authority_hash`.
    expect(payload.mission).not.toHaveProperty("authority_hash");
    expect(payload.nonce).toBe(body.nonce);
    // @spec discharge#visibility — the discharged entry is omitted from the
    // audience-scoped authorization_details the Status surface returns.
    // W2 (D1441): the Mission's own client's signed read at the Mission
    // Record endpoint, naming the audience.
    const assertion = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: "ap-agent-auth" })
      .setIssuer("ap-agent")
      .setSubject("ap-agent")
      .setAudience(ISSUER)
      .setIssuedAt()
      .setExpirationTime("2m")
      .setJti(crypto.randomUUID())
      .sign(await importJWK(as.agentClientJwk as never, "ES256"));
    const endpointToken = await fetch(`${ISSUER}/token`, {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "client_credentials",
        resource: `${ISSUER}/missions`,
        scope: "mission:read",
        client_assertion: assertion,
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      }),
    });
    expect(endpointToken.status).toBe(200);
    const status = await fetch(`${ISSUER}/missions/${encodeURIComponent(record.id)}`, {
      headers: {
        authorization: `Bearer ${((await endpointToken.json()) as { access_token: string }).access_token}`,
        accept: "application/mission-status-response+jwt",
        "mission-nonce": crypto.randomUUID().replaceAll("-", ""),
        "mission-audience": CANONICAL_RESOURCE,
      },
    });
    const statusText = await status.text();
    expect(status.status, statusText).toBe(200);
    const details = (decodeJwt(statusText) as Record<string, unknown>).authorization_details as AuthorityEntry[];
    expect(details).toHaveLength(1);
    expect(details[0]?.actions).toEqual(["payments:invoice.read"]);
  });

  it("discloses authority_hash on a discharge envelope only to a caller whose Status read grant covers that Mission and who holds the provenance privilege: this deployment's disclosure policy, applied beside the discharge's own authorization, which admits all three callers (@spec status#mission-status-response, discharge#discharge-operation, D1463)", async () => {
    const cases = [
      [AUDIT_DISCHARGE_TOKEN, true],
      [AUDIT_UNREAD_DISCHARGE_TOKEN, false],
      [AUDIT_UNCOVERED_DISCHARGE_TOKEN, false],
    ] as const;
    for (const [token, disclosed] of cases) {
      const record = approveOnAs();
      const res = await lifecycle(record.id, dischargeBody(record), token);
      const text = await res.text();
      expect(res.status, `${token} ${text}`).toBe(200);
      const payload = decodeJwt(text) as Record<string, unknown>;
      expect((payload.discharge_result as { outcome?: unknown }).outcome, token).toBe("discharged");
      const mission = payload.mission as Record<string, unknown>;
      expect(mission.id, token).toBe(record.id);
      if (disclosed) expect(mission.authority_hash, token).toBe(record.authority_hash);
      else expect(Object.hasOwn(mission, "authority_hash"), token).toBe(false);
    }
  });

  it("signs the discharge envelope's sub as the acting party that discharged, never the Mission's own client (@spec status#lifecycle-authorization, status#mission-status-response, discharge#discharge-result, D1463)", async () => {
    for (const [token, principal] of [
      [DEV_SERVICE_TOKEN, "svc:console"],
      [AUDIT_DISCHARGE_TOKEN, "svc:audit-discharger"],
    ] as const) {
      const record = approveOnAs();
      expect(record.client_id).not.toBe(principal);
      const res = await lifecycle(record.id, dischargeBody(record), token);
      const text = await res.text();
      expect(res.status, `${token} ${text}`).toBe(200);
      const payload = decodeJwt(text) as Record<string, unknown>;
      expect((payload.discharge_result as { outcome?: unknown }).outcome, token).toBe("discharged");
      expect(payload.sub, token).toBe(principal);
      expect(payload.aud, token).toBe(principal);
    }
  });

  it("signs the entry commitment it selected with the Mission's issuer and identifier: the discharge_result verifies under the published Mission Status key beside mission.id and mission.issuer, and the same signature never verifies for another Mission sharing the commitment (@spec commitments#entry-commitment, #2095)", async () => {
    const record = approveOnAs();
    // A second Mission approving the same authority: its entry has the same
    // commitment, so the commitment alone does not name the Mission.
    const sibling = approveOnAs();
    const completing = (r: MissionRecord) =>
      r.authority_set.find((e) => e.actions.includes("payments:remittance.send")) as AuthorityEntry;
    const commitment = computeAnchor(AUTHORITY_ENTRY_TYP, record.issuer, completing(record) as unknown as JsonValue);
    expect(computeAnchor(AUTHORITY_ENTRY_TYP, sibling.issuer, completing(sibling) as unknown as JsonValue)).toBe(commitment);
    expect(sibling.id).not.toBe(record.id);

    const body = dischargeBody(record);
    expect(body.entry_digest).toBe(commitment);
    const res = await lifecycle(record.id, body);
    expect(res.status).toBe(200);
    const jws = await res.text();

    // The Status consumer procedure, under the AS's published key.
    const meta = (await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    const opts = {
      keys: createRemoteJWKSet(new URL(`${ISSUER}/jwks`)),
      algs: meta.mission_status_signing_alg_values_supported as string[],
      issuer: ISSUER,
      audience: "svc:console",
      nonce: body.nonce as string,
      missionId: record.id,
      now: Math.floor(Date.now() / 1000),
      statusKids: [TOPOLOGY.keys.asStatus.kid],
    };
    const verified = await verifyStatusResponse(jws, opts);
    // The signed object names the Mission's issuer and identifier together
    // with the entry commitment it selected.
    expect(record.issuer).toBe(ISSUER);
    expect(verified.iss).toBe(record.issuer);
    const mission = verified.mission as Record<string, unknown>;
    expect(mission.id).toBe(record.id);
    expect(mission.issuer).toBe(record.issuer);
    const result = verified.discharge_result as Record<string, unknown>;
    expect(result.entry_digest).toBe(commitment);
    expect(result.outcome).toBe("discharged");

    // The binding is the signature's: the same signature over the envelope
    // naming the sibling Mission does not verify.
    const [header, payload, signature] = jws.split(".") as [string, string, string];
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Record<string, unknown>;
    const retargeted = Buffer.from(
      JSON.stringify({ ...claims, mission: { ...(claims.mission as Record<string, unknown>), id: sibling.id } }),
      "utf8",
    ).toString("base64url");
    await expect(
      verifyStatusResponse(`${header}.${retargeted}.${signature}`, { ...opts, missionId: sibling.id }),
    ).rejects.toMatchObject({ check: "signature" });
  });

  it("mission_lifecycle does not imply mission_discharge", async () => {
    const record = approveOnAs();
    // The lifecycle-only caller CAN perform a state operation...
    const suspend = await lifecycle(
      record.id,
      { operation: "suspend", nonce: freshNonce() },
      LIFECYCLE_ONLY_TOKEN,
    );
    expect(suspend.status).toBe(200);
    // ...and is refused `discharge` with the endpoint's not-found body: the
    // grant is distinct and this token holds only the lifecycle one.
    const refused = await lifecycle(record.id, dischargeBody(record), LIFECYCLE_ONLY_TOKEN);
    expect(refused.status).toBe(404);
    expect(await refused.json()).toMatchObject({ error: "not_found" });
    expect(as.kernel.get(record.id)?.discharged).toBeUndefined();
    // An unauthenticated caller is refused `invalid_client` before any
    // Mission is read.
    const unauth = await lifecycle(record.id, dischargeBody(record), null);
    expect(unauth.status).toBe(400);
    expect(await unauth.json()).toMatchObject({ error: "invalid_client" });
  });

  it("collapses all six anti-oracle cases to one identical not_found body", async () => {
    const record = approveOnAs();
    const plain = approveOnAs([
      {
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions: ["payments:invoice.read"],
      },
    ]);
    const responses: Array<{ status: number; body: Record<string, unknown> }> = [];
    const collect = async (missionId: string, body: Record<string, unknown>): Promise<void> => {
      const res = await lifecycle(missionId, body);
      responses.push({ status: res.status, body: (await res.json()) as Record<string, unknown> });
    };
    // 1. unknown mission_id
    await collect("msn_does_not_exist", dischargeBody(record, { mission_id: "msn_does_not_exist" }));
    // 2. unknown entry_digest
    await collect(record.id, dischargeBody(record, { entry_digest: `sha-256:${"A".repeat(43)}` }));
    // 3. unknown condition_digest
    await collect(
      record.id,
      dischargeBody(record, { condition_digest: `sha-256:${"B".repeat(43)}` }),
    );
    // 4. an entry with no terminal_when (a real entry of a real Mission)
    await collect(
      plain.id,
      dischargeBody(record, {
        mission_id: plain.id,
        entry_digest: entryDigest(plain.issuer, plain.authority_set[0] as AuthorityEntry),
      }),
    );
    // 5. an event_type that does not match the condition condition_digest names
    await collect(record.id, dischargeBody(record, { event_type: "some-other-event" }));
    // 6. a caller not authorized FOR THAT TARGET: it holds the discharge scope,
    // but this condition's mapping admits a different principal.
    const otherPort = PORT + 1;
    const otherAs = await buildAuthorizationServer({
      issuer: `http://localhost:${otherPort}`,
      allowHeadlessAdjudication: true,
      dischargeAuthority: {
        policies: {
          [CLOSE_POLICY]: {
            mapping_id: "close-management",
            mapping_version: "1",
            event_types: [CLOSE_EVENT],
            principals: ["svc:someone-else"],
          },
        },
      },
    });
    const otherServer = otherAs.provider.listen(otherPort);
    try {
      // The other AS's own principals: its kernel refuses a principal of the
      // first AS's namespace (#829).
      const mission = otherAs.kernel.approve({
        intent: endpointIntent(),
        proposedAuthority: endpointProposal(),
        subject: { iss: `http://localhost:${otherPort}`, sub: "alice" },
        approver: { iss: `http://localhost:${otherPort}`, sub: "bob" },
        clientId: "ap-agent",
        approvalEventId: "apev-dis-unauth-target",
      });
      const unauthTarget = await fetch(
        `http://localhost:${otherPort}/missions/${mission.id}/lifecycle`,
        {
          method: "POST",
          headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
          body: JSON.stringify(dischargeBody(mission)),
        },
      );
      responses.push({
        status: unauthTarget.status,
        body: (await unauthTarget.json()) as Record<string, unknown>,
      });
      expect(otherAs.kernel.get(mission.id)?.discharged).toBeUndefined();
    } finally {
      otherServer.close();
    }

    expect(responses).toHaveLength(6);
    for (const r of responses) {
      expect(r.status).toBe(404);
      // Identical apart from the echoed nonce, which is the caller's own value.
      const { nonce, ...rest } = r.body;
      expect(nonce).toBeTypeOf("string");
      expect(rest).toEqual({
        error: "not_found",
        error_description: "Mission reference is not found or not visible.",
      });
    }
    // None of the six latched anything.
    expect(as.kernel.get(record.id)?.discharged).toBeUndefined();
  });

  it("checks the selectors before distinguishing a terminal Mission", async () => {
    const record = approveOnAs();
    const s = selectorsFor(record, "payments:remittance.send");
    // A revocation (reason revoked), committed in process (W2, D1441).
    as.kernel.transition(record.id, "revoke");
    // A terminal Mission with an UNKNOWN entry_digest must not answer
    // terminal_noop: that would make the terminal state a selector oracle.
    const unknownSelector = await lifecycle(
      record.id,
      dischargeBody(record, { entry_digest: `sha-256:${"C".repeat(43)}` }),
    );
    expect(unknownSelector.status).toBe(404);
    expect(await unknownSelector.json()).toMatchObject({ error: "not_found" });
    // With every selector resolving, the same terminal Mission answers
    // terminal_noop, with no transition and no version increment.
    const versionBefore = as.kernel.get(record.id)?.version;
    const res = await lifecycle(record.id, dischargeBody(record));
    expect(res.status).toBe(200);
    expect(await dischargeResultOf(res)).toMatchObject({
      outcome: "terminal_noop",
      entry_digest: s.entry_digest,
      prior_version: versionBefore,
      new_version: versionBefore,
    });
    expect(as.kernel.get(record.id)?.version).toBe(versionBefore);
    expect(as.kernel.get(record.id)?.discharged).toBeUndefined();
  });

  it("discharges a suspended Mission, and acknowledges already_discharged after it", async () => {
    const record = approveOnAs();
    await lifecycle(record.id, { operation: "suspend", nonce: freshNonce() });
    const res = await lifecycle(record.id, dischargeBody(record));
    expect(res.status).toBe(200);
    expect(await dischargeResultOf(res)).toMatchObject({
      outcome: "discharged",
      prior_version: 2,
      new_version: 3,
    });
    expect(as.kernel.get(record.id)?.state).toBe("suspended");
    expect(as.kernel.effectiveAuthoritySet(as.kernel.get(record.id) as MissionRecord)).toHaveLength(1);

    // A later delivery under a DIFFERENT event_id: already_discharged, no second
    // increment.
    const again = await lifecycle(
      record.id,
      dischargeBody(record, { event_id: "close-second-occurrence" }),
    );
    expect(again.status).toBe(200);
    expect(await dischargeResultOf(again)).toMatchObject({
      outcome: "already_discharged",
      prior_version: 3,
      new_version: 3,
    });
    expect(as.kernel.get(record.id)?.version).toBe(3);
  });

  /** D1484 item 12, D1486: the endpoint's 503 while a lifecycle the discharge depends on cannot be read. */
  const setLifecycleOnAs = (id: string, state: string, termination: string | null) =>
    as.kernel.db.prepare("UPDATE missions SET state = ?, termination_json = ? WHERE id = ?").run(state, termination, id);
  const lifecycleRowOnAs = (id: string) =>
    as.kernel.db.prepare("SELECT state, termination_json, version, discharged_json FROM missions WHERE id = ?").get(id) as {
      version: number;
    };

  it("answers a discharge 503 unavailable while the target's own lifecycle cannot be read, latching nothing, and a caller without the discharge grant the not-found response; the source's retry of the same occurrence, once it reads again, discharges it exactly once, and a repeat replays it (D1484 item 12, D1486)", async () => {
    const record = approveOnAs();
    const body = () => dischargeBody(record, { event_id: "close-own-unreadable" });
    setLifecycleOnAs(record.id, "terminated", "{not json");
    const before = lifecycleRowOnAs(record.id);
    try {
      const refused = await lifecycle(record.id, body());
      expect(refused.status).toBe(503);
      expect(((await refused.json()) as { error?: string }).error).toBe("unavailable");
      expect((await lifecycle(record.id, body(), LIFECYCLE_ONLY_TOKEN)).status).toBe(404);
      expect(lifecycleRowOnAs(record.id)).toEqual(before);
    } finally {
      setLifecycleOnAs(record.id, "active", null);
    }
    const retried = await lifecycle(record.id, body());
    expect(retried.status).toBe(200);
    const first = await dischargeResultOf(retried);
    expect(first).toMatchObject({ outcome: "discharged", prior_version: before.version, new_version: before.version + 1 });
    const after = lifecycleRowOnAs(record.id);
    expect(after.version).toBe(before.version + 1);
    const repeat = await lifecycle(record.id, body());
    expect(repeat.status).toBe(200);
    expect(await dischargeResultOf(repeat)).toEqual(first);
    expect(lifecycleRowOnAs(record.id)).toEqual(after);
  });

  it("answers a repeat of a discharged occurrence 503 unavailable, signing nothing, while the Mission's own lifecycle or its parent's cannot be read; once it reads again the repeat replays the recorded result (D1486 item 2)", async () => {
    const parent = approveOnAs();
    const child = createChildMission(as.kernel, {
      parentId: parent.id,
      intent: endpointIntent(),
      proposedAuthority: [endpointProposal()[1] as AuthorityEntry],
      childActor: { sub: "subagent-invoice-extractor", sub_profile: "ai_agent" },
    }).child;
    const body = () => dischargeBody(child, { event_id: "close-replay-unreadable" });
    const discharged = await lifecycle(child.id, body());
    expect(discharged.status).toBe(200);
    const first = await dischargeResultOf(discharged);
    expect(first).toMatchObject({ outcome: "discharged" });
    const rows = () => [parent.id, child.id].map(lifecycleRowOnAs);
    const after = rows();
    for (const [label, unreadable] of [
      ["its own lifecycle", child.id],
      ["its parent's lifecycle", parent.id],
    ] as const) {
      setLifecycleOnAs(unreadable, "terminated", "{not json");
      try {
        const refused = await lifecycle(child.id, body());
        expect(refused.status, label).toBe(503);
        expect(refused.headers.get("content-type"), label).not.toContain("mission-status-response+jwt");
        expect(((await refused.json()) as { error?: string }).error, label).toBe("unavailable");
      } finally {
        setLifecycleOnAs(unreadable, "active", null);
      }
      expect(rows(), label).toEqual(after);
    }
    const replayed = await lifecycle(child.id, body());
    expect(replayed.status).toBe(200);
    expect(await dischargeResultOf(replayed)).toEqual(first);
    expect(rows()).toEqual(after);
  });

  it("answers a discharge 503 unavailable while a Child Mission, or a grandchild behind a readable child, that it reaches cannot be read, latching nothing at any level; once each reads again the same occurrence latches parent, child and grandchild exactly once, and a repeat replays it (D1484 item 12, D1486)", async () => {
    const parent = approveOnAs();
    const reached = endpointProposal()[1] as AuthorityEntry;
    const descend = (parentId: string, sub: string) =>
      createChildMission(as.kernel, {
        parentId,
        intent: endpointIntent(),
        proposedAuthority: [reached],
        childActor: { sub, sub_profile: "ai_agent" },
      }).child;
    const child = descend(parent.id, "subagent-invoice-extractor");
    const grandchild = descend(child.id, "subagent-invoice-extractor");
    const ids = [parent.id, child.id, grandchild.id];
    const body = () => dischargeBody(parent, { event_id: "close-descendant-unreadable" });
    const before = ids.map(lifecycleRowOnAs);
    for (const unreadable of [child.id, grandchild.id]) {
      setLifecycleOnAs(unreadable, "terminated", "{not json");
      try {
        const refused = await lifecycle(parent.id, body());
        expect(refused.status, unreadable).toBe(503);
        expect(((await refused.json()) as { error?: string }).error, unreadable).toBe("unavailable");
      } finally {
        setLifecycleOnAs(unreadable, "active", null);
      }
      expect(ids.map(lifecycleRowOnAs), unreadable).toEqual(before);
    }
    const retried = await lifecycle(parent.id, body());
    expect(retried.status).toBe(200);
    const first = await dischargeResultOf(retried);
    expect(first).toMatchObject({ outcome: "discharged" });
    const after = ids.map(lifecycleRowOnAs);
    for (const [i, id] of ids.entries()) {
      expect(after[i]?.version, id).toBe((before[i]?.version as number) + 1);
      expect((as.kernel.get(id) as MissionRecord).discharged?.map((d) => d.event_id), id).toEqual(["close-descendant-unreadable"]);
    }
    const repeat = await lifecycle(parent.id, body());
    expect(repeat.status).toBe(200);
    expect(await dischargeResultOf(repeat)).toEqual(first);
    expect(ids.map(lifecycleRowOnAs)).toEqual(after);
  });

  it("discharges duplicate entries as one equivalence-class transition", async () => {
    const duplicate = endpointProposal()[1] as AuthorityEntry;
    const record = approveOnAs([duplicate, duplicate]);
    expect(record.authority_set).toHaveLength(2);
    const res = await lifecycle(record.id, dischargeBody(record));
    expect(res.status).toBe(200);
    expect(await dischargeResultOf(res)).toMatchObject({
      outcome: "discharged",
      prior_version: 1,
      new_version: 2,
    });
    const after = as.kernel.get(record.id) as MissionRecord;
    expect(after.version).toBe(2); // exactly one increment for the whole class
    expect(after.discharged).toHaveLength(1);
    expect(as.kernel.effectiveAuthoritySet(after)).toEqual([]);
  });

  it("replays an authorized retry whose observed_at has since aged past the admission window: the window is checked only for a request processed fresh (@spec status#lifecycle-processing, status#idempotency, #1535)", async () => {
    const record = approveOnAs();
    const start = as.kernel.nowDate().getTime();
    const clock = vi.spyOn(as.kernel, "nowDate").mockReturnValue(new Date(start));
    try {
      const body = dischargeBody(record, {
        observed_at: new Date(start - 24 * 60 * 60 * 1000 + 500).toISOString(),
      });
      const first = await lifecycle(record.id, body);
      const firstBytes = await first.text();
      expect(first.status, firstBytes).toBe(200);
      clock.mockReturnValue(new Date(start + 1000));
      const replay = await lifecycle(record.id, body);
      const replayBytes = await replay.text();
      expect(replay.status, replayBytes).toBe(200);
      expect(replayBytes).toBe(firstBytes);
      // The same members under a fresh nonce are processed fresh, and the
      // aged observed_at is now outside the window.
      const fresh = await lifecycle(record.id, { ...body, nonce: freshNonce() });
      expect(fresh.status).toBe(400);
      expect(await fresh.json()).toMatchObject({ error: "invalid_request" });
    } finally {
      clock.mockRestore();
    }
  });

  it("records the acting party with the latch it commits, once: a retransmission and an already_discharged repeat record nothing (D1480 KF3, reference audit policy)", async () => {
    const record = approveOnAs();
    const body = dischargeBody(record);
    expect((await lifecycle(record.id, body)).status).toBe(200);
    const attributed = [
      {
        version: record.version + 1,
        operation: "discharge",
        cause: "request",
        actingParty: { id: "svc:console", kind: "client" },
        committedAt: expect.any(String),
      },
    ];
    expect(as.kernel.transitionAttributions(record.id)).toEqual(attributed);
    expect((await lifecycle(record.id, body)).status).toBe(200);
    const repeat = await lifecycle(record.id, { ...dischargeBody(record), event_id: "close-repeat" });
    expect(repeat.status).toBe(200);
    expect((decodeJwt(await repeat.text()).discharge_result as { outcome?: unknown }).outcome).toBe("already_discharged");
    expect(as.kernel.transitionAttributions(record.id)).toEqual(attributed);
  });

  it("a discharge whose attribution cannot be recorded commits nothing: no latch, no version, no discharge event, no attribution; the retry commits both once (D1480 KF3)", async () => {
    const record = approveOnAs();
    const before = as.kernel.get(record.id) as MissionRecord;
    const dischargeEvents = (): number =>
      (as.kernel.db.prepare("SELECT COUNT(*) AS n FROM discharge_events WHERE mission_id = ?").get(record.id) as { n: number }).n;
    as.kernel.db.exec("CREATE TEMP TRIGGER test_refuse_discharge_attribution BEFORE INSERT ON mission_transition_attributions WHEN NEW.operation = 'discharge' BEGIN SELECT RAISE(ABORT, 'attribution fault'); END");
    let fired = false;
    try {
      const body = dischargeBody(record);
      const refused = await lifecycle(record.id, body);
      // The fault inside the latch's transaction is answered as the server's
      // own unavailability; the retry below shows it was the fault.
      expect({ status: refused.status, body: await refused.json() }).toEqual({
        status: 503,
        body: { error: "unavailable", error_description: "The authorization server cannot serve this request now.", nonce: body.nonce },
      });
      fired = true;
      expect(as.kernel.get(record.id)).toEqual(before);
      expect(dischargeEvents()).toBe(0);
      expect(as.kernel.transitionAttributions(record.id)).toEqual([]);
    } finally { as.kernel.db.exec("DROP TRIGGER test_refuse_discharge_attribution"); }
    expect(fired).toBe(true);
    const retry = await lifecycle(record.id, dischargeBody(record));
    expect(retry.status).toBe(200);
    expect((decodeJwt(await retry.text()).discharge_result as { outcome?: unknown }).outcome).toBe("discharged");
    expect(dischargeEvents()).toBe(1);
    expect(as.kernel.transitionAttributions(record.id)).toEqual([
      {
        version: before.version + 1,
        operation: "discharge",
        cause: "request",
        actingParty: { id: "svc:console", kind: "client" },
        committedAt: expect.any(String),
      },
    ]);
  });

  it("replays the stored signed response verbatim on a byte-identical retransmission", async () => {
    const record = approveOnAs();
    const body = dischargeBody(record);
    const first = await lifecycle(record.id, body);
    const firstJws = await first.text();
    const retransmit = await lifecycle(record.id, body);
    expect(retransmit.status).toBe(200);
    // The SAME signed response, byte for byte (not a re-signature).
    expect(await retransmit.text()).toBe(firstJws);
    expect(as.kernel.get(record.id)?.version).toBe(2); // executed once

    // The same nonce with a request that is not byte-identical is refused, never
    // answered with the unrelated original response.
    const divergent = await lifecycle(record.id, { ...body, event_id: "close-divergent" });
    expect(divergent.status).toBe(400);
    expect(await divergent.json()).toMatchObject({ error: "invalid_request", nonce: body.nonce });
    // The original response is still replayable (first writer wins).
    expect(await (await lifecycle(record.id, body)).text()).toBe(firstJws);
  });

  it("checks the discharge grant before deduplication: once the grant is withdrawn, the same-nonce retransmit gets the not-found response, not the replayed discharge, and it replays once the grant returns (@spec status#lifecycle-processing, #1535)", async () => {
    const record = approveOnAs();
    const body = dischargeBody(record);
    const first = await lifecycle(record.id, body, WITHDRAWABLE_DISCHARGE_TOKEN);
    expect(first.status).toBe(200);
    const firstJws = await first.text();
    // The discharge grant is withdrawn and the lifecycle grant given in its
    // place: the mapping still admits this caller, and mission_lifecycle never
    // implies discharge.
    const withdrawn = withdrawableDischargeScopes.splice(0, withdrawableDischargeScopes.length, MISSION_LIFECYCLE_SCOPE);
    try {
      const refused = await lifecycle(record.id, body, WITHDRAWABLE_DISCHARGE_TOKEN);
      expect(refused.status).toBe(404);
      expect(await refused.json()).toEqual({
        error: "not_found",
        error_description: "Mission reference is not found or not visible.",
        nonce: body.nonce,
      });
    } finally {
      withdrawableDischargeScopes.splice(0, withdrawableDischargeScopes.length, ...withdrawn);
    }
    const replay = await lifecycle(record.id, body, WITHDRAWABLE_DISCHARGE_TOKEN);
    expect(replay.status).toBe(200);
    expect(await replay.text()).toBe(firstJws);
  });

  it("authorizes the discharge target before deduplication: a mission_discharge holder outside the target's authority mapping is answered not_found on its first request and again on the same nonce with a different event_id, never invalid_request, and no retained response is written or changed (@spec status#lifecycle-processing, discharge#discharge-anti-oracle, #1535)", async () => {
    const record = approveOnAs();
    // A retained success of another caller for this Mission, which no refusal may touch.
    expect((await lifecycle(record.id, { operation: "suspend", nonce: freshNonce() })).status).toBe(200);
    const retainedResponses = (): unknown[] =>
      as.kernel.db.prepare("SELECT * FROM lifecycle_responses ORDER BY principal, mission_id, nonce").all();
    const retainedBefore = retainedResponses();
    const recordBefore = as.kernel.get(record.id);
    const body = dischargeBody(record);
    const first = await lifecycle(record.id, body, UNMAPPED_SOURCE_TOKEN);
    expect(first.status).toBe(404);
    const refusal = await first.json();
    expect(refusal).toEqual({
      error: "not_found",
      error_description: "Mission reference is not found or not visible.",
      nonce: body.nonce,
    });
    const divergent = await lifecycle(record.id, { ...body, event_id: "close-divergent" }, UNMAPPED_SOURCE_TOKEN);
    expect(divergent.status).toBe(404);
    expect(await divergent.json()).toEqual(refusal);
    expect(retainedResponses()).toEqual(retainedBefore);
    expect(as.kernel.get(record.id)).toEqual(recordBefore);
    expect(
      (
        as.kernel.db.prepare("SELECT COUNT(*) AS n FROM discharge_events WHERE mission_id = ?").get(record.id) as {
          n: number;
        }
      ).n,
    ).toBe(0);
  });

  it("validates the discharge's own members before its authorization: a bad grammar and an invalid target-form combination each get one byte-identical invalid_request for a caller without the grant, a caller outside the target's mapping, an authorized caller on an existing Mission and an unknown Mission, and the refusal reads no Mission (@spec discharge#discharge-anti-oracle, status#lifecycle-processing, #1535)", async () => {
    const record = approveOnAs();
    const before = as.kernel.get(record.id);
    const unknownId = "msn_unknown_0000000000000000000000";
    const malformed: Array<[string, Record<string, unknown>]> = [
      ["grammar", { event_id: "not a valid event id" }],
      // Beside the digest pair dischargeBody sends: both target forms at once.
      ["target-form combination", { condition_selector: "close-target" }],
    ];
    const callers: Array<[string, string]> = [
      [LIFECYCLE_ONLY_TOKEN, record.id],
      [UNMAPPED_SOURCE_TOKEN, record.id],
      [DEV_SERVICE_TOKEN, record.id],
      [DEV_SERVICE_TOKEN, unknownId],
    ];
    const read = vi.spyOn(as.kernel, "get");
    const authorize = vi.spyOn(as.kernel, "authorizeDischarge");
    try {
      for (const [kind, over] of malformed) {
        const nonce = freshNonce();
        const answers: Array<Record<string, unknown>> = [];
        for (const [token, missionId] of callers) {
          const res = await lifecycle(missionId, dischargeBody(record, { mission_id: missionId, nonce, ...over }), token);
          answers.push({
            status: res.status,
            contentType: res.headers.get("content-type"),
            cacheControl: res.headers.get("cache-control"),
            text: await res.text(),
          });
        }
        expect(answers[0]?.status, kind).toBe(400);
        expect(JSON.parse(answers[0]?.text as string)).toMatchObject({ error: "invalid_request", nonce });
        for (const answer of answers) expect(answer, kind).toEqual(answers[0]);
      }
      // The syntax path reads no Mission and reaches no target authorization.
      expect(read.mock.calls.filter(([id]) => id === record.id || id === unknownId)).toEqual([]);
      expect(authorize).not.toHaveBeenCalled();
    } finally {
      read.mockRestore();
      authorize.mockRestore();
    }
    expect(as.kernel.get(record.id)).toEqual(before);
  });

  it("retains nothing for a discharge refused on its syntax: the same nonce with well-formed members is then processed fresh, a discharge for an authorized caller and the not-found response for one outside the target's mapping, never a divergent retry (@spec discharge#discharge-anti-oracle, status#idempotency, #1535)", async () => {
    const record = approveOnAs();
    for (const [token, expected] of [
      [DEV_SERVICE_TOKEN, 200],
      [UNMAPPED_SOURCE_TOKEN, 404],
    ] as const) {
      const nonce = freshNonce();
      const malformed = await lifecycle(record.id, dischargeBody(record, { nonce, event_id: "not a valid event id" }), token);
      expect(malformed.status, token).toBe(400);
      const wellFormed = await lifecycle(record.id, dischargeBody(record, { nonce }), token);
      expect(wellFormed.status, token).toBe(expected);
      if (expected === 200) {
        expect((await dischargeResultOf(wellFormed)).outcome).toBe("discharged");
      } else {
        expect(await wellFormed.json()).toMatchObject({ error: "not_found", nonce });
      }
    }
  });

  it("replays a retained envelope signed before the migration byte for byte, and it verifies over those bytes with current_version before any reading normalizes it (#705 acceptance item 19)", async () => {
    const record = approveOnAs();
    const body = dischargeBody(record);
    const first = await lifecycle(record.id, body);
    expect(first.status).toBe(200);
    const [headerB64, payloadB64] = (await first.text()).split(".") as [string, string];
    const enc = (v: unknown) => Buffer.from(JSON.stringify(v), "utf8").toString("base64url");
    const current = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as Record<string, unknown>;
    const { new_version: newVersion, ...result } = current.discharge_result as Record<string, unknown>;
    expect(newVersion).toBe(2);
    // The envelope the AS signed for this exchange before the migration: the
    // same header and observation, its Discharge Result naming the
    // after-commit version `current_version`. It is the response retained
    // under this nonce, as the store keeps it.
    const legacyResult = { ...result, current_version: newVersion };
    const signingInput = `${headerB64}.${enc({ ...current, discharge_result: legacyResult })}`;
    const legacyJws = `${signingInput}.${as.kernel.statusSigner().sign(signingInput).toString("base64url")}`;
    const retained = as.kernel.db
      .prepare("UPDATE lifecycle_responses SET body = ? WHERE mission_id = ? AND nonce = ? AND state = 'final'")
      .run(legacyJws, record.id, body.nonce);
    expect(retained.changes).toBe(1);

    // A retransmission is answered with those exact bytes: never re-signed,
    // never rewritten into the current member name, and nothing re-executed.
    const retransmit = await lifecycle(record.id, body);
    expect(retransmit.status).toBe(200);
    const replayed = await retransmit.text();
    expect(replayed).toBe(legacyJws);
    expect(as.kernel.get(record.id)?.version).toBe(2);

    // The bytes verify under the AS's published key, by the Status consumer
    // procedure, with `current_version` as signed.
    const meta = (await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
    const opts = {
      keys: createRemoteJWKSet(new URL(`${ISSUER}/jwks`)),
      algs: meta.mission_status_signing_alg_values_supported as string[],
      issuer: ISSUER,
      audience: "svc:console",
      nonce: body.nonce as string,
      missionId: record.id,
      now: Math.floor(Date.now() / 1000),
      statusKids: [TOPOLOGY.keys.asStatus.kid],
    };
    const verified = await verifyStatusResponse(replayed, opts);
    expect(verified.discharge_result).toEqual({ ...result, prior_version: 1, current_version: 2 });
    expect(verified.discharge_result).not.toHaveProperty("new_version");
    // Normalizing first breaks the signature: the same payload rewritten to
    // `new_version` under the retained signature does not verify.
    const signature = replayed.split(".")[2];
    await expect(
      verifyStatusResponse(`${headerB64}.${enc({ ...current, discharge_result: { ...result, new_version: 2 } })}.${signature}`, opts),
    ).rejects.toMatchObject({ check: "signature" });
  });

  it("replays the event under a NEW nonce as a fresh envelope carrying the original versions", async () => {
    const record = approveOnAs();
    const body = dischargeBody(record, {
      evidence_ref: "https://close.example/q3",
      // Relative to the REAL clock: this HTTP harness runs on real time (no
      // injected `now`), and the endpoint bounds observed_at to +/- 24h of the
      // AS clock, so a hardcoded instant is a time bomb that arms as the wall
      // clock drifts past the window (it did: authored 2026-08-20, failing
      // from 2026-08-21).
      observed_at: new Date(Date.now() - 60_000).toISOString(),
    });
    const first = await lifecycle(record.id, body);
    expect(await dischargeResultOf(first)).toMatchObject({
      outcome: "discharged",
      prior_version: 1,
      new_version: 2,
    });

    // Same event tuple, same fingerprint, FRESH nonce: no state work, a new
    // envelope echoing the new nonce with the ORIGINAL versions.
    const replayNonce = freshNonce();
    const replay = await lifecycle(record.id, { ...body, nonce: replayNonce });
    expect(replay.status).toBe(200);
    const payload = decodeJwt(await replay.text()) as Record<string, unknown>;
    expect(payload.nonce).toBe(replayNonce);
    expect(payload.discharge_result).toMatchObject({
      outcome: "discharged",
      prior_version: 1,
      new_version: 2,
    });
    expect(as.kernel.get(record.id)?.version).toBe(2); // no re-latch

    // The same tuple with a DIFFERENT assertion fingerprint is a conflict.
    const conflict = await lifecycle(record.id, {
      ...body,
      nonce: freshNonce(),
      evidence_ref: "https://close.example/q3-amended",
    });
    expect(conflict.status).toBe(409);
    expect(await conflict.json()).toMatchObject({ error: "conflict" });
  });

  it("accepts the same event_id against a different target as an independent assertion", async () => {
    const one = approveOnAs();
    const two = approveOnAs();
    const shared = "close-fanout-2026-q3";
    const first = await lifecycle(one.id, dischargeBody(one, { event_id: shared }));
    const second = await lifecycle(two.id, dischargeBody(two, { event_id: shared }));
    expect(await dischargeResultOf(first)).toMatchObject({
      outcome: "discharged",
      event_id: shared,
    });
    expect(await dischargeResultOf(second)).toMatchObject({
      outcome: "discharged",
      event_id: shared,
    });
    expect(as.kernel.get(one.id)?.version).toBe(2);
    expect(as.kernel.get(two.id)?.version).toBe(2);
  });

  it("never dereferences evidence_ref and never lets an evidence member decide authorization", async () => {
    const record = approveOnAs();
    // Observe every outbound request this process makes while the discharge is
    // processed. A spy (rather than an unreachable host) is what actually proves
    // non-dereference: a fetch the handler never awaits, or awaits inside a
    // catch, would still be RECORDED here while leaving the response a prompt
    // 200. The AS runs in-process, so its own outbound calls are visible.
    const evidenceRef = "https://192.0.2.1/close-evidence.json";
    const original = globalThis.fetch;
    const requested: string[] = [];
    globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
      requested.push(typeof input === "string" ? input : input.toString());
      return original(input as never, init);
    }) as typeof fetch;
    let res: Response;
    try {
      res = await lifecycle(
        record.id,
        dischargeBody(record, {
          evidence_ref: evidenceRef,
          evidence_digest: `sha-256:${"D".repeat(43)}`,
        }),
      );
    } finally {
      globalThis.fetch = original;
    }
    expect(res.status).toBe(200);
    expect(await dischargeResultOf(res)).toMatchObject({ outcome: "discharged" });
    // Exactly one request: the test's own lifecycle POST. Nothing touched the
    // evidence reference.
    expect(requested.filter((u) => u.includes("192.0.2.1"))).toEqual([]);
    expect(requested).toEqual([`${ISSUER}${LIFECYCLE_ENDPOINT_PATH}`]);
    // And evidence cannot buy authorization: the same members presented by a
    // caller without the discharge grant are still refused.
    const other = approveOnAs();
    const refused = await lifecycle(
      other.id,
      dischargeBody(other, {
        evidence_ref: "https://192.0.2.1/close-evidence.json",
        evidence_digest: `sha-256:${"D".repeat(43)}`,
      }),
      LIFECYCLE_ONLY_TOKEN,
    );
    expect(refused.status).toBe(404);
    expect(as.kernel.get(other.id)?.discharged).toBeUndefined();
  });

  it("refuses a malformed discharge request without touching the latch", async () => {
    const record = approveOnAs();
    const cases: Array<[string, Record<string, unknown>]> = [
      ["bad event_id", dischargeBody(record, { event_id: "not a valid id!" })],
      ["unprefixed entry_digest", dischargeBody(record, { entry_digest: "deadbeef" })],
      ["reason carried", dischargeBody(record, { reason: "because" })],
      [
        "oversized evidence_ref",
        dischargeBody(record, { evidence_ref: `https://x.example/${"a".repeat(520)}` }),
      ],
      ["skewed observed_at", dischargeBody(record, { observed_at: daysFromNow(365) })],
    ];
    for (const [name, body] of cases) {
      const res = await lifecycle(record.id, body);
      expect(res.status, name).toBe(400);
      expect((await res.json()) as Record<string, unknown>, name).toMatchObject({
        error: "invalid_request",
      });
    }
    // A missing nonce is refused with NO nonce echoed.
    const noNonce = await lifecycle(record.id, { ...dischargeBody(record), nonce: undefined });
    expect(noNonce.status).toBe(400);
    const body = (await noNonce.json()) as Record<string, unknown>;
    expect(body.error).toBe("invalid_request");
    expect(body.nonce).toBeUndefined();
    expect(as.kernel.get(record.id)?.discharged).toBeUndefined();
  });

  it("commits atomically under a concurrency race: one discharged, one already_discharged, one increment", async () => {
    const record = approveOnAs();
    // Distinct nonces AND distinct event_ids, so neither idempotency store is
    // what serializes these: the monotonic latch is.
    const [a, b] = await Promise.all([
      lifecycle(record.id, dischargeBody(record, { event_id: "race-a" })),
      lifecycle(record.id, dischargeBody(record, { event_id: "race-b" })),
    ]);
    const outcomes = [
      (await dischargeResultOf(a as Response)).outcome,
      (await dischargeResultOf(b as Response)).outcome,
    ].sort();
    expect(outcomes).toEqual(["already_discharged", "discharged"]);
    const after = as.kernel.get(record.id) as MissionRecord;
    expect(after.version).toBe(2); // exactly one increment
    expect(after.discharged).toHaveLength(1); // exactly one latch
    expect(as.kernel.effectiveAuthoritySet(after).map((e) => e.actions)).toEqual([
      ["payments:invoice.read"],
    ]);
  });

  it("never authenticates an inherited Object.prototype name as a service token", async () => {
    const record = approveOnAs();
    for (const inherited of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
      // A record-policy deployment serves no development Lifecycle route.
      const res = await fetch(`${ISSUER}/missions/${record.id}/lifecycle`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": inherited },
        body: JSON.stringify(dischargeBody(record)),
      });
      expect(res.status, `x-service-token: ${inherited} on lifecycle`).toBe(404);
      // The template admin plane gates on the same registry via
      // requireServiceToken and must refuse identically.
      const tpl = await fetch(`${ISSUER}/templates`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-service-token": inherited },
        body: "{}",
      });
      expect(tpl.status, `x-service-token: ${inherited} on /templates`).toBe(401);
    }
    expect(as.kernel.get(record.id)?.discharged).toBeUndefined();
  });

  it("refuses malformed wire shapes as invalid_request, never a 500", async () => {
    const record = approveOnAs();
    const overrides: Array<Record<string, unknown>> = [
      { entry_digest: "sha-256:tooshort" }, // not 43 base64url chars
      { entry_digest: `sha-256:${"A".repeat(44)}` }, // one char too long
      { condition_digest: `sha-256:${"+".repeat(43)}` }, // base64, not base64url
      { observed_at: "Aug 20, 2026" }, // Date.parse-friendly, not RFC 3339
      { observed_at: "2026-08-20" }, // bare date, not RFC 3339 date-time
      // No offset, so not RFC 3339, yet inside the clock window: only the
      // syntax check refuses it.
      { observed_at: as.kernel.nowDate().toISOString().slice(0, 19) },
      { nonce: "" }, // an empty nonce is malformed, not absent
      { nonce: "n".repeat(256) }, // exceeds the documented 255-char bound
    ];
    for (const over of overrides) {
      const res = await lifecycle(record.id, dischargeBody(record, over));
      expect(res.status, JSON.stringify(over)).toBe(400);
      expect(((await res.json()) as Record<string, unknown>).error).toBe("invalid_request");
    }
    expect(as.kernel.get(record.id)?.discharged).toBeUndefined();
  });

  it("refuses an unrecognized operation invalid_request before the Mission lookup on a full deployment, the same for an unknown Mission (@spec status#mission-lifecycle-endpoint, #1183)", async () => {
    const record = approveOnAs();
    const body = { operation: "unadopted_extension", nonce: freshNonce() };
    const known = await lifecycle(record.id, body);
    const unknown = await lifecycle("msn_unknown_0000000000000000000000", body);
    expect(known.status).toBe(400);
    const knownBody = (await known.json()) as Record<string, unknown>;
    expect(knownBody.error).toBe("invalid_request");
    expect(unknown.status).toBe(400);
    expect(await unknown.json()).toEqual(knownBody);
    expect(as.kernel.get(record.id)?.state).toBe("active");
  });

  it("terminal_noop over HTTP is event-idempotent: fresh-nonce replay returns the stored outcome, divergent re-assertion conflicts", async () => {
    const record = approveOnAs();
    // A revocation (reason revoked), committed in process (W2, D1441).
    as.kernel.transition(record.id, "revoke");
    expect(as.kernel.get(record.id)?.termination?.reason).toBe("revoked");
    const body = dischargeBody(record);
    const first = await dischargeResultOf(await lifecycle(record.id, body));
    expect(first.outcome).toBe("terminal_noop");
    // An at-least-once sender's retry under a FRESH nonce: the stored
    // outcome with the original versions, not a second processing.
    const replay = await dischargeResultOf(await lifecycle(record.id, { ...body, nonce: freshNonce() }));
    expect(replay).toEqual(first);
    // The same tuple re-asserted with a different fingerprint: conflict.
    const divergent = await lifecycle(record.id, {
      ...body,
      nonce: freshNonce(),
      evidence_ref: "https://evidence.test/divergent",
    });
    expect(divergent.status).toBe(409);
    expect(await divergent.json()).toMatchObject({ error: "conflict" });
  });

  // -------------------------------------------------------------------------
  // Condition selectors (#898 fix 1), on the same endpoint.
  // -------------------------------------------------------------------------

  describe("condition selectors (#898 fix 1)", () => {
    /** The issuer's selector for the completing entry of `record`. */
    const selectorOf = (record: MissionRecord, action = "payments:remittance.send"): string => {
      const s = selectorsFor(record, action);
      return as.kernel.dischargeSelectors.selectorFor({
        mission_id: record.id,
        entry_digest: s.entry_digest,
        condition_digest: s.condition_digest,
      });
    };

    /** A selector-form discharge body for the completing entry of `record`. */
    const selectorBody = (
      record: MissionRecord,
      over: Record<string, unknown> = {},
    ): Record<string, unknown> => {
      const { entry_digest: _e, condition_digest: _c, ...rest } = dischargeBody(record);
      return { ...rest, condition_selector: selectorOf(record), ...over };
    };

    it("issues one selector per target, resolving to exactly that target, and discharges it", async () => {
      // Two entries carrying byte-identical conditions, plus a byte-identical
      // duplicate of the second: three record entries, two targets.
      const completing = (actions: string[]): AuthorityEntry => ({
        type: "mission_resource_access",
        resource: CANONICAL_RESOURCE,
        actions,
        constraints: { terminal_when: [{ event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY }] },
      });
      const record = approveOnAs([
        completing(["payments:invoice.read"]),
        completing(["payments:remittance.send"]),
        completing(["payments:remittance.send"]),
      ]);
      const issued = as.kernel.dischargeSelectorsFor(record, recordView(record));
      expect(issued.map((s) => [s.entry, s.condition])).toEqual([
        [0, 0],
        [1, 0],
        [2, 0],
      ]);
      const [read, send, duplicate] = issued.map((s) => s.selector);
      // Identical condition content on DIFFERENT targets: different selectors.
      expect(read).not.toBe(send);
      // The byte-identical duplicate is the same target: the same selector.
      expect(duplicate).toBe(send);
      // Asking again never mints a second selector for a target.
      expect(as.kernel.dischargeSelectorsFor(record, recordView(record)).map((s) => s.selector)).toEqual(
        [read, send, duplicate],
      );
      // Each selector resolves to exactly its own target.
      const sendSel = selectorsFor(record, "payments:remittance.send");
      expect(as.kernel.dischargeSelectors.resolve(send as string)).toEqual({
        mission_id: record.id,
        entry_digest: sendSel.entry_digest,
        condition_digest: sendSel.condition_digest,
      });
      expect(as.kernel.dischargeSelectors.resolve(read as string)?.entry_digest).toBe(
        entryDigest(record.issuer, record.authority_set[0] as AuthorityEntry),
      );
      // Discharging by the send selector latches the send target (and its
      // byte-identical duplicate, one equivalence class), never the read entry.
      const res = await lifecycle(record.id, selectorBody(record, { condition_selector: send }));
      expect(res.status).toBe(200);
      expect(await dischargeResultOf(res)).toMatchObject({ outcome: "discharged", new_version: 2 });
      const after = as.kernel.get(record.id) as MissionRecord;
      expect(after.discharged?.map((d) => d.entry_digest)).toEqual([sendSel.entry_digest]);
      expect(as.kernel.effectiveAuthoritySet(after).map((e) => e.actions)).toEqual([
        ["payments:invoice.read"],
      ]);
    });

    it("never derives a selector from the entry's content", () => {
      // Two Missions with byte-identical entries share entry and condition
      // digests; only the issuer-held random selector differs.
      const one = approveOnAs();
      const two = approveOnAs();
      const s1 = selectorsFor(one, "payments:remittance.send");
      const s2 = selectorsFor(two, "payments:remittance.send");
      expect(s1.entry_digest).toBe(s2.entry_digest);
      expect(s1.condition_digest).toBe(s2.condition_digest);
      const sel1 = selectorOf(one);
      const sel2 = selectorOf(two);
      expect(sel1).not.toBe(sel2);
      for (const sel of [sel1, sel2]) {
        expect(sel).toMatch(/^dcs_[A-Za-z0-9_-]{24}$/);
        // Nothing of either digest appears in it.
        expect(sel).not.toContain(s1.entry_digest.slice("sha-256:".length, 16));
        expect(sel).not.toContain(s1.condition_digest.slice("sha-256:".length, 16));
      }
      // A fresh issuer store minting for the SAME target yields a different
      // value: the selector is not a function of the target at all.
      const fresh = new DischargeSelectorStore(openStore(""));
      expect(
        fresh.selectorFor({ mission_id: one.id, entry_digest: s1.entry_digest, condition_digest: s1.condition_digest }),
      ).not.toBe(sel1);
    });

    it("keeps a selector resolvable after its target discharged, through a fresh-nonce event replay", async () => {
      const record = approveOnAs();
      const selector = selectorOf(record);
      // The target discharges by the DIGEST form.
      const original = dischargeBody(record);
      expect(await dischargeResultOf(await lifecycle(record.id, original))).toMatchObject({
        outcome: "discharged",
      });
      // The selector still resolves to the same target...
      expect(as.kernel.dischargeSelectors.resolve(selector)).toMatchObject({ mission_id: record.id });
      // ...so an at-least-once sender retrying the same occurrence by selector,
      // under a fresh nonce, recovers the stored result rather than not_found.
      const { entry_digest: _e, condition_digest: _c, ...rest } = original;
      const retry = await lifecycle(record.id, { ...rest, nonce: freshNonce(), condition_selector: selector });
      expect(retry.status).toBe(200);
      expect(await dischargeResultOf(retry)).toMatchObject({ outcome: "discharged", prior_version: 1, new_version: 2 });
    });

    it("refuses a request carrying both target forms, or neither, as invalid_request", async () => {
      const record = approveOnAs();
      const both = await lifecycle(record.id, { ...dischargeBody(record), condition_selector: selectorOf(record) });
      expect(both.status).toBe(400);
      expect(await both.json()).toMatchObject({ error: "invalid_request" });
      const { entry_digest: _e, condition_digest: _c, ...neitherBody } = dischargeBody(record);
      const neither = await lifecycle(record.id, neitherBody);
      expect(neither.status).toBe(400);
      expect(await neither.json()).toMatchObject({ error: "invalid_request" });
      // A selector beside only HALF the digest pair still carries both forms.
      const half = await lifecycle(record.id, {
        ...neitherBody,
        nonce: freshNonce(),
        condition_selector: selectorOf(record),
        entry_digest: selectorsFor(record, "payments:remittance.send").entry_digest,
      });
      expect(half.status).toBe(400);
      // A malformed selector is a request-shape failure too.
      const malformed = await lifecycle(record.id, selectorBody(record, { condition_selector: "bad selector!" }));
      expect(malformed.status).toBe(400);
      expect(as.kernel.get(record.id)?.discharged).toBeUndefined();
    });

    it("collapses an unresolvable selector, and one resolving outside the mission_id, into the identical not_found", async () => {
      const record = approveOnAs();
      const other = approveOnAs();
      const responses: Array<Record<string, unknown>> = [];
      // A well-formed selector that resolves to nothing.
      const unknown = await lifecycle(record.id, selectorBody(record, { condition_selector: "dcs_unknownSelector000000" }));
      expect(unknown.status).toBe(404);
      responses.push((await unknown.json()) as Record<string, unknown>);
      // A real selector of ANOTHER Mission, presented against this one.
      const elsewhere = await lifecycle(record.id, selectorBody(record, { condition_selector: selectorOf(other) }));
      expect(elsewhere.status).toBe(404);
      responses.push((await elsewhere.json()) as Record<string, unknown>);
      // A RESOLVING selector presented by a caller its target's mapping does
      // not admit: knowing a selector authorizes nothing.
      const unauthorized = await lifecycle(record.id, selectorBody(record), UNMAPPED_SOURCE_TOKEN);
      expect(unauthorized.status).toBe(404);
      responses.push((await unauthorized.json()) as Record<string, unknown>);
      // A digest-form unknown entry, for comparison.
      const digest = await lifecycle(record.id, dischargeBody(record, { entry_digest: `sha-256:${"D".repeat(43)}` }));
      expect(digest.status).toBe(404);
      responses.push((await digest.json()) as Record<string, unknown>);
      for (const body of responses) {
        const { nonce, ...rest } = body;
        expect(nonce).toBeTypeOf("string");
        expect(rest).toEqual({
          error: "not_found",
          error_description: "Mission reference is not found or not visible.",
        });
      }
      expect(as.kernel.get(record.id)?.discharged).toBeUndefined();
      expect(as.kernel.get(other.id)?.discharged).toBeUndefined();
    });

    it("shares one deduplication identity between the digest form and the selector form", async () => {
      const record = approveOnAs();
      const selector = selectorOf(record);
      // Selector form FIRST this time.
      const bySelector = selectorBody(record, { event_id: "close-shared-identity" });
      expect(await dischargeResultOf(await lifecycle(record.id, bySelector))).toMatchObject({
        outcome: "discharged",
        prior_version: 1,
        new_version: 2,
      });
      // The same occurrence in the DIGEST form is a replay, not a new assertion
      // (no already_discharged) and not a conflict.
      const byDigest = dischargeBody(record, { event_id: "close-shared-identity" });
      const replay = await lifecycle(record.id, byDigest);
      expect(replay.status).toBe(200);
      expect(await dischargeResultOf(replay)).toMatchObject({
        outcome: "discharged",
        prior_version: 1,
        new_version: 2,
      });
      expect(as.kernel.get(record.id)?.version).toBe(2);
      // And it is the SAME tuple: a divergent assertion in the other form conflicts.
      const divergent = await lifecycle(record.id, {
        ...byDigest,
        nonce: freshNonce(),
        evidence_ref: "https://close.example/divergent",
      });
      expect(divergent.status).toBe(409);
      expect(selector).toMatch(/^dcs_/);
    });

    it("never adds a digest to the result of a selector-form request", async () => {
      const record = approveOnAs();
      const body = selectorBody(record);
      const res = await lifecycle(record.id, body);
      expect(res.status).toBe(200);
      expect(await dischargeResultOf(res)).toEqual({
        condition_selector: body.condition_selector,
        event_id: body.event_id,
        outcome: "discharged",
        prior_version: 1,
        new_version: 2,
      });
    });

    it("echoes the current request's form on a fresh-nonce replay of a digest-form original", async () => {
      const record = approveOnAs();
      const original = dischargeBody(record, { event_id: "close-cross-form" });
      expect(await dischargeResultOf(await lifecycle(record.id, original))).toMatchObject({
        entry_digest: original.entry_digest,
        outcome: "discharged",
      });
      const { entry_digest: _e, condition_digest: _c, ...rest } = original;
      const retryNonce = freshNonce();
      const retry = await lifecycle(record.id, { ...rest, nonce: retryNonce, condition_selector: selectorOf(record) });
      expect(retry.status).toBe(200);
      const payload = decodeJwt(await retry.text()) as Record<string, unknown>;
      expect(payload.nonce).toBe(retryNonce);
      // The stored outcome and versions, with the SELECTOR echoed and no digest.
      expect(payload.discharge_result).toEqual({
        condition_selector: selectorOf(record),
        event_id: "close-cross-form",
        outcome: "discharged",
        prior_version: 1,
        new_version: 2,
      });
    });
  });
});

/**
 * @spec discharge#discharge-anti-oracle, status#lifecycle-processing,
 * status#mission-lifecycle-endpoint (D1468): at the advertised endpoint every
 * member is a form string, so a discharge member of the wrong JSON type, a JSON
 * null nonce and a body that is not an object reach the engine only on the
 * development route, which a deployment without the record policy serves.
 */
describe("the development route outside the record policy: member shapes only a JSON body carries (@spec discharge#discharge-anti-oracle, status#lifecycle-processing, #1535, D1468)", () => {
  let dev: SwitchedAs;
  let devApprovals = 0;
  beforeAll(async () => {
    dev = await startAs(ALL_PROVIDER_CAPABILITIES, {
      dischargeAuthority: ENDPOINT_AUTHORITY,
      serviceTokenPrincipals: {
        [LIFECYCLE_ONLY_TOKEN]: { principal_id: "svc:lifecycle-only", scopes: [MISSION_LIFECYCLE_SCOPE] },
        [UNMAPPED_SOURCE_TOKEN]: { principal_id: "svc:unmapped-source", scopes: [MISSION_DISCHARGE_SCOPE] },
      },
    });
  });
  afterAll(async () => {
    await dev?.close();
  });
  const approveDev = (): MissionRecord => {
    devApprovals += 1;
    return dev.as.kernel.approve({
      intent: endpointIntent(),
      proposedAuthority: endpointProposal(),
      subject: { iss: dev.issuer, sub: "alice" },
      approver: { iss: dev.issuer, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: `apev-dis-dev-${devApprovals}`,
    });
  };
  const devPost = (missionId: string, body: unknown, token = DEV_SERVICE_TOKEN): Promise<Response> =>
    fetch(`${dev.issuer}/missions/${missionId}/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": token },
      body: JSON.stringify(body),
    });

  it("refuses a discharge member of the wrong type with one byte-identical invalid_request for a caller without the grant, a caller outside the target's mapping, an authorized caller on an existing Mission and an unknown Mission, before its authorization, and the refusal reads no Mission", async () => {
    const record = approveDev();
    const before = dev.as.kernel.get(record.id);
    const unknownId = "msn_unknown_0000000000000000000000";
    const nonce = freshNonce();
    const callers: Array<[string, string]> = [
      [LIFECYCLE_ONLY_TOKEN, record.id],
      [UNMAPPED_SOURCE_TOKEN, record.id],
      [DEV_SERVICE_TOKEN, record.id],
      [DEV_SERVICE_TOKEN, unknownId],
    ];
    const read = vi.spyOn(dev.as.kernel, "get");
    const authorize = vi.spyOn(dev.as.kernel, "authorizeDischarge");
    try {
      const answers: Array<Record<string, unknown>> = [];
      for (const [token, missionId] of callers) {
        const res = await devPost(missionId, dischargeBody(record, { mission_id: missionId, nonce, event_type: 42 }), token);
        answers.push({
          status: res.status,
          contentType: res.headers.get("content-type"),
          cacheControl: res.headers.get("cache-control"),
          text: await res.text(),
        });
      }
      expect(answers[0]?.status).toBe(400);
      expect(JSON.parse(answers[0]?.text as string)).toMatchObject({ error: "invalid_request", nonce });
      for (const answer of answers) expect(answer).toEqual(answers[0]);
      expect(read.mock.calls.filter(([id]) => id === record.id || id === unknownId)).toEqual([]);
      expect(authorize).not.toHaveBeenCalled();
    } finally {
      read.mockRestore();
      authorize.mockRestore();
    }
    expect(dev.as.kernel.get(record.id)).toEqual(before);
  });

  it("refuses a JSON null nonce, and a valid-JSON body that is not an object, invalid_request, never a 500; the body that is not an object carries no operation and is refused before any Mission is read", async () => {
    const record = approveDev();
    const nullNonce = await devPost(record.id, dischargeBody(record, { nonce: null }));
    expect(nullNonce.status).toBe(400);
    expect(((await nullNonce.json()) as Record<string, unknown>).error).toBe("invalid_request");
    const read = vi.spyOn(dev.as.kernel, "get");
    try {
      const nullBody = await devPost(record.id, null);
      expect(nullBody.status).toBe(400);
      expect(await nullBody.json()).toMatchObject({ error: "invalid_request" });
      expect(read.mock.calls.filter(([id]) => id === record.id)).toEqual([]);
    } finally {
      read.mockRestore();
    }
    expect(dev.as.kernel.get(record.id)?.discharged).toBeUndefined();
  });

  it("records a discharge on the development route as the service principal its token names, never an authenticated client (D1480 KF3, reference audit policy)", async () => {
    const record = approveDev();
    const res = await devPost(record.id, dischargeBody(record));
    expect(res.status).toBe(200);
    expect(dev.as.kernel.transitionAttributions(record.id)).toEqual([
      {
        version: record.version + 1,
        operation: "discharge",
        cause: "request",
        actingParty: { id: "svc:console", kind: "service-principal" },
        committedAt: expect.any(String),
      },
    ]);
  });
});

/**
 * @spec control-plane#serialization (#844) — THE EXPIRY CLOCK AND THE DISCHARGE
 * OPERATION'S TRANSACTION.
 *
 * `handleDischarge` opens the operation's transaction and `kernel.discharge`
 * applies the expiry clock inside it, before its selector and conflict
 * refusals. A refused discharge against a Mission past its ceiling therefore
 * discovered the expiry, wrote it, and unwound it with the refusal, leaving the
 * Mission `active` with neither its transition nor its publication. The fix
 * materializes expiry OUTSIDE the operation's transaction, guarded on
 * existence so an unknown Mission still gets the one indistinguishable
 * not-found body. Its own AS carries a lifecycle-commit subscriber that
 * witnesses the publication.
 *
 * @spec status#lifecycle-processing (#1535), narrowly superseding D175 for
 * refusals decided during syntax validation or target authorization: such a
 * refusal is decided before deduplication, read-only, and commits no expiry,
 * schedule, discharge event, latch or nonce response, so it has nothing to
 * unwind. The effective expiry still governs authorization and issuance at
 * once; its persistence and publication wait for the next
 * expiry-materializing path (kernel.materializeExpiry below), not for any
 * read. Once an authorized request enters operation processing, D175 holds:
 * the expiry is materialized outside the operation's transaction, so a later
 * conflict or rollback cannot undo it.
 */
describe("discharge: a refused discharge keeps the expiry it discovered (#844)", () => {
  const EXPIRY_PORT = PORT + 3;
  const EXPIRY_ISSUER = `http://localhost:${EXPIRY_PORT}`;
  let expiryAs: BuiltAs;
  let expiryServer: Server;
  const commits: LifecycleCommit[] = [];
  let approvals = 0;

  beforeAll(async () => {
    expiryAs = await buildAuthorizationServer({
      issuer: EXPIRY_ISSUER,
      allowHeadlessAdjudication: true,
      dischargeAuthority: ENDPOINT_AUTHORITY,
      onLifecycleCommit: (commit) => commits.push(commit),
    });
    expiryServer = expiryAs.provider.listen(EXPIRY_PORT);
  });
  afterAll(() => {
    expiryServer?.close();
  });

  const approve = (): MissionRecord => {
    approvals += 1;
    return expiryAs.kernel.approve({
      intent: endpointIntent(),
      proposedAuthority: endpointProposal(),
      subject: { iss: EXPIRY_ISSUER, sub: "alice" },
      approver: { iss: EXPIRY_ISSUER, sub: "bob" },
      clientId: "ap-agent",
      approvalEventId: `apev-dis-expiry-${approvals}`,
    });
  };

  const post = (missionId: string, body: unknown): Promise<Response> =>
    fetch(`${EXPIRY_ISSUER}/missions/${missionId}/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-service-token": DEV_SERVICE_TOKEN },
      body: JSON.stringify(body),
    });

  // Past the ceiling without touching the clock: the expiry clock reads the
  // STORED `expires_at`, so moving it into the past is the same discovery a
  // Mission that simply ran out of time presents.
  const expireStored = (record: MissionRecord): void => {
    expiryAs.kernel.db
      .prepare("UPDATE missions SET expires_at = ? WHERE id = ?")
      .run("2020-01-01T00:00:00Z", record.id);
  };

  const eventRows = (missionId: string): number =>
    (
      expiryAs.kernel.db
        .prepare("SELECT COUNT(*) AS n FROM discharge_events WHERE mission_id = ?")
        .get(missionId) as { n: number }
    ).n;

  const responseShape = async (res: Response) => {
    const { nonce, ...rest } = (await res.json()) as Record<string, unknown>;
    return {
      status: res.status,
      contentType: res.headers.get("content-type"),
      cacheControl: res.headers.get("cache-control"),
      nonce,
      rest,
    };
  };

  it("a selector refusal on an expired Mission writes nothing; the next expiry-materializing path, here kernel.materializeExpiry, leaves it expired at version + 1, published once, latching nothing (#1535)", async () => {
    const record = approve();
    expireStored(record);
    commits.length = 0;
    const body = dischargeBody(record, { entry_digest: `sha-256:${"A".repeat(43)}` });

    const res = await post(record.id, body);
    expect(res.status).toBe(404);
    expect(await res.json()).toMatchObject({ error: "not_found" });
    // Refused before deduplication, read-only: no transition, no publication.
    expect(expiryAs.kernel.get(record.id)?.termination).toBeUndefined();
    expect(expiryAs.kernel.get(record.id)?.version).toBe(record.version);
    expect(commits).toHaveLength(0);

    // The expiry is the clock's; the next expiry-materializing path commits it.
    expiryAs.kernel.materializeExpiry(record.id);
    const after = expiryAs.kernel.get(record.id);
    expect(after?.termination?.reason).toBe("expired");
    expect(after?.version).toBe(record.version + 1);
    expect(after?.discharged).toBeUndefined();
    expect(eventRows(record.id)).toBe(0);
    expect(commits.map((c) => [c.state, c.termination?.reason])).toEqual([["terminated", "expired"]]);

    // The refusal claimed no success: a byte-identical retransmission is no 200.
    expect((await post(record.id, body)).status).not.toBe(200);
    // Refusing again under a fresh nonce materializes no second expiry.
    expect((await post(record.id, { ...body, nonce: freshNonce() })).status).toBe(404);
    expect(expiryAs.kernel.get(record.id)?.version).toBe(record.version + 1);
    expect(commits).toHaveLength(1);
  });

  it("a fingerprint conflict on an expired Mission keeps the expiry despite the 409", async () => {
    const record = approve();
    const body = dischargeBody(record);
    // A previously recorded event, so the divergent re-assertion below really
    // reaches the conflict branch.
    expect((await dischargeResultOf(await post(record.id, body))).outcome).toBe("discharged");
    const discharged = expiryAs.kernel.get(record.id) as MissionRecord;
    expireStored(record);
    commits.length = 0;

    const divergent = {
      ...body,
      nonce: freshNonce(),
      evidence_ref: "https://evidence.test/divergent",
    };
    const res = await post(record.id, divergent);
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ error: "conflict" });

    const after = expiryAs.kernel.get(record.id);
    expect(after?.termination?.reason).toBe("expired");
    expect(after?.version).toBe(discharged.version + 1);
    expect(commits.map((c) => [c.state, c.termination?.reason])).toEqual([["terminated", "expired"]]);

    // A second conflicting request transitions nothing further.
    expect((await post(record.id, { ...divergent, nonce: freshNonce() })).status).toBe(409);
    expect(expiryAs.kernel.get(record.id)?.version).toBe(discharged.version + 1);
    expect(commits).toHaveLength(1);
  });

  it("an unknown Mission and an expired known Mission with an unknown entry answer identically", async () => {
    const record = approve();
    expireStored(record);
    const unknownNonce = freshNonce();
    const knownNonce = freshNonce();

    const unknown = await responseShape(
      await post(
        "msn_does_not_exist",
        dischargeBody(record, { mission_id: "msn_does_not_exist", nonce: unknownNonce }),
      ),
    );
    const known = await responseShape(
      await post(
        record.id,
        dischargeBody(record, { entry_digest: `sha-256:${"C".repeat(43)}`, nonce: knownNonce }),
      ),
    );

    expect(unknown.status).toBe(404);
    expect(known.status).toBe(unknown.status);
    expect(known.contentType).toBe(unknown.contentType);
    expect(known.cacheControl).toBe(unknown.cacheControl);
    expect(known.rest).toEqual(unknown.rest);
    // Each nonce-bearing field follows the same rule: echoed by both, or neither.
    expect(known.nonce === undefined).toBe(unknown.nonce === undefined);
    if (unknown.nonce !== undefined) {
      expect(unknown.nonce).toBe(unknownNonce);
      expect(known.nonce).toBe(knownNonce);
    }
    // Refused before deduplication, read-only (#1535): the known Mission's row
    // is unchanged until an expiry-materializing path commits its expiry.
    expect(expiryAs.kernel.get(record.id)?.termination).toBeUndefined();
    expect(expiryAs.kernel.get(record.id)?.version).toBe(record.version);
  });

  it("valid selectors on an expired Mission: terminal_noop, the expiry committed once, exact replay unchanged", async () => {
    const record = approve();
    expireStored(record);
    commits.length = 0;
    const body = dischargeBody(record);

    const res = await post(record.id, body);
    expect(res.status).toBe(200);
    const bytes = await res.text();
    const result = (decodeJwt(bytes) as Record<string, unknown>).discharge_result as Record<
      string,
      unknown
    >;
    expect(result.outcome).toBe("terminal_noop");
    expect(result.prior_version).toBe(record.version + 1);
    expect(result.new_version).toBe(record.version + 1);

    const after = expiryAs.kernel.get(record.id);
    expect(after?.termination?.reason).toBe("expired");
    expect(after?.version).toBe(record.version + 1);
    expect(commits.map((c) => [c.state, c.termination?.reason])).toEqual([["terminated", "expired"]]);

    // A byte-identical retransmission replays the stored signed bytes verbatim.
    expect(await (await post(record.id, body)).text()).toBe(bytes);
    expect(commits).toHaveLength(1);
  });

  it("an injected failure inside the operation's transaction rolls the operation back and keeps the expiry", async () => {
    const record = approve();
    expireStored(record);
    commits.length = 0;
    const spy = vi.spyOn(expiryAs.kernel, "observeInCallerTx").mockImplementationOnce(() => {
      throw new Error("injected observation failure");
    });
    try {
      const res = await post(record.id, dischargeBody(record));
      expect(res.status).toBeGreaterThanOrEqual(500);
    } finally {
      spy.mockRestore();
    }

    const after = expiryAs.kernel.get(record.id);
    expect(after?.termination?.reason).toBe("expired");
    expect(after?.version).toBe(record.version + 1);
    // The operation's own write (its terminal_noop event row) rolled back.
    expect(eventRows(record.id)).toBe(0);
    expect(commits.map((c) => [c.state, c.termination?.reason])).toEqual([["terminated", "expired"]]);
  });

  it("an expiry-store failure answers no success and is never disguised as not-found", async () => {
    const record = approve();
    expireStored(record);
    const spy = vi.spyOn(expiryAs.kernel, "materializeExpiry").mockImplementationOnce(() => {
      throw new Error("injected expiry-store failure");
    });
    let res: Response;
    try {
      res = await post(record.id, dischargeBody(record));
    } finally {
      spy.mockRestore();
    }
    expect(res.status).toBeGreaterThanOrEqual(500);
    expect(await res.text()).not.toContain("not_found");
    expect(eventRows(record.id)).toBe(0);
  });
});

describe("a discharge during an expansion's deferred window (@spec expansion#reconciliation check 3, #1177)", () => {
  /** Both actions sit below the approval-authentication floor, so the Approver needs no login here. */
  const FLOOR = {
    policy_id: "discharge-expansion-test",
    deployment_scope: "this test's kernel",
    floors: [
      {
        id: "high-risk-authority",
        applies_to: ["irreversible_action" as const],
        approval_surface: "browser" as const,
        accepted_acr: ["mfa"],
        max_authentication_age_seconds: 300,
      },
    ],
    classification: [
      {
        type: "mission_resource_access",
        resource: RES,
        actions: {
          "payments:invoice.read": "consequential_read" as const,
          "payments:journal.write": "consequential_read" as const,
        },
      },
    ],
  };

  /** Open a deferred expansion of `predecessor` carrying `entries` (both of {@link proposal} by default), and approve it. */
  function openApproved(
    kernel: MissionKernel,
    predecessor: MissionRecord,
    n: number,
    entries: AuthorityEntry[] = proposal(),
  ): { store: ExpansionDeferralStore; code: string } {
    const store = new ExpansionDeferralStore(kernel, () => NOW, undefined, FLOOR);
    const pending = store.open({
      predecessorId: predecessor.id,
      intent: intent("Reconcile Q3 payables and post adjustments"),
      proposedAuthority: entries,
      clientId: "ap-agent",
      jkt: "jkt-discharge-expansion",
      creationRequestId: `crid-discharge-expansion-${n}`,
    });
    store.approve(pending.deferral_code, {
      approver: { iss: ISS, sub: "bob" },
      approvalEventId: `xapev-discharge-expansion-${n}`,
      approvedUntil: EXPIRES_AT,
    });
    return { store, code: pending.deferral_code };
  }

  const dischargeWrite = (kernel: MissionKernel, record: MissionRecord, eventId: string, vendor?: string) => {
    const s = vendor === undefined ? selectorsFor(record) : vendorSelectors(record, vendor);
    kernel.discharge(record.id, {
      authority: "svc:close-management",
      entry_digest: s.entry_digest,
      condition_digest: s.condition_digest,
      event_type: s.event_type,
      event_id: eventId,
    });
  };

  /** A write entry for one vendor, discharged when the Q3 close is finalized. */
  const vendorWrite = (vendors?: string[]): AuthorityEntry => ({
    type: "mission_resource_access",
    resource: RES,
    actions: ["payments:journal.write"],
    constraints: {
      ...(vendors ? { vendors } : {}),
      terminal_when: [{ event_type: CLOSE_EVENT, discharge_authority: CLOSE_POLICY }],
    },
  });
  const READ_ENTRY: AuthorityEntry = { type: "mission_resource_access", resource: RES, actions: ["payments:invoice.read"] };
  /** Two write entries that share their action and differ only in vendor. */
  const twoVendors = (): AuthorityEntry[] => [READ_ENTRY, vendorWrite(["acme"]), vendorWrite(["globex"])];

  /** The selectors of the write entry for `vendor`. */
  function vendorSelectors(record: MissionRecord, vendor: string) {
    const entry = record.authority_set.find(
      (e) => e.actions.includes("payments:journal.write") && e.constraints?.vendors?.includes(vendor),
    );
    if (!entry) throw new Error(`no write entry for ${vendor}`);
    const condition = entry.constraints?.terminal_when?.[0];
    if (!condition) throw new Error("entry carries no terminal_when");
    return {
      entry_digest: entryDigest(record.issuer, entry),
      condition_digest: conditionDigest(condition),
      event_type: condition.event_type,
    };
  }

  it("refuses the completion when a same-action entry with other constraints is discharged after adjudication, though another was discharged before", () => {
    const { kernel } = makeKernel();
    const predecessor = approve(kernel, twoVendors());
    expect(predecessor.authority_set.filter((e) => e.actions.includes("payments:journal.write"))).toHaveLength(2);
    dischargeWrite(kernel, predecessor, "close-acme-before", "acme");
    const { store, code } = openApproved(kernel, predecessor, 3, twoVendors());
    dischargeWrite(kernel, predecessor, "close-globex-after", "globex");
    const missionCountBefore = kernel.allMissions().length;
    expect(store.redeem(code)).toEqual({ error: "access_denied", status: "authority_restricted_since_approval" });
    expect(kernel.allMissions().length).toBe(missionCountBefore);
    expect(kernel.get(predecessor.id)?.termination).toBeUndefined();
  });

  it("completes when the successor carries only an entry whose constraints are disjoint from the one discharged after adjudication", () => {
    const { kernel } = makeKernel();
    const predecessor = approve(kernel, twoVendors());
    const { store, code } = openApproved(kernel, predecessor, 4, [READ_ENTRY, vendorWrite(["acme"])]);
    dischargeWrite(kernel, predecessor, "close-globex-disjoint", "globex");
    const out = store.redeem(code);
    expect("error" in out, JSON.stringify(out)).toBe(false);
    if ("error" in out) return;
    expect(out.successor.authority_set.find((e) => e.actions.includes("payments:journal.write"))?.constraints?.vendors).toEqual(["acme"]);
  });

  it("refuses the completion when the successor's entry is broader than, and so overlaps, the entry discharged after adjudication", () => {
    const { kernel } = makeKernel();
    const predecessor = approve(kernel, twoVendors());
    const { store, code } = openApproved(kernel, predecessor, 5, [READ_ENTRY, vendorWrite()]);
    dischargeWrite(kernel, predecessor, "close-globex-broader", "globex");
    expect(store.redeem(code)).toEqual({ error: "access_denied", status: "authority_restricted_since_approval" });
  });

  it("refuses the completion with access_denied and authority_restricted_since_approval when the successor carries an entry discharged after adjudication", () => {
    const { kernel } = makeKernel();
    const predecessor = approve(kernel);
    const { store, code } = openApproved(kernel, predecessor, 1);
    dischargeWrite(kernel, predecessor, "close-after-adjudication");
    const missionCountBefore = kernel.allMissions().length;
    expect(store.redeem(code)).toEqual({ error: "access_denied", status: "authority_restricted_since_approval" });
    expect(kernel.allMissions().length).toBe(missionCountBefore);
    expect(kernel.get(predecessor.id)?.state).toBe("active");
    expect(kernel.get(predecessor.id)?.termination).toBeUndefined();
  });

  it("completes when the entry was discharged before adjudication: the approval restores it", () => {
    const { kernel } = makeKernel();
    const predecessor = approve(kernel);
    dischargeWrite(kernel, predecessor, "close-before-adjudication");
    const { store, code } = openApproved(kernel, predecessor, 2);
    const out = store.redeem(code);
    expect("error" in out, JSON.stringify(out)).toBe(false);
    if ("error" in out) return;
    expect(out.successor.authority_set.some((e) => e.actions.includes("payments:journal.write"))).toBe(true);
    expect(kernel.get(predecessor.id)?.termination?.reason).toBe("superseded");
  });
});
