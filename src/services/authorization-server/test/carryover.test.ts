/**
 * @spec draft-mcguinness-oauth-mission-child-delegation (#carryover,
 * #carryover-manifest, #carryover-cas, #carryover-generations,
 * #carryover-no-reset, #carryover-records, #carryover-commit,
 * #carryover-evidence), expansion (#deferred-window, #successor-expiry,
 * #superseded-state)
 *
 * Child Mission Carryover, driven through the REAL deferred-expansion
 * completion transaction: preparation reserves identifiers and renders the
 * manifest, the approval event commits it, and completion re-enumerates the
 * whole old subtree, compare-and-sets every committed input, creates the
 * replacements, terminates the old subtree and retains the authenticated map.
 *
 * Each test is a FOCUSED witness of one failure or one invariant. Where a
 * refusal is expected the assertions are always three-part: the completion
 * fails, nothing partial survives (no successor, no replacement, the old
 * subtree untouched), and the reason is the one the spec names.
 */

import { canonicalize, type JsonValue } from "@mission/core";
import { DERIVATION_POLICY, TOPOLOGY } from "@mission/demo-data";
import { type Database, openStore, withTransaction } from "@mission/store";
import { compactVerify, type CryptoKey, generateKeyPair, jwtVerify } from "jose";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, beforeEach, afterEach, describe, expect, it } from "vitest";
import {
  type AuthorityEntry,
  type CarryoverConfig,
  type CarryoverExclusionPolicy,
  type CarryoverExternalStateAdapter,
  type CarryoverManifest,
  CARRYOVER_EVIDENCE_JWS_TYP,
  CARRYOVER_EVIDENCE_MEDIA_TYPE,
  CarryoverError,
  CarryoverRetrievalError,
  CarryoverStore,
  applyCarryoverInCallerTx,
  carryoverManifestHash,
  commitCarryoverManifest,
  createChildMission,
  createExpansion,
  decodeCarryoverEvidence,
  ExpansionDeferralError,
  ExpansionDeferralStore,
  type LifecycleCommit,
  MissionKernel,
  type MissionRecord,
  prepareCarryover,
  validateMissionIntent,
  verifyCarryoverEvidence,
} from "../src/index.js";
import { aiAgents } from "./actor-profiles.helper.js";
import { SwitchableRenewal } from "./renewal-forms.helper.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { FIXTURE_EXPIRES_AT, LATER_EXPIRES_AT } from "./relative-expiry.helper.js";

const ISS = "https://as.test";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const LEDGER = TOPOLOGY.resources.saas;
const ACTORS = aiAgents("child-a", "child-b", "child-c", "grandchild-a", "other-agent");
const PRED_EXP = FIXTURE_EXPIRES_AT;
const LATE_EXP = LATER_EXPIRES_AT;

const ALL_OR_NOTHING: CarryoverExclusionPolicy = { mode: "all_or_nothing" };
const DISCLOSED: CarryoverExclusionPolicy = {
  mode: "disclosed_exclusions",
  change_classes: ["state_changed", "record_missing", "unrendered_descendant", "fanout_occupancy_changed"],
  dependent_descendant_exclusion: true,
  unrendered_child_cascade: true,
};

const config = (over: Partial<CarryoverConfig> = {}): CarryoverConfig => ({
  enabled: true,
  maxRows: null,
  exclusionPolicy: ALL_OR_NOTHING,
  noApplicableExternalState: true,
  ...over,
});

/** A proposed entry restating the ceiling's Common Constraints. */
const proposed = (actions: string[]): AuthorityEntry[] => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions,
    constraints: { max_amount: { amount: "500.00", currency: "USD" }, vendors: ["acme"] },
  },
];

let key: CryptoKey;
let pubKey: CryptoKey;
let kernel: MissionKernel;
let commits: LifecycleCommit[];
let seq = 0;
let clock = new Date("2026-07-01T00:00:00Z");
let tmp: string | undefined;

const mkKernel = (
  over: {
    file?: string;
    onCommit?: (c: LifecycleCommit) => void;
    reconciliation?: { mappings?: Record<string, string> };
    entryAudiences?: () => readonly string[];
    renewal?: SwitchableRenewal;
    now?: () => Date;
  } = {},
): MissionKernel =>
  new MissionKernel({
    issuer: ISS,
    policy: DERIVATION_POLICY as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(
      DERIVATION_POLICY.ceiling,
      ["parent-agent"],
      ["bob"],
    ),
    statusKey: key,
    statusKid: "as-status",
    now: over.now ?? (() => clock),
    actorProfiles: ACTORS,
    ...(over.file ? { store: { file: over.file } } : {}),
    ...(over.reconciliation ? { authoritySourceReconciliation: over.reconciliation } : {}),
    ...(over.entryAudiences ? { entryAudiences: over.entryAudiences } : {}),
    ...(over.renewal ? { renewal: over.renewal.resolve } : {}),
    onLifecycleCommit: over.onCommit ?? ((c) => commits.push(c)),
  });

beforeAll(async () => {
  const pair = await generateKeyPair("ES256");
  key = pair.privateKey;
  pubKey = pair.publicKey;
});

beforeEach(() => {
  commits = [];
  clock = new Date("2026-07-01T00:00:00Z");
  kernel = mkKernel();
});

afterEach(() => {
  if (tmp) rmSync(tmp, { recursive: true, force: true });
  tmp = undefined;
});

const intentOf = (actions: string[], over: Record<string, unknown> = {}) =>
  validateMissionIntent(
    JSON.stringify({
      goal: "Pay Acme invoices",
      target_resources: [RESOURCE],
      expires_at: PRED_EXP,
      ...over,
    }),
  );

const approvePredecessor = (k: MissionKernel = kernel) =>
  k.approve({
    intent: intentOf(["payments:invoice.read"]),
    proposedAuthority: proposed(["payments:invoice.read", "payments:invoice.list"]),
    subject: { iss: ISS, sub: "alice" },
    approver: { iss: ISS, sub: "bob" },
    clientId: "parent-agent",
    approvalEventId: `apev-${seq++}`,
  });

const addChild = (
  parentId: string,
  actor: string,
  actions = ["payments:invoice.read"],
  k: MissionKernel = kernel,
) =>
  createChildMission(k, {
    parentId,
    intent: intentOf(actions),
    proposedAuthority: proposed(actions),
    childActor: { sub: actor, sub_profile: "ai_agent" },
  }).child;

/** The widened successor submission: the predecessor's actions plus the ledger. */
const widerIntent = (over: Record<string, unknown> = {}) =>
  validateMissionIntent(
    JSON.stringify({
      goal: "Pay Acme invoices and post the ledger",
      target_resources: [RESOURCE, LEDGER],
      expires_at: PRED_EXP,
      ...over,
    }),
  );

const widerProposal = (): AuthorityEntry[] => [
  ...proposed(["payments:invoice.read", "payments:invoice.list", "payments:vendor.read"]),
  { type: "mission_resource_access", resource: LEDGER, actions: ["ledger:vendor.read"], constraints: { vendors: ["acme"] } },
];

interface Run {
  store: ExpansionDeferralStore;
  code: string;
  approvalEventId: string;
}

/** Open and approve a deferred expansion carrying a prepared carryover plan. */
const openApproved = (
  predecessorId: string,
  over: {
    config?: CarryoverConfig;
    intent?: ReturnType<typeof widerIntent>;
    proposal?: AuthorityEntry[];
    store?: ExpansionDeferralStore;
  } = {},
): Run => {
  const store = over.store ?? new ExpansionDeferralStore(kernel, () => clock, over.config ?? config());
  const pending = store.open({
    predecessorId,
    intent: over.intent ?? widerIntent(),
    proposedAuthority: over.proposal ?? widerProposal(),
    clientId: "parent-agent",
    jkt: "jkt-test",
    creationRequestId: `crid-${seq++}`,
  });
  const approvalEventId = `xapev-${seq++}`;
  store.approve(pending.deferral_code, {
    approver: { iss: ISS, sub: "bob" },
    approvalEventId,
    approvedUntil: PRED_EXP,
  });
  return { store, code: pending.deferral_code, approvalEventId };
};

/** The committed manifest a run's deferral row holds. */
const manifestOf = (run: Run): CarryoverManifest =>
  JSON.parse(
    (
      run.store.db
        .prepare("SELECT carryover_manifest_json FROM expansion_deferrals WHERE deferral_code = ?")
        .get(run.code) as { carryover_manifest_json: string }
    ).carryover_manifest_json,
  ) as CarryoverManifest;

const redeem = (run: Run) => run.store.redeem(run.code);

describe("Child Mission Carryover (@spec child-delegation#carryover)", () => {
  it("carries an active leaf child under the successor with a fresh direct approval basis, the preserved budget and bare same-issuer correlation", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    const entry = manifest.entries.find((e) => e.child_id === child.id);
    expect(entry?.outcome).toBe("carry");
    // The proposed identifiers were RESERVED during preparation: the manifest
    // names them, and completion uses exactly those.
    const reservedSuccessor = manifest.successor.mission_id;
    const reservedReplacement = entry?.replacement?.replacement_id as string;
    expect(reservedSuccessor).toMatch(/^msn_/);
    expect(kernel.get(reservedSuccessor)).toBeUndefined();
    expect(kernel.get(reservedReplacement)).toBeUndefined();

    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    expect(out.successor.id).toBe(reservedSuccessor);
    const replacement = kernel.get(reservedReplacement) as MissionRecord;
    expect(replacement).toBeDefined();
    // A FRESH record with a `direct` basis and its own child-specific approval
    // event; the old child's parent and approval anchors are untouched.
    expect(replacement.approval_basis.type).toBe("direct");
    expect(replacement.approval_basis.activation?.approval_event_id).toBe(
      entry?.replacement?.approval_event_id,
    );
    expect(replacement.approval_basis.root_commitment).toBe(replacement.authority_hash);
    expect(replacement.parent?.id).toBe(out.successor.id);
    expect(replacement.client_id).toBe(child.client_id);
    // Bare same-issuer correlation in both directions, granting nothing.
    expect(replacement.related_to).toBe(child.id);
    expect(typeof replacement.related_to).toBe("string");
    const oldChild = kernel.get(child.id) as MissionRecord;
    expect(oldChild.termination?.reason).toBe("parent_terminated");
    expect(oldChild.termination?.carried_to).toBe(replacement.id);
    expect(oldChild.parent?.id).toBe(pred.id);
    expect(oldChild.approval_event_id).toBe(child.approval_event_id);
    // The derivation budget continues; it is not reset to a fresh counter.
    expect(replacement.derivation_limit).toBe(child.derivation_limit);
    expect(replacement.derivation_count).toBe(child.derivation_count);
  });

  it("gives a replacement the committed root of its rendered origin, and reconciles it from the committed manifest after a restart (@spec mission#authority-sources, #827)", () => {
    tmp = mkdtempSync(join(tmpdir(), "carryover-"));
    const file = join(tmp, "kernel.sqlite");
    const k1 = mkKernel({ file });
    const pred = approvePredecessor(k1);
    const child = addChild(pred.id, "child-a", ["payments:invoice.read"], k1);
    const run = openApproved(pred.id, { store: new ExpansionDeferralStore(k1, () => clock, config()) });
    const entry = manifestOf(run).entries.find((e) => e.child_id === child.id);
    expect(entry?.replacement?.authority_source_origin).toBe("old_child");
    const out = redeem(run);
    if ("error" in out) throw new Error(`carryover failed: ${JSON.stringify(out)}`);
    const replacementId = entry?.replacement?.replacement_id as string;
    const childRoot = k1.committedSourceBinding(child.id);
    expect(k1.committedSourceBinding(replacementId)).toEqual(childRoot);
    expect(k1.sourceBindings.basisOf(replacementId)).toBe("inherited");
    // An upgraded store whose rows predate bindings. The root rows are
    // mapped, the successor to a distinct root so the origin is observable;
    // the old child follows its parent, and the replacement its rendered
    // origin (the old child) as the committed manifest records it, not its
    // parent. The fixed clock gives every row one creation instant, so order
    // alone cannot sequence them.
    k1.db.prepare("DELETE FROM authority_source_bindings").run();
    k1.db.close();
    const k2 = mkKernel({
      file,
      reconciliation: { mappings: { [pred.id]: childRoot.rootId, [out.successor.id]: "successor-root" } },
    });
    try {
      expect(k2.committedSourceBinding(out.successor.id).rootId).toBe("successor-root");
      expect(k2.committedSourceBinding(replacementId)).toEqual(childRoot);
      expect(k2.sourceBindings.basisOf(replacementId)).toBe("reconciled");
    } finally {
      k2.db.close();
    }
  });

  it("cascades an uncovered child with a rendered reason and authenticates the complete map under the issuer's signing key", async () => {
    const pred = approvePredecessor();
    const covered = addChild(pred.id, "child-a", ["payments:invoice.read"]);
    const uncovered = addChild(pred.id, "child-b", ["payments:invoice.read", "payments:invoice.list"]);
    // The successor's own proposal reorders the predecessor's authority: it
    // widens onto the ledger but no longer restates `payments:invoice.list`, so
    // the second child is not a subset of its prospective parent's effective
    // set. The ordinary strict-subset proof, not a carryover-specific rule,
    // renders it a cascade.
    const run = openApproved(pred.id, {
      proposal: [
        ...proposed(["payments:invoice.read", "payments:vendor.read"]),
        {
          type: "mission_resource_access",
          resource: LEDGER,
          actions: ["ledger:vendor.read"],
          constraints: { vendors: ["acme"] },
        },
      ],
    });
    const manifest = manifestOf(run);
    expect(manifest.entries.find((e) => e.child_id === covered.id)?.outcome).toBe("carry");
    const uncoveredEntry = manifest.entries.find((e) => e.child_id === uncovered.id);
    expect(uncoveredEntry?.outcome).toBe("cascade");
    expect(uncoveredEntry?.reason).toBe("not_strict_subset");
    expect(uncoveredEntry?.replacement).toBeUndefined();
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const result = run.store.carryoverResultFor(run.code);
    expect(result).toBeDefined();
    if (!result) return;
    // The authenticated Carryover Evidence really verifies under the issuer's
    // published key, and its payload is the complete map.
    const verified = await compactVerify(result.evidence_jws, pubKey);
    const evidence = JSON.parse(Buffer.from(verified.payload).toString("utf8")) as ReturnType<
      typeof decodeCarryoverEvidence
    >;
    expect(evidence.manifest_hash).toBe(result.manifest_hash);
    expect(evidence.map).toHaveLength(manifest.entries.length);
    for (const id of [covered.id, uncovered.id]) {
      expect(evidence.map.some((r) => r.old_child.mission_id === id)).toBe(true);
    }
    // The rendered cascade produced no replacement and no `carried_to`.
    expect((kernel.get(uncovered.id) as MissionRecord).termination?.carried_to).toBeUndefined();
    expect(kernel.findChildren(out.successor.id)).toHaveLength(1);
    expect(
      evidence.map.find((r) => r.old_child.mission_id === uncovered.id && r.outcome === "excluded"),
    ).toMatchObject({
      reason: "not_strict_subset",
      terminal_state: "terminated",
      termination: { reason: "parent_terminated", parent: pred.id, origin: pred.id, origin_reason: "superseded" },
    });
    // The hash alone authenticates no approval: the retained manifest is the
    // approved object and its commitment recomputes over it.
    expect(carryoverManifestHash(ISS, result.manifest)).toBe(result.manifest_hash);
  });

  it("does not restore containment removed from the old child's effective set", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a", ["payments:invoice.read", "payments:invoice.list"]);
    kernel.contain(child.id, {
      event: {
        type: "anomaly.detected",
        source: "svc:soc",
        observed_at: clock.toISOString(),
        event_id: "ev-contain-1",
      },
      remove: [{ resource: RESOURCE, actions: ["payments:invoice.list"] }],
    });
    const run = openApproved(pred.id);
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const manifest = manifestOf(run);
    const replacementId = manifest.entries[0]?.replacement?.replacement_id as string;
    const replacement = kernel.get(replacementId) as MissionRecord;
    // The replacement's approved set is the RECHECKED EFFECTIVE set: the
    // contained action is gone, and no overlay reset restores it.
    const actions = replacement.authority_set.flatMap((e) => e.actions);
    expect(actions).toContain("payments:invoice.read");
    expect(actions).not.toContain("payments:invoice.list");
    expect(replacement.containment).toBeUndefined();
  });

  it("excludes a suspended child and never resumes it", () => {
    const pred = approvePredecessor();
    const suspended = addChild(pred.id, "child-a");
    const active = addChild(pred.id, "child-b");
    kernel.transition(suspended.id, "suspend");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    const suspendedEntry = manifest.entries.find((e) => e.child_id === suspended.id);
    expect(suspendedEntry?.outcome).toBe("cascade");
    expect(suspendedEntry?.reason).toBe("suspended_not_resumed");
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    // The suspended child is terminated, never restored to active, and gains no
    // `carried_to`; the active sibling carries.
    const after = kernel.get(suspended.id) as MissionRecord;
    expect(after.termination?.reason).toBe("parent_terminated");
    expect(after.termination?.carried_to).toBeUndefined();
    const activeEntry = manifest.entries.find((e) => e.child_id === active.id);
    expect(activeEntry?.outcome).toBe("carry");
    expect((kernel.get(active.id) as MissionRecord).termination?.carried_to).toBe(
      activeEntry?.replacement?.replacement_id,
    );
  });

  it("carries a grandchild under its replacement parent, never the root successor", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const grandchild = addChild(child.id, "grandchild-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    const childEntry = manifest.entries.find((e) => e.child_id === child.id);
    const grandEntry = manifest.entries.find((e) => e.child_id === grandchild.id);
    expect(childEntry?.outcome).toBe("carry");
    expect(grandEntry?.outcome).toBe("carry");
    // The deeper row's committed parent is its own replacement, not the successor.
    expect(grandEntry?.replacement?.parent.mission_id).toBe(
      childEntry?.replacement?.replacement_id,
    );
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const newChild = kernel.get(childEntry?.replacement?.replacement_id as string) as MissionRecord;
    const newGrand = kernel.get(grandEntry?.replacement?.replacement_id as string) as MissionRecord;
    expect(newChild.parent?.id).toBe(out.successor.id);
    expect(newChild.parent?.depth).toBe(1);
    expect(newGrand.parent?.id).toBe(newChild.id);
    expect(newGrand.parent?.depth).toBe(2);
    // The whole old subtree is terminal, each with exactly one terminal commit.
    expect((kernel.get(child.id) as MissionRecord).termination?.reason).toBe("parent_terminated");
    expect((kernel.get(grandchild.id) as MissionRecord).termination?.reason).toBe("parent_terminated");
    expect(commits.filter((c) => c.id === grandchild.id && c.termination?.reason === "parent_terminated")).toHaveLength(1);
  });

  it("excludes every dependent descendant of an excluded parent rather than attaching a replacement to a missing parent", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const grandchild = addChild(child.id, "grandchild-a");
    // Suspend the intermediate BEFORE rendering: it is rendered as a cascade,
    // and its descendant must be rendered as a dependent exclusion.
    kernel.transition(child.id, "suspend");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    expect(manifest.entries.find((e) => e.child_id === child.id)?.reason).toBe(
      "suspended_not_resumed",
    );
    const grandEntry = manifest.entries.find((e) => e.child_id === grandchild.id);
    expect(grandEntry?.outcome).toBe("cascade");
    expect(grandEntry?.reason).toBe("dependent_parent_excluded");
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    expect(kernel.findChildren(out.successor.id)).toHaveLength(0);
    expect((kernel.get(grandchild.id) as MissionRecord).termination?.reason).toBe("parent_terminated");
    expect((kernel.get(grandchild.id) as MissionRecord).termination?.carried_to).toBeUndefined();
  });

  it("recounts fan-out occupancy against the successor's own justifying entries as each carried generation is inserted", () => {
    const pred = approvePredecessor();
    const a = addChild(pred.id, "child-a");
    const b = addChild(pred.id, "child-b");
    const grand = addChild(a.id, "grandchild-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    expect(manifest.entries.filter((e) => e.outcome === "carry")).toHaveLength(3);
    // Rows are ordered by old `created_at`, then old identifier byte order: a
    // DISPLAY order, deliberately distinct from the generation order derivation
    // uses (the grandchild derives after its parent regardless of where it
    // sorts here).
    const display = [...manifest.entries].sort((x, y) =>
      x.created_at === y.created_at
        ? x.child_id < y.child_id
          ? -1
          : 1
        : x.created_at < y.created_at
          ? -1
          : 1,
    );
    expect(manifest.entries.map((e) => e.child_id)).toEqual(display.map((e) => e.child_id));
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    // Occupancy is counted in the SAME serialization domain: two direct
    // replacements under the successor, and the carried grandchild under its
    // own replacement parent, not under the successor.
    expect(kernel.findChildren(out.successor.id)).toHaveLength(2);
    const newA = kernel.get(
      manifest.entries.find((e) => e.child_id === a.id)?.replacement?.replacement_id as string,
    ) as MissionRecord;
    expect(kernel.findChildren(newA.id).map((c) => c.id)).toEqual([
      manifest.entries.find((e) => e.child_id === grand.id)?.replacement?.replacement_id,
    ]);
    // Each replacement records the fan-out it was admitted under.
    const evidence = out.carryover?.map.filter((r) => r.outcome === "carried");
    expect(evidence).toHaveLength(3);
    expect(kernel.findChildren(pred.id).every((c) => c.termination?.reason === "parent_terminated")).toBe(true);
    void b;
  });

  it("refuses to extend a carried child under a successor whose approved extension outlives the predecessor", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const store = new ExpansionDeferralStore(kernel, () => clock, config());
    const plan = prepareCarryover(kernel, store.carryover, {
      predecessorId: pred.id,
      successorIntent: widerIntent({ expires_at: LATE_EXP }),
      successorProposal: widerProposal(),
      config: config(),
    });
    expect(plan).toBeDefined();
    if (!plan) return;
    const approvalEventId = `xapev-${seq++}`;
    const committed = commitCarryoverManifest(plan, approvalEventId);
    const applied = withTransaction(kernel.db, () => {
      const res = createExpansion(kernel, {
        predecessorId: pred.id,
        intent: widerIntent({ expires_at: LATE_EXP }),
        proposedAuthority: widerProposal(),
        approver: { iss: ISS, sub: "bob" },
        approvalEventId,
        approvedUntil: LATE_EXP,
        // The disclosed, policy-permitted extension: the successor legitimately
        // outlives the predecessor.
        approvedExtensionUntil: LATE_EXP,
        successorId: committed.manifest.successor.mission_id,
      });
      return applyCarryoverInCallerTx(kernel, store.carryover, {
        planId: plan.plan_id,
        manifest: committed.manifest,
        manifestHash: committed.manifestHash,
        successor: res.successor,
        approver: { iss: ISS, sub: "bob" },
        expansionApprovalEventId: approvalEventId,
        directApproval: true,
        config: config(),
      });
    });
    const successor = kernel.get(committed.manifest.successor.mission_id) as MissionRecord;
    expect(Date.parse(successor.expires_at)).toBeGreaterThan(Date.parse(pred.expires_at));
    const replacement = applied.replacements[0] as MissionRecord;
    // The old child's own horizon binds: the successor's approved extension
    // does not reach the replacement.
    expect(replacement.expires_at).toBe(child.expires_at);
    expect(Date.parse(replacement.expires_at)).toBeLessThan(Date.parse(successor.expires_at));
  });

  it("refuses carryover under a successor whose stored basis type it does not recognize, the predecessor and child staying active (@spec mission#record-principal-members, #1932)", () => {
    // Commit an expansion successor and apply carryover in one transaction,
    // optionally rewriting the successor's stored basis type first.
    const run = (rewrite: boolean, directApproval = true) => {
      const pred = approvePredecessor();
      const child = addChild(pred.id, "child-a");
      const store = new ExpansionDeferralStore(kernel, () => clock, config());
      const plan = prepareCarryover(kernel, store.carryover, {
        predecessorId: pred.id,
        successorIntent: widerIntent(),
        successorProposal: widerProposal(),
        config: config(),
      });
      if (!plan) throw new Error("no carryover plan");
      const approvalEventId = `xapev-${seq++}`;
      const committed = commitCarryoverManifest(plan, approvalEventId);
      let error: unknown;
      try {
        withTransaction(kernel.db, () => {
          const res = createExpansion(kernel, {
            predecessorId: pred.id,
            intent: widerIntent(),
            proposedAuthority: widerProposal(),
            approver: { iss: ISS, sub: "bob" },
            approvalEventId,
            approvedUntil: PRED_EXP,
            successorId: committed.manifest.successor.mission_id,
          });
          if (rewrite) {
            kernel.db
              .prepare("UPDATE missions SET approval_basis_json = ? WHERE id = ?")
              .run(JSON.stringify({ ...res.successor.approval_basis, type: "x_quorum" }), res.successor.id);
          }
          return applyCarryoverInCallerTx(kernel, store.carryover, {
            planId: plan.plan_id,
            manifest: committed.manifest,
            manifestHash: committed.manifestHash,
            successor: kernel.get(res.successor.id) as MissionRecord,
            approver: { iss: ISS, sub: "bob" },
            expansionApprovalEventId: approvalEventId,
            directApproval,
            config: config(),
          });
        });
      } catch (e) {
        error = e;
      }
      return { pred, child, successorId: committed.manifest.successor.mission_id, error };
    };
    // The control: the same carryover under a direct successor commits and carries the child.
    const control = run(false);
    expect(control.error).toBeUndefined();
    expect((kernel.get(control.child.id) as MissionRecord).termination?.carried_to).toBeDefined();
    // Under an unrecognized basis type the carryover is refused, and the
    // whole transaction rolls back: no successor, the child not carried.
    const refused = run(true);
    expect(refused.error).toBeInstanceOf(CarryoverError);
    expect((refused.error as CarryoverError).code).toBe("approval_basis_not_direct");
    // #1936: the message names the successor's type, not a policy-adjudicated drawdown.
    expect((refused.error as Error).message).toMatch(/requires a direct successor; this successor's approval_basis\.type is 'x_quorum'/);
    expect((refused.error as Error).message).not.toMatch(/policy-adjudicated/);
    expect(kernel.get(refused.successorId)).toBeUndefined();
    expect(kernel.get(refused.pred.id)?.state).toBe("active");
    expect(kernel.get(refused.child.id)?.state).toBe("active");
    expect((kernel.get(refused.child.id) as MissionRecord).termination?.carried_to).toBeUndefined();
    // The other cause, no direct approval, keeps its own message and the same code.
    const undirected = run(false, false);
    expect((undirected.error as CarryoverError).code).toBe("approval_basis_not_direct");
    expect((undirected.error as Error).message).toMatch(/requires an authenticated direct approval; a policy-adjudicated drawdown/);
  });

  it("refuses a completion whose manifest hash does not match the approved commitment, creating nothing", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    // Tamper the committed hash: the manifest and its authenticated approval no
    // longer agree.
    run.store.db
      .prepare("UPDATE expansion_deferrals SET carryover_manifest_hash = ? WHERE deferral_code = ?")
      .run("sha-256:tampered", run.code);
    const out = redeem(run);
    expect(out).toEqual({ error: "access_denied" });
    expect(kernel.findChildren(pred.id).map((c) => c.state)).toEqual(["active"]);
    expect((kernel.get(child.id) as MissionRecord).termination?.carried_to).toBeUndefined();
    expect(kernel.get(pred.id)?.state).toBe("active");
    expect(commits.filter((c) => c.termination?.reason === "parent_terminated")).toHaveLength(0);
  });

  it("refuses a batch whose derivation counter moved after rendering with no lifecycle version bump", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    const entry = manifest.entries.find((e) => e.child_id === child.id);
    expect(entry?.derivation_count).toBe(0);
    // A derivation consumes the counter WITHOUT incrementing `version`, which
    // is exactly why a state/version compare-and-set alone is insufficient.
    kernel.gateDerivation(child.id);
    const moved = kernel.get(child.id) as MissionRecord;
    expect(moved.derivation_count).toBe(1);
    expect(moved.version).toBe(entry?.version);
    const out = redeem(run);
    expect(out).toEqual({ error: "access_denied" });
    expect((kernel.get(child.id) as MissionRecord).state).toBe("active");
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect(kernel.get(entry?.replacement?.replacement_id as string)).toBeUndefined();
  });

  it("refuses a batch whose fan-out occupancy moved after rendering", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    expect(manifest.entries.find((e) => e.child_id === child.id)?.child_occupancy).toBe(0);
    // A new occupant under a RENDERED row: its committed non-terminal child
    // occupancy no longer holds.
    addChild(child.id, "grandchild-a");
    const out = redeem(run);
    expect(out).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect((kernel.get(child.id) as MissionRecord).state).toBe("active");
  });

  it("refuses a batch when a rendered child was terminated after approval rather than treating it as an acceptable exclusion", () => {
    const pred = approvePredecessor();
    const a = addChild(pred.id, "child-a");
    const b = addChild(pred.id, "child-b");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    kernel.transition(a.id, "revoke");
    const out = redeem(run);
    expect(out).toEqual({ error: "access_denied" });
    // Under all-or-nothing the disappearance of a rendered row requires a fresh
    // approval; the surviving sibling is NOT carried on its own.
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect((kernel.get(b.id) as MissionRecord).state).toBe("active");
    expect((kernel.get(a.id) as MissionRecord).termination?.reason).toBe("revoked");
  });

  it("refuses a batch when a grandchild was inserted after approval, so no unrendered descendant is silently carried", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    const inserted = addChild(child.id, "grandchild-a");
    expect(manifest.entries.some((e) => e.child_id === inserted.id)).toBe(false);
    const out = redeem(run);
    expect(out).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect((kernel.get(inserted.id) as MissionRecord).state).toBe("active");
  });

  it("refuses an oversized plan at intake, before any approval event names it", () => {
    const pred = approvePredecessor();
    addChild(pred.id, "child-a");
    addChild(pred.id, "child-b");
    const store = new ExpansionDeferralStore(kernel, () => clock, config({ maxRows: 1 }));
    expect(() =>
      store.open({
        predecessorId: pred.id,
        intent: widerIntent(),
        proposedAuthority: widerProposal(),
        clientId: "parent-agent",
        jkt: "jkt-test",
        creationRequestId: `crid-${seq++}`,
      }),
    ).toThrow(ExpansionDeferralError);
    // Nothing was reserved and no deferral exists, so no approval can name it.
    expect(
      store.db.prepare("SELECT COUNT(*) AS n FROM expansion_deferrals").get() as { n: number },
    ).toEqual({ n: 0 });
  });

  it("reserves identifiers once and hands the same reservations back to an idempotent retry", () => {
    const pred = approvePredecessor();
    addChild(pred.id, "child-a");
    const store = new ExpansionDeferralStore(kernel, () => clock, config());
    const open = () =>
      store.open({
        predecessorId: pred.id,
        intent: widerIntent(),
        proposedAuthority: widerProposal(),
        clientId: "parent-agent",
        jkt: "jkt-test",
        creationRequestId: "crid-stable",
      });
    const first = open();
    const second = open();
    expect(second.deferral_code).toBe(first.deferral_code);
    const reservations = store.carryover.db
      .prepare("SELECT COUNT(*) AS n FROM carryover_reservations")
      .get() as { n: number };
    // One plan, two identifiers (the successor and the one replacement): the
    // retry re-minted nothing.
    expect(reservations.n).toBe(2);
  });

  it("holds a cancelled plan's reserved identifiers and never completes it", () => {
    const pred = approvePredecessor();
    addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    run.store.deny(run.code);
    const states = run.store.carryover.db
      .prepare("SELECT state FROM carryover_reservations")
      .all() as Array<{ state: string }>;
    expect(states.every((r) => r.state === "cancelled")).toBe(true);
    expect(redeem(run)).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
  });

  it("cancels the plan's reservations when the deferral's own client cancels it, pending or approved, and never completes it; another client's cancellation changes nothing (@spec expansion#creation-reservation, D1460)", () => {
    const states = (run: Run): string[] =>
      (
        run.store.db
          .prepare(
            "SELECT state FROM carryover_reservations WHERE plan_id = (SELECT carryover_plan_id FROM expansion_deferrals WHERE deferral_code = ?)",
          )
          .all(run.code) as Array<{ state: string }>
      ).map((r) => r.state);
    const approvedPred = approvePredecessor();
    addChild(approvedPred.id, "child-a");
    const approved = openApproved(approvedPred.id);
    const manifest = manifestOf(approved);
    expect(states(approved).length).toBeGreaterThan(0);
    expect(approved.store.cancel(approved.code, "another-agent")).toBe(false);
    expect(states(approved).every((s) => s === "held")).toBe(true);
    expect(approved.store.cancel(approved.code, "parent-agent")).toBe(true);
    expect(states(approved).every((s) => s === "cancelled")).toBe(true);
    expect(redeem(approved)).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();

    const pendingPred = approvePredecessor();
    addChild(pendingPred.id, "child-b");
    const store = new ExpansionDeferralStore(kernel, () => clock, config());
    const opened = store.open({
      predecessorId: pendingPred.id,
      intent: widerIntent(),
      proposedAuthority: widerProposal(),
      clientId: "parent-agent",
      jkt: "jkt-test",
      creationRequestId: `crid-${seq++}`,
    });
    const pending: Run = { store, code: opened.deferral_code, approvalEventId: "" };
    const held = states(pending);
    expect(held.length).toBeGreaterThan(0);
    expect(held.every((s) => s === "held")).toBe(true);
    expect(store.cancel(pending.code, "parent-agent")).toBe(true);
    expect(states(pending)).toEqual(held.map(() => "cancelled"));
    expect(redeem(pending)).toEqual({ error: "access_denied" });
  });
});

describe("Child Mission Carryover exclusion modes (@spec child-delegation#carryover-cas)", () => {
  it("excludes only a committed change class under disclosed exclusions and carries the rest", () => {
    const pred = approvePredecessor();
    const a = addChild(pred.id, "child-a");
    const b = addChild(pred.id, "child-b");
    const run = openApproved(pred.id, { config: config({ exclusionPolicy: DISCLOSED }) });
    const manifest = manifestOf(run);
    expect(manifest.exclusion_policy).toEqual(DISCLOSED);
    // `state_changed` IS a committed class for this plan.
    kernel.transition(a.id, "revoke");
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const result = run.store.carryoverResultFor(run.code);
    expect(result).toBeDefined();
    if (!result) return;
    const rowA = result.map.find((r) => r.old_child.mission_id === a.id);
    const rowB = result.map.find((r) => r.old_child.mission_id === b.id);
    expect(rowA?.outcome).toBe("excluded");
    // An already-terminal excluded row keeps its OWN termination and is
    // never transitioned again to `parent_terminated`.
    expect(rowA && rowA.outcome === "excluded" ? rowA.terminal_state : undefined).toBe("terminated");
    expect(rowA && rowA.outcome === "excluded" ? rowA.termination?.reason : undefined).toBe("revoked");
    expect((kernel.get(a.id) as MissionRecord).termination?.reason).toBe("revoked");
    expect(commits.filter((c) => c.id === a.id && c.termination?.reason === "parent_terminated")).toHaveLength(0);
    expect(rowB?.outcome).toBe("carried");
    expect((kernel.get(b.id) as MissionRecord).termination?.carried_to).toBe(
      rowB && rowB.outcome === "carried" ? rowB.replacement_id : undefined,
    );
  });

  it("refuses a change class the plan did not commit, even under disclosed exclusions", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id, { config: config({ exclusionPolicy: DISCLOSED }) });
    const manifest = manifestOf(run);
    // `derivation_consumed` is NOT among this plan's committed change classes.
    kernel.gateDerivation(child.id);
    const out = redeem(run);
    expect(out).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect((kernel.get(child.id) as MissionRecord).state).toBe("active");
  });

  it("cascades an unrendered descendant under disclosed exclusions and lists it explicitly in the authenticated map", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id, { config: config({ exclusionPolicy: DISCLOSED }) });
    const inserted = addChild(child.id, "grandchild-a");
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const result = run.store.carryoverResultFor(run.code);
    expect(result).toBeDefined();
    if (!result) return;
    const row = result.map.find((r) => r.old_child.mission_id === inserted.id);
    expect(row?.outcome).toBe("excluded");
    expect(row && row.outcome === "excluded" ? row.unrendered : undefined).toBe(true);
    // The new descendant cascades rather than being silently carried, and no
    // replacement was invented for it.
    expect((kernel.get(inserted.id) as MissionRecord).termination?.reason).toBe("parent_terminated");
    expect((kernel.get(inserted.id) as MissionRecord).termination?.carried_to).toBeUndefined();
    expect(kernel.findChildren(out.successor.id)).toHaveLength(0);
  });

  it("terminates a live descendant hidden behind a terminal intermediate, leaving the post-supersession cascade nothing", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const grandchild = addChild(child.id, "grandchild-a");
    const run = openApproved(pred.id, { config: config({ exclusionPolicy: DISCLOSED }) });
    // Fault injection: the intermediate goes terminal WITHOUT its cascade, the
    // one shape in which the state-guarded walker skips a live descendant.
    kernel.db
      .prepare("UPDATE missions SET state = 'terminated', termination_json = ?, version = version + 1 WHERE id = ?")
      .run(JSON.stringify({ reason: "revoked" }), child.id);
    expect((kernel.get(grandchild.id) as MissionRecord).state).toBe("active");
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    // The explicit traversal reached the hidden live descendant inside the
    // completion transaction: nothing is left non-terminal for a later walker.
    expect((kernel.get(grandchild.id) as MissionRecord).termination?.reason).toBe("parent_terminated");
    expect((kernel.get(child.id) as MissionRecord).termination?.reason).toBe("revoked");
    expect(kernel.descendantsOf(pred.id).every((d) => d.state !== "active")).toBe(true);
    const result = run.store.carryoverResultFor(run.code);
    expect(result?.map.map((r) => r.old_child.mission_id).sort()).toEqual(
      [child.id, grandchild.id].sort(),
    );
  });
});

describe("Child Mission Carryover budgets and external state (@spec child-delegation#carryover-no-reset)", () => {
  it("transfers the derivation budget verbatim across two expand-and-carry cycles", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    kernel.gateDerivation(child.id);
    const consumed = (kernel.get(child.id) as MissionRecord).derivation_count;
    expect(consumed).toBe(1);
    const first = openApproved(pred.id);
    const out1 = redeem(first);
    expect("error" in out1).toBe(false);
    if ("error" in out1) return;
    const gen1 = out1.carryover?.replacements[0] as MissionRecord;
    expect(gen1.derivation_count).toBe(consumed);
    // A second expansion over the successor carries the SAME remaining budget:
    // repeated expansion and carryover cannot replenish it.
    const second = openApproved(out1.successor.id);
    const out2 = redeem(second);
    expect("error" in out2).toBe(false);
    if ("error" in out2) return;
    const gen2 = out2.carryover?.replacements[0] as MissionRecord;
    expect(gen2.derivation_count).toBe(consumed);
    expect(gen2.derivation_limit).toBe(child.derivation_limit);
    expect(gen2.related_to).toBe(gen1.id);
  });

  it("renders a child ineligible when no external meter or latch can participate and the deployment declares none absent", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id, {
      config: config({ noApplicableExternalState: false }),
    });
    const manifest = manifestOf(run);
    const entry = manifest.entries.find((e) => e.child_id === child.id);
    // An absent adapter means NOT transferable: the ineligibility is rendered
    // and its reason disclosed BEFORE approval, never discovered at completion.
    expect(entry?.outcome).toBe("cascade");
    expect(entry?.reason).toBe("external_state_not_transferable");
    expect(entry?.external_state).toEqual({ transferable: false, declared_absent: false });
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    expect(kernel.findChildren(out.successor.id)).toHaveLength(0);
  });

  it("rolls the whole batch back when a transaction-participating external transfer fails", () => {
    const pred = approvePredecessor();
    const a = addChild(pred.id, "child-a");
    const b = addChild(pred.id, "child-b");
    let transfers = 0;
    const adapter: CarryoverExternalStateAdapter = {
      id: "meter-test",
      eligible: () => ({ transferable: true, declared_absent: false, adapter: "meter-test" }),
      transferInCallerTx: () => {
        transfers += 1;
        if (transfers === 2) throw new Error("external meter refused to participate");
      },
    };
    const run = openApproved(pred.id, {
      config: config({ noApplicableExternalState: false, externalState: adapter }),
    });
    const manifest = manifestOf(run);
    expect(manifest.entries.filter((e) => e.outcome === "carry")).toHaveLength(2);
    expect(() => redeem(run)).toThrow(/external meter refused/);
    // A failure AFTER the first replacement already existed leaves nothing: no
    // successor, no replacement, no cascade and no published event.
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    for (const entry of manifest.entries) {
      expect(kernel.get(entry.replacement?.replacement_id as string)).toBeUndefined();
    }
    expect((kernel.get(a.id) as MissionRecord).state).toBe("active");
    expect((kernel.get(b.id) as MissionRecord).state).toBe("active");
    expect(commits.filter((c) => c.termination?.reason === "parent_terminated")).toHaveLength(0);
    expect(kernel.get(pred.id)?.state).toBe("active");
  });
});

describe("Child Mission Carryover observation and retrieval (@spec child-delegation#carryover-evidence, #carryover-commit)", () => {
  it("pairs the signed Status projection and the signed lifecycle event on carried_to and omits it for an excluded child", async () => {
    const pred = approvePredecessor();
    const carried = addChild(pred.id, "child-a");
    const excludedChild = addChild(pred.id, "child-b");
    kernel.transition(excludedChild.id, "suspend");
    const run = openApproved(pred.id);
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const replacementId = (kernel.get(carried.id) as MissionRecord).termination?.carried_to as string;
    expect(replacementId).toBeDefined();
    // The SIGNED Status response carries the committed replacement identifier
    // inside the old child's `parent_terminated` termination, and omits it for
    // the excluded one; neither carries a top-level `carried_to`.
    const jws = await kernel.signedStatus(carried.id, { requester: "svc-observer" });
    const { payload } = await jwtVerify(jws, pubKey, { issuer: ISS, currentDate: clock });
    const mission = payload.mission as Record<string, unknown>;
    expect(mission.state).toBe("terminated");
    expect(mission.termination).toMatchObject({ reason: "parent_terminated", carried_to: replacementId });
    expect(mission).not.toHaveProperty("carried_to");
    const excludedJws = await kernel.signedStatus(excludedChild.id, { requester: "svc-observer" });
    const excludedPayload = (await jwtVerify(excludedJws, pubKey, { issuer: ISS, currentDate: clock })).payload;
    const excludedMission = excludedPayload.mission as Record<string, unknown>;
    expect(excludedMission.termination).toMatchObject({ reason: "parent_terminated" });
    expect(excludedMission.termination).not.toHaveProperty("carried_to");
    expect(excludedMission).not.toHaveProperty("carried_to");
    // The lifecycle commit the Signals emitter builds its SET from carries the
    // same correlation, on the carried child only.
    const carriedCommit = commits.find((c) => c.id === carried.id && c.termination?.reason === "parent_terminated");
    expect(carriedCommit?.termination?.carried_to).toBe(replacementId);
    const excludedCommit = commits.find((c) => c.id === excludedChild.id && c.termination?.reason === "parent_terminated");
    expect(excludedCommit).toBeDefined();
    expect(excludedCommit?.termination?.carried_to).toBeUndefined();
    // Introspection projects the same correlation.
    const projected = kernel.introspectionProjection(kernel.get(carried.id) as MissionRecord, {
      disclose: new Set(["provenance"]),
    });
    expect(projected.termination).toMatchObject({ reason: "parent_terminated", carried_to: replacementId });
    expect(projected).not.toHaveProperty("carried_to");
  });

  it("lets an out-of-order consumer that saw the cascade first resolve the replacement through the verified map", async () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    // A consumer that received the cascade before any creation event MUST NOT
    // infer absence of a replacement: it resynchronizes through the retained,
    // authenticated map.
    const cascade = commits.find((c) => c.id === child.id && c.termination?.reason === "parent_terminated");
    expect(cascade?.termination?.carried_to).toBeDefined();
    const result = run.store.carryoverResultFor(run.code);
    expect(result).toBeDefined();
    if (!result) return;
    const verified = await compactVerify(result.evidence_jws, pubKey);
    const evidence = JSON.parse(Buffer.from(verified.payload).toString("utf8")) as ReturnType<
      typeof decodeCarryoverEvidence
    >;
    const row = evidence.map.find((r) => r.old_child.mission_id === child.id);
    expect(row?.outcome).toBe("carried");
    if (!row || row.outcome !== "carried") return;
    expect(row.replacement_id).toBe(cascade?.termination?.carried_to);
    // The map, not `related_to`, is the normative record of replacement, and
    // the pairing is by issuer-qualified identity.
    expect(row.old_child.issuer).toBe(ISS);
    expect(kernel.get(row.replacement_id)?.related_to).toBe(child.id);
    expect(decodeCarryoverEvidence(result.evidence_jws).manifest_hash).toBe(result.manifest_hash);
  });

  it("retrieves a committed replacement result only for its own child actor and refuses another actor", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const replacementId = (kernel.get(child.id) as MissionRecord).termination?.carried_to as string;
    const store = run.store.carryover;
    const retrieved = store.retrieve({ replacementId, actor: { sub: child.client_id } });
    expect(retrieved.replacement.id).toBe(replacementId);
    expect(retrieved.result.manifest_hash).toBe(run.store.carryoverResultFor(run.code)?.manifest_hash);
    // Repeated retrieval is idempotent: no duplicate replacement, no second
    // approval, the same committed result.
    const again = store.retrieve({ replacementId, actor: { sub: child.client_id } });
    expect(again.replacement.version).toBe(retrieved.replacement.version);
    expect(kernel.findChildren(out.successor.id)).toHaveLength(1);
    // The deterministic approval event identifier is NOT retrieval
    // authorization: a different authenticated actor is refused.
    expect(() => store.retrieve({ replacementId, actor: { sub: "other-agent" } })).toThrow(
      CarryoverRetrievalError,
    );
    try {
      store.retrieve({ replacementId, actor: { sub: "other-agent" } });
    } catch (e) {
      expect((e as CarryoverRetrievalError).code).toBe("unauthorized");
    }
  });

  it("keeps the old child's credential bound to the old record and never rebinds it to the replacement", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const oldApprovalEvent = child.approval_event_id;
    const run = openApproved(pred.id);
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const replacementId = (kernel.get(child.id) as MissionRecord).termination?.carried_to as string;
    // The old child's own identity still resolves to the OLD record, which is
    // terminal: no derivation continues under it.
    expect(kernel.findByApprovalEvent(oldApprovalEvent)?.id).toBe(child.id);
    expect(() => kernel.gateDerivation(child.id)).toThrow();
    expect(() => kernel.gateActive(child.id)).toThrow();
    // The replacement is reachable only through its OWN child-specific approval
    // event, and its client is its own actor.
    const replacement = kernel.get(replacementId) as MissionRecord;
    expect(replacement.approval_event_id).not.toBe(oldApprovalEvent);
    expect(kernel.findByApprovalEvent(replacement.approval_event_id)?.id).toBe(replacementId);
    expect(kernel.gateActive(replacementId).id).toBe(replacementId);
  });
});

describe("Child Mission Carryover durable recovery (@spec child-delegation#carryover-commit)", () => {
  it("redelivers every carried transition byte-identically after a crash between commit and publication", async () => {
    tmp = mkdtempSync(join(tmpdir(), "carryover-"));
    const file = join(tmp, "kernel.sqlite");
    // Boot 1: publication throws AFTER the completion transaction commits, so
    // the records, the map and the outbox rows are committed and unpublished.
    // The setup transitions publish normally; only the completion crashes.
    let crash = false;
    const failing = mkKernel({
      file,
      onCommit: () => {
        if (crash) throw new Error("subscriber unavailable");
      },
    });
    const pred = approvePredecessor(failing);
    const child = addChild(pred.id, "child-a", ["payments:invoice.read"], failing);
    const store = new ExpansionDeferralStore(failing, () => clock, config());
    const pending = store.open({
      predecessorId: pred.id,
      intent: widerIntent(),
      proposedAuthority: widerProposal(),
      clientId: "parent-agent",
      jkt: "jkt-test",
      creationRequestId: `crid-${seq++}`,
    });
    const approvalEventId = `xapev-${seq++}`;
    store.approve(pending.deferral_code, {
      approver: { iss: ISS, sub: "bob" },
      approvalEventId,
      approvedUntil: PRED_EXP,
    });
    const manifest = JSON.parse(
      (
        store.db
          .prepare("SELECT carryover_manifest_json FROM expansion_deferrals WHERE deferral_code = ?")
          .get(pending.deferral_code) as { carryover_manifest_json: string }
      ).carryover_manifest_json,
    ) as CarryoverManifest;
    crash = true;
    expect(() => store.redeem(pending.deferral_code)).toThrow(/subscriber unavailable/);
    // The batch COMMITTED: the replacement exists, the old child is carried and
    // the map is durably retained.
    const replacementId = manifest.entries[0]?.replacement?.replacement_id as string;
    expect(failing.get(replacementId)).toBeDefined();
    expect((failing.get(child.id) as MissionRecord).termination?.carried_to).toBe(replacementId);
    const committedResult = store.carryover.result(manifest.entries[0] ? (
      store.db.prepare("SELECT carryover_plan_id FROM expansion_deferrals WHERE deferral_code = ?")
        .get(pending.deferral_code) as { carryover_plan_id: string }
    ).carryover_plan_id : "");
    expect(committedResult?.map).toHaveLength(1);

    // Boot 2: the same file, a recording subscriber, boot recovery.
    const delivered: LifecycleCommit[] = [];
    const recovered = mkKernel({ file, onCommit: (c) => delivered.push(c) });
    await recovered.recoverAtBoot();
    const carriedEvent = delivered.find((c) => c.id === child.id && c.termination?.reason === "parent_terminated");
    expect(carriedEvent).toBeDefined();
    // Redelivery is the SAME event: the identity, the commit instant and the
    // carried correlation are the committed payload, never rebuilt from state.
    expect(carriedEvent?.termination?.carried_to).toBe(replacementId);
    expect(carriedEvent?.event_id).toBeDefined();
    const again: LifecycleCommit[] = [];
    const third = mkKernel({ file, onCommit: (c) => again.push(c) });
    await third.recoverAtBoot();
    expect(again.filter((c) => c.id === child.id && c.termination?.reason === "parent_terminated")).toHaveLength(0);
    // The authenticated result survives the restart and is read back, never
    // recomputed.
    const reopened = new CarryoverStore(third, () => clock);
    const persisted = reopened.result(committedResult?.plan_id as string);
    expect(persisted?.evidence_jws).toBe(committedResult?.evidence_jws);
    expect(canonicalize(persisted?.map as unknown as JsonValue)).toBe(
      canonicalize(committedResult?.map as unknown as JsonValue),
    );
  });
});

/**
 * A committed Carryover Manifest either executes INTACT or completion refuses.
 * The deployment switch decides whether a plan is ever PREPARED; it must never
 * decide, after the Approver has authenticated a manifest, that the widening
 * happens with the whole live subtree torn down instead. Skipping the batch and
 * letting the supersession's ordinary cascade run would substitute one approved
 * plan for another on a feature-flag change.
 */
describe("Child Mission Carryover with the switch turned off (@spec child-delegation#carryover-commit)", () => {
  /** Run an approved carryover deferral through a store whose switch is off. */
  const redeemWithCarryoverOff = (run: Run): unknown => {
    const off = new ExpansionDeferralStore(kernel, () => clock, config({ enabled: false }));
    try {
      off.redeem(run.code);
      return undefined;
    } catch (e) {
      return e;
    }
  };

  it("refuses completion when a committed manifest meets a disabled switch, and cascades nothing", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const grandchild = addChild(child.id, "grandchild-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);

    const error = redeemWithCarryoverOff(run);
    expect(error).toBeInstanceOf(ExpansionDeferralError);
    expect((error as ExpansionDeferralError).code).toBe("carryover_disabled");

    // Nothing partial survives: no successor at the reserved identifier, no
    // replacement, and the predecessor is untouched.
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    for (const entry of manifest.entries) {
      if (entry.replacement) expect(kernel.get(entry.replacement.replacement_id)).toBeUndefined();
    }
    expect(kernel.get(pred.id)?.state).toBe("active");
    // Above all, the live subtree was NOT torn down in place of the approved
    // plan, and no carried correlation was invented.
    expect(kernel.get(child.id)?.state).toBe("active");
    expect(kernel.get(child.id)?.termination?.carried_to).toBeUndefined();
    expect(kernel.get(grandchild.id)?.state).toBe("active");
    expect(commits.filter((c) => c.termination?.reason === "parent_terminated")).toHaveLength(0);
    // The approval is not consumed and not denied: it is still exactly what the
    // Approver authenticated.
    expect(
      run.store.db
        .prepare("SELECT state, redeemed FROM expansion_deferrals WHERE deferral_code = ?")
        .get(run.code),
    ).toMatchObject({ state: "approved", redeemed: 0 });
  });

  it("executes the same committed manifest intact once the switch is restored", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    expect((redeemWithCarryoverOff(run) as ExpansionDeferralError).code).toBe("carryover_disabled");

    // The refusal left the approved plan executable: the SAME manifest, the
    // same reserved identifiers, the child carried rather than cascaded away.
    const out = redeem(run) as { successor: MissionRecord; carryover: { manifestHash: string } };
    expect("error" in out).toBe(false);
    expect(out.successor.id).toBe(manifest.successor.mission_id);
    expect(out.carryover.manifestHash).toBe(carryoverManifestHash(ISS, manifest));
    const replacementId = manifest.entries[0]?.replacement?.replacement_id as string;
    expect(kernel.get(replacementId)?.state).toBe("active");
    expect(kernel.get(child.id)?.termination?.carried_to).toBe(replacementId);
  });
});

describe("Child Mission Carryover decides each row by the shared ending precedence at one instant (@spec child-delegation#child-state, child-delegation#cascade, D1482)", () => {
  it("a grandchild under a child whose own revocation fell due before completion ends at its parent's instant, with its parent as origin, whether completion or a read decides it first (child-delegation#child-state, D1482)", () => {
    const start = Date.parse("2026-07-01T00:00:00Z");
    const deadline = new Date(start + 20_000).toISOString();
    for (const readFirst of [false, true]) {
      clock = new Date(start);
      kernel = mkKernel();
      const pred = approvePredecessor();
      const child = addChild(pred.id, "child-a");
      const grandchild = addChild(child.id, "grandchild-a");
      kernel.transition(child.id, "suspend", { schedule: { suspend_until: deadline, on_expiry: "revoke", committing_party: "svc:ops" } });
      const run = openApproved(pred.id, { config: config({ exclusionPolicy: DISCLOSED }) });
      clock = new Date(start + 30_000);
      if (readFirst) kernel.currentRecord(grandchild.id);
      const out = redeem(run);
      expect("error" in out, `readFirst=${readFirst}`).toBe(false);
      const childEnd = kernel.get(child.id) as MissionRecord;
      expect(childEnd.termination, `readFirst=${readFirst}`).toEqual({ reason: "revoked", terminated_at: deadline, version: child.version + 2 });
      expect(kernel.transitionAttributions(child.id).at(-1)).toMatchObject({ cause: "schedule", authorizedBy: "svc:ops" });
      expect(kernel.get(grandchild.id)?.termination, `readFirst=${readFirst}`).toEqual({
        reason: "parent_terminated",
        terminated_at: deadline,
        parent: child.id,
        origin: child.id,
        origin_reason: "revoked",
        version: grandchild.version + 2,
      });
    }
  });

  it("one redemption is one decision: on a clock that advances at every reading, the successor, its replacement, the carried row, the predecessor's supersession and the evidence record one instant (D1482)", () => {
    let t = Date.parse("2026-07-01T00:00:00Z");
    let ticking = false;
    kernel = mkKernel({
      now: () => {
        const d = new Date(t);
        if (ticking) t += 1;
        return d;
      },
    });
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const replacementId = manifestOf(run).entries[0]?.replacement?.replacement_id as string;
    ticking = true;
    const out = redeem(run) as { successor: MissionRecord; carryover: { evidence: { created_at: string } } };
    ticking = false;
    expect("error" in out).toBe(false);
    const instants = [
      out.successor.created_at,
      kernel.get(replacementId)?.created_at,
      kernel.get(child.id)?.termination?.terminated_at,
      kernel.get(pred.id)?.termination?.terminated_at,
      out.carryover.evidence.created_at,
    ];
    expect(instants.every((i) => typeof i === "string")).toBe(true);
    expect(new Set(instants.map((i) => Date.parse(i as string))).size).toBe(1);
  });
});

/**
 * The two carryover correlation columns on `missions` and the four carryover
 * columns on `expansion_deferrals` are additive, and both schemas run only
 * `CREATE TABLE IF NOT EXISTS`. A file-backed store created before them keeps
 * the older tables, so without an in-place migration the first ORDINARY
 * approval after the upgrade fails with `table missions has no column named
 * related_to`, and the first deferred expansion fails the same way. The
 * migration is guarded per column, so reopening the same file again is a no-op
 * rather than a duplicate-column error.
 */
describe("Child Mission Carryover schema upgrade (@spec child-delegation#carryover-records)", () => {
  /** The `missions` table exactly as it stood before the carryover columns. */
  const LEGACY_MISSIONS_SCHEMA = `
CREATE TABLE IF NOT EXISTS missions (
  id TEXT PRIMARY KEY,
  issuer TEXT NOT NULL,
  state TEXT NOT NULL,
  intent_json TEXT NOT NULL,
  proposed_authority_json TEXT,
  authority_set_json TEXT NOT NULL,
  intent_hash TEXT NOT NULL,
  proposal_hash TEXT,
  authority_hash TEXT NOT NULL,
  subject_iss TEXT NOT NULL,
  subject_sub TEXT NOT NULL,
  approver_iss TEXT NOT NULL,
  approver_sub TEXT NOT NULL,
  approval_basis_json TEXT NOT NULL,
  authority_source_json TEXT NOT NULL,
  client_id TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  approval_event_id TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  derivation_limit INTEGER,
  derivation_count INTEGER NOT NULL DEFAULT 0,
  grant_id TEXT,
  status_list_idx INTEGER UNIQUE,
  predecessor TEXT,
  successor TEXT,
  parent_id TEXT,
  parent_json TEXT,
  template_id TEXT,
  template_json TEXT,
  projected_from TEXT,
  containment_json TEXT,
  discharged_json TEXT,
  submission_evidence_json TEXT
) STRICT;
`;

  /** `expansion_deferrals` exactly as it stood before the carryover columns. */
  const LEGACY_EXPANSION_SCHEMA = `
CREATE TABLE IF NOT EXISTS expansion_deferrals (
  deferral_code TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  predecessor_id TEXT NOT NULL,
  intent_json TEXT NOT NULL,
  client_id TEXT NOT NULL,
  jkt TEXT NOT NULL,
  creation_request_id TEXT,
  pred_containment_version INTEGER NOT NULL,
  submission_evidence_json TEXT,
  approver_json TEXT,
  approval_event_id TEXT,
  approved_until TEXT,
  redeemed INTEGER NOT NULL DEFAULT 0,
  completion_released INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_polled_at INTEGER
) STRICT;
`;

  const columnsOf = (db: Database, table: string): Set<string> =>
    new Set(
      (db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map(
        (c) => c.name,
      ),
    );

  /** A real file carrying only the pre-carryover tables, then closed. */
  const seedLegacyFile = (): string => {
    tmp = mkdtempSync(join(tmpdir(), "carryover-upgrade-"));
    const file = join(tmp, "kernel.sqlite");
    const db = openStore(LEGACY_MISSIONS_SCHEMA + LEGACY_EXPANSION_SCHEMA, { file });
    try {
      expect(columnsOf(db, "missions").has("related_to")).toBe(false);
      expect(columnsOf(db, "expansion_deferrals").has("carryover_plan_id")).toBe(false);
    } finally {
      db.close();
    }
    return file;
  };

  it("approves a Mission after reopening a store whose missions table predates the carryover columns", () => {
    const file = seedLegacyFile();
    const upgraded = mkKernel({ file });
    const columns = columnsOf(upgraded.db, "missions");
    expect(columns.has("related_to")).toBe(true);
    expect(columns.has("carried_to")).toBe(true);
    // The ORDINARY approval path is what breaks without the migration: its
    // INSERT names `related_to`.
    const first = approvePredecessor(upgraded);
    expect(upgraded.get(first.id)?.state).toBe("active");
    expect(upgraded.get(first.id)?.related_to).toBeUndefined();
    upgraded.db.close();

    // A SECOND reopen is a no-op: the per-column guard must not re-run the
    // ALTER, which would fail with `duplicate column name`.
    const reopened = mkKernel({ file });
    expect(columnsOf(reopened.db, "missions")).toEqual(columns);
    const second = approvePredecessor(reopened);
    expect(reopened.get(second.id)?.state).toBe("active");
    // The row written before the reopen survives the migration untouched.
    expect(reopened.get(first.id)?.state).toBe("active");
    reopened.db.close();
  });

  it("opens a deferred expansion after reopening a store whose expansion_deferrals table predates the carryover columns", () => {
    const file = seedLegacyFile();
    const upgraded = mkKernel({ file });
    const pred = approvePredecessor(upgraded);
    const store = new ExpansionDeferralStore(upgraded, () => clock, config());
    const columns = columnsOf(upgraded.db, "expansion_deferrals");
    expect(columns.has("carryover_plan_id")).toBe(true);
    expect(columns.has("carryover_manifest_hash")).toBe(true);
    // The initiation INSERT names `carryover_plan_id` and `carryover_plan_json`.
    const pending = store.open({
      predecessorId: pred.id,
      intent: widerIntent(),
      proposedAuthority: widerProposal(),
      clientId: "parent-agent",
      jkt: "jkt-test",
      creationRequestId: `crid-${seq++}`,
    });
    expect(pending.deferral_code).toMatch(/^xdfr_/);
    upgraded.db.close();

    // A second reopen adds nothing and refuses nothing.
    const reopened = mkKernel({ file });
    const again = new ExpansionDeferralStore(reopened, () => clock, config());
    expect(columnsOf(reopened.db, "expansion_deferrals")).toEqual(columns);
    const second = again.open({
      predecessorId: pred.id,
      intent: widerIntent(),
      proposedAuthority: widerProposal(),
      clientId: "parent-agent",
      jkt: "jkt-test",
      creationRequestId: `crid-${seq++}`,
    });
    expect(second.deferral_code).toMatch(/^xdfr_/);
    expect(second.deferral_code).not.toBe(pending.deferral_code);
    reopened.db.close();
  });
});


describe("Child Mission Carryover termination vocabulary (@spec mission#termination, child-delegation#cascade, #705)", () => {
  it("a rendered excluded child whose own expires_at arrives at completion terminates expired, not parent_terminated, in its record and in the authenticated map", () => {
    const pred = approvePredecessor();
    const expiring = createChildMission(kernel, {
      parentId: pred.id,
      // Validated against the kernel's clock: the child's own expiry falls
      // inside the expansion's deferral window.
      intent: kernel.validateIntent(
        JSON.stringify({
          goal: "Pay Acme invoices",
          target_resources: [RESOURCE],
          expires_at: "2026-07-01T00:05:00Z",
        }),
      ),
      proposedAuthority: proposed(["payments:invoice.read"]),
      childActor: { sub: "child-a", sub_profile: "ai_agent" },
    }).child;
    const sibling = addChild(pred.id, "child-b");
    const suspended = kernel.transition(expiring.id, "suspend");
    const run = openApproved(pred.id);
    expect(manifestOf(run).entries.find((e) => e.child_id === expiring.id)?.outcome).toBe("cascade");
    // The completion's cascade instant coincides with the child's own expiry.
    clock = new Date(expiring.expires_at);
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    // Precedence: the child's own expiry is its cause.
    expect(kernel.get(expiring.id)?.termination).toEqual({
      reason: "expired",
      terminated_at: expiring.expires_at,
      version: suspended.version + 1,
    });
    // The carried sibling is `parent_terminated` at the predecessor's own
    // `superseded` instant, naming its immediate parent, the origin of the
    // cascade, and its committed replacement.
    const predecessor = kernel.get(pred.id) as MissionRecord;
    expect(predecessor.termination).toMatchObject({ reason: "superseded", successor: out.successor.id });
    expect(kernel.get(sibling.id)?.termination).toMatchObject({
      reason: "parent_terminated",
      parent: pred.id,
      terminated_at: predecessor.termination?.terminated_at,
      origin: pred.id,
      origin_reason: "superseded",
      carried_to: expect.any(String),
    });
    const result = run.store.carryoverResultFor(run.code);
    const row = result?.map.find((r) => r.old_child.mission_id === expiring.id);
    expect(row).toMatchObject({
      outcome: "excluded",
      terminal_state: "terminated",
      termination: { reason: "expired", terminated_at: expiring.expires_at },
    });
  });

  it("verifies a retained Carryover Evidence envelope carrying a retired terminal_state over its stored bytes and returns it as signed, while the issuer's own stored map copy reads through the store upgrade (@spec mission#lifecycle, #1504)", async () => {
    const store = new CarryoverStore(kernel, () => clock);
    const legacyMap = [
      {
        old_child: { issuer: ISS, mission_id: "msn_legacy_excluded" },
        outcome: "excluded",
        reason: "not_strict_subset",
        terminal_state: "cascaded",
      },
      {
        old_child: { issuer: ISS, mission_id: "msn_legacy_revoked" },
        outcome: "excluded",
        reason: "unrendered_descendant",
        terminal_state: "revoked",
        unrendered: true,
      },
    ];
    const legacy = {
      evidence_id: "cry_legacy",
      media_type: CARRYOVER_EVIDENCE_MEDIA_TYPE,
      manifest_hash: "sha-256:legacy",
      predecessor: { issuer: ISS, mission_id: "msn_legacy_pred" },
      successor: { issuer: ISS, mission_id: "msn_legacy_succ" },
      exclusion_policy: ALL_OR_NOTHING,
      map: legacyMap,
      created_at: "2026-06-01T00:00:00Z",
    };
    // Signed exactly as the issuer signed evidence before the termination
    // vocabulary, and retained as committed.
    const signer = kernel.statusSigner();
    const enc = (v: unknown) => Buffer.from(JSON.stringify(v), "utf8").toString("base64url");
    const signingInput = `${enc({ alg: "ES256", kid: signer.kid, typ: CARRYOVER_EVIDENCE_JWS_TYP })}.${enc(legacy)}`;
    const jws = `${signingInput}.${signer.sign(signingInput).toString("base64url")}`;
    kernel.db
      .prepare(
        `INSERT INTO carryover_results (plan_id, issuer, predecessor_id, successor_id, manifest_hash,
           manifest_json, map_json, evidence_hash, evidence_jws, committed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        "cryp_legacy",
        ISS,
        "msn_legacy_pred",
        "msn_legacy_succ",
        "sha-256:legacy",
        "{}",
        JSON.stringify(legacyMap),
        "sha-256:legacy-evidence",
        jws,
        "2026-06-01T00:00:00Z",
      );
    const retained = store.result("cryp_legacy");
    // The envelope is retained byte for byte; its signed payload still says `cascaded`.
    expect(retained?.evidence_jws).toBe(jws);
    expect(decodeCarryoverEvidence(jws).map[0]).toMatchObject({ terminal_state: "cascaded" });
    // It verifies over those stored bytes and is read as signed (#1504,
    // D1006): a retired `terminal_state` is kept as reported, a state other
    // than `active`, and no termination is attached to it.
    const verified = await verifyCarryoverEvidence(jws, pubKey);
    expect(verified.map).toEqual(legacyMap);
    expect(verified.map[0]).toMatchObject({ terminal_state: "cascaded" });
    expect(verified.map[0]).not.toHaveProperty("termination");
    expect(verified.map[1]).toMatchObject({ terminal_state: "revoked" });
    expect(verified.map[1]).not.toHaveProperty("termination");
    // The issuer's own stored map copy reads through the store upgrade
    // (rows stored before the termination vocabulary), with only its reason.
    expect(retained?.map[0]).toMatchObject({ terminal_state: "terminated", termination: { reason: "parent_terminated" } });
    // The signed bytes are never rewritten: a payload rewritten into the
    // current vocabulary under the original signature does not verify.
    const [header, , signature] = jws.split(".");
    await expect(
      verifyCarryoverEvidence(`${header}.${enc({ ...legacy, map: retained?.map })}.${signature}`, pubKey),
    ).rejects.toThrow();
  });

  // #705 acceptance item 9 (the issue's current Acceptance numbering): on the
  // Carryover path, `parent` names the immediate parent and the predecessor
  // whose supersession started the cascade is only `origin` provenance.
  it("names a carried grandchild's immediate parent, the old child, never the predecessor, on its record, its commit and its Status (#705 acceptance item 9)", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const grandchild = addChild(child.id, "grandchild-a");
    const run = openApproved(pred.id);
    const grandEntry = manifestOf(run).entries.find((e) => e.child_id === grandchild.id);
    expect(grandEntry?.outcome).toBe("carry");
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const predecessor = kernel.get(pred.id) as MissionRecord;
    const oldGrand = kernel.get(grandchild.id) as MissionRecord;
    // @spec child-delegation#child-state: `parent` is the immediate parent,
    // equal to the grandchild's own lineage `parent.id`; `origin` and
    // `origin_reason` name the predecessor and its `superseded` cause.
    expect(oldGrand.termination).toEqual({
      reason: "parent_terminated",
      terminated_at: predecessor.termination?.terminated_at,
      parent: child.id,
      origin: pred.id,
      origin_reason: "superseded",
      carried_to: grandEntry?.replacement?.replacement_id,
      version: oldGrand.version,
    });
    expect(oldGrand.termination?.parent).toBe(oldGrand.parent?.id);
    // One generation up, the old child's immediate parent is the predecessor.
    expect(kernel.get(child.id)?.termination).toMatchObject({ parent: pred.id, origin: pred.id });
    // The lifecycle commit and the Status response carry the same reference.
    const commit = commits.find((c) => c.id === grandchild.id && c.state === "terminated");
    expect(commit?.termination).toEqual(oldGrand.termination);
    expect(kernel.statusObservation(grandchild.id, { requester: "svc:reader" }).payload.mission).toMatchObject({
      state: "terminated",
      termination: oldGrand.termination,
    });
  });

  it("names an excluded grandchild's immediate parent in its record and in the authenticated map, never the predecessor (#705 acceptance item 9)", async () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const grandchild = addChild(child.id, "grandchild-a");
    // Suspended before rendering: the child renders as a cascade and its
    // descendant as a dependent exclusion, so neither is carried.
    kernel.transition(child.id, "suspend");
    const run = openApproved(pred.id);
    expect(manifestOf(run).entries.find((e) => e.child_id === grandchild.id)?.reason).toBe(
      "dependent_parent_excluded",
    );
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    const stored = kernel.get(grandchild.id) as MissionRecord;
    expect(stored.termination).toMatchObject({
      reason: "parent_terminated",
      parent: child.id,
      origin: pred.id,
      origin_reason: "superseded",
    });
    expect(stored.termination?.parent).toBe(stored.parent?.id);
    expect(stored.termination).not.toHaveProperty("carried_to");
    // The authenticated Carryover Evidence row carries the same termination.
    const result = run.store.carryoverResultFor(run.code);
    const verified = await verifyCarryoverEvidence(result?.evidence_jws as string, pubKey);
    expect(verified.map.find((r) => r.old_child.mission_id === grandchild.id)).toMatchObject({
      outcome: "excluded",
      terminal_state: "terminated",
      termination: stored.termination,
    });
  });
});

describe("a carryover replacement keeps the old child's original approved audiences (@spec mission#transformation-capabilities, #1503 finding 7, D733 ruling 2)", () => {
  it("a replacement created after the trusted mapping changes keeps the association the old child retained, while the Expansion's newly approved entries take the mapping at that approval", () => {
    let mapped = ["https://rs-a.test/"];
    kernel = mkKernel({ entryAudiences: () => mapped });
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    expect(child.approved_audiences).toEqual([["https://rs-a.test/"]]);
    mapped = ["https://rs-a.test/", "https://rs-b.test/"];
    const run = openApproved(pred.id);
    const replacementId = manifestOf(run).entries.find((e) => e.child_id === child.id)?.replacement?.replacement_id as string;
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    expect(kernel.get(replacementId)?.approved_audiences).toEqual([["https://rs-a.test/"]]);
    // The successor widens both entries, so its own approval assigns them the mapping now.
    expect(kernel.get(out.successor.id)?.approved_audiences).toEqual(out.successor.authority_set.map(() => ["https://rs-a.test/", "https://rs-b.test/"]));
  });

  it("a replacement never keeps an audience the new parent's entry it falls within was not approved for: the two retained associations intersect", () => {
    let mapped = ["https://rs-a.test/", "https://rs-b.test/"];
    kernel = mkKernel({ entryAudiences: () => mapped });
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    expect(child.approved_audiences).toEqual([["https://rs-a.test/", "https://rs-b.test/"]]);
    // The mapping drops an audience before the Expansion's approval, which
    // assigns the successor's widened entries the narrower mapping.
    mapped = ["https://rs-a.test/"];
    const run = openApproved(pred.id);
    const replacementId = manifestOf(run).entries.find((e) => e.child_id === child.id)?.replacement?.replacement_id as string;
    const out = redeem(run);
    expect("error" in out).toBe(false);
    if ("error" in out) return;
    expect(kernel.get(replacementId)?.approved_audiences).toEqual([["https://rs-a.test/"]]);
  });
});

describe("Child Mission Carryover compositions in the reference deployment (@spec child-delegation#carryover, child-delegation#carryover-cas, #919)", () => {
  /** The carryover columns a deferral row holds. */
  const planOf = (run: Run) =>
    run.store.db
      .prepare("SELECT carryover_plan_id, carryover_manifest_json FROM expansion_deferrals WHERE deferral_code = ?")
      .get(run.code);

  it("prepares no plan for a predecessor with no live descendant and completes an ordinary expansion", () => {
    const pred = approvePredecessor();
    const run = openApproved(pred.id);
    expect(planOf(run)).toEqual({ carryover_plan_id: null, carryover_manifest_json: null });
    const out = redeem(run);
    expect("error" in out, JSON.stringify(out)).toBe(false);
    if ("error" in out) return;
    expect(out.carryover).toBeUndefined();
    expect(run.store.carryoverResultFor(run.code)).toBeUndefined();
    expect(kernel.get(pred.id)?.termination?.reason).toBe("superseded");
  });

  it("with the switch off when the expansion opens, prepares no plan and cascades the live subtree ordinarily, carrying nothing", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const grandchild = addChild(child.id, "grandchild-a");
    const run = openApproved(pred.id, { config: config({ enabled: false }) });
    expect(planOf(run)).toEqual({ carryover_plan_id: null, carryover_manifest_json: null });
    const out = redeem(run);
    expect("error" in out, JSON.stringify(out)).toBe(false);
    if ("error" in out) return;
    expect(out.carryover).toBeUndefined();
    expect(kernel.get(child.id)?.termination).toMatchObject({ reason: "parent_terminated", parent: pred.id });
    expect(kernel.get(grandchild.id)?.termination).toMatchObject({ reason: "parent_terminated", parent: child.id });
    expect(kernel.get(child.id)?.termination?.carried_to).toBeUndefined();
    expect(kernel.get(grandchild.id)?.termination?.carried_to).toBeUndefined();
    expect(kernel.descendantsOf(out.successor.id)).toEqual([]);
  });

  it("carries a child suspended and resumed before rendering; one suspended at rendering and resumed before completion refuses the batch", () => {
    const pred = approvePredecessor();
    const resumed = addChild(pred.id, "child-a");
    kernel.transition(resumed.id, "suspend");
    kernel.transition(resumed.id, "resume");
    const run = openApproved(pred.id);
    expect(manifestOf(run).entries.find((e) => e.child_id === resumed.id)?.outcome).toBe("carry");
    const out = redeem(run);
    expect("error" in out, JSON.stringify(out)).toBe(false);
    expect(kernel.get(resumed.id)?.termination?.carried_to).toBeDefined();

    const later = approvePredecessor();
    const child = addChild(later.id, "child-b");
    kernel.transition(child.id, "suspend");
    const run2 = openApproved(later.id);
    const manifest = manifestOf(run2);
    expect(manifest.entries.find((e) => e.child_id === child.id)).toMatchObject({
      outcome: "cascade",
      reason: "suspended_not_resumed",
    });
    kernel.transition(child.id, "resume");
    expect(redeem(run2)).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect(kernel.get(child.id)?.state).toBe("active");
    expect(kernel.get(later.id)?.state).toBe("active");
  });

  it("refuses a batch when a rendered child was suspended after approval", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    expect(manifest.entries.find((e) => e.child_id === child.id)?.outcome).toBe("carry");
    kernel.transition(child.id, "suspend");
    expect(redeem(run)).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect(kernel.get(child.id)?.state).toBe("suspended");
    expect(kernel.get(pred.id)?.state).toBe("active");
  });

  it("refuses a batch when a rendered child was contained after approval", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a", ["payments:invoice.read", "payments:invoice.list"]);
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    kernel.contain(child.id, {
      event: {
        type: "anomaly.detected",
        source: "svc:soc",
        observed_at: clock.toISOString(),
        event_id: "ev-contain-919",
      },
      remove: [{ resource: RESOURCE, actions: ["payments:invoice.list"] }],
    });
    expect(redeem(run)).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect(kernel.get(child.id)?.state).toBe("active");
    expect(kernel.get(pred.id)?.state).toBe("active");
  });

  it("refuses a batch when a rendered child's record is gone at completion", () => {
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const sibling = addChild(pred.id, "child-b");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    // A row removed out of band, as a purge would.
    kernel.db.prepare("DELETE FROM missions WHERE id = ?").run(child.id);
    expect(redeem(run)).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect(kernel.get(sibling.id)?.state).toBe("active");
    expect(kernel.get(pred.id)?.state).toBe("active");
  });

  it("refuses a batch when a carried child's own expiry arrives before completion: no replacement can outlive it", () => {
    const pred = approvePredecessor();
    const expiring = createChildMission(kernel, {
      parentId: pred.id,
      intent: kernel.validateIntent(
        JSON.stringify({ goal: "Pay Acme invoices", target_resources: [RESOURCE], expires_at: "2026-07-01T00:05:00Z" }),
      ),
      proposedAuthority: proposed(["payments:invoice.read"]),
      childActor: { sub: "child-a", sub_profile: "ai_agent" },
    }).child;
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    const entry = manifest.entries.find((e) => e.child_id === expiring.id);
    expect(entry?.outcome).toBe("carry");
    // Inside the deferral's lifetime, past the child's own expiry.
    clock = new Date("2026-07-01T00:06:00Z");
    expect(redeem(run)).toEqual({ error: "access_denied" });
    expect(kernel.get(manifest.successor.mission_id)).toBeUndefined();
    expect(kernel.get(entry?.replacement?.replacement_id as string)).toBeUndefined();
    expect(kernel.get(pred.id)?.state).toBe("active");
  });
});

describe("a carried child's own expiry at completion (@spec child-delegation#carryover-cas, child-delegation#child-state, #1674)", () => {
  /** A child of `parentId` whose own expiry falls inside the expansion's deferral window. */
  const expiringChild = (parentId: string, actor: string) =>
    createChildMission(kernel, {
      parentId,
      intent: kernel.validateIntent(
        JSON.stringify({ goal: "Pay Acme invoices", target_resources: [RESOURCE], expires_at: "2026-07-01T00:05:00Z" }),
      ),
      proposedAuthority: proposed(["payments:invoice.read"]),
      childActor: { sub: actor, sub_profile: "ai_agent" },
    }).child;
  const reservationStates = (run: Run): string[] =>
    (
      run.store.db
        .prepare(
          "SELECT state FROM carryover_reservations WHERE plan_id = (SELECT carryover_plan_id FROM expansion_deferrals WHERE deferral_code = ?)",
        )
        .all(run.code) as Array<{ state: string }>
    ).map((r) => r.state);

  it("is excluded and recorded expired under a plan committing state changes, while its sibling carries", () => {
    const stateOnly: CarryoverExclusionPolicy = {
      mode: "disclosed_exclusions",
      change_classes: ["state_changed"],
      dependent_descendant_exclusion: true,
      unrendered_child_cascade: true,
    };
    const pred = approvePredecessor();
    const expiring = expiringChild(pred.id, "child-a");
    const sibling = addChild(pred.id, "child-b");
    const run = openApproved(pred.id, { config: config({ exclusionPolicy: stateOnly }) });
    expect(manifestOf(run).entries.find((e) => e.child_id === expiring.id)?.outcome).toBe("carry");
    // Inside the deferral's lifetime, past the child's own expiry, which no
    // transition has persisted.
    clock = new Date("2026-07-01T00:06:00Z");
    expect(kernel.get(expiring.id)?.state).toBe("active");
    const out = redeem(run);
    expect("error" in out, JSON.stringify(out)).toBe(false);
    if ("error" in out) return;
    expect(kernel.get(expiring.id)?.termination).toMatchObject({ reason: "expired", terminated_at: expiring.expires_at });
    expect(kernel.get(expiring.id)?.termination?.carried_to).toBeUndefined();
    expect(kernel.get(sibling.id)?.termination?.carried_to).toBeDefined();
    const row = run.store.carryoverResultFor(run.code)?.map.find((r) => r.old_child.mission_id === expiring.id);
    expect(row).toMatchObject({
      outcome: "excluded",
      reason: "state_changed",
      terminal_state: "terminated",
      termination: { reason: "expired", terminated_at: expiring.expires_at },
    });
  });

  it("refuses the batch under all-or-nothing, and a refused completion cancels the plan's reservations whatever its cause", () => {
    const pred = approvePredecessor();
    expiringChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    expect(reservationStates(run).every((s) => s === "held")).toBe(true);
    clock = new Date("2026-07-01T00:06:00Z");
    expect(redeem(run)).toEqual({ error: "access_denied" });
    expect(reservationStates(run).length).toBeGreaterThan(0);
    expect(reservationStates(run).every((s) => s === "cancelled")).toBe(true);

    // A refusal with no carryover cause: the predecessor revoked in the window.
    clock = new Date("2026-07-01T00:00:00Z");
    const other = approvePredecessor();
    addChild(other.id, "child-b");
    const run2 = openApproved(other.id);
    kernel.transition(other.id, "revoke");
    expect(redeem(run2)).toMatchObject({ error: "access_denied" });
    expect(reservationStates(run2).length).toBeGreaterThan(0);
    expect(reservationStates(run2).every((s) => s === "cancelled")).toBe(true);
  });
});

describe("a rendered carryover row whose record is gone (@spec child-delegation#carryover-cas, child-delegation#carryover-evidence, #1675)", () => {
  const RECORD_MISSING: CarryoverExclusionPolicy = {
    mode: "disclosed_exclusions",
    change_classes: ["record_missing"],
    dependent_descendant_exclusion: true,
    unrendered_child_cascade: true,
  };
  const removeRecord = (id: string) => kernel.db.prepare("DELETE FROM missions WHERE id = ?").run(id);

  it("is recorded once, from its tombstone, with the termination it committed, in the map and the signed evidence; the rest carries", () => {
    const pred = approvePredecessor();
    const gone = addChild(pred.id, "child-a");
    const kept = addChild(pred.id, "child-b");
    const run = openApproved(pred.id, { config: config({ exclusionPolicy: RECORD_MISSING }) });
    const rendered = manifestOf(run).entries.map((e) => e.child_id);
    kernel.transition(gone.id, "revoke");
    const committed = (kernel.get(gone.id) as MissionRecord).termination;
    expect(committed?.reason).toBe("revoked");
    // The tombstone keeps the termination exactly as committed.
    expect(kernel.tombstones.find(ISS, gone.id)?.termination).toEqual(committed);
    removeRecord(gone.id);
    const out = redeem(run);
    expect("error" in out, JSON.stringify(out)).toBe(false);
    const result = run.store.carryoverResultFor(run.code);
    if (!result) throw new Error("no carryover result");
    for (const map of [result.map, decodeCarryoverEvidence(result.evidence_jws).map]) {
      for (const id of rendered) expect(map.filter((r) => r.old_child.mission_id === id)).toHaveLength(1);
      expect(map.find((r) => r.old_child.mission_id === gone.id)).toEqual({
        old_child: { issuer: ISS, mission_id: gone.id },
        outcome: "excluded",
        reason: "record_missing",
        terminal_state: "terminated",
        termination: committed,
      });
      expect(map.find((r) => r.old_child.mission_id === kept.id)?.outcome).toBe("carried");
    }
  });

  it("refuses the batch when the tombstone's detail is pruned, kept no termination, or does not exist", () => {
    const cases: Array<[string, (id: string) => void]> = [
      [
        "pruned",
        (id) => {
          kernel.transition(id, "revoke");
          kernel.db.prepare("UPDATE mission_tombstones SET detail_expires_at = 0 WHERE mission_id = ?").run(id);
          kernel.tombstones.pruneDetails();
          expect(kernel.tombstones.find(ISS, id)).toMatchObject({ detailPruned: true });
          expect(kernel.tombstones.find(ISS, id)?.termination).toBeUndefined();
        },
      ],
      [
        "written before the termination was kept",
        (id) => {
          kernel.transition(id, "revoke");
          kernel.db.prepare("UPDATE mission_tombstones SET termination_json = NULL WHERE mission_id = ?").run(id);
        },
      ],
      ["absent, the record removed with no terminal transition", () => {}],
    ];
    for (const [label, prepare] of cases) {
      const pred = approvePredecessor();
      const gone = addChild(pred.id, "child-a");
      addChild(pred.id, "child-b");
      const run = openApproved(pred.id, { config: config({ exclusionPolicy: RECORD_MISSING }) });
      const manifest = manifestOf(run);
      prepare(gone.id);
      removeRecord(gone.id);
      expect(redeem(run), label).toEqual({ error: "access_denied" });
      expect(kernel.get(manifest.successor.mission_id), label).toBeUndefined();
      expect(kernel.get(pred.id)?.state, label).toBe("active");
    }
  });
});

describe("an Expansion successor and a carryover replacement keep their predecessors' renewal constraints (@spec mission-base#creation-paths, mission-base#lineage, #2095, D1411)", () => {
  /** A predecessor of parent-agent with one carried child of child-a, each created under `before`, its expansion approved. */
  const setUp = (before: ConstructorParameters<typeof SwitchableRenewal>[0]) => {
    const renewal = new SwitchableRenewal(before);
    kernel = mkKernel({ renewal });
    const pred = approvePredecessor();
    const child = addChild(pred.id, "child-a");
    const run = openApproved(pred.id);
    const manifest = manifestOf(run);
    const replacementId = manifest.entries.find((e) => e.child_id === child.id)?.replacement?.replacement_id as string;
    return { renewal, pred, child, run, successorId: manifest.successor.mission_id, replacementId };
  };

  it("a successor and a replacement of none Missions are none, never refresh, even once their clients are issued refresh tokens; each records its own ending authorization (@spec mission-base#creation-paths, #2095, D1411)", () => {
    const { renewal, pred, child, run, successorId, replacementId } = setUp({ "parent-agent": "none", "child-a": "none" });
    expect(kernel.renewalOf(pred.id)?.form).toBe("none");
    expect(kernel.renewalOf(child.id)?.form).toBe("none");
    renewal.set({ "parent-agent": "refresh+ends", "child-a": "refresh+ends" });
    const out = redeem(run);
    expect("error" in out, JSON.stringify(out)).toBe(false);
    expect(kernel.renewalOf(successorId)).toEqual({ form: "none", ending: { client_id: "parent-agent", breadth: "client-wide" } });
    expect(kernel.renewalOf(replacementId)).toEqual({ form: "none", ending: { client_id: "child-a", breadth: "client-wide" } });
  });

  it("a successor of a none Mission whose client can no longer end it is refused: the completion answers unauthorized_client, and no successor or replacement exists (@spec mission-base#creation-paths, #2095, D1411)", () => {
    const { renewal, pred, run, successorId, replacementId } = setUp({ "parent-agent": "none", "child-a": "refresh" });
    renewal.set({ "parent-agent": "refresh", "child-a": "refresh" });
    expect(redeem(run)).toEqual({ error: "unauthorized_client" });
    expect(kernel.get(successorId)).toBeUndefined();
    expect(kernel.get(replacementId)).toBeUndefined();
    expect(kernel.get(pred.id)?.state).toBe("active");
  });

  it("a replacement of a none child whose client can no longer end it refuses the whole completion, though the successor of a refresh predecessor would be refresh (@spec mission-base#creation-paths, #2095, D1411)", () => {
    const { renewal, pred, child, run, successorId, replacementId } = setUp({ "parent-agent": "refresh", "child-a": "none" });
    renewal.set({ "parent-agent": "refresh", "child-a": "refresh" });
    expect(redeem(run)).toEqual({ error: "unauthorized_client" });
    expect(kernel.get(successorId)).toBeUndefined();
    expect(kernel.get(replacementId)).toBeUndefined();
    expect(kernel.get(child.id)?.state).toBe("active");
    expect(kernel.get(pred.id)?.state).toBe("active");
  });

  it("a successor and a replacement of refresh Missions are evaluated for their clients now: none where the client is now issued no refresh tokens and can end them, refused where it can be given no form (@spec mission-base#creation-paths, #2095, D1411)", () => {
    const first = setUp({ "parent-agent": "refresh", "child-a": "refresh" });
    first.renewal.set({ "parent-agent": "none", "child-a": "none" });
    expect("error" in redeem(first.run)).toBe(false);
    expect(kernel.renewalOf(first.successorId)).toEqual({ form: "none", ending: { client_id: "parent-agent", breadth: "client-wide" } });
    expect(kernel.renewalOf(first.replacementId)).toEqual({ form: "none", ending: { client_id: "child-a", breadth: "client-wide" } });
    const second = setUp({ "parent-agent": "refresh", "child-a": "refresh" });
    second.renewal.set({ "parent-agent": "neither", "child-a": "refresh" });
    expect(redeem(second.run)).toEqual({ error: "unauthorized_client" });
    expect(kernel.get(second.successorId)).toBeUndefined();
  });
});
