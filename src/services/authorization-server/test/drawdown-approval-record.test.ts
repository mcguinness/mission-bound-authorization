import { createHash } from "node:crypto";
import { approvalPolicyDigest, canonicalize, type JsonValue } from "@mission/core";
import { APPROVAL_FLOOR, DERIVATION_POLICY } from "@mission/demo-data";
import { withTransaction } from "@mission/store";
import { type CryptoKey, generateKeyPair } from "jose";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  type AgrAssertion,
  type ApprovalGovernanceRecord,
  approvalGovernanceRecordDigest,
  assertDrawdownRecord,
  type AuthorityEntry,
  consentProvenanceOf,
  drawdownGovernanceGate,
  drawdownRecordingRuleFrom,
  drawdownRecordingRuleRef,
  MissionKernel,
  type MissionRecord,
  parseDrawdownRecordingRule,
  recheckApprovalGovernanceRecord,
  type RegisteredActivationPolicy,
  type RegisteredDrawdownRecordingRule,
  signApprovalGovernanceRecord,
  type UnsignedApprovalGovernanceRecord,
  IntentError,
  validateMissionIntent,
  verifyApprovalGovernanceRecord,
} from "../src/index.js";
import {
  adjudicateDrawdown,
  assembledCeilingOffer,
  createCeilingDrawdownInCallerTx,
  DrawdownRefusal,
  decideDrawdown,
  drawdownRequested,
  gatherDrawdownInputs,
  type ProgressiveDrawdownOptions,
} from "../src/kernel/progressive.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { SwitchableRenewal } from "./renewal-forms.helper.js";

/**
 * @spec approval-governance#accountable-assertion, approval-governance#recency-high-risk,
 * approval-governance#recency-evaluation, approval-governance#atomic-commitment,
 * approval-governance#re-check (#1470 slice 2, D626): the default-off voluntary
 * Approval Governance Record for a policy-adjudicated `ceiling_drawdown`
 * successor, its eligibility gate over the whole successor, and its re-check
 * from retained state.
 */

const ISS = "https://as.test";
const T0 = Date.parse("2026-07-01T00:00:00Z");
const HOUR = 3_600_000;
let clockMs = T0;
let ticking = false;
const now = () => new Date(ticking ? clockMs++ : clockMs);
const iso = (ms: number) => new Date(ms).toISOString();
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const EXP = "2027-01-01T00:00:00Z";
const BOB = { iss: ISS, sub: "bob" };
const ALICE = { iss: ISS, sub: "alice" };
const SOURCE_ROOT = "test-user-delegated";

const POLICY: RegisteredActivationPolicy = {
  version: "1",
  content_type: "application/json",
  content: JSON.stringify({ max_added_actions: 1, ceiling_review_cadence_s: 30 * 86400 }),
};
/** The same, retiring the vendor read a successor does not hold from the ceiling it carries (#1468). */
const NARROWING: RegisteredActivationPolicy = {
  version: "1",
  content_type: "application/json",
  content: JSON.stringify({ max_added_actions: 1, ceiling_review_cadence_s: 30 * 86400, retire_undrawn_actions: ["payments:vendor.read"] }),
};
const REGISTRY: Record<string, RegisteredActivationPolicy> = { "drawdown-std": POLICY, "drawdown-narrow": NARROWING };
const CEILING = DERIVATION_POLICY.ceiling.filter((e) => e.resource === RESOURCE) as unknown as AuthorityEntry[];
const CLASSES: ProgressiveDrawdownOptions["actionClasses"] = {
  "payments:invoice.list": "consequential_read",
  "payments:invoice.read": "consequential_read",
  "payments:vendor.read": "consequential_read",
  "payments:payment.schedule": "consequential_write",
  "payments:payment.schedule.cancel": "consequential_write",
  "payments:payment.execute": "irreversible_action",
  "payments:remittance.send": "external_commitment",
};
const OPTIONS: ProgressiveDrawdownOptions = { chainRateBound: { maxDrawdowns: 5, windowSeconds: 3600 }, actionClasses: CLASSES };
const CATALOG = testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["parent-agent"], ["bob"]);

const reads = (actions: string[]): AuthorityEntry[] => [
  { type: "mission_resource_access", resource: RESOURCE, actions, constraints: { vendors: ["acme"] } },
];
const execute = (): AuthorityEntry => ({
  type: "mission_resource_access",
  resource: RESOURCE,
  actions: ["payments:payment.execute"],
  constraints: { max_amount: { amount: "100.00", currency: "USD" }, vendors: ["acme"] },
});

/** The recording rule, built the way the assembly builds it. */
const ruleFrom = (over: Partial<Parameters<typeof drawdownRecordingRuleFrom>[1]> = {}): RegisteredDrawdownRecordingRule =>
  drawdownRecordingRuleFrom(ISS, {
    recency: { ceilings: { default: 30 * 86400 }, clock_skew_s: 60 },
    activationPolicies: REGISTRY,
    actionClasses: CLASSES,
    knownSubjects: new Set(["alice", "bob"]),
    approverApprovesFor: new Map([["bob", new Set(["alice"])]]),
    approverRoleSubs: new Set(["bob"]),
    floorClassification: APPROVAL_FLOOR.classification,
    catalog: CATALOG,
    ...over,
  });
const RULE = ruleFrom();

let key: CryptoKey;
let seq = 0;
beforeAll(async () => {
  key = (await generateKeyPair("ES256")).privateKey;
});
beforeEach(() => {
  clockMs = T0;
  ticking = false;
});

/** A kernel recording drawdowns under `rule`, or recording none when it is null; `renewal` decides each form. */
const makeKernel = (rule: RegisteredDrawdownRecordingRule | null = RULE, renewal?: SwitchableRenewal) =>
  new MissionKernel({
    issuer: ISS,
    policy: DERIVATION_POLICY as never,
    authoritySourceCatalog: CATALOG,
    statusKey: key,
    statusKid: "as-status",
    now,
    activationPolicies: REGISTRY,
    ...(rule ? { ceilingDrawdownRecording: { rule } } : {}),
    ...(renewal ? { renewal: renewal.resolve } : {}),
  });

const intentFor = (goal: string) =>
  validateMissionIntent(JSON.stringify({ goal, target_resources: [RESOURCE], expires_at: EXP }), { now: now() });

/** A Mission whose Approver consented the payments ceiling and the drawdown policy, at the current instant. */
const predecessorOn = (kernel: MissionKernel, proposal: AuthorityEntry[] = reads(["payments:invoice.read"]), policyId = "drawdown-std") =>
  kernel.approve({
    intent: intentFor("Read Acme invoices"),
    proposedAuthority: proposal,
    subject: ALICE,
    approver: BOB,
    clientId: "parent-agent",
    approvalEventId: `pred-${seq++}`,
    // The approval surface assembles the offer from configuration before it renders (#249, D875).
    ceiling: assembledCeilingOffer(
      { authority_ceiling: CEILING, drawdown_policy: { id: policyId, version: "1" } },
      kernel.resourceContracts(),
    ) as never,
  });

/** The in-ceiling successor the predecessor's own agent requested, committed as the adapter commits it. */
const drawdownOn = (
  kernel: MissionKernel,
  pred: MissionRecord,
  proposal: AuthorityEntry[] = reads(["payments:invoice.read", "payments:invoice.list"]),
  isCrossDomain: (resource: string) => boolean = () => false,
) =>
  withTransaction(kernel.db, () =>
    createCeilingDrawdownInCallerTx(kernel, {
      predecessorId: pred.id,
      intent: intentFor(`Widen ${seq++}`),
      proposedAuthority: proposal,
      activationActor: { iss: ISS, sub: "parent-agent" },
      policy: { ref: pred.drawdown_policy as never, snapshot: REGISTRY[(pred.drawdown_policy as { id: string }).id] as RegisteredActivationPolicy },
      restrictionsAtAdjudication: { containment: 0, discharge: 0 },
      governance: { options: OPTIONS, isCrossDomain },
    }),
  );

/** The drawdown policy a predecessor committed, which every fixture here consents: the gate's deciding policy. */
const decidingOf = (pred: MissionRecord): NonNullable<MissionRecord["drawdown_policy"]> => {
  if (!pred.drawdown_policy) throw new Error(`${pred.id} committed no drawdown policy`);
  return pred.drawdown_policy;
};

/** The fallback reason a drawdown commit refuses with, or "activated". */
const outcome = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    if (e instanceof DrawdownRefusal) return `${e.code}:${e.reason ?? ""}`;
    throw e;
  }
  return "activated";
};

const resolveKey = (kernel: MissionKernel) => (kid: string) => (kid === "as-status" ? kernel.statusVerificationKey() : undefined);
const recheck = (kernel: MissionKernel, missionId: string) => recheckApprovalGovernanceRecord(kernel, missionId, { resolveKey: resolveKey(kernel) });

/** Re-sign the committed record with `edit` applied: a record that verifies but says something else. */
const resign = (kernel: MissionKernel, missionId: string, edit: (r: UnsignedApprovalGovernanceRecord) => void) => {
  const { envelope: _drop, ...unsigned } = kernel.governanceRecords.forMission(missionId) as ApprovalGovernanceRecord;
  const copy = structuredClone(unsigned);
  edit(copy);
  const signed = signApprovalGovernanceRecord(copy, kernel.statusSigner());
  kernel.db
    .prepare("UPDATE approval_governance_records SET record_json = ?, record_digest = ? WHERE mission_id = ?")
    .run(JSON.stringify(signed), approvalGovernanceRecordDigest(signed), missionId);
};
const tamperInputs = (kernel: MissionKernel, path: string, json: string, missionId?: string) =>
  kernel.db
    .prepare(`UPDATE drawdown_record_inputs SET inputs_json = json_set(inputs_json, '${path}', json(?))${missionId ? " WHERE mission_id = ?" : ""}`)
    .run(json, ...(missionId ? [missionId] : []));

/**
 * A faulty issuer: the Mission committed at `at` and its record re-signed to
 * evaluate there, so the evaluation instant is still the creation instant.
 */
const committedAt = (kernel: MissionKernel, missionId: string, at: string, edit: (r: UnsignedApprovalGovernanceRecord) => void = () => {}) => {
  kernel.db.prepare("UPDATE missions SET created_at = ? WHERE id = ?").run(at, missionId);
  resign(kernel, missionId, (r) => {
    r.evaluation.evaluated_at = at;
    edit(r);
  });
};

/** A recorded drawdown an hour after the consent. */
const recorded = (rule: RegisteredDrawdownRecordingRule = RULE) => {
  clockMs = T0;
  const kernel = makeKernel(rule);
  const pred = predecessorOn(kernel);
  clockMs = T0 + HOUR;
  return { kernel, pred, successor: drawdownOn(kernel, pred) };
};

describe("a recorded ceiling drawdown (@spec approval-governance#accountable-assertion, approval-governance#atomic-commitment)", () => {
  it("records nothing by default: the successor's adjudication carries no governance_record and no record commits", () => {
    const kernel = makeKernel(null);
    const pred = predecessorOn(kernel);
    clockMs = T0 + HOUR;
    const successor = drawdownOn(kernel, pred);
    expect(successor.approval_basis).toMatchObject({ type: "ceiling_drawdown", adjudication: { kind: "policy" } });
    expect((successor.approval_basis as { adjudication: object }).adjudication).not.toHaveProperty("governance_record");
    expect(kernel.governanceRecords.count()).toBe(0);
  });

  it("commits one signed record whose one contributing policy assertion is the drawdown policy's, by the ceiling's consenting human", () => {
    const { kernel, pred, successor } = recorded();
    expect(successor.approval_basis).toMatchObject({
      type: "ceiling_drawdown",
      consent_principal: BOB,
      approved_at: iso(T0),
      adjudication: { kind: "policy", policy: { id: "drawdown-std", version: "1" }, governance_record: true },
    });
    const record = kernel.governanceRecords.forMission(successor.id) as ApprovalGovernanceRecord;
    expect(() => verifyApprovalGovernanceRecord(record, { resolveKey: resolveKey(kernel), mission: successor })).not.toThrow();
    expect(record.approval_policy).toEqual(drawdownRecordingRuleRef(ISS, RULE));
    expect(record.assertions).toEqual([
      {
        assertion_id: "ast_policy",
        principal: BOB,
        kind: "policy",
        decision: "approve",
        // The drawdown decision instant, not the consent instant.
        decided_at: iso(T0 + HOUR),
        authority: { policy_id: "drawdown-std", version: "1", approved_at: iso(T0) },
      },
    ]);
    expect(record.evaluation).toEqual({ decision: "approved", evaluated_at: successor.created_at, contributing: ["ast_policy"] });
    // The ceiling consent the record stands on is the predecessor's.
    expect(pred.ceiling_consented_at).toBe(iso(T0));
  });

  it("retains the recording rule and the inputs the commit-time decision read", () => {
    const { kernel, pred, successor } = recorded();
    const ref = drawdownRecordingRuleRef(ISS, RULE);
    const snapshot = kernel.drawdownApprovalRecords.ruleSnapshot(ISS, ref);
    expect(snapshot && approvalPolicyDigest(ISS, snapshot)).toBe(ref.digest);
    const rule = parseDrawdownRecordingRule((snapshot as { content: Uint8Array }).content);
    expect(rule.deciding_policies).toHaveLength(2);
    expect(rule.deciding_policies).toContainEqual(pred.drawdown_policy);
    expect(rule.consent.activators).toEqual({ [SOURCE_ROOT]: ["bob"] });
    const retained = kernel.drawdownApprovalRecords.inputs(successor.id);
    expect(retained?.inputs).toMatchObject({
      approval_event_id: successor.approval_event_id,
      intent_hash: successor.intent_hash,
      authority: successor.authority_set,
      decided_at: successor.created_at,
      consent: { mission_id: pred.id, principal: BOB, consented_at: iso(T0), subject: ALICE, source_root: SOURCE_ROOT, ceiling: CEILING },
      adjudication: {
        predecessor_id: pred.id,
        requested: successor.authority_set,
        drawdown_policy: pred.drawdown_policy,
        policy_verified: true,
        now: successor.created_at,
        live_children: [],
        chain_drawdowns: [],
        cross_domain: { [RESOURCE]: false },
      },
    });
  });

  it("re-checks the committed record from retained state", () => {
    const { kernel, successor } = recorded();
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: true });
  });

  it("finds the consent through a narrowed chain: the oldest Mission carrying it, whose ceiling reproduces the commitment", () => {
    const kernel = makeKernel();
    const pred = predecessorOn(kernel, undefined, "drawdown-narrow");
    clockMs = T0 + HOUR;
    const first = drawdownOn(kernel, pred);
    // The first successor carries a narrowed ceiling under its own hash; the consent's commitment is unchanged.
    expect(first.ceiling_hash).not.toBe(first.ceiling_consent_hash);
    expect(first.ceiling_consent_hash).toBe(pred.ceiling_hash);
    clockMs = T0 + 2 * HOUR;
    const second = drawdownOn(kernel, first);
    const consent = kernel.drawdownApprovalRecords.inputs(second.id)?.inputs.consent;
    expect(consent?.mission_id).toBe(pred.id);
    // The ceiling as consented: assembled from configuration at the consent (#249, D875).
    expect(consent?.ceiling).toEqual(pred.authority_ceiling);
    expect(pred.authority_ceiling?.map(({ resource_contract: _ref, ...e }) => e)).toEqual(CEILING);
    expect(recheck(kernel, second.id)).toEqual({ rechecked: true });
  });

  it("re-checks a drawdown from a contained predecessor, whose effective set containment narrowed within its Authority Set", () => {
    const kernel = makeKernel();
    const pred = predecessorOn(kernel, reads(["payments:invoice.read", "payments:vendor.read"]));
    kernel.contain(pred.id, {
      event: { type: "anomaly.detected", source: "svc:soc", observed_at: iso(T0), event_id: "evt-contain" },
      remove: [{ resource: RESOURCE, actions: ["payments:vendor.read"] }],
    });
    clockMs = T0 + HOUR;
    const successor = withTransaction(kernel.db, () =>
      createCeilingDrawdownInCallerTx(kernel, {
        predecessorId: pred.id,
        intent: intentFor(`Widen ${seq++}`),
        proposedAuthority: reads(["payments:invoice.read", "payments:invoice.list"]),
        activationActor: { iss: ISS, sub: "parent-agent" },
        policy: { ref: pred.drawdown_policy as never, snapshot: POLICY },
        restrictionsAtAdjudication: { containment: 1, discharge: 0 },
        governance: { options: OPTIONS, isCrossDomain: () => false },
      }),
    );
    const effective = kernel.drawdownApprovalRecords.inputs(successor.id)?.inputs.adjudication.effective;
    expect(pred.authority_set.map((e) => e.actions)).toEqual([["payments:invoice.read", "payments:vendor.read"]]);
    expect(effective?.map((e) => e.actions)).toEqual([["payments:invoice.read"]]);
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: true });
  });

  it("reads the inputs at the successor's creation instant, whatever the clock reads after it", () => {
    const kernel = makeKernel();
    const pred = predecessorOn(kernel);
    clockMs = T0 + HOUR;
    ticking = true;
    const successor = drawdownOn(kernel, pred);
    ticking = false;
    expect(kernel.drawdownApprovalRecords.inputs(successor.id)?.inputs.adjudication.now).toBe(successor.created_at);
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: true });
  });

  it("decides again at the commit: a drawdown the commit-time decision sends to a fresh approval refuses with its reason, nothing written", () => {
    const kernel = makeKernel();
    const pred = predecessorOn(kernel);
    clockMs = T0 + HOUR;
    expect(outcome(() => drawdownOn(kernel, pred, undefined, () => true))).toBe("governance_refused:cross_domain");
    expect(kernel.allMissions()).toHaveLength(1);
    expect(kernel.governanceRecords.count()).toBe(0);
  });

  it("retains its evidence only inside the Mission's creation transaction", () => {
    const { kernel, successor } = recorded();
    const inputs = kernel.drawdownApprovalRecords.inputs(successor.id)?.inputs;
    if (!inputs) throw new Error("no inputs");
    expect(() =>
      kernel.drawdownApprovalRecords.retainInCallerTx("mis_x", ISS, drawdownRecordingRuleRef(ISS, RULE), RULE, { ...inputs, approval_event_id: "cdd_x" }),
    ).toThrow(/creation transaction/);
  });
});

describe("the eligibility gate over the whole successor (@spec approval-governance#recency-high-risk, approval-governance#recency-evaluation, D626 Q8)", () => {
  it("sends a successor that keeps approved high-risk authority to a fresh approval, though Progressive would activate it", () => {
    const kernel = makeKernel();
    const pred = predecessorOn(kernel, [execute(), ...reads(["payments:invoice.read"])]);
    clockMs = T0 + HOUR;
    const keepsExecute = [execute(), ...reads(["payments:invoice.read", "payments:invoice.list"])];
    expect(outcome(() => drawdownOn(kernel, pred, keepsExecute))).toBe("governance_refused:governance_high_risk");
    expect(kernel.allMissions()).toHaveLength(1);
    expect(kernel.governanceRecords.count()).toBe(0);
    // With recording off, Progressive alone activates the same drawdown.
    const unrecorded = makeKernel(null);
    clockMs = T0;
    const p2 = predecessorOn(unrecorded, [execute(), ...reads(["payments:invoice.read"])]);
    clockMs = T0 + HOUR;
    expect(outcome(() => drawdownOn(unrecorded, p2, keepsExecute))).toBe("activated");
  });

  it("sends an unclassified action, a stale consent, an ineligible deciding policy or consent to a fresh approval, nothing written", () => {
    const { vendor: _drop, ...partial } = { vendor: 0, ...CLASSES } as Record<string, unknown>;
    delete partial["payments:vendor.read"];
    const cases: Array<[string, RegisteredDrawdownRecordingRule, AuthorityEntry[], AuthorityEntry[] | undefined]> = [
      [
        "governance_unclassified_action",
        ruleFrom({ actionClasses: partial as never }),
        reads(["payments:invoice.read", "payments:vendor.read"]),
        reads(["payments:invoice.read", "payments:vendor.read", "payments:invoice.list"]),
      ],
      ["governance_recency", ruleFrom({ recency: { ceilings: { default: 600 }, clock_skew_s: 60 } }), reads(["payments:invoice.read"]), undefined],
      ["governance_policy_ineligible", ruleFrom({ activationPolicies: {} }), reads(["payments:invoice.read"]), undefined],
      [
        "governance_consent_ineligible",
        ruleFrom({ approverApprovesFor: new Map([["bob", new Set<string>()]]) }),
        reads(["payments:invoice.read"]),
        undefined,
      ],
      [
        "governance_consent_ineligible",
        ruleFrom({ catalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["parent-agent"], ["dana"]) }),
        reads(["payments:invoice.read"]),
        undefined,
      ],
    ];
    for (const [reason, rule, predecessorProposal, successorProposal] of cases) {
      clockMs = T0;
      const kernel = makeKernel(rule);
      const pred = predecessorOn(kernel, predecessorProposal);
      clockMs = T0 + HOUR;
      expect(outcome(() => drawdownOn(kernel, pred, successorProposal)), reason).toBe(`governance_refused:${reason}`);
      expect(kernel.allMissions(), reason).toHaveLength(1);
      expect(kernel.governanceRecords.count(), reason).toBe(0);
      expect((kernel.db.prepare("SELECT COUNT(*) AS n FROM drawdown_record_inputs").get() as { n: number }).n, reason).toBe(0);
    }
  });

  it("sends a drawdown under a ceiling the Subject consented for itself to a fresh approval when the ceiling holds a write, though the consenting approval's own Authority Set is read-only (D37 over the consented ceiling, D1494)", () => {
    const schedule: AuthorityEntry = { ...execute(), actions: ["payments:payment.schedule"] };
    /** Bob's read-only Mission, approved by Bob for himself under `ceiling`: he holds write, so only his being the Subject can refuse. */
    const selfConsented = (kernel: MissionKernel, ceiling: AuthorityEntry[]) =>
      kernel.approve({
        intent: intentFor("Read Acme invoices"),
        proposedAuthority: reads(["payments:invoice.read"]),
        subject: BOB,
        approver: BOB,
        clientId: "parent-agent",
        approvalEventId: `pred-${seq++}`,
        ceiling: assembledCeilingOffer({ authority_ceiling: ceiling, drawdown_policy: { id: "drawdown-std", version: "1" } }, kernel.resourceContracts()) as never,
      });
    const kernel = makeKernel();
    const pred = selfConsented(kernel, CEILING);
    clockMs = T0 + HOUR;
    expect(outcome(() => drawdownOn(kernel, pred, [...reads(["payments:invoice.read"]), schedule]))).toBe("governance_refused:governance_consent_ineligible");
    expect(kernel.allMissions()).toHaveLength(1);
    expect(kernel.governanceRecords.count()).toBe(0);
    // The gate alone, over the same consent: the read-only Authority Set passes, the ceiling's write does not.
    const consent = consentProvenanceOf(kernel, pred);
    if (!consent) throw new Error("no consent provenance");
    const rule = parseDrawdownRecordingRule(RULE.content);
    const facts = { deciding: decidingOf(pred), consent, authority: [...reads(["payments:invoice.read"]), schedule], decided_at: iso(T0 + HOUR) };
    expect(drawdownGovernanceGate(ISS, rule, facts)).toEqual({ ok: false, reason: "governance_consent_ineligible" });
    // Control: the same self-consent of a read-only ceiling draws a read down.
    clockMs = T0;
    const readOnly = makeKernel();
    const readPred = selfConsented(readOnly, CEILING.slice(0, 1));
    clockMs = T0 + HOUR;
    expect(outcome(() => drawdownOn(readOnly, readPred))).toBe("activated");
    // Control: Bob consenting the write-bearing ceiling for Alice, a distinct Approver holding write: the write is drawn.
    clockMs = T0;
    const distinct = makeKernel();
    const forAlice = predecessorOn(distinct);
    clockMs = T0 + HOUR;
    expect(outcome(() => drawdownOn(distinct, forAlice, [...reads(["payments:invoice.read"]), schedule]))).toBe("activated");
  });

  it("sends a drawdown under a write-bearing ceiling a distinct Approver without the approver role consented to a fresh approval (D37 over the consented ceiling, D1494)", () => {
    // Bob consents the write-bearing ceiling for Alice, but the rule records him without the approver role: only the role can refuse.
    const noRole = ruleFrom({ approverRoleSubs: new Set<string>() });
    const kernel = makeKernel(noRole);
    const pred = predecessorOn(kernel);
    clockMs = T0 + HOUR;
    expect(outcome(() => drawdownOn(kernel, pred))).toBe("governance_refused:governance_consent_ineligible");
    expect(kernel.allMissions()).toHaveLength(1);
    expect(kernel.governanceRecords.count()).toBe(0);
    // The gate alone, over the same consent: the rule's record of Bob without write refuses it.
    const consent = consentProvenanceOf(kernel, pred);
    if (!consent) throw new Error("no consent provenance");
    const facts = { deciding: decidingOf(pred), consent, authority: reads(["payments:invoice.read", "payments:invoice.list"]), decided_at: iso(T0 + HOUR) };
    expect(drawdownGovernanceGate(ISS, parseDrawdownRecordingRule(noRole.content), facts)).toEqual({ ok: false, reason: "governance_consent_ineligible" });
    expect(drawdownGovernanceGate(ISS, parseDrawdownRecordingRule(RULE.content), facts)).toEqual({ ok: true });
  });

  it("verifies the consent's commitment to the exact drawdown policy version, and its principal's eligibility as the consenting approval enforced it", () => {
    const kernel = makeKernel();
    const pred = predecessorOn(kernel);
    const consent = consentProvenanceOf(kernel, pred);
    if (!consent) throw new Error("no consent provenance");
    const rule = parseDrawdownRecordingRule(RULE.content);
    const at = iso(T0 + HOUR);
    const base = { deciding: decidingOf(pred), consent, authority: reads(["payments:invoice.read"]), decided_at: at };
    expect(drawdownGovernanceGate(ISS, rule, base)).toEqual({ ok: true });
    // Another version or digest than the consent committed.
    const other = { ...(pred.drawdown_policy as NonNullable<MissionRecord["drawdown_policy"]>), digest: "sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU" };
    expect(drawdownGovernanceGate(ISS, { ...rule, deciding_policies: [other] }, { ...base, deciding: other })).toEqual({ ok: false, reason: "governance_consent_unverified" });
    // A ceiling that does not reproduce the consent's commitment.
    expect(drawdownGovernanceGate(ISS, rule, { ...base, consent: { ...consent, ceiling: reads(["payments:invoice.read"]) } })).toEqual({
      ok: false,
      reason: "governance_consent_unverified",
    });
    // Write separation over the consenting approval's own Authority Set: a self-consent of write-bearing authority.
    const selfWrite = { ...consent, subject: BOB, authority: [{ ...execute(), actions: ["payments:payment.schedule"] }] };
    expect(drawdownGovernanceGate(ISS, rule, { ...base, consent: selfWrite })).toEqual({ ok: false, reason: "governance_consent_ineligible" });
    // A Subject the rule does not name, though the principal may approve for it.
    const forDave = parseDrawdownRecordingRule(ruleFrom({ approverApprovesFor: new Map([["bob", new Set(["alice", "dave"])]]) }).content);
    const dave = { ...consent, subject: { iss: ISS, sub: "dave" } };
    expect(drawdownGovernanceGate(ISS, forDave, { ...base, consent: dave })).toEqual({ ok: false, reason: "governance_consent_ineligible" });
    expect(drawdownGovernanceGate(ISS, { ...forDave, consent: { ...forDave.consent, subjects: [...forDave.consent.subjects, "dave"] } }, { ...base, consent: dave })).toEqual({
      ok: true,
    });
    // The decision instant must not precede the consent beyond the skew, nor be malformed.
    expect(drawdownGovernanceGate(ISS, rule, { ...base, decided_at: iso(T0 - 61_000) })).toEqual({ ok: false, reason: "governance_recency" });
    expect(drawdownGovernanceGate(ISS, rule, { ...base, decided_at: "not-a-date" })).toEqual({ ok: false, reason: "governance_recency" });
    // Parseable, but not an RFC 3339 instant (no offset).
    expect(drawdownGovernanceGate(ISS, rule, { ...base, decided_at: "2026-07-01T01:00:00" })).toEqual({ ok: false, reason: "governance_recency" });
  });

  it("refuses governance_unclassified_action an Authority Set holding an entry naming no action, its actions empty or absent: the rule classifies actions alone (D1497)", () => {
    const kernel = makeKernel();
    const pred = predecessorOn(kernel);
    const consent = consentProvenanceOf(kernel, pred);
    if (!consent) throw new Error("no consent provenance");
    const rule = parseDrawdownRecordingRule(RULE.content);
    const base = { deciding: decidingOf(pred), consent, authority: reads(["payments:invoice.read"]), decided_at: iso(T0 + HOUR) };
    const { actions: _none, ...absent } = { ...execute() };
    const withEntry = (entry: unknown) => drawdownGovernanceGate(ISS, rule, { ...base, authority: [...base.authority, entry as AuthorityEntry] });
    expect({ control: drawdownGovernanceGate(ISS, rule, base), empty: withEntry({ ...execute(), actions: [] }), absent: withEntry(absent) }).toEqual({
      control: { ok: true },
      empty: { ok: false, reason: "governance_unclassified_action" },
      absent: { ok: false, reason: "governance_unclassified_action" },
    });
  });
});

describe("the ceiling-drawdown record commit gate (@spec approval-governance#accountable-assertion, approval-governance#assertion-authority)", () => {
  it("admits the one contributing policy assertion, and refuses another principal, policy, instant, or contributing set", () => {
    const { kernel, successor } = recorded();
    const { envelope: _e, ...unsigned } = kernel.governanceRecords.forMission(successor.id) as ApprovalGovernanceRecord;
    const basis = successor.approval_basis as never;
    const ref = drawdownRecordingRuleRef(ISS, RULE);
    const deciding = successor.drawdown_policy as NonNullable<MissionRecord["drawdown_policy"]>;
    expect(assertDrawdownRecord(unsigned, basis, ref, deciding).assertion_id).toBe("ast_policy");
    const a = unsigned.assertions[0] as AgrAssertion;
    const variant = (edit: (r: UnsignedApprovalGovernanceRecord) => void) => {
      const copy = structuredClone(unsigned);
      edit(copy);
      return copy;
    };
    const cases: Array<[UnsignedApprovalGovernanceRecord, RegExp]> = [
      [variant((r) => ((r.assertions[0] as AgrAssertion).principal = ALICE)), /principal is not the ceiling consent principal/],
      [variant((r) => ((r.assertions[0] as AgrAssertion).authority.policy_id = "other")), /does not name the deciding policy/],
      [variant((r) => ((r.assertions[0] as AgrAssertion).authority.approved_at = iso(T0 + 1000))), /approved_at is not the ceiling consent instant/],
      [variant((r) => ((r.assertions[0] as AgrAssertion).decided_at = iso(T0))), /not decided at the evaluation instant/],
      [variant((r) => (r.evaluation.contributing = [])), /contributing|not exactly/],
      [variant((r) => r.assertions.push({ ...a, assertion_id: "ast_second" })), /not exactly one approving policy assertion/],
      [variant((r) => (r.approval_policy = { ...ref, version: "other" })), /not the recording rule/],
    ];
    for (const [record, why] of cases) expect(() => assertDrawdownRecord(record, basis, ref, deciding)).toThrow(why);
  });
});

describe("the ceiling_drawdown adjudication.kind (@spec approval-governance#policy-adjudication, mission#record-principal-members, #1928)", () => {
  // Each variant keeps `adjudication.policy` naming the deciding policy, so
  // only `kind` differs: a gate that read `policy` without `kind` would pass it.
  const KINDS: Array<[label: string, edit: (adjudication: Record<string, unknown>) => unknown]> = [
    ["kind human", (a) => ({ ...a, kind: "human" })],
    ["kind service", (a) => ({ ...a, kind: "service" })],
    ["an unrecognized kind", (a) => ({ ...a, kind: "x_oracle" })],
    ["no kind", ({ kind: _kind, ...rest }) => rest],
  ];
  const withKind = (basis: object, edit: (a: Record<string, unknown>) => unknown) => {
    const b = structuredClone(basis) as { adjudication: Record<string, unknown> };
    return { ...b, adjudication: edit(b.adjudication) };
  };
  const NOT_POLICY = /ceiling_drawdown record: adjudication\.kind is not policy/;

  it("the commit gate admits kind policy and refuses human, service, an unrecognized kind and no kind", () => {
    const { kernel, successor } = recorded();
    const { envelope: _e, ...unsigned } = kernel.governanceRecords.forMission(successor.id) as ApprovalGovernanceRecord;
    const ref = drawdownRecordingRuleRef(ISS, RULE);
    const deciding = successor.drawdown_policy as NonNullable<MissionRecord["drawdown_policy"]>;
    // The control: the committed basis, kind policy, passes the gate.
    expect((successor.approval_basis as { adjudication: { kind: string } }).adjudication.kind).toBe("policy");
    expect(assertDrawdownRecord(unsigned, successor.approval_basis as never, ref, deciding).assertion_id).toBe("ast_policy");
    for (const [label, edit] of KINDS) {
      expect(() => assertDrawdownRecord(unsigned, withKind(successor.approval_basis, edit) as never, ref, deciding), label).toThrow(NOT_POLICY);
    }
  });

  it("the kernel's commit-time preparation refuses each before signing, after the same successor passes as recorded", () => {
    const { kernel, pred, successor } = recorded();
    const records = kernel.governanceRecords.count();
    const missions = kernel.allMissions().length;
    const prepare = (record: MissionRecord) =>
      withTransaction(kernel.db, () =>
        kernel.prepareDrawdownRecordInCallerTx({
          record,
          predecessor: kernel.get(pred.id) as MissionRecord,
          deciding: successor.drawdown_policy as never,
          options: OPTIONS,
          isCrossDomain: () => false,
        }),
      );
    // The control: the successor as committed prepares a signed record.
    expect(prepare(successor).signed.approval_event_id).toBe(successor.approval_event_id);
    for (const [label, edit] of KINDS) {
      const variant = { ...successor, approval_basis: withKind(successor.approval_basis, edit) } as MissionRecord;
      expect(() => prepare(variant), label).toThrow(NOT_POLICY);
    }
    // Preparing writes nothing; a refusal leaves nothing behind either.
    expect(kernel.governanceRecords.count()).toBe(records);
    expect(kernel.allMissions()).toHaveLength(missions);
  });

  it.each(KINDS)("the re-check refuses a stored basis with %s at step 5, and the Mission stays active", (_label, edit) => {
    const { kernel, successor } = recorded();
    // The control: the record as committed re-checks.
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: true });
    kernel.db
      .prepare("UPDATE missions SET approval_basis_json = ? WHERE id = ?")
      .run(JSON.stringify(withKind(successor.approval_basis, edit)), successor.id);
    expect(recheck(kernel, successor.id)).toMatchObject({ rechecked: false, step: 5, reason: expect.stringMatching(NOT_POLICY) });
    expect(kernel.get(successor.id)?.state).toBe("active");
    expect(kernel.checkDerivation(successor.id).state).toBe("active");
  });
});

describe("re-checking a ceiling-drawdown record (@spec approval-governance#re-check)", () => {
  it("step 2: refuses a recording rule snapshot that is missing or does not reproduce approval_policy.digest", () => {
    const altered = recorded();
    altered.kernel.db.prepare("UPDATE drawdown_recording_rules SET content = ?").run(Buffer.from("{}", "utf8"));
    expect(recheck(altered.kernel, altered.successor.id)).toEqual({
      rechecked: false,
      step: 2,
      reason: "the retained recording rule snapshot does not reproduce approval_policy.digest",
    });
    const missing = recorded();
    missing.kernel.db.prepare("DELETE FROM drawdown_recording_rules").run();
    expect(recheck(missing.kernel, missing.successor.id)).toEqual({ rechecked: false, step: 2, reason: "the recording rule snapshot the record names is not retained" });
  });

  it("step 3: refuses a drawdown policy whose retained snapshot does not verify, or another deciding policy than the inputs name", () => {
    const altered = recorded();
    altered.kernel.db.prepare("UPDATE activation_policy_snapshots SET content = ?").run(Buffer.from('{"max_added_actions":9,"ceiling_review_cadence_s":1}', "utf8"));
    expect(recheck(altered.kernel, altered.successor.id)).toEqual({ rechecked: false, step: 3, reason: "the retained drawdown policy snapshot does not verify" });
    const renamed = recorded();
    tamperInputs(renamed.kernel, "$.adjudication.drawdown_policy.version", '"2"');
    expect(recheck(renamed.kernel, renamed.successor.id)).toEqual({
      rechecked: false,
      step: 3,
      reason: "the deciding policy is not the one the inputs, the assertion and the basis name",
    });
    // An assertion naming another version than the inputs and the basis do.
    const named = recorded();
    resign(named.kernel, named.successor.id, (r) => {
      (r.assertions[0] as AgrAssertion).authority.version = "2";
    });
    expect(recheck(named.kernel, named.successor.id)).toEqual({
      rechecked: false,
      step: 3,
      reason: "the deciding policy is not the one the inputs, the assertion and the basis name",
    });
    const rules = recorded();
    tamperInputs(rules.kernel, "$.adjudication.rules.max_added_actions", "5");
    expect(recheck(rules.kernel, rules.successor.id)).toEqual({
      rechecked: false,
      step: 3,
      reason: "the retained drawdown policy does not parse to the rules the inputs record",
    });
  });

  it("step 4: refuses missing inputs, and inputs not bound to the event, Intent, Authority Set, predecessor, consent, Subject, source or instant", () => {
    const missing = recorded();
    missing.kernel.db.prepare("DELETE FROM drawdown_record_inputs").run();
    expect(recheck(missing.kernel, missing.successor.id)).toEqual({ rechecked: false, step: 4, reason: "no recorded inputs to replay" });
    const BOUND = "the recorded inputs are not bound to this approval event, Intent and Authority Set";
    const CONSENT = "the recorded inputs do not carry this Mission's ceiling consent, Subject and authority source";
    const PROVENANCE = "the recorded consent provenance is not the consenting Mission's retained record";
    const INSTANT = "the recorded inputs were not read at the evaluation instant";
    const other = JSON.stringify(reads(["payments:invoice.read"]));
    const tampers: Array<[Array<[string, string]>, string]> = [
      [[["$.approval_event_id", '"cdd_other"']], BOUND],
      [[["$.intent_hash", '"sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"']], BOUND],
      [[["$.adjudication.requested", other]], BOUND],
      // Another set recorded both as the committed and the requested one.
      [[["$.authority", other], ["$.adjudication.requested", other]], BOUND],
      [[["$.adjudication.predecessor_id", '"mis_other"']], "the recorded inputs name another predecessor"],
      [[["$.consent.principal.sub", '"dana"']], CONSENT],
      [[["$.consent.consented_at", JSON.stringify(iso(T0 + 1000))]], CONSENT],
      [[["$.consent.consent_hash", '"sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"']], CONSENT],
      [[["$.adjudication.ceiling_consented_at", JSON.stringify(iso(T0 + 1000))]], CONSENT],
      [[["$.consent.subject.sub", '"bob"']], CONSENT],
      [[["$.consent.source_root", '"another-source"']], CONSENT],
      [[["$.consent.mission_id", '"mis_other"']], PROVENANCE],
      [[["$.consent.ceiling", other]], PROVENANCE],
      [[["$.consent.authority", JSON.stringify([{ ...execute(), actions: ["payments:payment.schedule"] }])]], PROVENANCE],
      [[["$.consent.drawdown_policy.version", '"2"']], PROVENANCE],
      [[["$.decided_at", JSON.stringify(iso(T0 + 2 * HOUR))]], INSTANT],
      [[["$.adjudication.now", JSON.stringify(iso(T0 + 2 * HOUR))]], INSTANT],
    ];
    for (const [paths, reason] of tampers) {
      const r = recorded();
      for (const [path, value] of paths) tamperInputs(r.kernel, path, value);
      expect(recheck(r.kernel, r.successor.id), paths[0]?.[0]).toEqual({ rechecked: false, step: 4, reason });
    }
    // The inputs table's own event column.
    const column = recorded();
    column.kernel.db.prepare("UPDATE drawdown_record_inputs SET approval_event_id = 'cdd_other'").run();
    expect(recheck(column.kernel, column.successor.id)).toEqual({ rechecked: false, step: 4, reason: BOUND });
    // A twin Mission consented the same ceiling at the same instant, but is no ancestor of this successor.
    const kernel = makeKernel();
    const pred = predecessorOn(kernel);
    const twin = predecessorOn(kernel);
    clockMs = T0 + HOUR;
    const successor = drawdownOn(kernel, pred);
    expect(consentProvenanceOf(kernel, twin)?.consent_hash).toBe(consentProvenanceOf(kernel, pred)?.consent_hash);
    tamperInputs(kernel, "$.consent.mission_id", JSON.stringify(twin.id));
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: false, step: 4, reason: PROVENANCE });
  });

  it("step 4: binds the replay to the predecessor as committed: its own narrowed ceiling, an effective set within its Authority Set, its chain's drawdowns", () => {
    // A second drawdown, from a predecessor whose ceiling the first one narrowed.
    const narrowed = () => {
      clockMs = T0;
      const kernel = makeKernel();
      const pred = predecessorOn(kernel, undefined, "drawdown-narrow");
      clockMs = T0 + HOUR;
      const first = drawdownOn(kernel, pred);
      clockMs = T0 + 2 * HOUR;
      return { kernel, first, second: drawdownOn(kernel, first) };
    };
    const clean = narrowed();
    expect(clean.first.authority_ceiling).not.toEqual(CEILING);
    expect(recheck(clean.kernel, clean.second.id)).toEqual({ rechecked: true });
    const tampers: Array<[string, string]> = [
      // The original, broader consented ceiling in place of the predecessor's own.
      ["$.adjudication.ceiling", JSON.stringify(CEILING)],
      // A rate history the chain does not have.
      ["$.adjudication.chain_drawdowns", "[]"],
    ];
    for (const [path, value] of tampers) {
      const r = narrowed();
      tamperInputs(r.kernel, path, value, r.second.id);
      expect(recheck(r.kernel, r.second.id), path).toEqual({ rechecked: false, step: 4, reason: "the recorded inputs do not read the predecessor as committed" });
    }
    // On a direct predecessor: an effective set already holding the successor's whole set, so nothing reads as widened.
    const effective = recorded();
    tamperInputs(effective.kernel, "$.adjudication.effective", JSON.stringify(effective.successor.authority_set));
    expect(recheck(effective.kernel, effective.successor.id)).toEqual({ rechecked: false, step: 4, reason: "the recorded inputs do not read the predecessor as committed" });
    // And drawdowns the chain never made.
    const rate = recorded();
    tamperInputs(rate.kernel, "$.adjudication.chain_drawdowns", JSON.stringify(Array.from({ length: 5 }, () => iso(T0 + HOUR - 1000))));
    expect(recheck(rate.kernel, rate.successor.id)).toEqual({ rechecked: false, step: 4, reason: "the recorded inputs do not read the predecessor as committed" });
  });

  it("step 5: refuses a decision that replays to a fallback, and a record failing the commit gate", () => {
    const children = recorded();
    tamperInputs(children.kernel, "$.adjudication.live_children", '["mis_child"]');
    expect(recheck(children.kernel, children.successor.id)).toEqual({
      rechecked: false,
      step: 5,
      reason: "the drawdown decision does not replay to a policy activation: live_children",
    });
    const restricted = recorded();
    tamperInputs(restricted.kernel, "$.adjudication.restrictions", JSON.stringify([{ resource: RESOURCE, actions: ["payments:invoice.list"] }]));
    expect(recheck(restricted.kernel, restricted.successor.id)).toMatchObject({ rechecked: false, step: 5, reason: expect.stringMatching(/restricted_overlap$/) });
    const classes = recorded();
    tamperInputs(classes.kernel, "$.adjudication.action_classes", JSON.stringify({ ...CLASSES, "payments:invoice.list": "irreversible_action" }));
    expect(recheck(classes.kernel, classes.successor.id)).toMatchObject({ rechecked: false, step: 5, reason: expect.stringMatching(/fresh_approval_class$/) });
    const cross = recorded();
    tamperInputs(cross.kernel, "$.adjudication.cross_domain", JSON.stringify({ [RESOURCE]: true }));
    expect(recheck(cross.kernel, cross.successor.id)).toMatchObject({ rechecked: false, step: 5, reason: expect.stringMatching(/cross_domain$/) });
    const gate = recorded();
    resign(gate.kernel, gate.successor.id, (r) => {
      (r.assertions[0] as AgrAssertion).principal = ALICE;
    });
    expect(recheck(gate.kernel, gate.successor.id)).toMatchObject({ rechecked: false, step: 5, reason: expect.stringMatching(/ceiling consent principal/) });
  });

  it("step 1: refuses a backdated decision: the signed assertion, the evaluation and both replay instants agreeing on another instant than the creation", () => {
    const { kernel, successor } = recorded();
    const earlier = iso(T0 + HOUR / 2);
    resign(kernel, successor.id, (r) => {
      r.evaluation.evaluated_at = earlier;
      (r.assertions[0] as AgrAssertion).decided_at = earlier;
    });
    tamperInputs(kernel, "$.decided_at", JSON.stringify(earlier));
    tamperInputs(kernel, "$.adjudication.now", JSON.stringify(earlier));
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: false, step: 1, reason: "evaluation.evaluated_at is not the Mission's creation instant" });
  });

  it("step 6: replays the eligibility gate and recency at the creation instant", () => {
    const rule = ruleFrom({ recency: { ceilings: { default: 2 * 3600 }, clock_skew_s: 60 } });
    const stale = recorded(rule);
    expect(recheck(stale.kernel, stale.successor.id)).toEqual({ rechecked: true });
    // An issuer that committed the successor later than the rule's ceiling admits the consent.
    const later = iso(T0 + 3 * HOUR);
    committedAt(stale.kernel, stale.successor.id, later, (r) => {
      (r.assertions[0] as AgrAssertion).decided_at = later;
    });
    tamperInputs(stale.kernel, "$.decided_at", JSON.stringify(later));
    tamperInputs(stale.kernel, "$.adjudication.now", JSON.stringify(later));
    expect(recheck(stale.kernel, stale.successor.id)).toEqual({
      rechecked: false,
      step: 6,
      reason: "the eligibility gate does not replay: governance_recency",
    });
  });
});

describe("a ceiling drawdown keeps the association the ceiling and the predecessor retained (@spec mission#transformation-capabilities, #1503 finding 7, D733 ruling 2)", () => {
  let mapped: string[] = [];
  const mappedKernel = () =>
    new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: CATALOG,
      statusKey: key,
      statusKid: "as-status",
      now,
      activationPolicies: REGISTRY,
      entryAudiences: () => mapped,
    });

  it("a drawdown after the trusted mapping changes draws each entry with the association its ceiling consent retained, and carries the ceiling's association", () => {
    mapped = ["https://rs-a.test/"];
    const k = mappedKernel();
    const pred = predecessorOn(k);
    expect(pred.approved_audiences).toEqual([["https://rs-a.test/"]]);
    expect(pred.ceiling_audiences).toEqual(CEILING.map(() => ["https://rs-a.test/"]));
    mapped = ["https://rs-a.test/", "https://rs-b.test/"];
    const succ = drawdownOn(k, pred);
    expect(succ.approved_audiences).toEqual(succ.authority_set.map(() => ["https://rs-a.test/"]));
    expect(k.get(succ.id)?.approved_audiences).toEqual(succ.authority_set.map(() => ["https://rs-a.test/"]));
    expect(k.get(succ.id)?.ceiling_audiences).toEqual(CEILING.map(() => ["https://rs-a.test/"]));
  });

  it("a drawdown that narrows the ceiling keeps each carried ceiling entry's association, and a ceiling consented with none draws entries with none (fail closed)", () => {
    mapped = ["https://rs-a.test/"];
    const k = mappedKernel();
    const pred = predecessorOn(k, reads(["payments:invoice.read"]), "drawdown-narrow");
    mapped = ["https://rs-a.test/", "https://rs-b.test/"];
    const succ = drawdownOn(k, pred);
    expect(succ.authority_ceiling).not.toEqual(pred.authority_ceiling);
    expect(succ.ceiling_audiences).toEqual((succ.authority_ceiling ?? []).map(() => ["https://rs-a.test/"]));
    // A predecessor whose ceiling consent retained no association.
    const legacy = predecessorOn(k);
    const { ceiling_audiences: _drop, ...stored } = JSON.parse(
      (k.db.prepare("SELECT ceiling_json FROM missions WHERE id = ?").get(legacy.id) as { ceiling_json: string }).ceiling_json,
    );
    k.db.prepare("UPDATE missions SET ceiling_json = ? WHERE id = ?").run(JSON.stringify(stored), legacy.id);
    const drawn = drawdownOn(k, k.get(legacy.id) as MissionRecord);
    const widened = drawn.authority_set.findIndex((e) => e.actions.includes("payments:invoice.list"));
    expect(drawn.approved_audiences?.[widened]).toEqual([]);
  });
});

describe("a drawdown successor keeps its predecessor's renewal constraints (@spec mission-base#creation-paths, mission-base#lineage, #2095, D1411)", () => {
  /** The code a commit refuses with, or the form the successor receives. */
  const formOrRefusal = (kernel: MissionKernel, pred: MissionRecord): string => {
    try {
      return kernel.renewalOf(drawdownOn(kernel, pred).id)?.form as string;
    } catch (e) {
      if (e instanceof IntentError) return `refused:${e.code}`;
      throw e;
    }
  };

  it("a drawdown successor of a none Mission is none, never refresh, even once its client is issued refresh tokens, and is refused where the client can no longer end it, leaving the predecessor active (@spec mission-base#creation-paths, #2095, D1411)", () => {
    const renewal = new SwitchableRenewal({ "parent-agent": "none" });
    const kernel = makeKernel(RULE, renewal);
    const kept = predecessorOn(kernel);
    const refused = predecessorOn(kernel);
    expect(kernel.renewalOf(kept.id)?.form).toBe("none");
    renewal.set({ "parent-agent": "refresh+ends" });
    expect(formOrRefusal(kernel, kept)).toBe("none");
    renewal.set({ "parent-agent": "refresh" });
    const before = kernel.allMissions().length;
    expect(formOrRefusal(kernel, refused)).toBe("refused:unauthorized_client");
    expect(kernel.allMissions()).toHaveLength(before);
    expect(kernel.get(refused.id)?.state).toBe("active");
  });

  it("a drawdown successor of a refresh Mission is evaluated for its client now: none where it is now issued no refresh tokens and can end it, refused where it can be given no form (@spec mission-base#creation-paths, #2095, D1411)", () => {
    const renewal = new SwitchableRenewal({ "parent-agent": "refresh" });
    const kernel = makeKernel(RULE, renewal);
    const first = predecessorOn(kernel);
    const second = predecessorOn(kernel);
    renewal.set({ "parent-agent": "none" });
    expect(formOrRefusal(kernel, first)).toBe("none");
    renewal.set({ "parent-agent": "neither" });
    expect(formOrRefusal(kernel, second)).toBe("refused:unauthorized_client");
    expect(kernel.get(second.id)?.state).toBe("active");
  });
});

describe("D37 rechecked at drawdown adjudication, drawdowns recorded or not (@spec mission#approval-authentication, progressive#in-ceiling-expansion, D37, D1497)", () => {
  const schedule: AuthorityEntry = { ...execute(), actions: ["payments:payment.schedule"] };
  const WRITE_DRAWDOWN = [...reads(["payments:invoice.read"]), schedule];
  /** The deployment's approver role (Bob and Dana) and its approval-floor classification (D1498). */
  const SOURCE = { holdsRole: (sub: string) => sub === "bob" || sub === "dana", classification: APPROVAL_FLOOR.classification };
  const NOBODY = { holdsRole: () => false, classification: APPROVAL_FLOOR.classification };
  /**
   * A Mission stored before the rule: Bob's read-only Mission, its ceiling
   * consented by Bob for himself. Bob holds the role, so only his being the
   * Subject can refuse.
   */
  const selfConsented = (
    kernel: MissionKernel,
    ceiling: AuthorityEntry[] = CEILING,
    authority: AuthorityEntry[] = reads(["payments:invoice.read"]),
    policyId = "drawdown-std",
  ) =>
    kernel.approve({
      intent: intentFor("Read Acme invoices"),
      proposedAuthority: authority,
      subject: BOB,
      approver: BOB,
      clientId: "parent-agent",
      approvalEventId: `pred-${seq++}`,
      ceiling: assembledCeilingOffer({ authority_ceiling: ceiling, drawdown_policy: { id: policyId, version: "1" } }, kernel.resourceContracts()) as never,
    });
  /**
   * The adapter's adjudication on a kernel that records no drawdown, an hour
   * after the consent, then the successor it would commit when policy
   * adjudicates it: what was granted, and how many Missions exist.
   */
  const adjudicated = (kernel: MissionKernel, pred: MissionRecord, requested: AuthorityEntry[], source: unknown = SOURCE) => {
    clockMs = T0 + HOUR;
    // The successor's complete derived set, as the adapter derives it under the ceiling.
    const derived = drawdownRequested(kernel, intentFor("Widen"), requested, pred.authority_ceiling ?? []);
    const decided = adjudicateDrawdown(kernel, OPTIONS, { predecessor: pred, requested: derived, isCrossDomain: () => false, writeSeparation: source } as never);
    const granted = decided.outcome === "policy" ? drawdownOn(kernel, pred, requested).authority_set.flatMap((e) => e.actions).sort() : null;
    return {
      outcome: decided.outcome,
      reason: decided.outcome === "fresh_approval" ? decided.reason : null,
      granted,
      missions: kernel.allMissions().length,
    };
  };
  const unrecorded = () => {
    clockMs = T0;
    const kernel = makeKernel(null);
    expect(kernel.recordsCeilingDrawdowns).toBe(false);
    return kernel;
  };

  it("decisive: with drawdowns unrecorded, a Mission stored before the rule whose Subject consented a write-bearing ceiling for itself draws the write down only through a fresh approval, governance_consent_ineligible, nothing committed", () => {
    const kernel = unrecorded();
    const pred = selfConsented(kernel);
    expect(adjudicated(kernel, pred, WRITE_DRAWDOWN)).toEqual({ outcome: "fresh_approval", reason: "governance_consent_ineligible", granted: null, missions: 1 });
  });

  it("with drawdowns unrecorded, a read drawdown under the same self-consented write-bearing ceiling also falls back, as the recorded gate refuses it: the consent itself is ineligible", () => {
    const kernel = unrecorded();
    const pred = selfConsented(kernel);
    expect(adjudicated(kernel, pred, reads(["payments:invoice.read", "payments:invoice.list"]))).toEqual({
      outcome: "fresh_approval",
      reason: "governance_consent_ineligible",
      granted: null,
      missions: 1,
    });
  });

  it("with drawdowns unrecorded, a write-bearing ceiling a distinct Approver consented falls back once the Approver no longer holds the approver role; holding it, the write is drawn by policy", () => {
    const revoked = unrecorded();
    const lost = predecessorOn(revoked);
    expect(adjudicated(revoked, lost, WRITE_DRAWDOWN, NOBODY)).toEqual({ outcome: "fresh_approval", reason: "governance_consent_ineligible", granted: null, missions: 1 });
    const kernel = unrecorded();
    const held = predecessorOn(kernel);
    expect(adjudicated(kernel, held, WRITE_DRAWDOWN)).toEqual({
      outcome: "policy",
      reason: null,
      granted: ["payments:invoice.read", "payments:payment.schedule"],
      missions: 2,
    });
  });

  it("control: with drawdowns unrecorded, the Subject's self-consent of a read-only ceiling still draws a read down by policy", () => {
    const kernel = unrecorded();
    const pred = selfConsented(kernel, CEILING.slice(0, 1));
    expect(adjudicated(kernel, pred, reads(["payments:invoice.read", "payments:invoice.list"]))).toEqual({
      outcome: "policy",
      reason: null,
      granted: ["payments:invoice.list", "payments:invoice.read"],
      missions: 2,
    });
  });

  it("an adjudication that read no approver role or write list is never adjudicated by policy: it falls back governance_consent_ineligible", () => {
    const kernel = unrecorded();
    const pred = predecessorOn(kernel);
    clockMs = T0 + HOUR;
    const derived = drawdownRequested(kernel, intentFor("Widen"), WRITE_DRAWDOWN, pred.authority_ceiling ?? []);
    const { inputs } = gatherDrawdownInputs(kernel, OPTIONS, { predecessor: pred, requested: derived, isCrossDomain: () => false });
    expect(decideDrawdown(inputs)).toEqual({ outcome: "fresh_approval", reason: "governance_consent_ineligible" });
    const read = gatherDrawdownInputs(kernel, OPTIONS, { predecessor: pred, requested: derived, isCrossDomain: () => false, writeSeparation: SOURCE } as never);
    expect(decideDrawdown(read.inputs)).toEqual({ outcome: "policy" });
  });

  it("with drawdowns recorded, the same self-consented Mission falls back governance_consent_ineligible at the commit, nothing written", () => {
    clockMs = T0;
    const kernel = makeKernel();
    const pred = selfConsented(kernel);
    clockMs = T0 + HOUR;
    expect(outcome(() => drawdownOn(kernel, pred, WRITE_DRAWDOWN))).toBe("governance_refused:governance_consent_ineligible");
    expect(kernel.allMissions()).toHaveLength(1);
    expect(kernel.governanceRecords.count()).toBe(0);
  });

  it("a recorded drawdown replays clean whether its retained inputs carry the write-separation facts or not (a record retained before the recheck), and replay reads them from the retained rule and the bound consent, never from the inputs", () => {
    const { kernel, successor } = recorded();
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: true });
    kernel.db.prepare("UPDATE drawdown_record_inputs SET inputs_json = json_remove(inputs_json, '$.adjudication.write_separation') WHERE mission_id = ?").run(successor.id);
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: true });
    tamperInputs(kernel, "$.adjudication.write_separation", JSON.stringify({ consent_principal: "alice", subject: "alice", approver_holds_role: false, write_actions: ["payments:invoice.read"] }), successor.id);
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: true });
  });

  it("a recorded drawdown retains no write-separation facts in its inputs: replay derives them from the retained rule and the bound consent, so the record's shape is unchanged (D1497 F5)", () => {
    const { kernel, successor } = recorded();
    const row = kernel.db.prepare("SELECT inputs_json FROM drawdown_record_inputs WHERE mission_id = ?").get(successor.id) as { inputs_json: string };
    const adjudication = (JSON.parse(row.inputs_json) as { adjudication: Record<string, unknown> }).adjudication;
    expect({ retained: Object.hasOwn(adjudication, "write_separation"), rechecked: recheck(kernel, successor.id) }).toEqual({ retained: false, rechecked: { rechecked: true } });
  });

  /** A read-only ceiling: the floor classifies each of its actions a read. */
  const READ_ONLY_CEILING = CEILING.slice(0, 1);
  /** An Authority Set holding a consequential write beside the read, which a Subject approving for itself may not approve (D37). */
  const WRITE_AUTHORITY = [...reads(["payments:invoice.read"]), schedule];
  const READ_LIST = reads(["payments:invoice.read", "payments:invoice.list"]);
  /** A recorded drawdown an hour after the consent: its outcome, and the Missions and governance records that exist after it. */
  const recordedDrawdown = (kernel: MissionKernel, pred: MissionRecord, requested: AuthorityEntry[]) => {
    clockMs = T0 + HOUR;
    return { outcome: outcome(() => drawdownOn(kernel, pred, requested)), missions: kernel.allMissions().length, records: kernel.governanceRecords.count() };
  };
  const recordingKernel = () => {
    clockMs = T0;
    const kernel = makeKernel();
    expect(kernel.recordsCeilingDrawdowns).toBe(true);
    return kernel;
  };

  it("decisive: a Mission stored before the rule whose Subject approved a write for itself under a read-only ceiling draws a read down only through a fresh approval, recorded or not: the unrecorded adjudication reads the consenting Authority Set with the ceiling, as the recorded gate does (D1494, D1497)", () => {
    const plain = unrecorded();
    const unrecordedOutcome = adjudicated(plain, selfConsented(plain, READ_ONLY_CEILING, WRITE_AUTHORITY), READ_LIST);
    const kernel = recordingKernel();
    const recordedOutcome = recordedDrawdown(kernel, selfConsented(kernel, READ_ONLY_CEILING, WRITE_AUTHORITY), READ_LIST);
    expect({ unrecorded: unrecordedOutcome, recorded: recordedOutcome }).toEqual({
      unrecorded: { outcome: "fresh_approval", reason: "governance_consent_ineligible", granted: null, missions: 1 },
      recorded: { outcome: "governance_refused:governance_consent_ineligible", missions: 1, records: 0 },
    });
  });

  it("control: the same self-consent of the read-only ceiling, its consenting Authority Set read-only, draws the read by policy, recorded or not", () => {
    const plain = unrecorded();
    const unrecordedOutcome = adjudicated(plain, selfConsented(plain, READ_ONLY_CEILING), READ_LIST);
    const kernel = recordingKernel();
    const recordedOutcome = recordedDrawdown(kernel, selfConsented(kernel, READ_ONLY_CEILING), READ_LIST);
    expect({ unrecorded: unrecordedOutcome, recorded: recordedOutcome }).toEqual({
      unrecorded: { outcome: "policy", reason: null, granted: ["payments:invoice.list", "payments:invoice.read"], missions: 2 },
      recorded: { outcome: "activated", missions: 2, records: 1 },
    });
  });

  it("with drawdowns unrecorded, the adjudication reads the consenting Mission's Authority Set, not the predecessor's: a read drawdown from a read-only successor of that write-holding self-consent also goes to a fresh approval, nothing committed", () => {
    const kernel = unrecorded();
    const consenting = selfConsented(kernel, READ_ONLY_CEILING, WRITE_AUTHORITY);
    // The successor the chain committed before the rule: it keeps the read and drops the write.
    const successor = drawdownOn(kernel, consenting, reads(["payments:invoice.read"]));
    expect({ predecessor: successor.predecessor, actions: successor.authority_set.flatMap((e) => e.actions) }).toEqual({
      predecessor: consenting.id,
      actions: ["payments:invoice.read"],
    });
    expect(adjudicated(kernel, successor, READ_LIST)).toEqual({ outcome: "fresh_approval", reason: "governance_consent_ineligible", granted: null, missions: 2 });
  });

  it("a recorded drawdown's replay reads the consenting Authority Set at the decision (step 5), as its commit did: a record whose consenting Mission and retained consent both hold a write its Subject approved for itself replays to a fresh approval there", () => {
    const kernel = recordingKernel();
    const pred = selfConsented(kernel, READ_ONLY_CEILING);
    const drawn = recordedDrawdown(kernel, pred, READ_LIST);
    expect(drawn).toEqual({ outcome: "activated", missions: 2, records: 1 });
    const successor = kernel.allMissions().find((m) => m.predecessor === pred.id) as MissionRecord;
    expect(recheck(kernel, successor.id)).toEqual({ rechecked: true });
    // The consenting Mission's Authority Set, as stored, with the write
    // added, written identically to the record and the retained consent, as
    // replay binds the one to the other (step 4).
    const row = kernel.db.prepare("SELECT authority_set_json FROM missions WHERE id = ?").get(pred.id) as { authority_set_json: string };
    const withWrite = JSON.stringify([...(JSON.parse(row.authority_set_json) as AuthorityEntry[]), schedule]);
    kernel.db.prepare("UPDATE missions SET authority_set_json = ? WHERE id = ?").run(withWrite, pred.id);
    tamperInputs(kernel, "$.consent.authority", withWrite, successor.id);
    expect(recheck(kernel, successor.id)).toEqual({
      rechecked: false,
      step: 5,
      reason: "the drawdown decision does not replay to a policy activation: governance_consent_ineligible",
    });
  });

  it("with drawdowns unrecorded, the adjudication reads the consenting Mission's ceiling as consented, not the predecessor's narrowed one: a read drawdown from a successor whose ceiling a retiring drawdown policy narrowed to its reads, under a write-bearing ceiling its Subject consented for itself, goes to a fresh approval, nothing committed", () => {
    /** The standard rules, retiring from the carried ceiling every write a successor does not hold (#1468). */
    const RETIRE_WRITES: RegisteredActivationPolicy = {
      version: "1",
      content_type: "application/json",
      content: JSON.stringify({
        max_added_actions: 1,
        ceiling_review_cadence_s: 30 * 86400,
        retire_undrawn_actions: ["payments:payment.schedule", "payments:payment.schedule.cancel", "payments:payment.execute", "payments:remittance.send"],
      }),
    };
    clockMs = T0;
    const kernel = new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: CATALOG,
      statusKey: key,
      statusKid: "as-status",
      now,
      activationPolicies: { ...REGISTRY, "drawdown-retire-writes": RETIRE_WRITES },
    });
    expect(kernel.recordsCeilingDrawdowns).toBe(false);
    const consenting = selfConsented(kernel, CEILING, undefined, "drawdown-retire-writes");
    // The successor the chain committed before the rule, through the
    // production narrowing: it holds the read, so every write leaves the
    // ceiling it carries, under the same consent.
    clockMs = T0 + HOUR / 2;
    const successor = withTransaction(kernel.db, () =>
      createCeilingDrawdownInCallerTx(kernel, {
        predecessorId: consenting.id,
        intent: intentFor(`Narrow ${seq++}`),
        proposedAuthority: reads(["payments:invoice.read"]),
        activationActor: { iss: ISS, sub: "parent-agent" },
        policy: { ref: consenting.drawdown_policy as never, snapshot: RETIRE_WRITES },
        restrictionsAtAdjudication: { containment: 0, discharge: 0 },
        governance: { options: OPTIONS, isCrossDomain: () => false },
      }),
    );
    expect({
      ceiling: (successor.authority_ceiling ?? []).flatMap((e) => e.actions),
      sameConsent: successor.ceiling_consent_hash === consenting.ceiling_consent_hash,
      narrowed: successor.ceiling_hash !== consenting.ceiling_hash,
    }).toEqual({ ceiling: ["payments:invoice.list", "payments:invoice.read", "payments:vendor.read"], sameConsent: true, narrowed: true });
    clockMs = T0 + HOUR;
    const derived = drawdownRequested(kernel, intentFor("Widen"), READ_LIST, successor.authority_ceiling ?? []);
    const decided = adjudicateDrawdown(kernel, OPTIONS, { predecessor: successor, requested: derived, isCrossDomain: () => false, writeSeparation: SOURCE } as never);
    expect({
      outcome: decided.outcome,
      reason: decided.outcome === "fresh_approval" ? decided.reason : null,
      missions: kernel.allMissions().length,
    }).toEqual({ outcome: "fresh_approval", reason: "governance_consent_ineligible", missions: 2 });
  });

  it("a recorded drawdown's replay reads the consenting Mission's ceiling as consented at the decision (step 5): a record whose consenting ceiling and retained consent both carry a write its Subject consented for itself, its Authority Set and the predecessor's ceiling read-only, replays to a fresh approval there", () => {
    const kernel = recordingKernel();
    const consenting = selfConsented(kernel, READ_ONLY_CEILING);
    clockMs = T0 + HOUR / 2;
    const first = drawdownOn(kernel, consenting, reads(["payments:invoice.read"]));
    clockMs = T0 + HOUR;
    const second = drawdownOn(kernel, first, READ_LIST);
    expect({ missions: kernel.allMissions().length, records: kernel.governanceRecords.count(), rechecked: recheck(kernel, second.id) }).toEqual({
      missions: 3,
      records: 2,
      rechecked: { rechecked: true },
    });
    // The consenting Mission's ceiling, as stored, with the write added,
    // written identically to the record and the retained consent, as replay
    // binds the one to the other (step 4); the predecessor's own ceiling and
    // every Authority Set stay read-only.
    const row = kernel.db.prepare("SELECT ceiling_json FROM missions WHERE id = ?").get(consenting.id) as { ceiling_json: string };
    const withWrite = JSON.stringify([...(JSON.parse(row.ceiling_json) as { authority_ceiling: AuthorityEntry[] }).authority_ceiling, schedule]);
    kernel.db.prepare("UPDATE missions SET ceiling_json = json_set(ceiling_json, '$.authority_ceiling', json(?)) WHERE id = ?").run(withWrite, consenting.id);
    tamperInputs(kernel, "$.consent.ceiling", withWrite, second.id);
    expect(recheck(kernel, second.id)).toEqual({
      rechecked: false,
      step: 5,
      reason: "the drawdown decision does not replay to a policy activation: governance_consent_ineligible",
    });
  });

  it("an adjudication whose ceiling consent's Mission cannot be found is never adjudicated by policy: it falls back governance_consent_ineligible (fail closed)", () => {
    const kernel = unrecorded();
    const pred = selfConsented(kernel, READ_ONLY_CEILING);
    clockMs = T0 + HOUR;
    const derived = drawdownRequested(kernel, intentFor("Widen"), READ_LIST, pred.authority_ceiling ?? []);
    const decide = (predecessor: MissionRecord) =>
      decideDrawdown(gatherDrawdownInputs(kernel, OPTIONS, { predecessor, requested: derived, isCrossDomain: () => false, writeSeparation: SOURCE } as never).inputs);
    // The walk to the consenting Mission matches on the consent's commitment.
    // A stored ceiling always carries one, so a record carrying none, which
    // leaves it unfound, is built here, at the decision.
    const { ceiling_hash: _hash, ceiling_consent_hash: _consent, ...uncommitted } = pred;
    expect({ found: decide(pred), unfound: decide(uncommitted as MissionRecord) }).toEqual({
      found: { outcome: "policy" },
      unfound: { outcome: "fresh_approval", reason: "governance_consent_ineligible" },
    });
  });
});

describe("a drawdown recording rule version recorded under the write list is evaluated by its own bytes (@spec approval-governance#re-check, mission#approval-authentication, D37, D1498)", () => {
  /** The write list the rule's consent recorded before D1498. */
  const WRITE_LIST = ["payments:payment.execute", "payments:payment.schedule", "payments:payment.schedule.cancel", "payments:remittance.send"];
  /** The rule as a version recorded under the write list stored it: its consent carries `write_actions` in place of the floor classification. */
  const legacyOf = (rule: RegisteredDrawdownRecordingRule, writes: string[] = WRITE_LIST): RegisteredDrawdownRecordingRule => {
    const parsed = JSON.parse(rule.content) as { consent: Record<string, JsonValue> } & Record<string, JsonValue>;
    const { floor_classification: _floor, ...consent } = parsed.consent;
    const content = canonicalize({ ...parsed, consent: { ...consent, write_actions: writes } } as JsonValue);
    return { ...rule, version: createHash("sha256").update(content, "utf8").digest("base64url").slice(0, 16), content };
  };
  const LEGACY = legacyOf(RULE);
  /** payment.reverse: a write the floor classifies irreversible_action that the write list never named. */
  const REVERSE: AuthorityEntry = { ...execute(), actions: ["payments:payment.reverse"] };
  const WIDER_POLICY = { ...DERIVATION_POLICY, ceiling: [...DERIVATION_POLICY.ceiling, REVERSE] };
  const kernelUnder = (rule: RegisteredDrawdownRecordingRule) =>
    new MissionKernel({
      issuer: ISS,
      policy: WIDER_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(WIDER_POLICY.ceiling, ["parent-agent"], ["bob"]),
      statusKey: key,
      statusKid: "as-status",
      now,
      activationPolicies: REGISTRY,
      ceilingDrawdownRecording: { rule },
    });
  /** Bob's read-only Mission, its ceiling consented by Bob for himself: he holds the role, so only his being the Subject can refuse. */
  const selfConsented = (kernel: MissionKernel, ceiling: AuthorityEntry[]) =>
    kernel.approve({
      intent: intentFor("Read Acme invoices"),
      proposedAuthority: reads(["payments:invoice.read"]),
      subject: BOB,
      approver: BOB,
      clientId: "parent-agent",
      approvalEventId: `pred-${seq++}`,
      ceiling: assembledCeilingOffer({ authority_ceiling: ceiling, drawdown_policy: { id: "drawdown-std", version: "1" } }, kernel.resourceContracts()) as never,
    });
  /** A read drawdown an hour after Bob's self-consent of `ceiling` under `rule`: its outcome, and the successor when one commits. */
  const drawn = (rule: RegisteredDrawdownRecordingRule, ceiling: AuthorityEntry[]) => {
    clockMs = T0;
    const kernel = kernelUnder(rule);
    const pred = selfConsented(kernel, ceiling);
    clockMs = T0 + HOUR;
    let successor: MissionRecord | undefined;
    const result = outcome(() => {
      successor = drawdownOn(kernel, pred);
    });
    return { kernel, result, successor };
  };
  const READS_AND_REVERSE = [CEILING[0] as AuthorityEntry, REVERSE];
  const READS_AND_EXECUTE = [CEILING[0] as AuthorityEntry, execute()];

  it("parses both shapes, the floor classification and the write list, and refuses a consent carrying both, neither, or a malformed classification", () => {
    expect(Object.hasOwn(parseDrawdownRecordingRule(RULE.content).consent, "floor_classification")).toBe(true);
    expect(parseDrawdownRecordingRule(LEGACY.content).consent).toMatchObject({ write_actions: WRITE_LIST });
    const withConsent = (edit: (c: Record<string, unknown>) => void) => {
      const parsed = JSON.parse(RULE.content) as { consent: Record<string, unknown> };
      edit(parsed.consent);
      return JSON.stringify(parsed);
    };
    expect(() => parseDrawdownRecordingRule(withConsent((c) => (c.write_actions = WRITE_LIST)))).toThrow(/consent members are wrong/);
    expect(() => parseDrawdownRecordingRule(withConsent((c) => delete c.floor_classification))).toThrow(/consent members are wrong/);
    expect(() => parseDrawdownRecordingRule(withConsent((c) => (c.floor_classification = [{ type: "mission_resource_access", resource: RESOURCE, actions: { "payments:payment.reverse": "irreversible_actoin" } }])))).toThrow(
      /consent floor_classification/,
    );
  });

  it("a drawdown under Bob's self-consent of a ceiling holding payment.reverse, which the write list never named, commits under a version recorded under it and replays clean; the current version sends it to a fresh approval, nothing committed", () => {
    const legacy = drawn(LEGACY, READS_AND_REVERSE);
    expect(legacy.result).toBe("activated");
    expect(recheck(legacy.kernel, (legacy.successor as MissionRecord).id)).toEqual({ rechecked: true });
    const current = drawn(RULE, READS_AND_REVERSE);
    expect(current.result).toBe("governance_refused:governance_consent_ineligible");
    expect(current.kernel.allMissions()).toHaveLength(1);
    expect(current.kernel.governanceRecords.count()).toBe(0);
  });

  it("a version recorded under the write list still sends a drawdown under Bob's self-consent of a ceiling holding payment.execute, a listed write, to a fresh approval", () => {
    const legacy = drawn(LEGACY, READS_AND_EXECUTE);
    expect(legacy.result).toBe("governance_refused:governance_consent_ineligible");
    expect(legacy.kernel.allMissions()).toHaveLength(1);
    expect(legacy.kernel.governanceRecords.count()).toBe(0);
  });

  it("a version recorded under the write list reads an operation-based entry naming no action in the ceiling its Subject consented for itself as write-bearing: a record whose consenting ceiling and retained consent carry one, its actions empty or absent, fails replay at the decision (step 5)", () => {
    // No consent can hold one: the approval surface offers no such ceiling,
    // so a recorded chain under Bob's self-consent of a read-only ceiling is
    // committed, and the entry is then added to the consenting Mission's
    // stored ceiling and the retained consent alike (step 4 binds them).
    const replays: Record<string, unknown> = {};
    for (const [label, entry] of [
      ["empty", { type: "mission_resource_access", resource: RESOURCE, actions: [] }],
      ["absent", { type: "mission_resource_access", resource: RESOURCE }],
    ] as const) {
      clockMs = T0;
      const kernel = kernelUnder(LEGACY);
      const consenting = selfConsented(kernel, CEILING.slice(0, 1));
      clockMs = T0 + HOUR / 2;
      const first = drawdownOn(kernel, consenting, reads(["payments:invoice.read"]));
      clockMs = T0 + HOUR;
      const second = drawdownOn(kernel, first);
      expect(recheck(kernel, second.id)).toEqual({ rechecked: true });
      const row = kernel.db.prepare("SELECT ceiling_json FROM missions WHERE id = ?").get(consenting.id) as { ceiling_json: string };
      const withEntry = JSON.stringify([...(JSON.parse(row.ceiling_json) as { authority_ceiling: AuthorityEntry[] }).authority_ceiling, entry]);
      kernel.db.prepare("UPDATE missions SET ceiling_json = json_set(ceiling_json, '$.authority_ceiling', json(?)) WHERE id = ?").run(withEntry, consenting.id);
      tamperInputs(kernel, "$.consent.ceiling", withEntry, second.id);
      replays[label] = recheck(kernel, second.id);
    }
    const refused = { rechecked: false, step: 5, reason: "the drawdown decision does not replay to a policy activation: governance_consent_ineligible" };
    expect(replays).toEqual({ empty: refused, absent: refused });
  });

  it("replays the retained bytes as recorded: the record's rule rewritten to the current shape, or with payment.reverse added to its write list, no longer reproduces approval_policy.digest (step 2)", () => {
    for (const rewrite of [RULE.content, legacyOf(RULE, [...WRITE_LIST, "payments:payment.reverse"]).content]) {
      const { kernel, successor } = drawn(LEGACY, READS_AND_REVERSE);
      kernel.db.prepare("UPDATE drawdown_recording_rules SET content = ?").run(Buffer.from(rewrite, "utf8"));
      expect(recheck(kernel, (successor as MissionRecord).id)).toEqual({
        rechecked: false,
        step: 2,
        reason: "the retained recording rule snapshot does not reproduce approval_policy.digest",
      });
    }
  });
});
