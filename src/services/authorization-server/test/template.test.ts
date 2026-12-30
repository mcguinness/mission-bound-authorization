import { activationPolicyDigest, authorityHash, intentHash } from "@mission/core";
import {
  APPROVAL_FLOOR,
  DEMO_DISPATCH_POLICIES,
  demoReconciliationTemplate,
  DERIVATION_POLICY,
  DISPATCH_PROHIBITED_ACTIONS,
  PROGRESSIVE_PROFILE,
} from "@mission/demo-data";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type CryptoKey, generateKeyPair } from "jose";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  type AuthorityEntry,
  ChildDelegationError,
  createChildMission,
  createExpansion,
  createTemplate,
  type CreateTemplateInput,
  DispatchError,
  DispatchMismatchError,
  type DispatchInput,
  type DispatchPolicies,
  dispatchFromTemplate,
  dispatchProhibitedCoverageGaps,
  IntentError,
  MissionKernel,
  type MissionRecord,
  publishedProhibitedPredicateMapping,
  resolvedAnchors,
  selectDispatchAgent,
  TemplateError,
  TemplateStore,
} from "../src/index.js";
import { renderedChildMaxima } from "../src/kernel/standing-consent-limit.js";
import { CreationIdempotencyStore } from "../src/kernel/creation-idempotency.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";
import { SwitchableRenewal } from "./renewal-forms.helper.js";

const ISS = "https://as.test";
const RESOURCE = DERIVATION_POLICY.ceiling[0].resource;
const POLICY_VERSION = DERIVATION_POLICY.policy_version;
const T0 = Date.parse("2026-07-01T00:00:00Z");
/** The shared clock: fixed at T0 unless a test moves it; reset before each test. */
let clockMs = T0;
const now = () => new Date(clockMs);

let key: CryptoKey;
let kernel: MissionKernel;
let store: TemplateStore;
let tmplSeq = 0;
let dspSeq = 0;

beforeAll(async () => {
  key = (await generateKeyPair("ES256")).privateKey;
});

beforeEach(() => {
  clockMs = T0;
  // Two Approvers, both real here: the templates this suite builds are
  // consented by "human-approver", and the shipped demo descriptor it also
  // exercises names "bob".
  kernel = new MissionKernel({ issuer: ISS, policy: DERIVATION_POLICY as never, authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["worker", "intruder", "subagent-invoice-extractor", "orchestrator"], ["human-approver", "bob"]), statusKey: key, statusKid: "as-status", now });
  store = new TemplateStore(now);
});

/**
 * @spec approval-governance#activation-policy-commitment — the Dispatch Policy snapshots this
 * suite's issuer holds, by id. A template commits the named snapshot's digest;
 * a Dispatch evaluates the registry it is handed, and a multi-Agent template's
 * selection rule is the snapshot's own `select_agent` member.
 */
const snapshotOf = (id: string, content = JSON.stringify({ id, rule: "dispatch within the template ceiling" })) => ({
  version: "1",
  content_type: "application/json",
  content,
});
/** A held snapshot whose selection rule names `agent`. */
const selecting = (id: string, agent: string) => snapshotOf(id, JSON.stringify({ id, select_agent: agent }));
const REGISTRY: DispatchPolicies = {
  "test-policy": snapshotOf("test-policy"),
  "names-unlisted": selecting("names-unlisted", "intruder"),
  "route-extractor": selecting("route-extractor", "subagent-invoice-extractor"),
  route: selecting("route", "subagent-invoice-extractor"),
  // @spec mission-template#dispatch, derivation-limits#effective-limit (#1119):
  // Dispatch Policies stating the per-instance derivation-limit maximum.
  "limit-3": snapshotOf("limit-3", JSON.stringify({ id: "limit-3", derivation_limit_ceiling: 3 })),
  "limit-null": snapshotOf("limit-null", JSON.stringify({ id: "limit-null", derivation_limit_ceiling: null })),
  "limit-zero": snapshotOf("limit-zero", JSON.stringify({ id: "limit-zero", derivation_limit_ceiling: 0 })),
  "limit-fraction": snapshotOf("limit-fraction", JSON.stringify({ id: "limit-fraction", derivation_limit_ceiling: 2.5 })),
  "limit-string": snapshotOf("limit-string", JSON.stringify({ id: "limit-string", derivation_limit_ceiling: "3" })),
};
const policyRef = (id: string) => ({ id, version: "1" });
/**
 * @spec mission#approval-authentication (D37, D1497): the principals holding
 * the approver role, given to every consent and Dispatch: this suite's
 * templates are consented by "human-approver" for "alice", and the shipped
 * demo descriptor by "bob" for himself (read-only).
 */
const ROLE = new Set(["human-approver", "bob"]);
/**
 * @spec mission#approval-event (step 2) (D1497): each Approver's approve-for
 * set, given to every consent and Dispatch beside ROLE: "human-approver"
 * approves for "alice", the Subject of this suite's templates.
 */
const APPROVES_FOR: ReadonlyMap<string, ReadonlySet<string>> = new Map([["human-approver", new Set(["alice"])]]);

/** A template ceiling entry on the payments resource (constraints restated so
 *  the double intersection is constraint-attributable). */
const ceilEntry = (actions: string[], maxAmount = "200.00"): AuthorityEntry => ({
  type: "mission_resource_access",
  resource: RESOURCE,
  actions,
  constraints: { max_amount: { amount: maxAmount, currency: "USD" }, vendors: ["acme"] },
});

const mkTemplate = (over: Partial<CreateTemplateInput> = {}, options: Partial<Parameters<typeof createTemplate>[2]> = {}) =>
  createTemplate(store, {
    template_version: "tmpl-v1",
    issuer: ISS,
    approver: { iss: ISS, sub: "human-approver" },
    ceiling: [ceilEntry(["payments:invoice.read", "payments:vendor.read", "payments:payment.schedule"])],
    dispatch_policy: policyRef("test-policy"),
    dispatchers: ["orchestrator"],
    recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents: ["worker"] },
    per_instance_lifetime_s: 3600,
    max_active: 3,
    rate_per_min: 5,
    review_cadence_s: 86400,
    approval_event_id: `tmpl-ev-${tmplSeq++}`,
    expires_at: "2026-12-01T00:00:00Z",
    ...over,
  }, { ...kernel.authoritySourceOptions(), dispatchPolicies: REGISTRY, approverRoleSubs: ROLE, approverApprovesFor: APPROVES_FOR, ...options });

/** An untrusted Intent proposing the given actions (default max_amount 500,
 *  which is exactly the policy ceiling, so any narrower final is attributable). */
const intentOf = (actions: string[], opts: { maxAmount?: string; expiresAt?: string } = {}) =>
  // kernel.validateIntent judges the requested ceiling against the INJECTED
  // clock (@spec mission#mission-intent), the same instant dispatch commits at.
  kernel.validateIntent(
    JSON.stringify({
      goal: "reconcile Acme",
      target_resources: [RESOURCE],
      expires_at: opts.expiresAt ?? "2027-01-01T00:00:00Z",
    }),
  );

/** @spec mission#authority-proposal — a dispatcher proposal on the standard
 *  carriage: the entries previously carried inside the Intent. */
const proposalOf = (actions: string[], maxAmount = "500.00"): AuthorityEntry[] => [
  {
    type: "mission_resource_access",
    resource: RESOURCE,
    actions,
    constraints: { max_amount: { amount: maxAmount, currency: "USD" } },
  },
];

const dispatch = (templateId: string, over: Partial<DispatchInput> = {}) =>
  dispatchFromTemplate(kernel, store, {
    templateId,
    dispatchEventId: `dsp-${dspSeq++}`,
    dispatcher: "orchestrator",
    intent: intentOf(["payments:invoice.read"]),
    subject: { iss: ISS, sub: "alice" },
    policyVersion: POLICY_VERSION,
    dispatchPolicies: REGISTRY,
    approverRoleSubs: ROLE,
    approverApprovesFor: APPROVES_FOR,
    ...over,
  });

const amountOf = (m: { authority_set: AuthorityEntry[] }) =>
  m.authority_set[0]?.constraints?.max_amount?.amount;

describe("createTemplate (@spec mission-template)", () => {
  it("commits review_cadence_s in template_hash", () => {
    const a = mkTemplate({ review_cadence_s: 3600 });
    const b = mkTemplate({ review_cadence_s: 7200 });
    expect(a.template_hash).not.toBe(b.template_hash);
    expect(store.get(b.id)?.review_cadence_s).toBe(7200);
  });

  it("computes a stable template_hash and is idempotent by approval_event_id", () => {
    const t = mkTemplate({ approval_event_id: "consent-1" });
    expect(t.id).toMatch(/^tmpl_/);
    expect(t.template_hash).toMatch(/^sha-256:/);
    expect(t.state).toBe("active");
    // Re-consent with the same approval event returns the SAME template.
    const again = createTemplate(store, {
      template_version: "tmpl-v1",
      issuer: ISS,
      approver: { iss: ISS, sub: "human-approver" },
      ceiling: [ceilEntry(["payments:invoice.read"])],
      dispatch_policy: policyRef("test-policy"),
      dispatchers: ["orchestrator"],
      recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents: ["worker"] },
      per_instance_lifetime_s: 3600,
      max_active: 3,
      rate_per_min: 5,
      review_cadence_s: 86400,
      approval_event_id: "consent-1",
      expires_at: "2026-12-01T00:00:00Z",
    }, kernel.authoritySourceOptions());
    expect(again.id).toBe(t.id);
    expect(again.template_hash).toBe(t.template_hash);
  });

  // @spec approval-governance#activation-policy-commitment — the consented template commits the
  // Dispatch Policy as an activation policy reference whose digest the issuer
  // computes from the snapshot it holds.
  it("commits the Dispatch Policy's content digest in template_hash and refuses a policy the issuer does not hold", () => {
    const t = mkTemplate();
    expect(t.dispatch_policy).toEqual({
      id: "test-policy",
      version: "1",
      digest: activationPolicyDigest(ISS, snapshotOf("test-policy")),
    });
    // Same id and version, different content: a different template_hash.
    const edited = createTemplate(
      store,
      {
        template_version: "tmpl-v1",
        issuer: ISS,
        approver: { iss: ISS, sub: "human-approver" },
        ceiling: [ceilEntry(["payments:invoice.read", "payments:vendor.read", "payments:payment.schedule"])],
        dispatch_policy: policyRef("test-policy"),
        dispatchers: ["orchestrator"],
        recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents: ["worker"] },
        per_instance_lifetime_s: 3600,
        max_active: 3,
        rate_per_min: 5,
        review_cadence_s: 86400,
        approval_event_id: `tmpl-ev-${tmplSeq++}`,
        expires_at: "2026-12-01T00:00:00Z",
      },
      {
        ...kernel.authoritySourceOptions(),
        dispatchPolicies: { "test-policy": snapshotOf("test-policy", '{"rule":"edited"}') },
        approverRoleSubs: ROLE,
        approverApprovesFor: APPROVES_FOR,
      },
    );
    expect(edited.dispatch_policy.digest).not.toBe(t.dispatch_policy.digest);
    expect(edited.template_hash).not.toBe(t.template_hash);
    // A request-body digest is never a fact: the issuer computes it.
    const claimed = mkTemplate({
      dispatch_policy: { ...policyRef("test-policy"), digest: "sha-256:forged" } as never,
    });
    expect(claimed.dispatch_policy.digest).toBe(t.dispatch_policy.digest);
    // An unheld policy, a version the issuer does not hold, or a malformed name refuses.
    expect(() => mkTemplate({ dispatch_policy: policyRef("unheld") })).toThrow(TemplateError);
    expect(() => mkTemplate({ dispatch_policy: { id: "test-policy", version: "2" } })).toThrow(TemplateError);
    expect(() => mkTemplate({ dispatch_policy: "test-policy" as never })).toThrow(TemplateError);
  });

  it("refuses an empty ceiling or non-positive bounds (TemplateError)", () => {
    expect(() => mkTemplate({ ceiling: [] })).toThrow(TemplateError);
    expect(() => mkTemplate({ per_instance_lifetime_s: 0 })).toThrow(TemplateError);
    expect(() => mkTemplate({ max_active: 0 })).toThrow(TemplateError);
    expect(() => mkTemplate({ rate_per_min: -1 })).toThrow(TemplateError);
    // @spec mission-template#the-mission-template — review_cadence is a
    // REQUIRED positive integer number of seconds.
    expect(() => mkTemplate({ review_cadence_s: 0 })).toThrow(TemplateError);
    expect(() => mkTemplate({ review_cadence_s: 1.5 })).toThrow(TemplateError);
    expect(() => mkTemplate({ review_cadence_s: undefined as never })).toThrow(TemplateError);
  });

  it("refuses dispatchers that are not a non-empty array of client_id strings (@spec mission-template#the-mission-template)", () => {
    expect(() => mkTemplate({ dispatchers: [] })).toThrow(/dispatchers must be a non-empty array of client_id strings/);
    expect(() => mkTemplate({ dispatchers: [""] })).toThrow(TemplateError);
  });

  it("refuses recipients that are not an object of non-empty subjects ({iss, sub}) and agents (@spec mission-template#the-mission-template)", () => {
    expect(() => mkTemplate({ recipients: ["worker"] as never })).toThrow(/recipients must be an object/);
    expect(() => mkTemplate({ recipients: { subjects: [], agents: ["worker"] } })).toThrow(/recipients\.subjects/);
    expect(() => mkTemplate({ recipients: { subjects: [{ iss: ISS } as never], agents: ["worker"] } })).toThrow(/recipients\.subjects/);
    expect(() => mkTemplate({ recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents: [] } })).toThrow(/recipients\.agents/);
  });
});

describe("dispatchFromTemplate double intersection (@spec mission-template#dispatch)", () => {
  it("clips by the TEMPLATE ceiling: an intent within policy but broader than the template narrows to the template", () => {
    // Template caps at 200; policy allows 500. The intent proposes 500 and both
    // actions, so any narrowing to 200 / dropped action is the TEMPLATE's doing.
    const t = mkTemplate({ ceiling: [ceilEntry(["payments:invoice.read"], "200.00")] });
    const intent = intentOf(["payments:invoice.read", "payments:payment.schedule"], { maxAmount: "500.00" });
    // Under policy alone the derivation would keep 500 and both actions.
    // @spec mission#authorization-derivation (#743) — template mode against
    // the real DERIVATION_POLICY now derives TWO fragments (the payments
    // ceiling is a money-bearing entry and a read-only entry), so the
    // payment.schedule fragment is selected by action, not `derived[0]`.
    const derived = kernel.derive(intent);
    const scheduleFragment = derived.find((e) => e.actions.includes("payments:payment.schedule"));
    expect(scheduleFragment?.constraints?.max_amount?.amount).toBe("500.00");
    // The dispatched instance is clipped to the template: 200, invoice.read only.
    const { mission } = dispatch(t.id, { intent });
    expect(amountOf(mission)).toBe("200.00");
    expect(mission.authority_set[0]?.actions).toEqual(["payments:invoice.read"]);
  });

  it("clips by the POLICY ceiling: an intent above policy narrows to policy even under a wide template", () => {
    // Template equals the policy cap (500), so the only effective clip is policy.
    const t = mkTemplate({ ceiling: [ceilEntry(["payments:invoice.read"], "500.00")] });
    const { mission } = dispatch(t.id, { intent: intentOf(["payments:invoice.read"], { maxAmount: "999.00" }) });
    expect(amountOf(mission)).toBe("500.00");
  });

  it("empty template intersection -> out_of_template_ceiling", () => {
    // Template permits only invoice.read; the intent asks only for payment.schedule
    // (valid under policy, so the FIRST derivation succeeds), leaving an empty
    // second intersection.
    const t = mkTemplate({ ceiling: [ceilEntry(["payments:invoice.read"], "200.00")] });
    try {
      dispatch(t.id, {
        intent: intentOf(["payments:payment.schedule"]),
        proposedAuthority: proposalOf(["payments:payment.schedule"]),
      });
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(DispatchError);
      expect((e as DispatchError).reason).toBe("out_of_template_ceiling");
    }
  });

  it("an intent empty under the POLICY surfaces as IntentError, NOT out_of_template_ceiling", () => {
    const t = mkTemplate();
    // A bogus action is in neither policy nor template: the first derivation
    // (kernel.derive) throws IntentError, which must propagate unmapped.
    expect(() =>
      dispatch(t.id, {
        intent: intentOf(["payments:bogus.action"]),
        proposedAuthority: proposalOf(["payments:bogus.action"]),
      }),
    ).toThrow(IntentError);
  });

  it("asserts final is a subset of both ceilings and recomputes authority_hash over final (differs from template_hash)", () => {
    const t = mkTemplate({ ceiling: [ceilEntry(["payments:invoice.read", "payments:payment.schedule"], "200.00")] });
    const { mission } = dispatch(t.id, { intent: intentOf(["payments:invoice.read", "payments:payment.schedule"]) });
    // authority_hash is over the INSTANCE's own final set, not the template body.
    expect(mission.authority_hash).toBe(authorityHash(ISS, mission.authority_set as never));
    expect(mission.authority_hash).not.toBe(t.template_hash);
    // Lineage carries the template commitment.
    expect(mission.template?.id).toBe(t.id);
    expect(mission.template?.template_hash).toBe(t.template_hash);
    expect(mission.template?.template_version).toBe("tmpl-v1");
    expect(mission.template?.dispatch_policy).toEqual({
      id: "test-policy",
      version: "1",
      digest: activationPolicyDigest(ISS, snapshotOf("test-policy")),
    });
  });
});

describe("dispatch gates (@spec mission-template#dispatch-refusals)", () => {
  it("records the TEMPLATE approver as the human of record (not the dispatcher)", () => {
    const t = mkTemplate();
    const { mission } = dispatch(t.id);
    expect(mission.approval_basis.consent_principal).toEqual({ iss: ISS, sub: "human-approver" });
    expect(mission.approval_basis.consent_principal.sub).not.toBe("orchestrator");
    expect(mission.client_id).toBe("worker"); // recipient becomes client_id
    expect(mission.subject).toEqual({ iss: ISS, sub: "alice" });
    expect(mission.policy_version).toBe(POLICY_VERSION);
  });

  it("is idempotent on a repeated dispatchEventId (same mission, no second dispatch row)", () => {
    const t = mkTemplate();
    const r1 = dispatch(t.id, { dispatchEventId: "evt-fixed" });
    const r2 = dispatch(t.id, { dispatchEventId: "evt-fixed" });
    expect(r2.mission.id).toBe(r1.mission.id);
    // Only ONE dispatch_events row was recorded for the template.
    expect(store.dispatchesSince(t.id, "1970-01-01T00:00:00Z")).toBe(1);
  });

  it("clamps expires_at to the earliest of intent / now+lifetime / template (verbatim)", () => {
    const t = mkTemplate({ per_instance_lifetime_s: 3600, expires_at: "2026-12-01T00:00:00Z" });
    // (i) intent is the earliest -> verbatim intent string.
    expect(dispatch(t.id, { intent: intentOf(["payments:invoice.read"], { expiresAt: "2026-07-01T00:30:00Z" }) }).mission.expires_at).toBe(
      "2026-07-01T00:30:00Z",
    );
    // (ii) now + per_instance_lifetime_s is the earliest -> synthesized string.
    expect(dispatch(t.id, { intent: intentOf(["payments:invoice.read"], { expiresAt: "2027-01-01T00:00:00Z" }) }).mission.expires_at).toBe(
      "2026-07-01T01:00:00.000Z",
    );
    // (iii) the template expiry is the earliest -> verbatim template string.
    const tShort = mkTemplate({ per_instance_lifetime_s: 999999, expires_at: "2026-07-01T00:10:00Z" });
    expect(dispatch(tShort.id, { intent: intentOf(["payments:invoice.read"], { expiresAt: "2027-01-01T00:00:00Z" }) }).mission.expires_at).toBe(
      "2026-07-01T00:10:00Z",
    );
  });

  /** A refused Dispatch commits nothing: no Mission and no dispatch event. */
  const expectNothingCommitted = (templateId: string, missionsBefore: number) => {
    expect(kernel.allMissions().length).toBe(missionsBefore);
    expect(store.dispatchesSince(templateId, "1970-01-01T00:00:00.000Z")).toBe(0);
  };

  it("refuses a dispatcher or recipient not on the template's lists", () => {
    const t = mkTemplate();
    const before = kernel.allMissions().length;
    try {
      dispatch(t.id, { dispatcher: "intruder" });
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("dispatcher_not_allowed");
    }
    expectNothingCommitted(t.id, before);
    // The Agent is never request-selected, so an unlisted one is reachable only
    // through a Dispatch Policy that names it; the membership check refuses it.
    const multi = mkTemplate({ recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents: ["worker", "subagent-invoice-extractor"] }, dispatch_policy: policyRef("names-unlisted") });
    try {
      dispatch(multi.id);
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("recipient_not_allowed");
    }
    expectNothingCommitted(multi.id, before);
  });

  // @spec mission-template#the-mission-template — the Mission Issuer selects
  // the instance's Agent from `agents` under the Dispatch Policy, never from
  // Dispatcher input: one listed Agent directly; several through the policy's
  // selection rule, never by array position.
  // @spec mission-template#dispatch (step 3), approval-governance#activation-policy-commitment —
  // a Dispatch Policy whose snapshot no longer matches the committed digest
  // never adjudicates a Dispatch, even under an unchanged version.
  it("refuses dispatch_policy_changed when the held policy's content, version, or presence changes, committing nothing", () => {
    const t = mkTemplate();
    const before = kernel.allMissions().length;
    const changes: DispatchPolicies[] = [
      { "test-policy": snapshotOf("test-policy", '{"rule":"edited under the same version"}') },
      { "test-policy": { ...snapshotOf("test-policy"), version: "2" } },
      {},
    ];
    for (const dispatchPolicies of changes) {
      try {
        dispatch(t.id, { dispatchPolicies });
        expect.unreachable();
      } catch (e) {
        expect((e as DispatchError).reason).toBe("dispatch_policy_changed");
      }
      expect(kernel.allMissions().length).toBe(before);
      expect(store.dispatchesSince(t.id, "1970-01-01T00:00:00.000Z")).toBe(0);
    }
    // The held snapshot it committed still dispatches.
    expect(dispatch(t.id).mission.template?.dispatch_policy).toEqual(t.dispatch_policy);
  });

  it("selects the one listed Agent directly and ignores an Agent named in the dispatch input", () => {
    const t = mkTemplate();
    expect(dispatch(t.id).mission.client_id).toBe("worker");
    expect(dispatch(t.id, { recipient: "intruder" } as Partial<DispatchInput>).mission.client_id).toBe("worker");
  });

  it("with several listed Agents, selects the Agent the committed Dispatch Policy snapshot names, and refuses agent_not_selected when it names none", () => {
    const agents = ["worker", "subagent-invoice-extractor"];
    const t = mkTemplate({ recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents }, dispatch_policy: policyRef("route-extractor") });
    const { mission } = dispatch(t.id);
    // Not the first listed Agent: the snapshot's rule, not array order, selected it.
    expect(mission.client_id).toBe("subagent-invoice-extractor");

    // A held, matching policy whose snapshot names no Agent selects none.
    const none = mkTemplate({ recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents }, dispatch_policy: policyRef("test-policy") });
    const before = kernel.allMissions().length;
    try {
      dispatch(none.id);
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("agent_not_selected");
    }
    expect(kernel.allMissions().length).toBe(before);
    expect(store.dispatchesSince(none.id, "1970-01-01T00:00:00.000Z")).toBe(0);
  });

  // @spec approval-governance#activation-policy-commitment — the selection rule Dispatch
  // evaluates is the committed snapshot itself: re-pointing it, even under an
  // unchanged version, is a changed policy, never a new selection.
  it("a selection rule changed after consent is dispatch_policy_changed, never a new selection", () => {
    const agents = ["worker", "subagent-invoice-extractor"];
    const t = mkTemplate({ recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents }, dispatch_policy: policyRef("test-policy") });
    const before = kernel.allMissions().length;
    // Consented under a snapshot that selects no Agent.
    try {
      dispatch(t.id);
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("agent_not_selected");
    }
    // The held policy now names an allowed Agent, under the same id and version.
    const repointed: DispatchPolicies = { "test-policy": selecting("test-policy", "worker") };
    expect(selectDispatchAgent(store.get(t.id) as never, repointed)).toBeUndefined();
    try {
      dispatch(t.id, { dispatchPolicies: repointed });
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("dispatch_policy_changed");
    }
    expect(kernel.allMissions().length).toBe(before);
    expect(store.dispatchesSince(t.id, "1970-01-01T00:00:00.000Z")).toBe(0);
  });

  // @spec mission-template#dispatch — the selected Agent is part of the
  // committed instance: a retried Dispatch returns it and never selects again.
  it("a retried Dispatch returns the committed Agent without selecting again", () => {
    const t = mkTemplate({ recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents: ["worker", "subagent-invoice-extractor"] }, dispatch_policy: policyRef("route") });
    const first = dispatch(t.id, { dispatchEventId: "evt-agent-retry" });
    expect(first.mission.client_id).toBe("subagent-invoice-extractor");
    // A retry under a policy that would now select differently, or under none
    // at all, returns the committed instance: it never selects (or verifies) again.
    const changed = dispatch(t.id, { dispatchEventId: "evt-agent-retry", dispatchPolicies: { route: selecting("route", "worker") } });
    expect(changed.mission.id).toBe(first.mission.id);
    expect(changed.mission.client_id).toBe("subagent-invoice-extractor");
    const unresolvable = dispatch(t.id, { dispatchEventId: "evt-agent-retry", dispatchPolicies: {} });
    expect(unresolvable.mission.id).toBe(first.mission.id);
    expect(unresolvable.mission.client_id).toBe("subagent-invoice-extractor");
  });

  it("refuses a Subject that matches a listed subject in only one of iss and sub (@spec mission-template#the-mission-template)", () => {
    const t = mkTemplate();
    const before = kernel.allMissions().length;
    // A local principal that is not a listed recipient is refused by the
    // recipient gate. A principal from another issuer namespace never reaches
    // it: the deployment's namespace check (#829) refuses it first, before the
    // dispatch idempotency check, as access_denied.
    try {
      dispatch(t.id, { subject: { iss: ISS, sub: "mallory" } });
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("recipient_not_allowed");
    }
    expectNothingCommitted(t.id, before);
    try {
      dispatch(t.id, { subject: { iss: "https://other.example", sub: "alice" } });
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(IntentError);
      expect((e as IntentError).code).toBe("access_denied");
    }
    expectNothingCommitted(t.id, before);
  });

  // @spec mission-template#template-consent — standing consent decays: the
  // Issuer dispatches nothing from a template whose most recent human approval
  // is OLDER than its review_cadence, measured from that approval (the
  // template's created_at). "Older than" is strict: at exactly the bound,
  // dispatch proceeds. A fresh approval re-consents as a new template.
  it("refuses dispatch once the template's approval is older than review_cadence, allows it exactly at the bound, and commits nothing on refusal", () => {
    const t = mkTemplate({ review_cadence_s: 3600 });
    expect(t.created_at).toBe(new Date(T0).toISOString());
    clockMs = T0 + 3600 * 1000;
    const atBound = dispatch(t.id);
    expect(atBound.mission.approval_basis?.approved_at).toBe(t.created_at);
    const before = kernel.allMissions().length;
    clockMs = T0 + 3601 * 1000;
    try {
      dispatch(t.id);
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("review_overdue");
    }
    expect(kernel.allMissions().length).toBe(before);
    expect(store.dispatchesSince(t.id, "1970-01-01T00:00:00.000Z")).toBe(1);
    const renewed = mkTemplate({ review_cadence_s: 3600 });
    expect(dispatch(renewed.id).mission.approval_basis?.approved_at).toBe(renewed.created_at);
  });

  it("refuses beyond max_active, and a slot frees when an instance terminates", () => {
    const t = mkTemplate({ max_active: 2, rate_per_min: 100 });
    const a = dispatch(t.id);
    dispatch(t.id);
    try {
      dispatch(t.id);
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("max_active_exceeded");
    }
    // Terminate one instance: its slot frees (the store counts its rows, the
    // dispatcher filters terminal via kernel.get) so a fresh dispatch succeeds.
    kernel.transition(a.mission.id, "revoke");
    expect(dispatch(t.id).mission.state).toBe("active");
  });

  it("refuses beyond rate_per_min in the trailing window", () => {
    const t = mkTemplate({ rate_per_min: 2, max_active: 100 });
    dispatch(t.id);
    dispatch(t.id);
    try {
      dispatch(t.id);
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("rate_exceeded");
    }
  });

  it("refuses a final authority containing a dispatch-prohibited action", () => {
    const t = mkTemplate({ ceiling: [ceilEntry(["payments:invoice.read", "payments:payment.execute"], "300.00")] });
    // Absent the prohibition, execute dispatches fine (it is within both ceilings).
    expect(dispatch(t.id, { intent: intentOf(["payments:payment.execute"]) }).mission.state).toBe("active");
    // With the prohibition (from config), the same dispatch is refused.
    try {
      dispatch(t.id, {
        intent: intentOf(["payments:payment.execute"]),
        dispatchProhibitedActions: ["payments:payment.execute"],
      });
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("dispatch_prohibited_class");
    }
  });

  it("refuses dispatch from a revoked or expired template (template_not_active)", () => {
    const revoked = mkTemplate();
    store.revoke(revoked.id);
    try {
      dispatch(revoked.id);
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("template_not_active");
    }
    const expired = mkTemplate({ expires_at: "2026-06-01T00:00:00Z" }); // before `now`
    try {
      dispatch(expired.id);
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("template_not_active");
    }
  });

  it("throws a plain Error for an unknown template", () => {
    expect(() => dispatch("tmpl_does_not_exist")).toThrow(/unknown template/);
  });
});

describe("instance ordinariness (@spec mission-template#dispatch)", () => {
  it("the dispatched instance behaves as an ordinary Mission: gate, contain, expand", () => {
    const t = mkTemplate({ ceiling: [ceilEntry(["payments:invoice.read", "payments:payment.schedule"], "200.00")] });
    const { mission } = dispatch(t.id, {
      intent: intentOf(["payments:invoice.read", "payments:payment.schedule"]),
    });

    // Gated derivation succeeds for the active instance.
    expect(() => kernel.gateDerivation(mission.id)).not.toThrow();

    // Containment narrows the instance like any Mission.
    const contained = kernel.contain(mission.id, {
      event: { type: "anomaly", source: "pdp", observed_at: now().toISOString(), event_id: "cev-1" },
      remove: [{ resource: RESOURCE, actions: ["payments:payment.schedule"] }],
    });
    expect(contained.record.version).toBe(2);
    expect(kernel.effectiveAuthoritySet(contained.record)[0]?.actions).toEqual(["payments:invoice.read"]);

    // Expansion creates a successor from the instance.
    const exp = createExpansion(kernel, {
      predecessorId: mission.id,
      intent: intentOf(["payments:invoice.read"]),
      approver: { iss: ISS, sub: "human-approver" },
      approvalEventId: "exp-1",
      approvedUntil: "2027-01-01T00:00:00Z",
    });
    expect(exp.successor.state).toBe("active");
    expect(exp.predecessor).toBe(mission.id);
  });

  it("persists the template lineage: kernel.get round-trips MissionRecord.template", () => {
    const t = mkTemplate();
    const { mission } = dispatch(t.id);
    // Reads through rowToRecord (the schema's template_json column), not the
    // in-memory record dispatch returned.
    const persisted = kernel.get(mission.id);
    expect(persisted?.template).toEqual(mission.template);
    expect(persisted?.template?.id).toBe(t.id);
  });
});

describe("approval basis (@spec approval-governance#standing-consent-bases, mission-template#template-lineage)", () => {
  it("records a template basis, round-tripped through the store, with the Dispatcher distinct from the consenting human", () => {
    const t = mkTemplate();
    const { mission } = dispatch(t.id, { dispatchEventId: "dsp-basis-1" });
    const persisted = kernel.get(mission.id);
    expect(persisted?.approval_basis).toEqual({
      type: "template",
      consent_principal: { iss: ISS, sub: "human-approver" },
      activation: {
        template_id: t.id,
        template_version: t.template_version,
        template_hash: t.template_hash,
        dispatch_event_id: "dsp-basis-1",
      },
      activation_actor: { iss: ISS, sub: "orchestrator" },
      root_commitment: t.template_hash,
      // @spec mission#mission-record (#580) — the RETAINED template record's
      // consent instant for this exact version, never the dispatch request's.
      approved_at: t.created_at,
    });
    // The Approver IS approval_basis.consent_principal (D48/O-38
    // convergence), which the record carries as `approver` (#2095).
    expect(persisted?.approver).toEqual(persisted?.approval_basis.consent_principal);
    // The Dispatcher (activation_actor) is distinct from the consenting human.
    expect(persisted?.approval_basis.activation_actor).not.toEqual(
      persisted?.approval_basis.consent_principal,
    );
    // Not folded into either integrity anchor: recomputing both from `intent`
    // and `authority_set` alone still matches, so approval_basis carries no
    // weight in the digests (the lock's hashing decision, made checkable).
    expect(mission.intent_hash).toBe(intentHash(ISS, mission.intent as never));
    expect(mission.authority_hash).toBe(authorityHash(ISS, mission.authority_set as never));
  });

  it("discloses approval_basis.type via introspection only to a privileged caller (#702: not on the baseline claim)", () => {
    const t = mkTemplate();
    const { mission } = dispatch(t.id);
    const fresh = kernel.get(mission.id) as MissionRecord;
    const claim = kernel.missionClaim(fresh);
    expect(Object.keys(claim).sort()).toEqual(["id", "issuer"]);
    const privileged = kernel.introspectionProjection(fresh, { disclose: new Set(["provenance"]) });
    expect(privileged.approval_basis).toEqual({ type: "template" });
  });
});

describe("seeded demo reconciliation template (@spec mission-template)", () => {
  it("createTemplate accepts the demo descriptor and it dispatches a read-only instance", () => {
    // The artifact the wire PR + demo consume: prove it both constructs AND
    // dispatches, against the same DERIVATION_POLICY the demo AS uses.
    const t = createTemplate(store, demoReconciliationTemplate(ISS) as never, {
      ...kernel.authoritySourceOptions(),
      dispatchPolicies: DEMO_DISPATCH_POLICIES,
      approvalFloor: APPROVAL_FLOOR,
    });
    const { mission } = dispatchFromTemplate(kernel, store, {
      templateId: t.id,
      dispatchEventId: "demo-dsp-1",
      dispatchPolicies: DEMO_DISPATCH_POLICIES,
      dispatcher: "ap-agent",
      // Template mode: no proposal, so the instance is the whole ceiling at
      // the payments resource.
      intent: intentOf([]),
      // The demo instance acts for the template's consenting human, its one
      // listed Subject, exactly as the /token dispatch grant establishes it.
      subject: { iss: ISS, sub: "bob" },
      policyVersion: POLICY_VERSION,
      dispatchProhibitedActions: DISPATCH_PROHIBITED_ACTIONS,
      approvalFloor: APPROVAL_FLOOR,
    });
    expect(mission.state).toBe("active");
    expect(mission.client_id).toBe("subagent-invoice-extractor");
    expect(mission.approval_basis.consent_principal).toEqual({ iss: ISS, sub: "bob" });
    // Read-only: no write/execute action survives the template ceiling.
    const actions = mission.authority_set.flatMap((e) => e.actions);
    expect(actions).toContain("payments:invoice.read");
    expect(actions).not.toContain("payments:payment.execute");
    expect(actions).not.toContain("payments:payment.schedule");
    // @spec mission-template#prohibited-classes (#1710, D877): admitted
    // under the shipped dispatch-prohibited set, it grants none of it.
    expect([...actions].sort()).toEqual(["payments:invoice.list", "payments:invoice.read"]);
  });

  it("the seeded template's ceiling carries no dispatch-prohibited action, so a Dispatch to every resource it names is admitted under the shipped set (@spec mission-template#prohibited-classes, #1710)", () => {
    const seed = demoReconciliationTemplate(ISS);
    const REPORTS = "http://localhost:4410/api";
    expect(seed.ceiling.map((e) => [e.resource, e.actions])).toEqual([
      [RESOURCE, ["payments:invoice.list", "payments:invoice.read"]],
      [REPORTS, ["reports:report.read"]],
    ]);
    expect(seed.ceiling.flatMap((e) => e.actions).filter((a) => DISPATCH_PROHIBITED_ACTIONS.includes(a))).toEqual([]);
    const t = createTemplate(store, seed as never, {
      ...kernel.authoritySourceOptions(),
      dispatchPolicies: DEMO_DISPATCH_POLICIES,
      approvalFloor: APPROVAL_FLOOR,
    });
    const { mission } = dispatchFromTemplate(kernel, store, {
      templateId: t.id,
      dispatchEventId: "demo-dsp-every-resource",
      dispatchPolicies: DEMO_DISPATCH_POLICIES,
      dispatcher: "ap-agent",
      intent: kernel.validateIntent(
        JSON.stringify({
          goal: "reconcile Acme invoices against the quarterly reports",
          target_resources: [RESOURCE, REPORTS],
          expires_at: "2027-01-01T00:00:00Z",
        }),
      ),
      subject: { iss: ISS, sub: "bob" },
      policyVersion: POLICY_VERSION,
      dispatchProhibitedActions: DISPATCH_PROHIBITED_ACTIONS,
      approvalFloor: APPROVAL_FLOOR,
    });
    expect(mission.authority_set.map((e) => [e.resource, [...e.actions].sort()])).toEqual([
      [RESOURCE, ["payments:invoice.list", "payments:invoice.read"]],
      [REPORTS, ["reports:report.read"]],
    ]);
  });
});

describe("a Dispatch never grants a privileged-administration action (@spec mission-template#prohibited-classes, #1710)", () => {
  // No shipped action is privileged administration, so this witness adds a
  // classification that makes one, holds the configured set to it through the
  // coverage check, and dispatches it at the kernel. The /token witnesses for
  // the other four predicates use shipped actions
  // (template-dispatch-endpoint.test.ts).
  it("refuses dispatch_prohibited_class, committing nothing, a Dispatch granting an action the published mapping classifies as privileged administration, once the configured set covers that mapping (#1710)", () => {
    const HR = "http://localhost:4499/mcp";
    const admin: AuthorityEntry = { type: "mission_resource_access", resource: HR, actions: ["hr:role.grant"] };
    const policy = { ...DERIVATION_POLICY, ceiling: [...DERIVATION_POLICY.ceiling, admin] };
    kernel = new MissionKernel({
      issuer: ISS,
      policy: policy as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(
        policy.ceiling as never,
        ["worker", "intruder", "subagent-invoice-extractor", "orchestrator"],
        ["human-approver", "bob"],
      ),
      statusKey: key,
      statusKid: "as-status",
      now,
    });
    const floor = {
      ...APPROVAL_FLOOR,
      classification: [
        ...APPROVAL_FLOOR.classification,
        {
          type: "mission_resource_access",
          resource: HR,
          cross_domain: false,
          actions: { "hr:role.grant": "privileged_administration" as const },
        },
      ],
    };
    const mapping = publishedProhibitedPredicateMapping(floor, PROGRESSIVE_PROFILE.external_communication_actions);
    const gaps = dispatchProhibitedCoverageGaps(DISPATCH_PROHIBITED_ACTIONS, floor.classification, mapping);
    expect(gaps).toEqual([{ action: "hr:role.grant", resource: HR, predicates: ["privileged_administration"] }]);
    const configured = [...DISPATCH_PROHIBITED_ACTIONS, ...gaps.map((g) => g.action)];
    expect(dispatchProhibitedCoverageGaps(configured, floor.classification, mapping)).toEqual([]);

    const t = mkTemplate({ ceiling: [admin] });
    const adminIntent = kernel.validateIntent(
      JSON.stringify({ goal: "grant the reconciler role", target_resources: [HR], expires_at: "2027-01-01T00:00:00Z" }),
    );
    const before = kernel.allMissions().length;
    try {
      dispatch(t.id, { intent: adminIntent, dispatchProhibitedActions: configured });
      expect.unreachable();
    } catch (e) {
      expect((e as DispatchError).reason).toBe("dispatch_prohibited_class");
    }
    expect(kernel.allMissions().length).toBe(before);
    expect(store.dispatchesSince(t.id, "1970-01-01T00:00:00.000Z")).toBe(0);
    // Under a set that leaves the action out (one the coverage check
    // refuses), the same Dispatch is admitted: the refusal is the configured
    // set's, which the check holds to the mapping.
    expect(dispatch(t.id, { intent: adminIntent }).mission.state).toBe("active");
  });
});

/** Expect `fn` to be refused as a fingerprint mismatch (invalid_request, not a Dispatch refusal reason). */
const expectMismatch = (fn: () => unknown) => expect(fn).toThrow(DispatchMismatchError);

describe("approval_event_id per Dispatch reservation (@spec mission-template#dispatch, approval-governance#standing-consent-bases)", () => {
  it("two Dispatches under one template consent create two Missions, each with its own approval_event_id, never the template's", () => {
    const t = mkTemplate();
    const a = dispatch(t.id, { dispatchEventId: "evt-a" }).mission;
    const b = dispatch(t.id, { dispatchEventId: "evt-b" }).mission;
    expect(b.id).not.toBe(a.id);
    expect(b.approval_event_id).not.toBe(a.approval_event_id);
    expect(a.approval_event_id).not.toBe(t.approval_event_id);
    expect(b.approval_event_id).not.toBe(t.approval_event_id);
    // Allocated per reservation, not derived from the reusable identifier.
    expect(a.approval_event_id).not.toBe("dsp_evt-a");
  });

  it("a retry by the same Dispatcher recovers the committed instance and its approval_event_id", () => {
    const t = mkTemplate();
    const first = dispatch(t.id, { dispatchEventId: "evt-retry" }).mission;
    const retry = dispatch(t.id, { dispatchEventId: "evt-retry" }).mission;
    expect(retry.id).toBe(first.id);
    expect(retry.approval_event_id).toBe(first.approval_event_id);
    expect(store.dispatchesSince(t.id, "1970-01-01T00:00:00Z")).toBe(1);
  });

  it("another permitted Dispatcher reusing the same dispatch_event_id gets its own instance, never the first Dispatcher's", () => {
    const t = mkTemplate({ dispatchers: ["orchestrator", "orchestrator-2"] });
    const first = dispatch(t.id, { dispatchEventId: "evt-shared", dispatcher: "orchestrator" }).mission;
    const second = dispatch(t.id, { dispatchEventId: "evt-shared", dispatcher: "orchestrator-2" }).mission;
    expect(second.id).not.toBe(first.id);
    expect(second.approval_event_id).not.toBe(first.approval_event_id);
    expect(second.approval_basis.activation_actor.sub).toBe("orchestrator-2");
    expect(first.approval_basis.activation_actor.sub).toBe("orchestrator");
  });

  it("a dispatch_event_id reused after its tombstone expires creates a new instance with a new approval_event_id", () => {
    const t = mkTemplate();
    const idempotency = new CreationIdempotencyStore(kernel, { retentionSeconds: 60 });
    const first = dispatch(t.id, { dispatchEventId: "evt-horizon", idempotency }).mission;
    // Within the retry horizon the key recovers the committed instance.
    clockMs = T0 + 30_000;
    expect(dispatch(t.id, { dispatchEventId: "evt-horizon", idempotency }).mission.id).toBe(first.id);
    // Past it, the tombstone is gone: the same key is a new operation.
    clockMs = T0 + 61_000;
    const reused = dispatch(t.id, { dispatchEventId: "evt-horizon", idempotency }).mission;
    expect(reused.id).not.toBe(first.id);
    expect(reused.approval_event_id).not.toBe(first.approval_event_id);
  });

  it("compares requested Dispatch scope as a case-sensitive set", () => {
    const t = mkTemplate();
    const input = { dispatchEventId: "evt-scope", requestedScope: "read write" };
    const first = dispatch(t.id, input).mission;
    const committed = kernel.allMissions().length;
    for (const requestedScope of ["Read write", "write", "read write extra"]) {
      expectMismatch(() => dispatch(t.id, { ...input, requestedScope }));
    }
    expectMismatch(() => dispatch(t.id, { dispatchEventId: input.dispatchEventId }));
    expect(dispatch(t.id, { ...input, requestedScope: "write read read" }).mission.id).toBe(first.id);
    expect(kernel.allMissions()).toHaveLength(committed);
  });

  it("the same Dispatcher's dispatch_event_id with a different fingerprint is refused, never recovered", () => {
    const t = mkTemplate();
    const other = mkTemplate();
    const first = dispatch(t.id, { dispatchEventId: "evt-fp", presenterJkt: "jkt-1" }).mission;
    const committed = kernel.allMissions().length;
    // A different template (the fingerprint's source).
    expectMismatch(() => dispatch(other.id, { dispatchEventId: "evt-fp", presenterJkt: "jkt-1" }));
    // A different presenter key (the fingerprint's cnf).
    expectMismatch(() => dispatch(t.id, { dispatchEventId: "evt-fp", presenterJkt: "jkt-2" }));
    // A different proposal (the fingerprint's proposal).
    expectMismatch(() =>
      dispatch(t.id, {
        dispatchEventId: "evt-fp",
        presenterJkt: "jkt-1",
        proposedAuthority: proposalOf(["payments:invoice.read"], "100.00"),
      }),
    );
    // Nothing new committed, and the unchanged retry still recovers.
    expect(kernel.allMissions().length).toBe(committed);
    expect(dispatch(t.id, { dispatchEventId: "evt-fp", presenterJkt: "jkt-1" }).mission.id).toBe(first.id);
  });
});

describe("per-instance derivation limit under the committed Dispatch Policy (@spec mission-template#dispatch, derivation-limits#effective-limit, #1119)", () => {
  /** An Intent requesting `limit` (or none). */
  const limitIntent = (limit?: number) =>
    kernel.validateIntent(
      JSON.stringify({
        goal: "reconcile Acme",
        target_resources: [RESOURCE],
        expires_at: "2027-01-01T00:00:00Z",
        ...(limit === undefined ? {} : { requested_derivation_limit: limit }),
      }),
    );
  /** A kernel like the suite's, with the given deployment ceiling. */
  const kernelWithCeiling = (ceiling: number | null, over: Partial<ConstructorParameters<typeof MissionKernel>[0]> = {}) =>
    new MissionKernel({
      issuer: ISS,
      policy: { ...DERIVATION_POLICY, derivation_limit_ceiling: ceiling } as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["worker", "intruder", "subagent-invoice-extractor", "orchestrator"], ["human-approver", "bob"]),
      statusKey: key,
      statusKid: "as-status",
      now,
      ...over,
    });
  const dispatchOn = (k: MissionKernel, templateId: string, limit?: number) =>
    dispatchFromTemplate(k, store, {
      templateId,
      dispatchEventId: `dsp-${dspSeq++}`,
      dispatcher: "orchestrator",
      intent: limitIntent(limit),
      subject: { iss: ISS, sub: "alice" },
      policyVersion: POLICY_VERSION,
      dispatchPolicies: REGISTRY,
      approverRoleSubs: ROLE,
      approverApprovesFor: APPROVES_FOR,
    }).mission;

  it("an instance with no requested limit records the committed maximum; a larger request is capped at it and a smaller one stands, each instance counting its own", () => {
    const t = mkTemplate({ dispatch_policy: policyRef("limit-3"), max_active: 5, rate_per_min: 10 });
    const unrequested = dispatchOn(kernel, t.id);
    expect(unrequested.derivation_limit).toBe(3);
    expect(dispatchOn(kernel, t.id, 10).derivation_limit).toBe(3);
    const smaller = dispatchOn(kernel, t.id, 2);
    expect(smaller.derivation_limit).toBe(2);
    expect(unrequested.derivation_count).toBe(0);
    expect(smaller.derivation_count).toBe(0);
  });

  it("a deployment ceiling raised above the maximum after consent does not lift an instance above it, and a stricter one narrows it", () => {
    const t = mkTemplate({ dispatch_policy: policyRef("limit-3"), max_active: 5, rate_per_min: 10 });
    const raised = kernelWithCeiling(100);
    expect(dispatchOn(raised, t.id).derivation_limit).toBe(3);
    expect(dispatchOn(raised, t.id, 50).derivation_limit).toBe(3);
    expect(dispatchOn(kernelWithCeiling(2), t.id).derivation_limit).toBe(2);
  });

  it("a Dispatch Policy stating null, or stating no maximum, guarantees no finite maximum (positive control)", () => {
    for (const id of ["limit-null", "test-policy"]) {
      const t = mkTemplate({ dispatch_policy: policyRef(id) });
      expect(dispatchOn(kernel, t.id).derivation_limit, id).toBeNull();
      expect(dispatchOn(kernel, t.id, 7).derivation_limit, id).toBe(7);
    }
  });

  it("consent refuses a Dispatch Policy stating a malformed maximum, naming the member, and stores no template", () => {
    for (const id of ["limit-zero", "limit-fraction", "limit-string"]) {
      const approval_event_id = `tmpl-ev-limit-${id}`;
      expect(() => mkTemplate({ dispatch_policy: policyRef(id), approval_event_id }), id).toThrow(
        /states a malformed derivation_limit_ceiling/,
      );
      expect(store.getByApprovalEvent(approval_event_id), id).toBeUndefined();
    }
  });

  // The kernel restarts from its file; the reference's template store is in
  // memory, so the suite's one store stands in for a durable one across it.
  describe("with Derivation Limits turned off after the template's consent (#2018 review F1; @spec derivation-limits#effective-limit)", () => {
    let dir: string;
    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "template-limit-off-"));
    });
    afterEach(() => {
      rmSync(dir, { recursive: true, force: true });
    });
    const onFile = (file: string, derivationLimits: boolean) => kernelWithCeiling(null, { store: { file }, derivationLimits });
    const EPOCH = "1970-01-01T00:00:00Z";

    it("a finite per-instance maximum the consent committed outlives the restart: with the capability on the instance records it, and after a restart with it off the next Dispatch is refused dispatch_policy_changed, committing nothing, while the earlier instance keeps its limit", () => {
      const file = join(dir, "kernel.sqlite");
      const t = mkTemplate({ dispatch_policy: policyRef("limit-3"), max_active: 5, rate_per_min: 10 });
      const on = onFile(file, true);
      const first = dispatchOn(on, t.id);
      expect(first.derivation_limit).toBe(3);
      on.close();
      const off = onFile(file, false);
      try {
        const missions = off.allMissions().length;
        const dispatches = store.dispatchesSince(t.id, EPOCH);
        try {
          dispatchOn(off, t.id);
          expect.unreachable();
        } catch (e) {
          expect(e).toBeInstanceOf(DispatchError);
          expect((e as DispatchError).reason).toBe("dispatch_policy_changed");
          expect((e as Error).message).toMatch(/committed a per-Mission derivation limit of at most 3/);
        }
        expect(off.allMissions()).toHaveLength(missions);
        expect(store.dispatchesSince(t.id, EPOCH)).toBe(dispatches);
        // The instance dispatched before the restart keeps its own finite limit.
        expect(off.get(first.id)?.derivation_limit).toBe(3);
      } finally {
        off.close();
      }
    });

    it("a Dispatch Policy guaranteeing no finite maximum still dispatches after the restart, recording no limit (positive control)", () => {
      for (const id of ["limit-null", "test-policy"]) {
        const file = join(dir, `kernel-${id}.sqlite`);
        const t = mkTemplate({ dispatch_policy: policyRef(id), max_active: 5, rate_per_min: 10 });
        const on = onFile(file, true);
        expect(dispatchOn(on, t.id).derivation_limit, id).toBeNull();
        on.close();
        const off = onFile(file, false);
        try {
          const missions = off.allMissions().length;
          expect(dispatchOn(off, t.id).derivation_limit, id).toBeNull();
          expect(off.allMissions(), id).toHaveLength(missions + 1);
        } finally {
          off.close();
        }
      }
    });
  });

  // @spec derivation-limits#effective-limit (#2026, D1249 ruling 7): the
  // audit of Template dispatch. The per-instance maximum is the one the
  // committed Dispatch Policy states, read from its verified snapshot, never
  // the deployment ceiling, so replacing the ceiling under the same
  // policy_version does not reach it. An instance's own children take the
  // per-child figure the instance retained at its dispatch. The kernel
  // restarts from its file; the suite's one template store stands in for a
  // durable one across it.
  describe("with the deployment ceiling replaced after the template's consent (#2026 audit; @spec derivation-limits#effective-limit)", () => {
    let dir: string;
    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "template-limit-replaced-"));
    });
    afterEach(() => {
      rmSync(dir, { recursive: true, force: true });
    });
    const onFile = (file: string, ceiling: number | null, policyVersion = POLICY_VERSION) =>
      kernelWithCeiling(ceiling, {
        store: { file },
        policy: { ...DERIVATION_POLICY, derivation_limit_ceiling: ceiling, policy_version: policyVersion } as never,
        actorProfiles: { "child-agent": "ai_agent" },
      });
    const replacements: ReadonlyArray<readonly [number | null, string]> = [
      [null, POLICY_VERSION],
      [10, POLICY_VERSION],
      [null, "changed-policy"],
      [10, "changed-policy"],
    ];

    it("the per-instance maximum its Dispatch Policy commits binds whatever the deployment ceiling becomes: removed or raised under the same policy_version, or under a changed one, across a restart, an instance records at most 3, and the earlier instance keeps its limit", () => {
      const t = mkTemplate({ dispatch_policy: policyRef("limit-3"), max_active: 20, rate_per_min: 20 });
      for (const [i, [next, version]] of replacements.entries()) {
        const file = join(dir, `kernel-${i}.sqlite`);
        const before = onFile(file, 5);
        const first = dispatchOn(before, t.id);
        expect(first.derivation_limit).toBe(3);
        before.close();
        const after = onFile(file, next, version);
        try {
          expect(after.policyVersion()).toBe(version);
          expect(dispatchOn(after, t.id).derivation_limit, `${next} ${version}`).toBe(3);
          expect(dispatchOn(after, t.id, 50).derivation_limit, `${next} ${version}`).toBe(3);
          expect(after.get(first.id)?.derivation_limit).toBe(3);
        } finally {
          after.close();
        }
      }
    });

    it("a Dispatch Policy stating no maximum commits none, so an instance follows the deployment ceiling current at its dispatch (positive control)", () => {
      const t = mkTemplate({ dispatch_policy: policyRef("limit-null"), max_active: 20, rate_per_min: 20 });
      const file = join(dir, "kernel.sqlite");
      const before = onFile(file, 5);
      expect(dispatchOn(before, t.id).derivation_limit).toBe(5);
      before.close();
      const removed = onFile(file, null);
      expect(dispatchOn(removed, t.id).derivation_limit).toBeNull();
      removed.close();
      const raised = onFile(file, 10);
      try {
        expect(dispatchOn(raised, t.id).derivation_limit).toBe(10);
      } finally {
        raised.close();
      }
    });

    it("an instance's own children take the per-child figure the template consent rendered: after the ceiling is removed or raised under the same policy_version and a restart, an instance dispatched before or after it retains that figure, and their children record it (#2040)", () => {
      const delegable: AuthorityEntry = {
        ...ceilEntry(["payments:invoice.read"]),
        delegation: { max_depth: 2, children: { max_children: 5, allowed_child_actors: [{ sub_profile: "ai_agent" }] } },
      };
      // The consent rendered 3, the deployment's figure at the consent (#2040).
      const t = mkTemplate(
        { ceiling: [delegable], max_active: 20, rate_per_min: 20 },
        { ceilingChildMaxima: (entries) => renderedChildMaxima(entries, 3) },
      );
      const childProposal: AuthorityEntry[] = [
        {
          type: "mission_resource_access",
          resource: RESOURCE,
          actions: ["payments:invoice.read"],
          constraints: { max_amount: { amount: "100.00", currency: "USD" }, vendors: ["acme"] },
        },
      ];
      const childOf = (k: MissionKernel, instance: MissionRecord) =>
        createChildMission(k, {
          parentId: instance.id,
          intent: limitIntent(),
          proposedAuthority: childProposal,
          childActor: { sub: "child-agent", sub_profile: "ai_agent" },
        }).child;
      for (const [i, next] of [null, 10].entries()) {
        const file = join(dir, `kernel-children-${i}.sqlite`);
        const before = onFile(file, 3);
        const instance = dispatchOn(before, t.id);
        expect(instance.child_derivation_maxima).toEqual([{ finite: 3 }]);
        expect(childOf(before, instance).derivation_limit).toBe(3);
        before.close();
        const after = onFile(file, next);
        try {
          expect(childOf(after, instance).derivation_limit, String(next)).toBe(3);
          const later = dispatchOn(after, t.id);
          expect(later.child_derivation_maxima, String(next)).toEqual([{ finite: 3 }]);
          expect(childOf(after, later).derivation_limit, String(next)).toBe(3);
        } finally {
          after.close();
        }
      }
    });
  });
});

// @spec resource-access#entry-validation (#1310, #1376, #1625): a template
// ceiling entry meets the per-entry rules proposal intake applies, refused
// naming the entry and the value, so the Approver never consents to an entry
// no proposal could carry.
describe("template ceiling entries meet the action grammar and the absolute-URI rule (#1625)", () => {
  it("refuses an action value outside the grammar, naming the entry and the value", () => {
    for (const action of ["payments/invoice.read", "payments:invoice.read ", "payments invoice", "invoices.*.read", "*"]) {
      expect(() => mkTemplate({ ceiling: [ceilEntry(["payments:invoice.read", action])] }), JSON.stringify(action)).toThrow(
        `ceiling[0] has action ${JSON.stringify(action)}, which is neither an action identifier nor an action family`,
      );
    }
  });

  it("refuses a resource that is not an RFC 3986 absolute URI, naming the entry and the value", () => {
    const good = ceilEntry(["payments:invoice.read"]);
    for (const resource of [`${good.resource}#frag`, "https:///orders", "https:api.example/orders", "https://erp.example.com/%zz"]) {
      expect(() => mkTemplate({ ceiling: [good, { ...good, resource }] }), resource).toThrow(
        `ceiling[1] has resource ${JSON.stringify(resource)}, which is not an RFC 3986 absolute URI`,
      );
    }
  });

  it("refuses an http or https resource carrying userinfo, naming the entry and the value (#1376)", () => {
    const good = ceilEntry(["payments:invoice.read"]);
    for (const resource of ["https://user@erp.example.com/invoices", "https://@erp.example.com/invoices"]) {
      expect(() => mkTemplate({ ceiling: [good, { ...good, resource }] }), resource).toThrow(
        `ceiling[1] has resource ${JSON.stringify(resource)}, which carries a userinfo subcomponent`,
      );
    }
  });

  it("creates a template whose ceiling meets both rules (positive control)", () => {
    expect(mkTemplate({ ceiling: [ceilEntry(["payments:invoice.read", "payments:vendor.read"])] }).id).toBeDefined();
  });
});

describe("a template instance keeps its template consent's original approved audiences (@spec mission#transformation-capabilities, #1503 finding 7, D733 ruling 2)", () => {
  const consentOn = (k: MissionKernel, retain: boolean) =>
    createTemplate(
      store,
      {
        template_version: "tmpl-v1",
        issuer: ISS,
        approver: { iss: ISS, sub: "human-approver" },
        ceiling: [ceilEntry(["payments:invoice.read", "payments:vendor.read"])],
        dispatch_policy: policyRef("test-policy"),
        dispatchers: ["orchestrator"],
        recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents: ["worker"] },
        per_instance_lifetime_s: 3600,
        max_active: 3,
        rate_per_min: 5,
        review_cadence_s: 86400,
        approval_event_id: `tmpl-ev-${tmplSeq++}`,
        expires_at: "2026-12-01T00:00:00Z",
      },
      {
        ...k.authoritySourceOptions(),
        dispatchPolicies: REGISTRY,
        approvalFloor: APPROVAL_FLOOR,
        approverApprovesFor: APPROVES_FOR,
        ...(retain ? { entryAudiences: (entries: readonly AuthorityEntry[]) => k.mappedEntryAudiences(entries) } : {}),
      },
    );
  const dispatchOn = (k: MissionKernel, templateId: string) =>
    dispatchFromTemplate(k, store, {
      templateId,
      dispatchEventId: `dsp-${dspSeq++}`,
      dispatcher: "orchestrator",
      intent: intentOf(["payments:invoice.read"]),
      proposedAuthority: proposalOf(["payments:invoice.read"]),
      subject: { iss: ISS, sub: "alice" },
      policyVersion: POLICY_VERSION,
      dispatchPolicies: REGISTRY,
      approverRoleSubs: ROLE,
      approvalFloor: APPROVAL_FLOOR,
      approverApprovesFor: APPROVES_FOR,
    }).mission;
  let mapped: string[] = [];
  const mappedKernel = () =>
    new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["worker", "intruder", "subagent-invoice-extractor", "orchestrator"], ["human-approver", "bob"]),
      statusKey: key,
      statusKid: "as-status",
      now,
      entryAudiences: () => mapped,
    });

  it("a dispatch after the trusted mapping changes gives each instance entry the association its template retained at consent, never the mapping current at the dispatch", () => {
    mapped = ["https://rs-a.test/"];
    const k = mappedKernel();
    const t = consentOn(k, true);
    expect(t.ceiling_audiences).toEqual([["https://rs-a.test/"]]);
    expect(store.get(t.id)?.ceiling_audiences).toEqual([["https://rs-a.test/"]]);
    mapped = ["https://rs-a.test/", "https://rs-b.test/"];
    const instance = dispatchOn(k, t.id);
    expect(instance.approved_audiences).toEqual(instance.authority_set.map(() => ["https://rs-a.test/"]));
    expect(k.get(instance.id)?.approved_audiences).toEqual(instance.authority_set.map(() => ["https://rs-a.test/"]));
  });

  it("a template that retained no association at consent dispatches instances whose entries carry no audience (fail closed, D733 ruling 4)", () => {
    mapped = ["https://rs-a.test/"];
    const k = mappedKernel();
    const t = consentOn(k, false);
    expect(t.ceiling_audiences).toBeUndefined();
    const instance = dispatchOn(k, t.id);
    expect(instance.approved_audiences).toEqual(instance.authority_set.map(() => []));
  });
});

// @spec child-delegation#fanout (#2096, D1407): the second derivation of a
// Dispatch is given the policy derivation's provenance, so a grant the policy
// derivation left out, a child-less one included, is never restored from the
// template ceiling. The instance is created, its commitment is over what it
// records, and the final subset assertions still hold.
describe("a dispatch keeps the absence of a grant its policy derivation decided (@spec child-delegation#fanout, #2096, D1407)", () => {
  const policyWith = (map: (e: AuthorityEntry) => AuthorityEntry) => ({
    ...DERIVATION_POLICY,
    ceiling: (DERIVATION_POLICY.ceiling as unknown as AuthorityEntry[]).map((e) =>
      e.resource === RESOURCE && e.delegation ? map(e) : e,
    ),
  });
  const withChildren = (children: Record<string, unknown>) =>
    policyWith((e) => ({ ...e, delegation: { ...(e.delegation as NonNullable<AuthorityEntry["delegation"]>), children } }));
  /** A kernel like the suite's under the given derivation policy, the authority source unchanged. */
  const kernelUnder = (policy: unknown) =>
    new MissionKernel({
      issuer: ISS,
      policy: policy as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["worker", "intruder", "subagent-invoice-extractor", "orchestrator"], ["human-approver", "bob"]),
      statusKey: key,
      statusKid: "as-status",
      now,
      actorProfiles: { "child-agent": "ai_agent" },
    });
  /**
   * A template whose ceiling grants delegation and a child under a limit of 3,
   * retaining the per-child figure its consent rendered (#2040).
   */
  const delegable = () =>
    mkTemplate(
      {
        ceiling: [
          {
            ...ceilEntry(["payments:invoice.read"]),
            delegation: {
              max_depth: 2,
              allowed_delegates: [{ sub_profile: "ai_agent" }],
              children: { max_children: 3, max_child_depth: 2, allowed_child_actors: [{ sub_profile: "ai_agent" }] },
            },
          },
        ],
      },
      { ceilingChildMaxima: (entries) => renderedChildMaxima(entries, 3) },
    );
  const dispatchOn = (k: MissionKernel, templateId: string) =>
    dispatchFromTemplate(k, store, {
      templateId,
      dispatchEventId: `dsp-${dspSeq++}`,
      dispatcher: "orchestrator",
      intent: intentOf(["payments:invoice.read"]),
      subject: { iss: ISS, sub: "alice" },
      policyVersion: POLICY_VERSION,
      dispatchPolicies: REGISTRY,
      approverRoleSubs: ROLE,
      approverApprovesFor: APPROVES_FOR,
    }).mission;
  /**
   * Why a child under `instance` is refused, or undefined when it is created.
   * A child proposal naming no grant inherits the policy's, so one under a
   * narrower instance grant restates it within that grant.
   */
  const childRefusal = (k: MissionKernel, instance: MissionRecord, delegation?: AuthorityEntry["delegation"]): string | undefined => {
    try {
      createChildMission(k, {
        parentId: instance.id,
        intent: intentOf(["payments:invoice.read"]),
        proposedAuthority: [
          {
            type: "mission_resource_access",
            resource: RESOURCE,
            actions: ["payments:invoice.read"],
            constraints: { max_amount: { amount: "100.00", currency: "USD" }, vendors: ["acme"] },
            ...(delegation ? { delegation } : {}),
          },
        ],
        childActor: { sub: "child-agent", sub_profile: "ai_agent" },
      });
      return undefined;
    } catch (e) {
      expect(e).toBeInstanceOf(ChildDelegationError);
      return (e as ChildDelegationError).reason;
    }
  };
  const delegationOf = (e: AuthorityEntry) => e.delegation as Record<string, unknown> | undefined;
  const committed = (instance: MissionRecord) =>
    expect(resolvedAnchors(instance).authority_hash).toBe(authorityHash(ISS, instance.authority_set as never));

  for (const [name, children] of [
    ["a max_children of 0", { max_children: 0, max_child_depth: 2, allowed_child_actors: [{ sub_profile: "ai_agent" }] }],
    ["a max_child_depth of 0", { max_children: 5, max_child_depth: 0 }],
  ] as const) {
    it(`a policy granting ${name} under a template ceiling granting 3: the instance carries no children, keeps its ordinary delegation, and a child is refused`, () => {
      const t = delegable();
      const k = kernelUnder(withChildren(children));
      const instance = dispatchOn(k, t.id);
      expect(instance.authority_set.length).toBeGreaterThan(0);
      for (const e of instance.authority_set) {
        expect(delegationOf(e)?.children, "the template ceiling's grant is not restored").toBeUndefined();
        expect(delegationOf(e)?.max_depth).toBe(2);
        expect(delegationOf(e)?.allowed_delegates).toEqual([{ sub_profile: "ai_agent" }]);
      }
      committed(instance);
      expect(k.get(instance.id)?.authority_set).toEqual(instance.authority_set);
      expect(childRefusal(k, instance)).toBe("delegation_not_permitted");
    });
  }

  it("a policy granting no delegation under a template ceiling granting it: the instance carries none", () => {
    const t = delegable();
    const k = kernelUnder(policyWith(({ delegation: _none, ...e }) => e as AuthorityEntry));
    const instance = dispatchOn(k, t.id);
    expect(instance.authority_set.length).toBeGreaterThan(0);
    for (const e of instance.authority_set) expect(e.delegation).toBeUndefined();
    committed(instance);
    expect(childRefusal(k, instance)).toBe("delegation_not_permitted");
  });

  it("the policy's positive grant under the template ceiling's 3: the instance carries the lesser value, and a child is created", () => {
    const t = delegable();
    const k = kernelUnder(DERIVATION_POLICY);
    const instance = dispatchOn(k, t.id);
    for (const e of instance.authority_set) {
      expect(delegationOf(e)).toEqual({
        max_depth: 2,
        allowed_delegates: [{ sub_profile: "ai_agent" }],
        children: { max_children: 3, max_child_depth: 2, allowed_child_actors: [{ sub_profile: "ai_agent" }] },
      });
    }
    committed(instance);
    expect(childRefusal(k, instance, { max_depth: 2, children: { max_children: 3 } })).toBeUndefined();
  });
});

describe("a template instance's renewal form is decided for its own client, the selected Agent (@spec mission-base#creation-paths, mission-base#lineage, #2095, D1411)", () => {
  /** This suite's kernel, deciding each form by `renewal`. */
  const withRenewal = (renewal: SwitchableRenewal) => {
    kernel = new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["worker", "intruder", "subagent-invoice-extractor", "orchestrator"], ["human-approver", "bob"]),
      statusKey: key,
      statusKid: "as-status",
      now,
      renewal: renewal.resolve,
    });
  };

  it("an Agent the policy lets end its own Missions and issued no refresh tokens gets a none instance, with an ending authorization to the Agent, whatever the Dispatcher's registration (@spec mission-base#creation-paths, #2095, D1411)", () => {
    withRenewal(new SwitchableRenewal({ worker: "none", orchestrator: "neither" }));
    const { mission } = dispatch(mkTemplate().id);
    expect(mission.client_id).toBe("worker");
    expect(kernel.renewalOf(mission.id)).toEqual({ form: "none", ending: { client_id: "worker", breadth: "client-wide" } });
  });

  it("an Agent issued refresh tokens gets a refresh instance, and an Agent that can be given no form gets none: the Dispatch is refused unauthorized_client and creates nothing, whatever the Dispatcher's registration (@spec mission-base#creation-paths, #2095, D1411)", () => {
    const renewal = new SwitchableRenewal({ worker: "refresh", orchestrator: "neither" });
    withRenewal(renewal);
    const template = mkTemplate();
    expect(kernel.renewalOf(dispatch(template.id).mission.id)).toEqual({ form: "refresh" });
    renewal.set({ worker: "neither", orchestrator: "refresh" });
    const before = kernel.allMissions().length;
    let refusal: unknown;
    try {
      dispatch(template.id);
    } catch (e) {
      refusal = e;
    }
    expect(refusal).toBeInstanceOf(IntentError);
    expect((refusal as IntentError).code).toBe("unauthorized_client");
    expect(kernel.allMissions()).toHaveLength(before);
  });
});
