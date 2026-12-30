/**
 * @spec mission#other-types, resource-access#entry-validation (D1497 F2, F4):
 * an entry of another type may omit `actions` (RFC 9396 Section 2.2), and a
 * declared one is approvable, so every reader of an entry's actions reads one
 * naming none by a rule of its own, failing closed, never by coercing it to
 * an empty list:
 *
 * - a restriction check reads it as restricted whenever a later removal, loss
 *   or discharge overlaps it by resource;
 * - an overlap check reads it as overlapping by resource alone;
 * - a check of whether an entry grants a named action reads it as granting
 *   none;
 * - a narrowing that cannot split it removes it whole;
 * - an origin it cannot show it falls within is unresolved.
 *
 * Each case is a unit witness of one reader; the Expansion completion the
 * first two serve is witnessed over HTTP in entry-actions-readers-http.test.ts.
 */
import { describe, expect, it } from "vitest";
import { actionApprovalLine } from "../src/adapters/template-consent.js";
import * as transactionAuthorization from "../src/adapters/transaction-authorization.js";
import { mapAuthorityToCeiling } from "../src/kernel/attenuation.js";
import { inheritChildActorOrigins } from "../src/kernel/child-actor-eligibility.js";
import { deriveAuthoritySet, entriesMayOverlap, projectThroughEffective } from "../src/kernel/derive.js";
import { inheritOrigins } from "../src/kernel/eligibility-provenance.js";
import { restrictedSinceAdjudication, successorWidensOnly } from "../src/kernel/expansion.js";
import { classifyHighRisk, evaluateGovernedPolicyRules, HIGH_RISK_CLASSES } from "../src/kernel/governed-policy-approval.js";
import { ceilingAuthorityLeftUndrawn, type DrawdownAdjudicationInputs, decideDrawdown, gatherDrawdownInputs, narrowedCeiling } from "../src/kernel/progressive.js";
import { childGrantDisclosures } from "../src/kernel/standing-consent-limit.js";
import { entryDigest, type AuthorityEntry } from "../src/index.js";

/** The transaction authorization's action-approval requirement, read through the module so a build without the export fails on the assertion. */
const requiresActionApproval = (entries: readonly AuthorityEntry[], resource: string, action: string): boolean =>
  (transactionAuthorization as unknown as { requiresActionApproval: (e: readonly AuthorityEntry[], r: string, a: string) => boolean }).requiresActionApproval(
    entries,
    resource,
    action,
  );

const ISS = "https://as.test";
const PAY = "https://payments.example/mcp";
const VOUCHERS = "https://vouchers.example/api";
const DECLARED = "https://x.example/types/declared-voucher";

const read = (actions: string[], resource = PAY, extra: Record<string, unknown> = {}) =>
  ({ type: "mission_resource_access", resource, actions, ...extra }) as AuthorityEntry;
/** Another type's entry naming no action: `actions` absent, or empty. */
const noAction = (resource = VOUCHERS, extra: Record<string, unknown> = {}) => ({ type: DECLARED, resource, ...extra }) as unknown as AuthorityEntry;
const emptyActions = (resource = VOUCHERS) => ({ type: DECLARED, resource, actions: [] }) as unknown as AuthorityEntry;

/** What `fn` did: returned a value, or threw (its name and message). */
function outcomeOf(fn: () => unknown): { returned: unknown } | { threw: string } {
  try {
    return { returned: fn() };
  } catch (e) {
    return { threw: `${(e as Error).name}: ${(e as Error).message}` };
  }
}

/** A predecessor record carrying only what the restriction check reads. */
const predecessorOf = (over: { authority_set?: AuthorityEntry[]; removed?: unknown[][]; discharged?: AuthorityEntry[] } = {}) =>
  ({
    issuer: ISS,
    authority_set: over.authority_set ?? [read(["payments:invoice.read"])],
    containment: { events: (over.removed ?? []).map((removed) => ({ removed })) },
    discharged: (over.discharged ?? []).map((e) => ({ entry_digest: entryDigest(ISS, e) })),
  }) as never;

describe("the Expansion completion's restriction check reads an entry naming no action as restricted by any later removal, loss or discharge at its resource (@spec expansion#reconciliation, D1497 F2)", () => {
  const SNAPSHOT = { containment: 0, discharge: 0 };

  it("is restricted by a containment removal after adjudication at its resource, whatever actions the removal names, and is not by one at another resource", () => {
    const outcomes = Object.fromEntries(
      [
        ["absent, removal at its resource", noAction(), [{ resource: VOUCHERS, actions: ["vouchers:redeem"] }]],
        ["empty, removal at its resource", emptyActions(), [{ resource: VOUCHERS, actions: ["vouchers:redeem"] }]],
        ["absent, whole-resource removal", noAction(), [{ resource: VOUCHERS }]],
        ["absent, removal at another resource", noAction(), [{ resource: PAY, actions: ["payments:vendor.read"] }]],
      ].map(([label, entry, removed]) => [
        label,
        outcomeOf(() => restrictedSinceAdjudication(predecessorOf({ removed: [removed as unknown[]] }), [read(["payments:invoice.read"]), entry as AuthorityEntry], SNAPSHOT)),
      ]),
    );
    expect(outcomes).toEqual({
      "absent, removal at its resource": { returned: true },
      "empty, removal at its resource": { returned: true },
      "absent, whole-resource removal": { returned: true },
      "absent, removal at another resource": { returned: false },
    });
  });

  it("is restricted where a removal after adjudication lands on an approved entry its resource overlaps, though the removal as named does not overlap it", () => {
    // A prefix approved entry over the voucher tree: a removal at one voucher
    // resource removes its action from the whole approved entry, so a sibling
    // voucher resource lost it too.
    const tree = read(["vouchers:redeem"], "https://vouchers.example/", { resource_match: "prefix" });
    const removed = [{ resource: "https://vouchers.example/a", actions: ["vouchers:redeem"] }];
    const sibling = noAction("https://vouchers.example/b");
    expect({
      lost: outcomeOf(() => restrictedSinceAdjudication(predecessorOf({ authority_set: [tree], removed: [removed] }), [sibling], SNAPSHOT)),
      before: outcomeOf(() =>
        restrictedSinceAdjudication(predecessorOf({ authority_set: [tree], removed: [removed] }), [sibling], { containment: 1, discharge: 0 }),
      ),
    }).toEqual({ lost: { returned: true }, before: { returned: false } });
  });

  it("is restricted by an approved entry discharged after adjudication at its resource, and is not by one at another resource", () => {
    const latched = read(["payments:invoice.read"]);
    const pred = predecessorOf({ authority_set: [latched], discharged: [latched] });
    expect({
      sameResource: outcomeOf(() => restrictedSinceAdjudication(pred, [read(["payments:vendor.read"]), noAction(PAY)], SNAPSHOT)),
      otherResource: outcomeOf(() => restrictedSinceAdjudication(pred, [read(["payments:vendor.read"]), noAction(VOUCHERS)], SNAPSHOT)),
      discharged_before: outcomeOf(() => restrictedSinceAdjudication(pred, [noAction(PAY)], { containment: 0, discharge: 1 })),
    }).toEqual({ sameResource: { returned: true }, otherResource: { returned: false }, discharged_before: { returned: false } });
  });

  it("entriesMayOverlap reads an entry naming no action as overlapping by resource alone, either side; two entries naming disjoint actions still do not overlap", () => {
    expect({
      first: outcomeOf(() => entriesMayOverlap(noAction(PAY), read(["payments:invoice.read"]))),
      second: outcomeOf(() => entriesMayOverlap(read(["payments:invoice.read"]), emptyActions(PAY))),
      apart: outcomeOf(() => entriesMayOverlap(noAction(VOUCHERS), read(["payments:invoice.read"]))),
      disjointActions: outcomeOf(() => entriesMayOverlap(read(["payments:vendor.read"]), read(["payments:invoice.read"]))),
    }).toEqual({ first: { returned: true }, second: { returned: true }, apart: { returned: false }, disjointActions: { returned: false } });
  });

  it("successorWidensOnly reads a set holding an entry naming no action as not shown to widen only", () => {
    expect({
      successor: outcomeOf(() => successorWidensOnly([read(["payments:invoice.read"])], [read(["payments:invoice.read", "payments:vendor.read"]), noAction()])),
      predecessor: outcomeOf(() => successorWidensOnly([read(["payments:invoice.read"]), noAction()], [read(["payments:invoice.read", "payments:vendor.read"])])),
      control: outcomeOf(() => successorWidensOnly([read(["payments:invoice.read"])], [read(["payments:invoice.read", "payments:vendor.read"])])),
    }).toEqual({ successor: { returned: false }, predecessor: { returned: false }, control: { returned: true } });
  });
});

describe("a check of whether an entry grants a named action reads an entry naming no action as granting none (@spec mission#other-types, D1497 F4)", () => {
  it("the transaction authorization's action-approval requirement: an entry naming no action at the resource grants none, so its constraint is not the operation's", () => {
    const flagged = { constraints: { requires_action_approval: true } };
    expect({
      noAction: outcomeOf(() => requiresActionApproval([noAction(PAY, flagged)], PAY, "payments:payment.execute")),
      beside: outcomeOf(() => requiresActionApproval([noAction(PAY, flagged), read(["payments:payment.execute"], PAY, flagged)], PAY, "payments:payment.execute")),
    }).toEqual({ noAction: { returned: false }, beside: { returned: true } });
  });

  it("the template consent's action-approval line: an entry naming no action is not an entry that can authorize the payment", () => {
    const terms = { operation: "payments:payment.execute", resource: PAY } as never;
    const execute = read(["payments:payment.execute"], PAY, { constraints: { requires_action_approval: true } });
    expect(outcomeOf(() => actionApprovalLine(terms, { ceiling: [noAction(PAY), execute] } as never))).toEqual({
      returned:
        "Action-bound approval for each payment: required, from an Approver the deployment does not name, bound to that payment's exact parameters (every Template Ceiling entry that can authorize it sets requires_action_approval).",
    });
  });

  it("the drawdown bound's witness: a successor entry naming no action authorizes no point of a ceiling entry of its type naming one, so that authority is left undrawn", () => {
    const named = { type: DECLARED, resource: PAY, actions: ["vouchers:redeem"] } as unknown as AuthorityEntry;
    expect({
      only: outcomeOf(() => ceilingAuthorityLeftUndrawn([noAction(PAY)], [named])),
      covered: outcomeOf(() => ceilingAuthorityLeftUndrawn([noAction(PAY), named], [named])),
    }).toEqual({ only: { returned: true }, covered: { returned: false } });
  });

  it("the attenuation mapping maps no tool for an entry naming no action, and still maps an entry naming one", () => {
    const operations = (resource: string, action: string) =>
      resource === PAY && action === "payments:invoice.read" ? [{ name: "invoice.read", arguments: { vendor: { required: true } }, establishes: [] }] : undefined;
    const outcome = outcomeOf(() => mapAuthorityToCeiling([noAction(PAY), emptyActions(PAY), read(["payments:invoice.read"])], operations));
    expect(outcome).not.toHaveProperty("threw");
    const control = outcomeOf(() => mapAuthorityToCeiling([read(["payments:invoice.read"])], operations));
    expect(outcome).toEqual(control);
  });

  it("the attenuation mapping maps no tool for an entry whose actions hold a non-string element, though another element names a mapped action (D1498 item 4)", () => {
    const operations = (resource: string, action: string) =>
      resource === PAY && action === "payments:invoice.read" ? [{ name: "invoice.read", arguments: { vendor: { required: true } }, establishes: [] }] : undefined;
    const malformed = read([42, "payments:invoice.read"] as unknown as string[]);
    expect({
      malformed: outcomeOf(() => mapAuthorityToCeiling([malformed], operations)),
      beside: outcomeOf(() => mapAuthorityToCeiling([noAction(PAY), malformed], operations)),
    }).toEqual({ malformed: outcomeOf(() => mapAuthorityToCeiling([], operations)), beside: outcomeOf(() => mapAuthorityToCeiling([], operations)) });
  });
});

describe("a narrowing or projection that cannot split an entry naming no action removes it whole (@spec mission#other-types, D1497 F4)", () => {
  it("the projection through the effective set yields no fragment for an operation-based pairing where either side names no action", () => {
    const absent = { type: "mission_resource_access", resource: PAY } as unknown as AuthorityEntry;
    expect({
      candidate: outcomeOf(() => projectThroughEffective([absent], [read(["payments:invoice.read"])])),
      effective: outcomeOf(() => projectThroughEffective([read(["payments:invoice.read"])], [absent])),
      control: outcomeOf(() => projectThroughEffective([read(["payments:invoice.read"])], [read(["payments:invoice.read", "payments:vendor.read"])])),
    }).toEqual({ candidate: { returned: [] }, effective: { returned: [] }, control: { returned: [read(["payments:invoice.read"])] } });
  });

  it("the derivation derives nothing from a stored ceiling entry naming no action, so a proposal naming an action at its resource is not granted through it (D1497, D1498 item 4)", () => {
    const intent = { goal: "Read invoices", target_resources: [PAY] } as never;
    const policy = (ceiling: AuthorityEntry[]) => ({ policy_version: "test", ceiling }) as never;
    const absent = { type: "mission_resource_access", resource: PAY } as unknown as AuthorityEntry;
    const proposal = [read(["payments:invoice.read"])];
    const derived = {
      absent: outcomeOf(() => deriveAuthoritySet(intent, policy([absent]), proposal)),
      empty: outcomeOf(() => deriveAuthoritySet(intent, policy([read([])]), proposal)),
      beside: outcomeOf(() => deriveAuthoritySet(intent, policy([absent, read(["payments:vendor.read", "payments:invoice.read"])]), proposal)),
    };
    const nothing = { threw: "Error: Intent yields no valid Authority Set from the submitted proposal" };
    expect(derived).toEqual({ absent: nothing, empty: nothing, beside: { returned: [read(["payments:invoice.read"])] } });
  });

  it("the policy-adjudicated ceiling retires an undrawn entry naming no action whole when actions are retired, keeps one the successor holds, and a held entry naming no action holds no retired action", () => {
    const ceiling = [read(["payments:invoice.read"]), noAction()];
    const named = { type: DECLARED, resource: VOUCHERS, actions: ["vouchers:redeem", "vouchers:issue"] } as unknown as AuthorityEntry;
    expect({
      undrawn: outcomeOf(() => narrowedCeiling(ceiling, [read(["payments:invoice.read"])], ["payments:payment.execute"])),
      drawn: outcomeOf(() => narrowedCeiling(ceiling, [read(["payments:invoice.read"]), noAction()], ["payments:payment.execute"])),
      nothingRetired: outcomeOf(() => narrowedCeiling(ceiling, [read(["payments:invoice.read"])], [])),
      heldNamesNone: outcomeOf(() => narrowedCeiling([named], [noAction()], ["vouchers:issue"])),
    }).toEqual({
      undrawn: { returned: [read(["payments:invoice.read"])] },
      drawn: { returned: ceiling },
      nothingRetired: { returned: ceiling },
      heldNamesNone: { returned: [{ ...named, actions: ["vouchers:redeem"] }] },
    });
  });

  it("the governed policy's removal drops an entry naming no action whose resource it overlaps, whatever actions it names, and keeps one at another resource", () => {
    const inputs = (authority: AuthorityEntry[], remove: Array<{ resource: string; actions?: string[] }>) =>
      ({
        authority,
        purpose_present: true,
        model_outputs: [{ model: { id: "m", version: "1" }, verdict: "no_objection", remove }],
      }) as never;
    const rules = { models: [{ id: "m", version: "1" }] };
    expect({
      overlapping: outcomeOf(() => evaluateGovernedPolicyRules(rules, inputs([read(["payments:invoice.read"]), noAction()], [{ resource: VOUCHERS, actions: ["vouchers:redeem"] }]))),
      apart: outcomeOf(() => evaluateGovernedPolicyRules(rules, inputs([read(["payments:invoice.read"]), noAction()], [{ resource: "https://other.example/api", actions: ["x:y"] }]))),
    }).toEqual({
      overlapping: { returned: { decision: "approve", authority: [read(["payments:invoice.read"])] } },
      apart: { returned: { decision: "approve", authority: [read(["payments:invoice.read"]), noAction()] } },
    });
  });

  it("the governed policy's refused actions deny a set holding an entry naming no action, since it may carry one; with none refused it approves", () => {
    const inputs = { authority: [read(["payments:invoice.read"]), noAction()], purpose_present: true, model_outputs: [] } as never;
    expect({
      refusing: outcomeOf(() => evaluateGovernedPolicyRules({ refuse_actions: ["payments:payment.execute"] }, inputs)),
      none: outcomeOf(() => evaluateGovernedPolicyRules({}, inputs)),
    }).toEqual({
      refusing: { returned: { decision: "deny", reason: "refused_action" } },
      none: { returned: { decision: "approve", authority: [read(["payments:invoice.read"]), noAction()] } },
    });
  });

  it("the governed policy's high-risk classes count an entry naming no action as every high-risk class", () => {
    const classification = { irreversible_action: ["payments:payment.execute"], standard: ["payments:invoice.read"] } as never;
    expect({
      noAction: outcomeOf(() => classifyHighRisk([read(["payments:invoice.read"]), noAction()], classification)),
      control: outcomeOf(() => classifyHighRisk([read(["payments:invoice.read"])], classification)),
    }).toEqual({ noAction: { returned: [...HIGH_RISK_CLASSES] }, control: { returned: [] } });
  });
});

describe("a policy-adjudicated drawdown reads a requested entry naming no action as overlapping any restriction at its resource (@spec progressive#in-ceiling-expansion, D1497 F4)", () => {
  it("falls back restricted_overlap for a held entry naming no action under a restriction at its resource naming other actions, and passes that check with the restriction elsewhere", () => {
    const declared = noAction(PAY);
    const inputs = (restrictions: Array<{ resource: string; actions?: string[] }>): DrawdownAdjudicationInputs => ({
      predecessor_id: "msn_no_action",
      ceiling: [read(["payments:invoice.read", "payments:vendor.read"]), declared],
      effective: [read(["payments:invoice.read"]), declared],
      requested: [read(["payments:invoice.read", "payments:vendor.read"]), declared],
      drawdown_policy: { id: "drawdown-std", version: "1", digest: "sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU" },
      policy_verified: true,
      rules: { max_added_actions: 5, ceiling_review_cadence_s: 86400 },
      ceiling_consented_at: "2026-11-02T11:00:00Z", // date-literal: controlled-clock
      now: "2026-11-02T12:00:00Z", // date-literal: controlled-clock
      action_classes: { "payments:invoice.read": "consequential_read", "payments:vendor.read": "consequential_read" },
      external_communication_actions: [],
      cross_domain: { [PAY]: false },
      live_children: [],
      restrictions,
      chain_drawdowns: [],
      chain_rate_bound: { maxDrawdowns: 5, windowSeconds: 3600 },
    });
    expect({
      restricted: outcomeOf(() => decideDrawdown(inputs([{ resource: PAY, actions: ["payments:payment.execute"] }]))),
      elsewhere: outcomeOf(() => decideDrawdown(inputs([{ resource: VOUCHERS, actions: ["vouchers:redeem"] }]))),
    }).toEqual({
      restricted: { returned: { outcome: "fresh_approval", reason: "restricted_overlap" } },
      // Past the restriction check, the drawdown takes the entire remaining ceiling.
      elsewhere: { returned: { outcome: "fresh_approval", reason: "entire_remaining_ceiling" } },
    });
  });
});

describe("an origin an entry naming no action cannot show it falls within is unresolved (@spec resource-access#delegate-eligibility, child-delegation#fanout, D1497 F4)", () => {
  it("inheritOrigins and inheritChildActorOrigins resolve no reference for a delegable entry naming no action, and still resolve an entry naming actions", () => {
    const delegable = { delegation: { max_depth: 1, children: { max_children: 1 } } };
    const entry = noAction(VOUCHERS, delegable);
    const ref = { entry: noAction(VOUCHERS, delegable), origin: "list" as const };
    const named = read(["payments:invoice.read"], PAY, delegable);
    const namedRef = { entry: read(["payments:invoice.read", "payments:vendor.read"], PAY, delegable), origin: "list" as const };
    expect({
      origins: outcomeOf(() => inheritOrigins([entry, named], ["list", "list"], [ref, namedRef])),
      childActor: outcomeOf(() => inheritChildActorOrigins([entry, named], ["list", "list"], [ref, namedRef])),
    }).toEqual({ origins: { returned: [null, "list"] }, childActor: { returned: [null, "list"] } });
  });
});

describe("a disclosure of an entry naming no action states that it names none (@spec derivation-limits#approval-rendering, D1497 F4)", () => {
  it("labels the child-grant disclosure of a delegable entry naming no action", () => {
    const entry = noAction(VOUCHERS, { delegation: { max_depth: 1, children: { max_children: 2 } } });
    const out = outcomeOf(() => childGrantDisclosures([entry], { figures: [null], held: () => undefined, derivationLimits: false }));
    expect(out).not.toHaveProperty("threw");
    expect((out as { returned: Array<{ label: string }> }).returned.map((d) => d.label)).toEqual([`${VOUCHERS}: names no action`]);
  });
});

describe("a drawdown's chain restrictions read a discharged entry naming no action as a restriction of every action at its resource (@spec progressive#in-ceiling-expansion, discharge#discharge, D1497 F4)", () => {
  it("restricts the whole resource of a discharged entry naming no action, its actions absent or empty, and only its actions for one naming them", () => {
    const restrictionsOf = (discharged: AuthorityEntry) => {
      const pred = {
        id: "msn_chain",
        issuer: ISS,
        subject: { iss: ISS, sub: "alice" },
        approval_basis: { type: "human" },
        authority_set: [discharged],
        discharged: [{ entry_digest: entryDigest(ISS, discharged) }],
      };
      // Only what gathering the inputs reads: a one-member chain with no children.
      const kernel = {
        effectiveAuthoritySet: () => [],
        activationPolicies: () => ({}),
        nowDate: () => new Date("2026-11-02T12:00:00Z"), // date-literal: controlled-clock
        findChildren: () => [],
        observe: (m: unknown) => m,
        get: (id: string) => (id === pred.id ? pred : undefined),
      };
      return outcomeOf(
        () =>
          gatherDrawdownInputs(kernel as never, { actionClasses: {}, chainRateBound: { maxDrawdowns: 1, windowSeconds: 60 } } as never, {
            predecessor: pred as never,
            requested: [],
            isCrossDomain: () => false,
          }).inputs.restrictions,
      );
    };
    const outcomes = {
      absent: restrictionsOf(noAction(PAY)),
      empty: restrictionsOf(emptyActions(PAY)),
      named: restrictionsOf(read(["payments:invoice.read"])),
    };
    // Strict: a restriction naming no action carries no `actions` member at all.
    expect(outcomes).toStrictEqual({
      absent: { returned: [{ resource: PAY }] },
      empty: { returned: [{ resource: PAY }] },
      named: { returned: [{ resource: PAY, actions: ["payments:invoice.read"] }] },
    });
  });
});

describe("a containment landing on an approved entry naming no action removes it whole, as the effective set does, for the Expansion completion and a drawdown's chain restrictions (@spec containment#selector-matching, expansion#reconciliation, progressive#in-ceiling-expansion, D1497 F2)", () => {
  // The approved entry names no action; the removal names one. The effective
  // set drops such an entry whole, so every action at its resource is lost.
  const VOUCHER_ISSUE = read(["vouchers:issue"], VOUCHERS, { type: DECLARED });
  const REDEEM = [{ resource: VOUCHERS, actions: ["vouchers:redeem"] }];

  it("restricts a successor entry naming another action at the resource when the removal lands after adjudication, not when it landed before, and still reads an approved entry naming actions per action", () => {
    const after = { containment: 0, discharge: 0 };
    const before = { containment: 1, discharge: 0 };
    const check = (approved: AuthorityEntry, successor: AuthorityEntry, at: typeof after) =>
      outcomeOf(() => restrictedSinceAdjudication(predecessorOf({ authority_set: [approved], removed: [REDEEM] }), [successor], at));
    expect({
      absentAfter: check(noAction(VOUCHERS), VOUCHER_ISSUE, after),
      emptyAfter: check(emptyActions(VOUCHERS), VOUCHER_ISSUE, after),
      absentBefore: check(noAction(VOUCHERS), VOUCHER_ISSUE, before),
      absentOtherResource: check(noAction(VOUCHERS), read(["payments:invoice.read"]), after),
      namedApprovedAfter: check(read(["vouchers:redeem", "vouchers:issue"], VOUCHERS, { type: DECLARED }), VOUCHER_ISSUE, after),
    }).toEqual({
      absentAfter: { returned: true },
      emptyAfter: { returned: true },
      absentBefore: { returned: false },
      absentOtherResource: { returned: false },
      namedApprovedAfter: { returned: false },
    });
  });

  it("restricts the whole resource of an approved entry naming no action that a containment selector overlaps, so a drawdown at that resource falls back restricted_overlap where it was adjudicated by policy", () => {
    const restrictionsOf = (approved: AuthorityEntry) => {
      const pred = {
        id: "msn_chain",
        issuer: ISS,
        subject: { iss: ISS, sub: "alice" },
        approval_basis: { type: "human" },
        authority_set: [approved],
        containment: { contained: REDEEM },
        discharged: [],
      };
      // Only what gathering the inputs reads: a one-member chain with no children.
      const kernel = {
        effectiveAuthoritySet: () => [],
        activationPolicies: () => ({}),
        nowDate: () => new Date("2026-11-02T12:00:00Z"), // date-literal: controlled-clock
        findChildren: () => [],
        observe: (m: unknown) => m,
        get: (id: string) => (id === pred.id ? pred : undefined),
      };
      return gatherDrawdownInputs(kernel as never, { actionClasses: {}, chainRateBound: { maxDrawdowns: 1, windowSeconds: 60 } } as never, {
        predecessor: pred as never,
        requested: [],
        isCrossDomain: () => false,
      }).inputs.restrictions;
    };
    const decide = (restrictions: DrawdownAdjudicationInputs["restrictions"]) =>
      outcomeOf(() =>
        decideDrawdown({
          predecessor_id: "msn_chain",
          ceiling: [read(["payments:invoice.read", "payments:vendor.read"]), noAction(VOUCHERS), VOUCHER_ISSUE],
          // The containment dropped the approved entry naming no action.
          effective: [read(["payments:invoice.read"])],
          requested: [read(["payments:invoice.read"]), VOUCHER_ISSUE],
          drawdown_policy: { id: "drawdown-std", version: "1", digest: "sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU" },
          policy_verified: true,
          rules: { max_added_actions: 5, ceiling_review_cadence_s: 86400 },
          ceiling_consented_at: "2026-11-02T11:00:00Z", // date-literal: controlled-clock
          now: "2026-11-02T12:00:00Z", // date-literal: controlled-clock
          action_classes: { "payments:invoice.read": "consequential_read", "payments:vendor.read": "consequential_read", "vouchers:issue": "consequential_read" },
          external_communication_actions: [],
          cross_domain: { [PAY]: false, [VOUCHERS]: false },
          live_children: [],
          restrictions,
          chain_drawdowns: [],
          chain_rate_bound: { maxDrawdowns: 5, windowSeconds: 3600 },
          write_separation: { consent_principal: "bob", subject: "alice", approver_holds_role: true, consented: [], write_actions: [] },
        }),
      );
    const absent = outcomeOf(() => restrictionsOf(noAction(VOUCHERS)));
    const prefix = outcomeOf(() => restrictionsOf(noAction("https://vouchers.example/", { resource_match: "prefix" })));
    const named = outcomeOf(() => restrictionsOf(read(["vouchers:redeem", "vouchers:issue"], VOUCHERS, { type: DECLARED })));
    expect({
      absentWhole: (absent as { returned: Array<Record<string, unknown>> }).returned?.some((r) => r.resource === VOUCHERS && !("actions" in r)),
      prefixWhole: (prefix as { returned: Array<Record<string, unknown>> }).returned?.some(
        (r) => r.resource === "https://vouchers.example/" && r.resource_match === "prefix" && !("actions" in r),
      ),
      namedWhole: (named as { returned: Array<Record<string, unknown>> }).returned?.some((r) => !("actions" in r)),
      absentDecision: "returned" in absent ? decide(absent.returned as never) : absent,
      // The control: the restriction as named alone leaves the drawdown to policy.
      namedOnlyDecision: decide(REDEEM),
    }).toEqual({
      absentWhole: true,
      prefixWhole: true,
      namedWhole: false,
      absentDecision: { returned: { outcome: "fresh_approval", reason: "restricted_overlap" } },
      namedOnlyDecision: { returned: { outcome: "policy" } },
    });
  });
});
