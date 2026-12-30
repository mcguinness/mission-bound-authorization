/**
 * @spec mission#approval-authentication (Governance D37, D1498): one
 * write-separation classification at every approval site. Only authority the
 * approval-authentication floor's classification positively classifies as a
 * read may be self-approved; unclassified authority, and authority of any
 * other class, needs a distinct Approver holding the approver role. D37 is
 * this reference deployment's governance policy, not a core requirement.
 */
import { APPROVAL_FLOOR, type ApprovalFloorPolicy } from "@mission/demo-data";
import { describe, expect, it } from "vitest";
import { writeSeparationOf } from "../src/adapters/provider.js";
import { type AuthorityEntry, directApprovalRuleFrom, drawdownRecordingRuleFrom, evaluateDirectApprovalRule, parseDirectApprovalRule, parseDrawdownRecordingRule } from "../src/index.js";
import { violatesWriteSeparation } from "../src/kernel/approval-floor.js";
import { ruleWriteBearing, ruleWriteSeparation } from "../src/kernel/drawdown-approval-record.js";
import { drawdownWriteSeparation, drawdownWriteSeparationBroken } from "../src/kernel/progressive.js";
import { writeSeparationBroken } from "../src/kernel/template.js";

const PAYMENTS = "http://localhost:4403/mcp";
const LEDGER = "http://localhost:4406/mcp";
const REPORTS = "http://localhost:4410/api";
const mra = (resource: string, actions: string[]): AuthorityEntry => ({ type: "mission_resource_access", resource, actions });

/** Entry sets, each with the verdict the shipped floor's classification gives it. */
export const SETS: ReadonlyArray<[label: string, entries: AuthorityEntry[], read: boolean]> = [
  ["invoice.read (consequential_read)", [mra(PAYMENTS, ["payments:invoice.read"])], true],
  ["report.read and vendor.read (reads at two resources)", [mra(REPORTS, ["reports:report.read"]), mra(LEDGER, ["ledger:vendor.read"])], true],
  ["report.write (consequential_write, never on the write list)", [mra(REPORTS, ["reports:report.write"])], false],
  ["journal.write (consequential_write, never on the write list)", [mra(LEDGER, ["ledger:journal.write"])], false],
  ["payment.reverse (irreversible_action, never on the write list)", [mra(PAYMENTS, ["payments:payment.reverse"])], false],
  ["an action the floor does not classify (reports:report.export)", [mra(REPORTS, ["reports:report.export"])], false],
  ["a read beside report.write", [mra(REPORTS, ["reports:report.read"]), mra(REPORTS, ["reports:report.write"])], false],
];

describe("the Mission approval's write separation reads the floor classification (@spec mission#approval-authentication, D37, D1498)", () => {
  const separation = writeSeparationOf({ approverRoleSubs: new Set(["bob", "dana"]), approvalFloor: APPROVAL_FLOOR });

  it("refuses Alice self-approving authority the floor classifies other than a read, or does not classify (report.write, journal.write, payment.reverse, an unclassified action), and admits her self-approving reads", () => {
    const verdicts = Object.fromEntries(SETS.map(([label, entries]) => [label, !separation("alice", ["alice"], entries)]));
    expect(verdicts).toEqual(Object.fromEntries(SETS.map(([label, , read]) => [label, read])));
  });

  it("control: Bob, holding the approver role, approves every set for Alice", () => {
    expect(SETS.map(([label, entries]) => [label, separation("bob", ["alice"], entries)])).toEqual(SETS.map(([label]) => [label, false]));
  });
});

/** A deployment-defined type naming no action, which the deployment classifies by a declared class at its resource (RFC 9396 Section 2.2). */
const VOUCHER = "https://x.example/types/declared-voucher";
/** The same kind of type, with no declared class anywhere. */
const UNDECLARED = "https://x.example/types/undeclared-voucher";
const V_READ = "https://vouchers.example/read";
const V_WRITE = "https://vouchers.example/write";
/** The shipped floor with the voucher type's declared classes: a read at one resource, a write at another. */
const DECLARED_FLOOR: ApprovalFloorPolicy = {
  ...APPROVAL_FLOOR,
  classification: [
    ...APPROVAL_FLOOR.classification,
    { type: VOUCHER, resource: V_READ, cross_domain: false, actions: {}, entry_class: "consequential_read" },
    { type: VOUCHER, resource: V_WRITE, cross_domain: false, actions: {}, entry_class: "consequential_write" },
  ] as never,
};
const noAction = (type: string, resource: string) => ({ type, resource }) as unknown as AuthorityEntry;

/** Entry sets under {@link DECLARED_FLOOR}: a declared read is a read; a declared write and an unclassifiable entry are not. */
const DECLARED_SETS: ReadonlyArray<[label: string, entries: AuthorityEntry[], read: boolean]> = [
  ["a voucher entry naming no action, declared consequential_read", [noAction(VOUCHER, V_READ)], true],
  ["a declared read beside invoice.read", [noAction(VOUCHER, V_READ), mra(PAYMENTS, ["payments:invoice.read"])], true],
  ["a voucher entry naming no action, declared consequential_write", [noAction(VOUCHER, V_WRITE)], false],
  ["a voucher entry at a resource with no declaration (unclassifiable)", [noAction(VOUCHER, "https://vouchers.example/elsewhere")], false],
  ["a registered type with no declared class (unclassifiable)", [noAction(UNDECLARED, V_READ)], false],
  ["an operation-based entry naming no action (unclassifiable)", [noAction("mission_resource_access", REPORTS)], false],
];

const ISS = "https://as.write-classification.test";
const AT = "2026-07-01T00:00:00Z";
const AT_S = Math.floor(Date.parse(AT) / 1000);
/** Bob and Dana hold the approver role; Alice does not. */
const ROLE = new Set(["bob", "dana"]);
const CATALOG = { entries: [{ id: "src", activators: ["alice", "bob", "carol"] }] };
/** Bob and Carol each approve for Alice; only Bob holds the approver role. */
const APPROVES_FOR: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["bob", new Set(["alice"])],
  ["carol", new Set(["alice"])],
]);
const DIRECT_WRITE = "write-bearing authority needs a distinct Approver holding write";

/** The direct approval rule the assembly records under `floor`, read back from its bytes. */
const directRule = (floor: ApprovalFloorPolicy) =>
  parseDirectApprovalRule(
    directApprovalRuleFrom({
      floor,
      knownSubjects: new Set(["alice", "bob"]),
      approverApprovesFor: APPROVES_FOR,
      approverRoleSubs: ROLE,
      catalog: CATALOG,
    }).content,
  );
/** The drawdown recording rule the assembly records under `floor`, read back from its bytes. */
const drawdownRule = (floor: ApprovalFloorPolicy) =>
  parseDrawdownRecordingRule(
    drawdownRecordingRuleFrom(ISS, {
      recency: { ceilings: { default: 86400 }, clock_skew_s: 60 },
      activationPolicies: {},
      actionClasses: {},
      knownSubjects: new Set(["alice", "bob"]),
      approverApprovesFor: APPROVES_FOR,
      approverRoleSubs: ROLE,
      floorClassification: floor.classification,
      catalog: CATALOG,
    }).content,
  );
/** What the direct approval rule decides for `approver` approving `entries` for `subject`. */
const directDecision = (floor: ApprovalFloorPolicy, approver: string, subject: string, entries: AuthorityEntry[]) =>
  evaluateDirectApprovalRule(
    directRule(floor),
    {
      approval_event_id: "apev-wc",
      intent_hash: "sha-256:wc",
      approver: { iss: ISS, sub: approver },
      subject: { iss: ISS, sub: subject },
      source_root: "src",
      authority: entries,
      authentication: { acr: "mfa", auth_time: AT_S - 10, interactive: true },
    },
    AT,
  );

/**
 * Each approval site's write-separation verdict: whether `approver`
 * approving `entries` for `subject` breaks it, read as the site reads it,
 * with the classification the site is given (`floor`, as the deployment
 * configures it) or the recorded rule version it replays.
 */
const SITES: ReadonlyArray<[site: string, broken: (floor: ApprovalFloorPolicy, approver: string, subject: string, entries: AuthorityEntry[]) => boolean]> = [
  [
    "the Mission approval, its ceiling consent and its deferral (writeSeparationOf)",
    (floor, approver, subject, entries) => writeSeparationOf({ approverRoleSubs: ROLE, approvalFloor: floor })(approver, [subject], entries),
  ],
  [
    "template consent, re-consent, the administrative stand-in and Dispatch (writeSeparationBroken)",
    (floor, approver, subject, entries) => writeSeparationBroken({ iss: ISS, sub: approver }, [{ iss: ISS, sub: subject }], entries, ROLE, floor),
  ],
  [
    "an unrecorded drawdown's adjudication (decideDrawdown over the deployment's classification)",
    // The consenting approval's own authority is empty here, so the entries alone are read.
    (floor, approver, subject, entries) =>
      drawdownWriteSeparationBroken(drawdownWriteSeparation(approver, subject, { holdsRole: (s) => ROLE.has(s), classification: floor.classification }, []), entries),
  ],
  [
    "a recorded drawdown's commit gate (drawdownGovernanceGate's write test, by the rule's bytes)",
    (floor, approver, subject, entries) => {
      const rule = drawdownRule(floor);
      return violatesWriteSeparation({
        approver,
        subjects: [subject],
        writeBearing: ruleWriteBearing(rule, entries),
        approverHoldsRole: rule.consent.approvers[approver]?.write === true,
      });
    },
  ],
  [
    "a recorded drawdown's replay (decideDrawdown over the retained rule)",
    (floor, approver, subject, entries) => drawdownWriteSeparationBroken(drawdownWriteSeparation(approver, subject, ruleWriteSeparation(drawdownRule(floor)), []), entries),
  ],
  [
    "the direct approval rule, at its commit and its replay (evaluateDirectApprovalRule)",
    (floor, approver, subject, entries) => {
      const decided = directDecision(floor, approver, subject, entries);
      return decided.decision === "deny" && decided.reason === DIRECT_WRITE;
    },
  ],
];

describe("every approval site reads one write-separation rule over the floor classification (@spec mission#approval-authentication, approval-governance#re-check, D37, D1498)", () => {
  const verdicts = (floor: ApprovalFloorPolicy, sets: typeof SETS, approver: string, subject: string) =>
    Object.fromEntries(SITES.map(([site, broken]) => [site, Object.fromEntries(sets.map(([label, entries]) => [label, broken(floor, approver, subject, entries)]))]));
  const expected = (sets: typeof SETS, of: (read: boolean) => boolean) =>
    Object.fromEntries(SITES.map(([site]) => [site, Object.fromEntries(sets.map(([label, , read]) => [label, of(read)]))]));

  it("under the shipped floor: every site refuses Alice self-approving report.write, journal.write, payment.reverse, an unclassified action, or a read beside a write, and admits her self-approving reads", () => {
    expect(verdicts(APPROVAL_FLOOR, SETS, "alice", "alice")).toEqual(expected(SETS, (read) => !read));
  });

  it("under a floor declaring a deployment-defined type's class: every site admits a self-approved declared read, and refuses a declared write, an unclassifiable entry and an operation-based entry naming no action", () => {
    expect(verdicts(DECLARED_FLOOR, DECLARED_SETS, "alice", "alice")).toEqual(expected(DECLARED_SETS, (read) => !read));
  });

  it("control: at every site Bob, a distinct Approver holding the approver role, approves every set for Alice", () => {
    expect(verdicts(APPROVAL_FLOOR, SETS, "bob", "alice")).toEqual(expected(SETS, () => false));
    expect(verdicts(DECLARED_FLOOR, DECLARED_SETS, "bob", "alice")).toEqual(expected(DECLARED_SETS, () => false));
  });

  it("control: Carol, a distinct Approver without the approver role, approves only the read sets for Alice, at every site", () => {
    expect(verdicts(APPROVAL_FLOOR, SETS, "carol", "alice")).toEqual(expected(SETS, (read) => !read));
  });

  it("the direct approval rule admits each read set Alice self-approves outright, so its admitted verdicts are not another check's refusal", () => {
    const reads = [...SETS.map(([, e, r]) => [APPROVAL_FLOOR, e, r] as const), ...DECLARED_SETS.map(([, e, r]) => [DECLARED_FLOOR, e, r] as const)].filter(([, , r]) => r);
    expect(reads.map(([floor, entries]) => directDecision(floor, "alice", "alice", entries))).toEqual(reads.map(() => ({ decision: "approve" })));
  });

  it("with no classification given, the write test admits no self-approval: an unclassified approval path is never less restrictive", () => {
    const all = [...SETS, ...DECLARED_SETS];
    expect(
      all.map(([label, entries]) => [
        label,
        writeSeparationOf({ approverRoleSubs: ROLE, approvalFloor: undefined as never })("bob", ["bob"], entries),
        writeSeparationBroken({ iss: ISS, sub: "bob" }, [{ iss: ISS, sub: "bob" }], entries, ROLE, undefined),
      ]),
    ).toEqual(all.map(([label]) => [label, true, true]));
  });
});
