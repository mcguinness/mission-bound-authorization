/**
 * @spec mission#approval-authentication (Governance D37, D1498): one
 * write-separation classification at every approval site. Only authority the
 * approval-authentication floor's classification positively classifies as a
 * read may be self-approved; unclassified authority, and authority of any
 * other class, needs a distinct Approver holding the approver role. D37 is
 * this reference deployment's governance policy, not a core requirement.
 */
import { APPROVAL_FLOOR } from "@mission/demo-data";
import { describe, expect, it } from "vitest";
import { writeSeparationOf } from "../src/adapters/provider.js";
import type { AuthorityEntry } from "../src/index.js";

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
