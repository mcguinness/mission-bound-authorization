/**
 * @spec resource-access#resource-contract, resource-access#entry-validation,
 * mission#other-types (D1494): one rule for an entry's `actions` wherever a
 * resource contract is read, at a new approval (assembly, a proposed
 * reference) and for carried authority. A contract covers operations, and an
 * entry of the operation-based type, `mission_resource_access`, names the
 * operations it grants in `actions`. Such an entry at a resource a declaration
 * covers, or carrying `resource_contract`, that names no action (`actions`
 * absent or empty) is refused `invalid_authorization_details`: never a crash,
 * and never a contract attached to an entry it defines nothing of.
 *
 * An entry of an independently defined type may omit `actions` (RFC 9396
 * Section 2.2), and its members are its own type's, never Resource Access's
 * (#2019 review): the contract readers leave such an entry as it stands, and
 * neither refuse it nor crash on it.
 *
 * Every case reads the shipped declarations, which cover the payments
 * resource and require a reference there, so assembly records the current
 * contract in an entry that carries none.
 */
import { CANONICAL_RESOURCE, currentContractRef, RESOURCE_CONTRACTS } from "@mission/demo-data";
import { describe, expect, it } from "vitest";
import { IntentError } from "../src/kernel/intent.js";
import { assembleResourceContracts, assertCarriedContractsResolvable, assertProposedContractsCurrent } from "../src/kernel/resource-contract.js";
import type { AuthorityEntry } from "../src/kernel/types.js";

const RESOURCE = CANONICAL_RESOURCE;
/** A resource no declaration covers. */
const UNCONTRACTED = "http://localhost:4499/mcp";
const NOW = new Date("2026-11-02T12:00:00Z"); // date-literal: controlled-clock
const CURRENT = currentContractRef({ resource: RESOURCE, actions: ["payments:invoice.read"] });
const OTHER_TYPE = "https://x.example/types/keyed-voucher";

const entry = (over: Record<string, unknown>): AuthorityEntry => ({ type: "mission_resource_access", resource: RESOURCE, ...over }) as unknown as AuthorityEntry;
const ABSENT = entry({});
const EMPTY = entry({ actions: [] });

/** What a reader did: refused with an IntentError's code, threw something else, or returned. */
function outcomeOf(fn: () => unknown): { refused: string } | { threw: string } | { returned: unknown } {
  try {
    return { returned: fn() };
  } catch (e) {
    return e instanceof IntentError ? { refused: e.code } : { threw: (e as Error).name };
  }
}

describe("an operation-based entry naming no action where a resource contract applies is refused invalid_authorization_details (@spec resource-access#resource-contract, D1494)", () => {
  it("is the shipped configuration's premise: the payments resource is covered and requires a reference", () => {
    expect(CURRENT).toBeDefined();
    expect(RESOURCE_CONTRACTS.forEntry({ resource: RESOURCE, actions: ["payments:invoice.read"] })).toEqual({ current: [CURRENT], required: true });
  });

  it("at a new approval's assembly, absent and empty actions are refused, where a reference would otherwise be recorded", () => {
    expect({
      absent: outcomeOf(() => assembleResourceContracts([ABSENT], RESOURCE_CONTRACTS)),
      empty: outcomeOf(() => assembleResourceContracts([EMPTY], RESOURCE_CONTRACTS)),
    }).toEqual({ absent: { refused: "invalid_authorization_details" }, empty: { refused: "invalid_authorization_details" } });
  });

  it("for carried authority, an entry carrying a reference with absent or empty actions is refused, never resolved for no action", () => {
    expect({
      absent: outcomeOf(() => assertCarriedContractsResolvable([entry({ resource_contract: CURRENT })], RESOURCE_CONTRACTS, NOW)),
      empty: outcomeOf(() => assertCarriedContractsResolvable([entry({ actions: [], resource_contract: CURRENT })], RESOURCE_CONTRACTS, NOW)),
    }).toEqual({ absent: { refused: "invalid_authorization_details" }, empty: { refused: "invalid_authorization_details" } });
  });

  it("at a proposal's intake, a proposed reference on an entry with absent or empty actions is refused", () => {
    expect({
      absent: outcomeOf(() => assertProposedContractsCurrent([entry({ resource_contract: CURRENT })], RESOURCE_CONTRACTS)),
      empty: outcomeOf(() => assertProposedContractsCurrent([entry({ actions: [], resource_contract: CURRENT })], RESOURCE_CONTRACTS)),
    }).toEqual({ absent: { refused: "invalid_authorization_details" }, empty: { refused: "invalid_authorization_details" } });
  });

  it("control: an entry naming an action is assembled the current reference and resolves when carried", () => {
    const read = entry({ actions: ["payments:invoice.read"] });
    expect(assembleResourceContracts([read], RESOURCE_CONTRACTS)).toEqual([{ ...read, resource_contract: CURRENT }]);
    expect(outcomeOf(() => assertCarriedContractsResolvable([{ ...read, resource_contract: CURRENT } as AuthorityEntry], RESOURCE_CONTRACTS, NOW))).toEqual({
      returned: undefined,
    });
  });

  it("control: at a resource no declaration covers, carrying no reference, the contract readers leave the entry to the type's own validation", () => {
    const uncontracted = entry({ resource: UNCONTRACTED, actions: [] });
    expect(assembleResourceContracts([uncontracted], RESOURCE_CONTRACTS)).toEqual([uncontracted]);
    expect(outcomeOf(() => assertCarriedContractsResolvable([uncontracted], RESOURCE_CONTRACTS, NOW))).toEqual({ returned: undefined });
  });
});

describe("an entry of another type naming no action is left as it stands by the contract readers (@spec mission#other-types, RFC 9396 Section 2.2, D1494)", () => {
  it("is neither refused nor crashed on, and no contract is recorded in it, at assembly, for carried authority and at intake", () => {
    const absent = { type: OTHER_TYPE, resource: RESOURCE } as unknown as AuthorityEntry;
    const empty = { type: OTHER_TYPE, resource: RESOURCE, actions: [] } as unknown as AuthorityEntry;
    const read = (other: AuthorityEntry) => ({
      assembled: outcomeOf(() => assembleResourceContracts([other], RESOURCE_CONTRACTS)),
      carried: outcomeOf(() => assertCarriedContractsResolvable([other], RESOURCE_CONTRACTS, NOW)),
      proposed: outcomeOf(() => assertProposedContractsCurrent([other], RESOURCE_CONTRACTS)),
    });
    expect({ absent: read(absent), empty: read(empty) }).toEqual({
      absent: { assembled: { returned: [absent] }, carried: { returned: undefined }, proposed: { returned: undefined } },
      empty: { assembled: { returned: [empty] }, carried: { returned: undefined }, proposed: { returned: undefined } },
    });
  });
});
