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
import { CANONICAL_RESOURCE, currentContractRef, DERIVATION_POLICY, RESOURCE_CONTRACTS } from "@mission/demo-data";
import { generateKeyPair } from "jose";
import { describe, expect, it } from "vitest";
import { MissionKernel, unclassifiedActions, validateMissionIntent } from "../src/index.js";
import { IntentError } from "../src/kernel/intent.js";
import { adjudicateDrawdown, assembledCeilingOffer, type ProgressiveDrawdownOptions } from "../src/kernel/progressive.js";
import { assembleResourceContracts, assertCarriedContractsResolvable, assertProposedContractsCurrent } from "../src/kernel/resource-contract.js";
import type { AuthorityEntry } from "../src/kernel/types.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";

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

describe("the other readers of actions an entry of another type naming no action reaches before any approval fail closed (@spec mission#other-types, D1494)", () => {
  const absent = { type: OTHER_TYPE, resource: RESOURCE } as unknown as AuthorityEntry;
  const empty = { type: OTHER_TYPE, resource: RESOURCE, actions: [] } as unknown as AuthorityEntry;
  const read = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"], constraints: { vendors: ["acme"] } } as unknown as AuthorityEntry;

  it("@spec approval-governance#governed-policy-activation (step 7): a governed activation's classification reads an entry naming no action as unclassified, never as one with no unknown action", () => {
    const classification = { standard: ["payments:invoice.read"] };
    expect({
      absent: outcomeOf(() => unclassifiedActions([[read, absent]], classification).length > 0),
      empty: outcomeOf(() => unclassifiedActions([[read, empty]], classification).length > 0),
      control: outcomeOf(() => unclassifiedActions([[read]], classification)),
    }).toEqual({ absent: { returned: true }, empty: { returned: true }, control: { returned: [] } });
  });

  it("@spec progressive#ceiling-test: a drawdown adjudication answers out_of_ceiling for an Expansion request carrying an entry naming no action, which no consented ceiling holds, never a crash", async () => {
    const ISS = "https://as.test";
    const at = new Date("2026-07-01T00:00:00Z"); // date-literal: controlled-clock
    const ceiling = DERIVATION_POLICY.ceiling.filter((e) => e.resource === RESOURCE) as unknown as AuthorityEntry[];
    const kernel = new MissionKernel({
      issuer: ISS,
      policy: DERIVATION_POLICY as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(DERIVATION_POLICY.ceiling, ["parent-agent"], ["bob"]),
      statusKey: (await generateKeyPair("ES256")).privateKey,
      statusKid: "as-status",
      now: () => at,
      activationPolicies: {
        "drawdown-std": { version: "1", content_type: "application/json", content: JSON.stringify({ max_added_actions: 1, ceiling_review_cadence_s: 30 * 86400 }) },
      },
    });
    const predecessor = kernel.approve({
      intent: validateMissionIntent(JSON.stringify({ goal: "Read Acme invoices", target_resources: [RESOURCE], expires_at: "2027-01-01T00:00:00Z" }), { now: at }), // date-literal: controlled-clock
      proposedAuthority: [read],
      subject: { iss: ISS, sub: "alice" },
      approver: { iss: ISS, sub: "bob" },
      clientId: "parent-agent",
      approvalEventId: "pred-d1494",
      ceiling: assembledCeilingOffer({ authority_ceiling: ceiling, drawdown_policy: { id: "drawdown-std", version: "1" } }, kernel.resourceContracts()) as never,
    });
    const options: ProgressiveDrawdownOptions = { chainRateBound: { maxDrawdowns: 5, windowSeconds: 3600 }, actionClasses: { "payments:invoice.read": "consequential_read" } };
    const adjudicate = (requested: AuthorityEntry[]) =>
      outcomeOf(() => adjudicateDrawdown(kernel, options, { predecessor, requested, isCrossDomain: () => false }).outcome);
    expect({ absent: adjudicate([read, absent]), empty: adjudicate([read, empty]) }).toEqual({
      absent: { returned: "out_of_ceiling" },
      empty: { returned: "out_of_ceiling" },
    });
  });
});
