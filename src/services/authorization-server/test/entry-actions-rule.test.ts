/**
 * @spec resource-access#entry-validation, resource-access#resource-contract,
 * mission#other-types (D1497 items 6 and 7): one rule for whether an entry
 * names actions, applied by every reader that tests it. An entry names the
 * operations it grants when `actions` is a non-empty array whose every
 * element is a string; an entry whose `actions` holds a non-string element,
 * `[42]` or `["payments:invoice.read", 1]`, names no action, as an absent or
 * empty one does.
 *
 * The contract readers check the type first: a resource contract covers the
 * operations of the operation-based type, `mission_resource_access`, so an
 * entry of another type is never contract-read, whatever its `actions` and
 * whether or not it carries `resource_contract` (D1341, D1342): its members
 * are its own type's.
 *
 * The file runs on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { APPROVAL_FLOOR, CANONICAL_RESOURCE, currentContractRef, DEMO_DISPATCH_POLICIES, DERIVATION_POLICY, RESOURCE_CONTRACTS } from "@mission/demo-data";
import { isSubsetEntry } from "@mission/core";
import { generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { presentedTokenAuthority } from "../src/adapters/continuation-grant.js";
import {
  type AuthorityEntry,
  createTemplate,
  type DeploymentDefinedTypes,
  DispatchError,
  dispatchFromTemplate,
  MissionKernel,
  TemplateStore,
  validateMissionIntent,
} from "../src/index.js";
import { isWriteBearing } from "../src/kernel/approval-floor.js";
import { resolveFreshCapabilitySources } from "../src/kernel/capability-binding.js";
import { IntentError } from "../src/kernel/intent.js";
import { assembleResourceContracts, assertCarriedContractsResolvable, assertProposedContractsCurrent } from "../src/kernel/resource-contract.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";

const RESOURCE = CANONICAL_RESOURCE;
const NOW = new Date("2026-11-02T12:00:00Z"); // date-literal: controlled-clock
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const CURRENT = currentContractRef({ resource: RESOURCE, actions: ["payments:invoice.read"] });
/** A well-formed reference configuration names as current for no entry. */
const STALE = { ...(CURRENT as object), version: "0-not-current" };
const OTHER_TYPE = "https://x.example/types/keyed-voucher";

afterAll(() => {
  controlledClock.restore();
});

/** What a reader did: refused with an IntentError's code, threw something else, or returned. */
function outcomeOf(fn: () => unknown): { refused: string } | { threw: string } | { returned: unknown } {
  try {
    return { returned: fn() };
  } catch (e) {
    return e instanceof IntentError ? { refused: e.code } : { threw: `${(e as Error).name}: ${(e as Error).message}` };
  }
}

/** The three contract readers over one entry. */
const contractReaders = (e: AuthorityEntry) => ({
  assembled: outcomeOf(() => assembleResourceContracts([e], RESOURCE_CONTRACTS)),
  carried: outcomeOf(() => assertCarriedContractsResolvable([e], RESOURCE_CONTRACTS, NOW)),
  proposed: outcomeOf(() => assertProposedContractsCurrent([e], RESOURCE_CONTRACTS)),
});

describe("the contract readers check an entry's type before its actions (@spec resource-access#resource-contract, mission#other-types, D1341, D1342, D1497 item 7)", () => {
  it("is the shipped configuration's premise: the payments resource is covered and requires a reference, and a stale reference is not current there", () => {
    expect(CURRENT).toBeDefined();
    expect(RESOURCE_CONTRACTS.isCurrentFor({ resource: RESOURCE, actions: ["payments:invoice.read"] }, STALE as never)).toBe(false);
  });

  it("leaves an entry of another type at the contracted resource as it stands, naming actions or none, carrying a stale reference or none: never a reference recorded in it, never a refusal", () => {
    const cases: Record<string, AuthorityEntry> = {
      "actions, no reference": { type: OTHER_TYPE, resource: RESOURCE, actions: ["payments:invoice.read"] } as unknown as AuthorityEntry,
      "actions, stale reference": { type: OTHER_TYPE, resource: RESOURCE, actions: ["payments:invoice.read"], resource_contract: STALE } as unknown as AuthorityEntry,
      "no action, stale reference": { type: OTHER_TYPE, resource: RESOURCE, resource_contract: STALE } as unknown as AuthorityEntry,
      "empty actions, stale reference": { type: OTHER_TYPE, resource: RESOURCE, actions: [], resource_contract: STALE } as unknown as AuthorityEntry,
    };
    const outcomes = Object.fromEntries(Object.entries(cases).map(([label, e]) => [label, contractReaders(e)]));
    const expected = Object.fromEntries(
      Object.entries(cases).map(([label, e]) => [label, { assembled: { returned: [e] }, carried: { returned: undefined }, proposed: { returned: undefined } }]),
    );
    expect(outcomes).toEqual(expected);
  });

  it("refuses invalid_authorization_details an operation-based entry at the contracted resource whose actions hold a non-string element, [42] or a string and a number, at assembly, for carried authority and for a proposed reference", () => {
    const of = (actions: unknown[]) => ({ type: "mission_resource_access", resource: RESOURCE, actions, resource_contract: CURRENT }) as unknown as AuthorityEntry;
    const bare = (actions: unknown[]) => ({ type: "mission_resource_access", resource: RESOURCE, actions }) as unknown as AuthorityEntry;
    const refused = { refused: "invalid_authorization_details" };
    expect({
      "[42] assembled": outcomeOf(() => assembleResourceContracts([bare([42])], RESOURCE_CONTRACTS)),
      "[42] carried": outcomeOf(() => assertCarriedContractsResolvable([of([42])], RESOURCE_CONTRACTS, NOW)),
      "[42] proposed": outcomeOf(() => assertProposedContractsCurrent([of([42])], RESOURCE_CONTRACTS)),
      "string and number assembled": outcomeOf(() => assembleResourceContracts([bare(["payments:invoice.read", 1])], RESOURCE_CONTRACTS)),
      "string and number carried": outcomeOf(() => assertCarriedContractsResolvable([of(["payments:invoice.read", 1])], RESOURCE_CONTRACTS, NOW)),
      "string and number proposed": outcomeOf(() => assertProposedContractsCurrent([of(["payments:invoice.read", 1])], RESOURCE_CONTRACTS)),
    }).toEqual({
      "[42] assembled": refused,
      "[42] carried": refused,
      "[42] proposed": refused,
      "string and number assembled": refused,
      "string and number carried": refused,
      "string and number proposed": refused,
    });
  });

  it("control: an operation-based entry naming an action is recorded the current reference, which resolves when carried", () => {
    const e = { type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] } as AuthorityEntry;
    const [assembled] = assembleResourceContracts([e], RESOURCE_CONTRACTS);
    expect(assembled).toEqual({ ...e, resource_contract: CURRENT });
    expect(outcomeOf(() => assertCarriedContractsResolvable([assembled as AuthorityEntry], RESOURCE_CONTRACTS, NOW))).toEqual({ returned: undefined });
  });
});

describe("an entry whose actions hold a non-string element names no action, at every reader of actions (@spec resource-access#entry-validation, mission#other-types, D1497 item 6)", () => {
  it("is write-bearing for the distinct-Approver rule (D37): it names no classified read action, so it may write", () => {
    const at = (actions: unknown[]) => ({ type: "mission_resource_access", resource: RESOURCE, actions }) as unknown as AuthorityEntry;
    expect({
      "[42]": isWriteBearing([at([42])], APPROVAL_FLOOR),
      "a read and a number": isWriteBearing([at(["payments:invoice.read", 1])], APPROVAL_FLOOR),
      "control: a read": isWriteBearing([at(["payments:invoice.read"])], APPROVAL_FLOOR),
    }).toEqual({ "[42]": true, "a read and a number": true, "control: a read": false });
  });

  it("is within only an entry identical to it under the subset rule, never within a wider one because some of its elements are listed there", () => {
    const at = (actions: unknown[]) => ({ type: "mission_resource_access", resource: RESOURCE, actions }) as never;
    expect({
      wider: isSubsetEntry(at(["payments:invoice.read", 1]), at(["payments:invoice.read", 1, "payments:invoice.list"])),
      identical: isSubsetEntry(at(["payments:invoice.read", 1]), at(["payments:invoice.read", 1])),
    }).toEqual({ wider: false, identical: true });
  });

  it("has no action for capability binding to resolve: the entry is left as it stands and the resolver is never asked", () => {
    const asked: unknown[] = [];
    const resolver = {
      resolve: (entries: readonly AuthorityEntry[]) => {
        asked.push(entries);
        return [];
      },
    };
    const e = { type: OTHER_TYPE, resource: RESOURCE, actions: [42] } as unknown as AuthorityEntry;
    expect(resolveFreshCapabilitySources([e], resolver)).toEqual([e]);
    expect(asked).toEqual([]);
  });

  it("is not read in full from a presented token: the self-exchange refuses rather than read authority naming no action", () => {
    const of = (actions: unknown) => presentedTokenAuthority({ authorization_details: [{ type: "mission_resource_access", resource: RESOURCE, actions }] });
    expect({ empty: of([]), number: of([42]), control: of(["payments:invoice.read"]) }).toEqual({
      empty: undefined,
      number: undefined,
      control: [{ type: "mission_resource_access", resource: RESOURCE, actions: ["payments:invoice.read"] }],
    });
  });
});

describe("a Mission holding a deployment-defined entry whose actions hold a non-string element (@spec mission#other-types, containment#selector-matching, mission-template#dispatch, D1497 item 6)", () => {
  const ISS = "https://as.actions-rule.test";
  const R = "https://records.test/mcp";
  const TYPE = "urn:example:records";
  const READ = "records:item.read";
  const WRITE = "records:item.write";
  const TYPES: DeploymentDefinedTypes = {
    [TYPE]: { metadata: { schema: { type: "object" } }, validate: () => undefined, resourceKeyed: true },
  };
  const OPERATIONS = { type: "mission_resource_access", resource: R, actions: [READ, WRITE] } as AuthorityEntry;
  const NUMBER = { type: TYPE, resource: R, actions: [42] } as unknown as AuthorityEntry;
  const MIXED = { type: TYPE, resource: R, actions: [READ, 1] } as unknown as AuthorityEntry;
  let statusKey: CryptoKey;
  let seq = 0;

  beforeAll(async () => {
    ({ privateKey: statusKey } = (await generateKeyPair("ES256", { extractable: true })) as { privateKey: CryptoKey });
  });

  const kernelOver = (ceiling: AuthorityEntry[]) =>
    new MissionKernel({
      issuer: ISS,
      policy: { policy_version: "actions-rule-1", ceiling } as never,
      authoritySourceCatalog: testAuthoritySourceCatalog(ceiling, ["agent"], ["bob"]),
      statusKey,
      statusKid: "actions-rule-status",
      deploymentTypes: TYPES,
    });

  it("containment drops the entry as contained under a selector naming actions that overlaps it, never keeping it whole", () => {
    const after = (held: AuthorityEntry) => {
      const kernel = kernelOver([OPERATIONS, NUMBER, MIXED]);
      const mission = kernel.approve({
        intent: validateMissionIntent(JSON.stringify({ goal: "Keep Acme records", target_resources: [R], expires_at: EXPIRES_AT })),
        proposedAuthority: [OPERATIONS, held],
        subject: { iss: ISS, sub: "alice" },
        approver: { iss: ISS, sub: "bob" },
        clientId: "agent",
        approvalEventId: `apev-actions-rule-${++seq}`,
      });
      expect(kernel.get(mission.id)?.authority_set).toEqual([OPERATIONS, held]);
      kernel.contain(mission.id, {
        event: { type: "anomaly.detected", source: "svc:soc", observed_at: new Date().toISOString(), event_id: `evt-actions-rule-${seq}` },
        remove: [{ resource: R, actions: [WRITE] }],
      });
      return kernel.effectiveAuthoritySet(kernel.get(mission.id) as never);
    };
    const remaining = [{ ...OPERATIONS, actions: [READ] }];
    expect({ "[42]": after(NUMBER), "a read and a number": after(MIXED) }).toEqual({ "[42]": remaining, "a read and a number": remaining });
  });

  it("a template dispatch refuses an instance holding it dispatch_prohibited_class, committing nothing, whatever the deployment's dispatch-prohibited list", () => {
    const outcomes: Record<string, unknown> = {};
    for (const [label, held] of [
      ["[42]", NUMBER],
      ["a read and a number", MIXED],
    ] as const) {
      const kernel = kernelOver([OPERATIONS, held]);
      const store = new TemplateStore();
      const template = createTemplate(
        store,
        {
          template_version: "1",
          issuer: ISS,
          approver: { iss: ISS, sub: "bob" },
          ceiling: [held],
          dispatch_policy: { id: "read-only-reconciliation", version: "1" },
          dispatchers: ["dispatcher"],
          recipients: { subjects: [{ iss: ISS, sub: "alice" }], agents: ["agent"] },
          per_instance_lifetime_s: 900,
          max_active: 3,
          rate_per_min: 30,
          review_cadence_s: 86400,
          approval_event_id: `apev-actions-rule-template-${++seq}`,
          expires_at: EXPIRES_AT,
        },
        {
          ...kernel.authoritySourceOptions(),
          dispatchPolicies: DEMO_DISPATCH_POLICIES,
          deploymentTypes: TYPES,
          // D37, D1497: Bob, consenting for Alice, holds the approver role.
          approverRoleSubs: new Set(["bob"]),
          approverApprovesFor: new Map([["bob", new Set(["alice"])]]),
        },
      );
      let answer: unknown;
      try {
        const { mission } = dispatchFromTemplate(kernel, store, {
          templateId: template.id,
          dispatchEventId: `actions-rule-dispatch-${seq}`,
          dispatcher: "dispatcher",
          intent: validateMissionIntent(JSON.stringify({ goal: "Keep Acme records", target_resources: [R], expires_at: EXPIRES_AT })),
          subject: { iss: ISS, sub: "alice" },
          policyVersion: DERIVATION_POLICY.policy_version,
          dispatchPolicies: DEMO_DISPATCH_POLICIES,
          dispatchProhibitedActions: [],
          approverRoleSubs: new Set(["bob"]),
          approverApprovesFor: new Map([["bob", new Set(["alice"])]]),
        });
        answer = { committed: mission.authority_set };
      } catch (e) {
        answer = e instanceof DispatchError ? { refused: e.reason } : { threw: `${(e as Error).name}: ${(e as Error).message}` };
      }
      outcomes[label] = { answer, instances: kernel.allMissions().length };
    }
    expect(outcomes).toEqual({
      "[42]": { answer: { refused: "dispatch_prohibited_class" }, instances: 0 },
      "a read and a number": { answer: { refused: "dispatch_prohibited_class" }, instances: 0 },
    });
  });
});
