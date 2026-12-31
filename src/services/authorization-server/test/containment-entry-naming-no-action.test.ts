/**
 * @spec containment#selector-matching, containment#overlay, mission#other-types
 * (D1494): containment over an approved entry of a deployment-defined type
 * that names no action. Such a type may omit `actions` (RFC 9396 Section 2.2),
 * so a Mission can hold the entry where both the ceiling and the proposal
 * carry it. A selector naming actions that overlaps the entry cannot say which
 * of the entry's authority it leaves, so the entry is read as contained and
 * dropped from the effective set, never a throw and never kept whole.
 *
 * Pure, in-memory, on a controlled clock (D1091).
 */
const controlledClock = await vi.hoisted(async () => {
  const { CONTROLLED_CLOCK_MS, installControlledClock } = await import("./controlled-clock.helper.js");
  return installControlledClock(CONTROLLED_CLOCK_MS);
});

import { generateKeyPair } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type AuthorityEntry, type DeploymentDefinedTypes, MissionKernel, validateMissionIntent } from "../src/index.js";
import { testAuthoritySourceCatalog } from "./authority-source.helper.js";

const ISS = "https://as.no-action.test";
const R = "https://records.test/mcp";
const TYPE = "urn:example:records";
const EXPIRES_AT = "2027-01-01T00:00:00Z"; // date-literal: controlled-clock
const READ = "records:item.read";
const WRITE = "records:item.write";
/** A deployment-defined type keyed by `resource`, whose definition admits an entry naming no action. */
const TYPES: DeploymentDefinedTypes = {
  [TYPE]: { metadata: { schema: { type: "object" } }, validate: () => undefined, resourceKeyed: true },
};
const OPERATIONS = { type: "mission_resource_access", resource: R, actions: [READ, WRITE] } as AuthorityEntry;
const ABSENT = { type: TYPE, resource: R } as unknown as AuthorityEntry;
const EMPTY = { type: TYPE, resource: R, actions: [] } as unknown as AuthorityEntry;

let statusKey: CryptoKey;
beforeAll(async () => {
  ({ privateKey: statusKey } = (await generateKeyPair("ES256", { extractable: true })) as { privateKey: CryptoKey });
});

afterAll(() => {
  controlledClock.restore();
});

let seq = 0;
/** A Mission Bob approves for Alice holding `entries`, each of which the ceiling holds too. */
function approved(entries: AuthorityEntry[]) {
  const ceiling = [OPERATIONS, ABSENT, EMPTY];
  const kernel = new MissionKernel({
    issuer: ISS,
    policy: { policy_version: "no-action-1", ceiling } as never,
    authoritySourceCatalog: testAuthoritySourceCatalog(ceiling, ["agent"], ["bob"]),
    statusKey,
    statusKid: "no-action-status",
    deploymentTypes: TYPES,
  });
  const mission = kernel.approve({
    intent: validateMissionIntent(JSON.stringify({ goal: "Keep Acme records", target_resources: [R], expires_at: EXPIRES_AT })),
    proposedAuthority: entries,
    subject: { iss: ISS, sub: "alice" },
    approver: { iss: ISS, sub: "bob" },
    clientId: "agent",
    approvalEventId: `apev-no-action-${++seq}`,
  });
  return { kernel, id: mission.id };
}

const event = (id: string) => ({ type: "anomaly.detected", source: "svc:soc", observed_at: new Date().toISOString(), event_id: id });

/** The effective set after containing `remove`, or the error the computation threw. */
function effectiveAfter(entries: AuthorityEntry[], remove: Array<{ resource: string; actions?: string[] }>): unknown {
  const { kernel, id } = approved(entries);
  expect(kernel.get(id)?.authority_set).toEqual(entries);
  try {
    kernel.contain(id, { event: event(`evt-no-action-${seq}`), remove });
    return kernel.effectiveAuthoritySet(kernel.get(id) as never);
  } catch (e) {
    return `threw ${(e as Error).name}: ${(e as Error).message}`;
  }
}

describe("containment over an approved entry naming no action (@spec containment#selector-matching, mission#other-types, D1494)", () => {
  it("drops the entry as contained when a selector naming actions overlaps it, whether its actions are absent or empty, and removes the selected action from the operation-based entry beside it", () => {
    const remaining = [{ ...OPERATIONS, actions: [READ] }];
    expect({
      absent: effectiveAfter([OPERATIONS, ABSENT], [{ resource: R, actions: [WRITE] }]),
      empty: effectiveAfter([OPERATIONS, EMPTY], [{ resource: R, actions: [WRITE] }]),
    }).toEqual({ absent: remaining, empty: remaining });
  });

  it("control: a selector naming no action drops it, and a selector over another resource leaves it as approved", () => {
    expect({
      whole: effectiveAfter([OPERATIONS, ABSENT], [{ resource: R }]),
      elsewhere: effectiveAfter([OPERATIONS, ABSENT], [{ resource: "https://elsewhere.test/mcp", actions: [WRITE] }]),
      elsewhereEmpty: effectiveAfter([OPERATIONS, EMPTY], [{ resource: "https://elsewhere.test/mcp", actions: [WRITE] }]),
    }).toEqual({ whole: [], elsewhere: [OPERATIONS, ABSENT], elsewhereEmpty: [OPERATIONS, EMPTY] });
  });
});
