/**
 * @spec resource-access#resource-contract (#249, D553): approval-time
 * assembly and validation of an entry's `resource_contract` reference, from
 * the trusted configuration the resource declares
 * ({@link ResourceContractDeclarations}), never from client input.
 *
 * "The authorization server assembles the reference from trusted resource or
 * deployment configuration, which states whether an entry's `resource`
 * requires a reference and which contract version is current for it. A
 * `resource_contract` a client proposes is a proposal, never an authoritative
 * declaration. Before approval, the authorization server:
 *
 * - MUST refuse, with the `invalid_authorization_details` error code, a
 *   proposed entry whose `resource_contract` does not equal, member for
 *   member, the reference of a contract its configuration names as current
 *   for the entry's `resource` and that defines every action and action
 *   family the entry lists; and
 * - MUST, where its configuration requires a reference for the entry's
 *   `resource` and the proposal carries none, record the current contract's
 *   reference in the entry, so that the Approver approves the entry with it."
 *
 * A deployment with no declarations configures no current contract, so every
 * proposed reference is refused and none is required: the member is refused,
 * never dropped.
 */

import { canonicalize, isSubsetEntry, type ResourceContractDeclarations, resourceContractViolation, resourceWithin } from "@mission/core";
import { MISSION_RESOURCE_ACCESS_TYPE } from "./authorization-details-metadata.js";
import { IntentError } from "./intent.js";
import type { AuthorityEntry } from "./types.js";

function refuse(message: string): never {
  throw new IntentError("invalid_authorization_details", message);
}

/**
 * @spec resource-access#resource-contract, resource-access#entry-validation,
 * mission#other-types (D1494): the one rule each reader below applies to an
 * entry's `actions`, at a new approval and for carried authority. A contract
 * covers operations, which an entry of the operation-based type,
 * `mission_resource_access`, names in `actions`. Such an entry at a resource a
 * declaration covers, or carrying `resource_contract`, that names no action
 * (`actions` absent, empty or not an array) is refused, before anything is
 * written. An entry of another type may omit `actions` (RFC 9396 Section 2.2)
 * and its members are its own type's (#2019 review), so one naming no action
 * is left as it stands: no contract is recorded in it or resolved for it.
 * True when the readers read the entry's actions.
 */
function contractsRead(entry: AuthorityEntry, contracts: ResourceContractDeclarations): boolean {
  const actions = (entry as { actions?: unknown }).actions;
  if (Array.isArray(actions) && actions.length > 0) return true;
  if (entry.type !== MISSION_RESOURCE_ACCESS_TYPE) return false;
  if (entry.resource_contract !== undefined || contracts.declarations.some((d) => resourceWithin(entry, d))) {
    refuse("an entry at a resource with a resource contract names no action; its actions are the operations a contract covers");
  }
  return false;
}

/**
 * The first bullet, at proposal intake (PAR and every other proposal
 * intake): a proposed reference that is not the configured current one for
 * its entry refuses the whole proposal before anything is derived.
 */
export function assertProposedContractsCurrent(
  proposal: readonly AuthorityEntry[],
  contracts: ResourceContractDeclarations,
): void {
  for (const entry of proposal) {
    const ref = entry.resource_contract;
    if (ref === undefined || !contractsRead(entry, contracts)) continue;
    const violation = resourceContractViolation(ref);
    if (violation !== undefined) refuse(violation);
    if (!contracts.isCurrentFor(entry, ref)) {
      refuse(
        "resource_contract is not a contract this authorization server's configuration names as current for the entry's resource and defining every action it lists",
      );
    }
  }
}

/**
 * Both bullets, on the derived entries a fresh approval renders and commits:
 * a carried reference must be the current one, and where configuration
 * requires a reference and the entry carries none, the one current reference
 * is recorded in it. A requirement no single current contract meets (none
 * defines every action the entry lists, or more than one applies) refuses
 * rather than choosing. Order-preserving and one entry out per entry in, so
 * per-entry provenance stays index-aligned.
 */
export function assembleResourceContracts(
  entries: readonly AuthorityEntry[],
  contracts: ResourceContractDeclarations,
): AuthorityEntry[] {
  return entries.map((entry) => {
    if (!contractsRead(entry, contracts)) return entry;
    const config = contracts.forEntry(entry);
    if (entry.resource_contract !== undefined) {
      if (!contracts.isCurrentFor(entry, entry.resource_contract)) {
        refuse(
          "resource_contract is not a contract this authorization server's configuration names as current for the entry's resource and defining every action it lists",
        );
      }
      return entry;
    }
    if (!config.required) return entry;
    const [current, ...more] = config.current;
    if (current === undefined || more.length > 0) {
      refuse(
        "configuration requires a resource_contract for the entry's resource and names no single current contract defining every action it lists",
      );
    }
    return { ...entry, resource_contract: current };
  });
}

/**
 * @spec resource-access#resource-contract: "Every derivation, narrowing, and
 * delegation of the entry preserves it exactly", and "a reference that does
 * not resolve there authorizes nothing". Every derivation checks a carried
 * reference against the declarations as preserved, not re-assembled: a
 * superseded version within its retention stands, while an unknown, retired,
 * changed or out-of-retention reference refuses.
 */
export function assertCarriedContractsResolvable(
  entries: readonly AuthorityEntry[],
  contracts: ResourceContractDeclarations,
  now: Date,
): void {
  for (const entry of entries) {
    if (!contractsRead(entry, contracts)) continue;
    const violation = contracts.carriedViolation(entry, now);
    if (violation !== undefined) refuse(violation);
  }
}

/**
 * @spec resource-access#resource-contract (#1751, D875): "Every derivation,
 * narrowing, and delegation preserves it exactly". The child is derived under
 * the policy ceiling, which carries no reference, so a child entry carries one
 * only when its proposal restated it; a ceiling drawdown likewise (#249 B.4),
 * whose grantor is the consented ceiling. Carry the reference of the parent entry
 * that, with that reference, authorizes the whole child entry on its own, and
 * do it BEFORE the strict-subset proof. Nothing is borrowed from a parent
 * entry that does not authorize the whole child entry, nothing is assembled
 * from several, and a proposed reference stays as proposed: a conflicting one
 * is refused by the proof, never replaced. When the parent entries that each
 * authorize the whole child entry disagree, nothing is chosen: an unpinned
 * child entry stands only on an unpinned parent entry, and otherwise the
 * proof refuses it.
 */
export function inheritResourceContract(
  childAuthority: readonly AuthorityEntry[],
  parentEffective: readonly AuthorityEntry[],
): AuthorityEntry[] {
  return childAuthority.map((entry) => {
    if (entry.resource_contract !== undefined) return entry;
    const covering = new Map<string, AuthorityEntry["resource_contract"]>();
    for (const p of parentEffective) {
      const ref = p.resource_contract;
      const candidate = ref === undefined ? entry : { ...entry, resource_contract: ref };
      if (isSubsetEntry(candidate, p)) covering.set(ref === undefined ? "" : canonicalize(ref as never), ref);
    }
    if (covering.size !== 1) return entry;
    const [ref] = covering.values();
    return ref === undefined ? entry : { ...entry, resource_contract: ref };
  });
}
