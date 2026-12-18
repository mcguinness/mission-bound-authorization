/**
 * @spec intent#record, mission-base#requesting, mission-base#extension-points
 * (#2095, D1415): the one place a Mission Record's Mission Intent extension
 * data is read.
 *
 * A Mission Record is the base's record with each extension's members present
 * only where that extension applied. The Mission Intent extension's members
 * are `intent` and its anchor `intent_hash`: present exactly when the client
 * submitted a Mission Intent, absent on a base-only Mission, and never
 * synthesized from anything else the request carried.
 *
 * A path that needs the Intent (a Child Mission's carryover, a template
 * instance's budget, an approval record that commits the intent anchor)
 * reads it here, and a record without one is refused rather than read as if
 * it had one. Every such path creates Intent-bound Missions from a Submission
 * envelope, so the refusal marks a creation defect, never a request fault.
 * The deployment's own requirement is enforced at the record funnel
 * (`MissionKernel.insertRecord`): where the configuration requires a Mission
 * Intent for every Mission, no record without one commits.
 */

import { resolvedAnchors, type AnchoredRecord } from "./anchors.js";
import type { MissionIntent, MissionRecord } from "./types.js";

/**
 * Whether this deployment requires a Mission Intent for every Mission
 * (`required`), or accepts a base-only Mission request beside an
 * Intent-bound one (`optional`).
 */
export type IntentRequirement = "required" | "optional";

/** A path that needs a Mission's Intent read a record that carries none. */
export class IntentAbsentError extends Error {
  constructor(readonly missionId: string, use: string) {
    super(`mission ${missionId} records no Mission Intent, which ${use} requires`);
    this.name = "IntentAbsentError";
  }
}

/** The record's Mission Intent; a record without one is refused for `use`. */
export function intentOf(record: Pick<MissionRecord, "id" | "intent">, use: string): MissionIntent {
  if (record.intent === undefined) throw new IntentAbsentError(record.id, use);
  return record.intent;
}

/** The record's intent anchor, recorded or implied; a record without an Intent is refused for `use`. */
export function intentAnchorOf(record: AnchoredRecord & Pick<MissionRecord, "id">, use: string): string {
  const anchor = resolvedAnchors(record).intent_hash;
  if (anchor === undefined) throw new IntentAbsentError(record.id, use);
  return anchor;
}

/**
 * The requested ceilings a record's expiry is held to at its commit: the
 * Intent's `expires_at` where the record carries an Intent, and the instant
 * the request's own lifetime gives (`created_at` plus `mission_expires_in`,
 * or the equivalent a creation path defines) where the path supplies one.
 * Empty only for a record with neither, which the funnel refuses.
 */
export function requestedCeilings(record: Pick<MissionRecord, "intent">, requested?: string): string[] {
  return [...(record.intent !== undefined ? [record.intent.expires_at] : []), ...(requested !== undefined ? [requested] : [])];
}
