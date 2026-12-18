/**
 * @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409): a
 * Mission's renewal form and, for a form other than `refresh`, the grant to
 * its client of the ending of that Mission. Both are authorization-server
 * state fixed when the Mission is created and never changed: never a Mission
 * Record member, and never on a read, in introspection or in metadata. The
 * kernel keeps them beside the record, off {@link MissionRecord}, so no
 * surface that serializes a record can carry them.
 */
import type { MissionRecord } from "./types.js";

export type RenewalForm = "refresh" | "grant" | "none";

/** The recorded grant to the Mission's client of the ending of that Mission. */
export interface EndingGrant {
  client_id: string;
  /**
   * Set where users other than the Mission's resource owner can obtain the
   * client's credentials: the grant then holds only for an endpoint access
   * token issued to the client for this resource owner.
   */
  resource_owner?: { iss: string; sub: string };
}

export type MissionRenewal = { form: "refresh" } | { form: "grant" | "none"; ending: EndingGrant };

/** The form of every Mission whose creating path names none, and of a row that predates the columns. */
export const REFRESH_RENEWAL: MissionRenewal = { form: "refresh" };

/**
 * Refuse a renewal a creating path hands over that the base does not allow:
 * a form other than `refresh` without an ending grant naming the Mission's own
 * client, or `refresh` with one.
 */
export function assertRenewalFor(record: Pick<MissionRecord, "id" | "client_id">, renewal: MissionRenewal): void {
  if (renewal.form === "refresh") {
    if (Object.hasOwn(renewal, "ending")) throw new Error(`mission ${record.id}: a refresh Mission records no ending grant`);
    return;
  }
  if (renewal.form !== "none" && renewal.form !== "grant") {
    throw new Error(`mission ${record.id}: unknown renewal form`);
  }
  if (renewal.ending?.client_id !== record.client_id) {
    throw new Error(`mission ${record.id}: a ${renewal.form} Mission records an ending grant to its own client`);
  }
}

/** The stored columns of a renewal. */
export function renewalColumns(renewal: MissionRenewal): { form: RenewalForm; ending: string | null } {
  return { form: renewal.form, ending: renewal.form === "refresh" ? null : JSON.stringify(renewal.ending) };
}

/** A renewal read back from its columns; a row that predates them is `refresh`. */
export function renewalFromColumns(form: unknown, ending: unknown): MissionRenewal {
  if (form === null || form === undefined || form === "refresh") return REFRESH_RENEWAL;
  if ((form !== "none" && form !== "grant") || typeof ending !== "string") {
    throw new Error("a stored renewal form is not readable");
  }
  const parsed = JSON.parse(ending) as EndingGrant;
  if (typeof parsed?.client_id !== "string") throw new Error("a stored ending grant is not readable");
  return { form, ending: parsed };
}
