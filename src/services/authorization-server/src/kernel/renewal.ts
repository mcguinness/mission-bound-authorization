/**
 * @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409): a
 * Mission's renewal form and, for a form other than `refresh`, the authorization
 * of its client to end that Mission. Both are authorization-server
 * state fixed when the Mission is created and never changed: never a Mission
 * Record member, and never on a read, in introspection or in metadata. The
 * kernel keeps them beside the record, off {@link MissionRecord}, so no
 * surface that serializes a record can carry them.
 */
import type { MissionRecord } from "./types.js";

export type RenewalForm = "refresh" | "grant" | "none";

/**
 * The authorization, recorded at creation, of the Mission's client to end that
 * Mission, and its breadth. On this server the breadth is always client-wide:
 * an ending authorization is recorded only where the deployment's explicit
 * exclusive-control policy held for the client when the Mission was created,
 * and a later edit of that policy does not change the record. Exercising it
 * is read at each request instead (#2095, D1413): the client credentials
 * grant in the client's registration, `mission:end` in the record policy, and
 * the policy's exclusive control for the client now, so a later withdrawal of
 * any of them stops the client ending the Mission.
 */
export interface EndingAuthorization {
  client_id: string;
  breadth: "client-wide";
}

export type MissionRenewal = { form: "refresh" } | { form: "grant" | "none"; ending: EndingAuthorization };

/** The form of every Mission whose creating path names none, and of a row that predates the columns. */
export const REFRESH_RENEWAL: MissionRenewal = { form: "refresh" };

/**
 * Refuse a renewal a creating path hands over that the base does not allow:
 * a form other than `refresh` without an ending authorization naming the Mission's own
 * client, or `refresh` with one.
 */
export function assertRenewalFor(record: Pick<MissionRecord, "id" | "client_id">, renewal: MissionRenewal): void {
  if (renewal.form === "refresh") {
    if (Object.hasOwn(renewal, "ending")) throw new Error(`mission ${record.id}: a refresh Mission records no ending authorization`);
    return;
  }
  if (renewal.form !== "none" && renewal.form !== "grant") {
    throw new Error(`mission ${record.id}: unknown renewal form`);
  }
  if (renewal.ending?.client_id !== record.client_id || renewal.ending.breadth !== "client-wide") {
    throw new Error(`mission ${record.id}: a ${renewal.form} Mission records a client-wide ending authorization to its own client`);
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
  const parsed = JSON.parse(ending) as Partial<EndingAuthorization>;
  // A row stored before the breadth was recorded reads as client-wide, the
  // only breadth this server records.
  const breadth = parsed?.breadth ?? "client-wide";
  if (typeof parsed?.client_id !== "string" || breadth !== "client-wide") {
    throw new Error("a stored ending authorization is not readable");
  }
  return { form, ending: { client_id: parsed.client_id, breadth } };
}
