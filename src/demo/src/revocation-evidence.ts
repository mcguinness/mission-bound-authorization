/**
 * Revocation at the Mission Record endpoint, then signed evidence read under
 * its own authorization (W2 route retirement, D1441 C).
 *
 * A record `DELETE` ends the Mission and answers 204 with no body. The
 * operator's HTTP Basic credential authorizes that revocation and nothing
 * else. A signed Mission Status Response read afterwards, by a party the read
 * policy authorizes, observes the Mission's state. It is not a receipt: it
 * does not establish which request ended the Mission. The two results are
 * separate outcomes, and a failed evidence read never turns a confirmed
 * ending into a reported failure.
 *
 * @spec mission-base#management, status#conditional-revocation,
 *   status#mission-status-response
 */
import { MISSION_STATUS_SKEW_SECONDS, refreshingStatusKeys, verifyMissionStatusRead } from "@mission/pdp";
import type { JWTPayload, JWTVerifyGetKey } from "jose";

export const SIGNED_STATUS_MEDIA_TYPE = "application/mission-status-response+jwt";

/** What the `DELETE` established. */
export type DeleteOutcome =
  | { kind: "ended" }
  | { kind: "precondition-failed" }
  | { kind: "lost"; detail: string }
  | { kind: "refused"; status: number }
  | { kind: "not-confirmed"; status: number };

/** What the separately authorized signed read established. */
export type EvidenceOutcome =
  | { kind: "verified"; state: string; reason?: string; payload: JWTPayload }
  | { kind: "unauthorized"; status: number }
  | { kind: "unavailable"; detail: string }
  | { kind: "not-read" };

export interface RevocationInterpretation {
  /** Whether the Mission's ending is known, and by what. */
  ending: "confirmed" | "established" | "unchanged" | "refused" | "unknown";
  /** One line, as an operator console shows it. */
  message: string;
  /** What the caller does next, where something remains to do. */
  next?: string;
}

/**
 * The D1441 C outcome table, with the remaining combinations each given the
 * interpretation that never reports a confirmed ending as failed.
 */
export function interpretRevocation(del: DeleteOutcome, evidence: EvidenceOutcome): RevocationInterpretation {
  if (del.kind === "precondition-failed") {
    return { ending: "unchanged", message: "conditional revocation refused", next: "obtain fresh state" };
  }
  if (del.kind === "ended") {
    switch (evidence.kind) {
      case "verified":
        return evidence.state === "terminated"
          ? { ending: "confirmed", message: "ending confirmed with signed evidence" }
          : {
              ending: "confirmed",
              message: `ending confirmed; the signed observation reports ${evidence.state}, not terminated`,
              next: "read the Mission again",
            };
      case "unauthorized":
        return { ending: "confirmed", message: "ending confirmed, caller lacks evidence authorization" };
      case "unavailable":
        return { ending: "confirmed", message: "ending confirmed, signed evidence unavailable", next: "read the Mission again" };
      case "not-read":
        return { ending: "confirmed", message: "ending confirmed, no evidence read" };
    }
  }
  if (del.kind === "lost") {
    return evidence.kind === "verified" && evidence.state === "terminated"
      ? { ending: "established", message: "ending established, initiating request unconfirmed" }
      : { ending: "unknown", message: "outcome unknown: the DELETE's response was lost", next: "repeat the DELETE" };
  }
  if (del.kind === "refused") {
    return { ending: "refused", message: `revocation refused (${del.status})` };
  }
  return { ending: "unknown", message: `revocation not confirmed (${del.status})`, next: "repeat the DELETE" };
}

/** HTTP Basic for a record operator, each part form-encoded (RFC 6749, Section 2.3.1). */
export function operatorBasic(operator: { id: string; secret: string }): string {
  return `Basic ${Buffer.from([operator.id, operator.secret].map(encodeURIComponent).join(":")).toString("base64")}`;
}

/** Send the record `DELETE`, optionally conditional, and classify its answer. */
export async function deleteRecord(
  records: string,
  id: string,
  operator: { id: string; secret: string },
  opts: { ifMatch?: string } = {},
): Promise<DeleteOutcome> {
  let res: Response;
  try {
    res = await fetch(`${records}/${encodeURIComponent(id)}`, {
      method: "DELETE",
      headers: { authorization: operatorBasic(operator), ...(opts.ifMatch ? { "if-match": opts.ifMatch } : {}) },
      redirect: "error",
    });
  } catch (err) {
    return { kind: "lost", detail: err instanceof Error ? err.message : String(err) };
  }
  await res.arrayBuffer().catch(() => undefined);
  if (res.status === 204) return { kind: "ended" };
  if (res.status === 412) return { kind: "precondition-failed" };
  if (res.status === 400 || res.status === 401 || res.status === 403 || res.status === 404) {
    return { kind: "refused", status: res.status };
  }
  return { kind: "not-confirmed", status: res.status };
}

/**
 * The token endpoint refused the reader with an OAuth error: the reader lacks
 * evidence authorization, as a 401, 403 or 404 at the read itself does.
 * A transport or server failure is not this; it leaves evidence unavailable.
 */
export class EvidenceTokenRefused extends Error {
  constructor(
    readonly status: number,
    readonly error: string,
  ) {
    super(`record read token refused: ${status} ${error}`);
  }
}

/**
 * The reader's endpoint token: the client credentials grant for the record
 * endpoint with `mission:read`, authenticated by a client assertion, no DPoP
 * (the record endpoint accepts bearer tokens only).
 */
export async function recordReadToken(issuer: string, records: string, assertion: () => Promise<string>): Promise<string> {
  const res = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      resource: records,
      scope: "mission:read",
      client_assertion: await assertion(),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }),
    redirect: "error",
  });
  const body = (await res.json().catch(() => ({}))) as { access_token?: unknown; error?: unknown };
  if (res.status >= 400 && res.status < 500 && typeof body.error === "string") throw new EvidenceTokenRefused(res.status, body.error);
  if (res.status !== 200 || typeof body.access_token !== "string") throw new Error(`record read token not issued: ${res.status}`);
  return body.access_token;
}

/** A fresh `Mission-Nonce`: 22 base64url characters, inside the 16 to 128 the read accepts. */
export function freshMissionNonce(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url");
}

/**
 * @spec status#mission-status-response consumer check 3 (D1458 review): the
 * keys that verify revocation evidence, the issuer's published keys under its
 * declared Status `kid` only, so a key the issuer publishes for another role
 * never verifies a Status response; the resolver's key holder.
 */
export function statusEvidenceKeys(jwksUri: string, statusKid: string, algs: readonly string[] = ["ES256"]): JWTVerifyGetKey {
  return refreshingStatusKeys(jwksUri, [statusKid], { algs }).keys;
}

/**
 * Read the Mission's signed representation with the reader's own endpoint
 * token and verify it as the PDP verifies its own read
 * (`verifyMissionStatusRead`): every Status consumer check, the reader as
 * `aud` (a state-only read) and as `sub`, the request's nonce and the
 * Mission's identifier, under `keys`, which the caller limits to the
 * issuer's Status keys ({@link statusEvidenceKeys}). Anything short of that
 * is unavailable evidence, never a verified observation.
 */
export async function readSignedEvidence(opts: {
  records: string;
  id: string;
  token: string;
  issuer: string;
  reader: string;
  keys: JWTVerifyGetKey;
  nonce?: string;
}): Promise<EvidenceOutcome> {
  const nonce = opts.nonce ?? freshMissionNonce();
  let res: Response;
  try {
    res = await fetch(`${opts.records}/${encodeURIComponent(opts.id)}`, {
      headers: { authorization: `Bearer ${opts.token}`, accept: SIGNED_STATUS_MEDIA_TYPE, "mission-nonce": nonce },
      redirect: "error",
    });
  } catch (err) {
    return { kind: "unavailable", detail: err instanceof Error ? err.message : String(err) };
  }
  const body = await res.text().catch(() => "");
  if (res.status === 401 || res.status === 403 || res.status === 404) return { kind: "unauthorized", status: res.status };
  if (res.status !== 200) return { kind: "unavailable", detail: `status ${res.status}` };
  if (!(res.headers.get("content-type") ?? "").toLowerCase().startsWith(SIGNED_STATUS_MEDIA_TYPE)) {
    return { kind: "unavailable", detail: "not a signed Mission Status Response" };
  }
  const read = await verifyMissionStatusRead(
    body,
    { missionId: opts.id, issuer: opts.issuer, audience: opts.reader, requester: opts.reader, nonce },
    opts.keys,
    new Date(),
    MISSION_STATUS_SKEW_SECONDS,
  );
  if (!read.ok) return { kind: "unavailable", detail: `not verified: ${read.reason}` };
  const payload: JWTPayload = read.verified.payload;
  const mission = read.verified.mission as { state?: unknown; termination?: { reason?: unknown } };
  if (typeof mission.state !== "string") return { kind: "unavailable", detail: "not this Mission's observation" };
  const reason = typeof mission.termination?.reason === "string" ? mission.termination.reason : undefined;
  return { kind: "verified", state: mission.state, ...(reason ? { reason } : {}), payload };
}

/**
 * Revoke, then read evidence where the ending is confirmed or the response
 * was lost. A reader the token endpoint refuses lacks evidence authorization;
 * a token that cannot be obtained otherwise leaves evidence unavailable.
 */
export async function revokeWithEvidence(opts: {
  records: string;
  id: string;
  operator: { id: string; secret: string };
  ifMatch?: string;
  evidence?: {
    token: () => Promise<string>;
    issuer: string;
    reader: string;
    keys: JWTVerifyGetKey;
  };
}): Promise<{ del: DeleteOutcome; evidence: EvidenceOutcome; interpretation: RevocationInterpretation }> {
  const del = await deleteRecord(opts.records, opts.id, opts.operator, opts.ifMatch ? { ifMatch: opts.ifMatch } : {});
  let evidence: EvidenceOutcome = { kind: "not-read" };
  if (opts.evidence && (del.kind === "ended" || del.kind === "lost")) {
    const { token, ...read } = opts.evidence;
    try {
      evidence = await readSignedEvidence({ records: opts.records, id: opts.id, token: await token(), ...read });
    } catch (err) {
      evidence =
        err instanceof EvidenceTokenRefused
          ? { kind: "unauthorized", status: err.status }
          : { kind: "unavailable", detail: err instanceof Error ? err.message : String(err) };
    }
  }
  return { del, evidence, interpretation: interpretRevocation(del, evidence) };
}
