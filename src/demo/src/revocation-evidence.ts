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
import type { IssuerKeysFetch } from "@mission/core";
import { TOPOLOGY } from "@mission/demo-data";
import { MISSION_STATUS_SKEW_SECONDS, missionStatusIssuer, verifyMissionStatusRead } from "@mission/pdp";
import type { JWTPayload, JWTVerifyGetKey } from "jose";
import { clientAssertionSigner } from "./oauth-client.js";

export const SIGNED_STATUS_MEDIA_TYPE = "application/mission-status-response+jwt";

/**
 * @spec status#mission-status-response: a consumer rejects an unexpected
 * media type. The type is compared whole, parameters and case aside.
 */
export function isSignedStatusMediaType(contentType: string | null | undefined): boolean {
  return (contentType ?? "").split(";")[0]?.trim().toLowerCase() === SIGNED_STATUS_MEDIA_TYPE;
}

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

/** The issuer's metadata document: only a successful response is one. */
async function readIssuerMetadata(url: string): Promise<unknown> {
  const res = await fetch(url, { redirect: "error" });
  if (!res.ok) throw new Error(`${url} answered ${res.status}`);
  return res.json();
}

/**
 * @spec status#mission-status-response consumer checks 2 and 3,
 * status#mission-status (D1458 review, D1460): the keys that verify
 * revocation evidence, obtained as the PDP's resolver obtains its own
 * (`missionStatusIssuer`). The expected issuer's metadata, validated; the
 * keys at its `jwks_uri` under the declared Status `kid` only; and only the
 * reader's `algs` that the issuer lists in
 * `mission_status_signing_alg_values_supported`. A key the issuer publishes
 * for another role, or an algorithm it does not list, never verifies a
 * Status response.
 *
 * Obtained at the first verification, never before. A metadata failure
 * leaves the evidence unavailable and never reaches the `DELETE`. A failure
 * is not held: the next verification reads the metadata again.
 */
export function statusEvidenceKeys(
  issuer: string,
  opts: { kid: string; algs: readonly string[]; read?: (url: string) => Promise<unknown>; fetch?: IssuerKeysFetch },
): JWTVerifyGetKey {
  let held: Promise<JWTVerifyGetKey> | undefined;
  return async (header, token) => {
    held ??= missionStatusIssuer(issuer, {
      read: opts.read ?? readIssuerMetadata,
      kids: [opts.kid],
      algs: opts.algs,
      ...(opts.fetch ? { fetch: opts.fetch } : {}),
    }).then((configured) => configured.keys);
    let keys: JWTVerifyGetKey;
    try {
      keys = await held;
    } catch (err) {
      held = undefined;
      throw err;
    }
    return keys(header, token);
  };
}

/** The separately authorized evidence read: the reader's endpoint token, the expected issuer, the reader, and the Status keys. */
export interface EvidenceRead {
  token: () => Promise<string>;
  issuer: string;
  reader: string;
  keys: JWTVerifyGetKey;
}

/**
 * @spec mission-base#management, status#mission-status-response (D1441 C,
 * D1460): the evidence read an operator console makes after a revocation,
 * built in one place for the MAS pilot's console and the exhibit.
 * `ap-agent`, the Mission's own client, reads with its own endpoint token,
 * and the response verifies under {@link statusEvidenceKeys}: the issuer's
 * declared Status `kid`, and `algs` (by default the topology's Status
 * algorithm) as the issuer advertises them.
 */
export async function agentRevocationEvidence(
  issuer: string,
  records: string,
  agentClientJwk: Record<string, unknown>,
  opts: { algs?: readonly string[] } = {},
): Promise<EvidenceRead> {
  const assertion = await clientAssertionSigner(issuer, agentClientJwk);
  return {
    token: () => recordReadToken(issuer, records, assertion),
    issuer,
    reader: "ap-agent",
    keys: statusEvidenceKeys(issuer, { kid: TOPOLOGY.keys.asStatus.kid, algs: opts.algs ?? [TOPOLOGY.keys.asStatus.alg] }),
  };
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
  if (!isSignedStatusMediaType(res.headers.get("content-type"))) {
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
  evidence?: EvidenceRead;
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
