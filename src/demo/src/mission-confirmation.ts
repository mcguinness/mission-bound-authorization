import { intentHash } from "@mission/core";

/** The issuer's authorization server metadata, as served. */
export async function missionMetadata(issuer: string): Promise<Record<string, unknown>> {
  const response = await fetch(`${issuer}/.well-known/oauth-authorization-server`, { redirect: "error" });
  if (!response.ok) throw new Error("Mission discovery failed");
  return await response.json() as Record<string, unknown>;
}

/** The reference deployment pins the issuer and its endpoint paths. */
export async function discoverMission(issuer: string) {
  const response = await fetch(`${issuer}/.well-known/oauth-authorization-server`, { redirect: "error" });
  if (!response.ok) throw new Error("Mission discovery failed");
  const metadata = await response.json() as Record<string, unknown>;
  if (metadata.issuer !== issuer || metadata.mission_supported !== true ||
      metadata.mission_record_endpoint !== `${issuer}/missions` ||
      metadata.pushed_authorization_request_endpoint !== `${issuer}/request` ||
      metadata.token_endpoint !== `${issuer}/token`) throw new Error("Mission base unavailable");
  return { records: metadata.mission_record_endpoint as string, metadata };
}

/**
 * Base discovery, and the layers a request relies on: Mission Intent for any
 * request that carries `mission_intent`, and Mission Authority Derivation for
 * one that omits `authorization_details`.
 * @spec intent#metadata, derivation#metadata
 */
export async function discoverMissionIntent(issuer: string, opts: { derived?: boolean } = {}) {
  const found = await discoverMission(issuer);
  requireMissionIntent(found.metadata, opts);
  return found;
}

/** The layer checks of {@link discoverMissionIntent}, over metadata already discovered. */
export function requireMissionIntent(metadata: Record<string, unknown>, opts: { derived?: boolean } = {}): void {
  if (metadata.mission_intent_supported !== true) throw new Error("Mission Intent unsupported");
  if (opts.derived && metadata.mission_derivation_supported !== true) {
    throw new Error("Mission Authority Derivation unsupported");
  }
}

/** Base discovery, and the Binding Profile's issuer-wide declaration. */
export async function discoverMissionProfile(issuer: string) {
  const found = await discoverMission(issuer);
  if (found.metadata.mission_binding_profile_supported !== true) throw new Error("Mission profile unavailable");
  return found;
}

// The client keeps these expectations independently of the token response.
// @spec mission-base#requesting, binding-profile#conformance
export function confirmMission(
  issuer: string, intent: unknown, response: Record<string, unknown>, expectedAccount?: string,
): string {
  const subject = response.mission_subject as { iss?: unknown; sub?: unknown } | undefined;
  const id = response.mission_id;
  const until = response.mission_expires_at;
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]+$/.test(id) ||
      typeof until !== "string" || !(Date.parse(until) > Date.now()) ||
      response.mission_intent_hash !== intentHash(issuer, intent as never) ||
      subject?.iss !== issuer || typeof subject.sub !== "string" || !subject.sub ||
      (expectedAccount !== undefined && subject.sub !== expectedAccount) ||
      typeof response.access_token !== "string" || !response.access_token ||
      typeof response.refresh_token !== "string" || !response.refresh_token) {
    throw new Error("Unconfirmed Mission response");
  }
  return id;
}

/**
 * Whether the client relies on Mission Commitments' facts for its Mission:
 * only where the metadata it discovered declares the document and the
 * Mission Record endpoint's GET, read with the client's own record token,
 * carries the Mission's `approval_event_id`. Otherwise it does not rely on
 * them for that Mission.
 * @spec commitments#confirming, commitments#metadata
 */
export async function confirmCommitments(
  found: { records: string; metadata: Record<string, unknown> }, id: string, token: string,
): Promise<{ relies: true; approvalEventId: string } | { relies: false }> {
  if (found.metadata.mission_commitments_supported !== true) return { relies: false };
  const response = await fetch(`${found.records}/${encodeURIComponent(id)}`, {
    headers: { authorization: `Bearer ${token}`, accept: "application/json" }, redirect: "error",
  });
  const record = response.ok ? await response.json() as Record<string, unknown> : {};
  const event = record.approval_event_id;
  return typeof event === "string" && event ? { relies: true, approvalEventId: event } : { relies: false };
}

export function deleteMission(records: string, id: string, operator: { id: string; secret: string }) {
  const basic = Buffer.from([operator.id, operator.secret].map(encodeURIComponent).join(":")).toString("base64");
  return fetch(`${records}/${encodeURIComponent(id)}`, {
    method: "DELETE", headers: { authorization: `Basic ${basic}` }, redirect: "error",
  });
}
