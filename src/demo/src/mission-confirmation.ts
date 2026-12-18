import { intentHash } from "@mission/core";

/** The issuer's authorization server metadata, as served. */
export async function missionMetadata(issuer: string): Promise<Record<string, unknown>> {
  const response = await fetch(`${issuer}/.well-known/oauth-authorization-server`, { redirect: "error" });
  if (!response.ok) throw new Error("Mission discovery failed");
  return await response.json() as Record<string, unknown>;
}

/**
 * The issuer's metadata, with the issuer identifier and the endpoint paths
 * the reference deployment pins, the Mission Record endpoint included. It
 * reads no Mission member: the client discovers each layer and profile from
 * its own member, and the absence of `mission_supported` declares only that
 * the issuer does not accept base-only requests, never that it issues no
 * Missions.
 * @spec mission-base#metadata
 */
export async function discoverMissionIssuer(issuer: string) {
  const metadata = await missionMetadata(issuer);
  if (metadata.issuer !== issuer ||
      metadata.mission_record_endpoint !== `${issuer}/missions` ||
      metadata.pushed_authorization_request_endpoint !== `${issuer}/request` ||
      metadata.token_endpoint !== `${issuer}/token`) throw new Error("Mission issuer unavailable");
  return { records: metadata.mission_record_endpoint as string, metadata };
}

/**
 * Discovery for a request that uses only the base's members: only where the
 * issuer advertises `mission_supported`.
 * @spec mission-base#metadata
 */
export async function discoverMission(issuer: string) {
  const found = await discoverMissionIssuer(issuer);
  if (found.metadata.mission_supported !== true) throw new Error("Mission base unavailable");
  return found;
}

/**
 * The request the client sends: one carrying `mission_intent` where the
 * issuer advertises Mission Intent, with or without `mission_supported`;
 * otherwise one that uses only the base's members where it advertises
 * `mission_supported`. An issuer that advertises neither gets no request.
 * @spec mission-base#metadata, intent#metadata
 */
export async function discoverMissionRequest(issuer: string) {
  const found = await discoverMissionIssuer(issuer);
  if (found.metadata.mission_intent_supported === true) return { ...found, intent: true };
  if (found.metadata.mission_supported === true) return { ...found, intent: false };
  throw new Error("Mission request unsupported");
}

/** The layer checks a request carrying `mission_intent` relies on, over metadata already discovered. */
export function requireMissionIntent(metadata: Record<string, unknown>, opts: { derived?: boolean } = {}): void {
  if (metadata.mission_intent_supported !== true) throw new Error("Mission Intent unsupported");
  if (opts.derived && metadata.mission_derivation_supported !== true) {
    throw new Error("Mission Authority Derivation unsupported");
  }
}

/**
 * The Binding Profile's issuer-wide declaration, from its own member, with
 * or without `mission_supported`.
 * @spec binding-profile#conformance
 */
export async function discoverMissionProfile(issuer: string) {
  const found = await discoverMissionIssuer(issuer);
  if (found.metadata.mission_binding_profile_supported !== true) throw new Error("Mission profile unavailable");
  return found;
}

/** The members through which an issuer declares a Mission request this client reads. */
const MISSION_REQUEST_MEMBERS = [
  "mission_supported",
  "mission_intent_supported",
  "mission_derivation_supported",
  "mission_binding_profile_supported",
] as const;

/** Whether the issuer declares any Mission request this client reads. */
export function declaresMissionRequests(metadata: Record<string, unknown>): boolean {
  return MISSION_REQUEST_MEMBERS.some((member) => Object.hasOwn(metadata, member));
}

// The client keeps these expectations independently of the token response.
// @spec mission-base#requesting, binding-profile#conformance
/**
 * A response to a request that used only the base's members, confirmed by the
 * base's members: the Mission identifier and expiry, with the tokens.
 * @spec mission-base#token-response
 */
export function confirmBaseMission(response: Record<string, unknown>): string {
  const id = response.mission_id;
  const until = response.mission_expires_at;
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]+$/.test(id) ||
      typeof until !== "string" || !(Date.parse(until) > Date.now()) ||
      typeof response.access_token !== "string" || !response.access_token ||
      typeof response.refresh_token !== "string" || !response.refresh_token) {
    throw new Error("Unconfirmed Mission response");
  }
  return id;
}

// The client keeps these expectations independently of the token response.
// A request that carried an Intent is confirmed by its hash and the Subject
// as well as the base's members.
// @spec mission-base#requesting, binding-profile#conformance
export function confirmMission(
  issuer: string, intent: unknown, response: Record<string, unknown>, expectedAccount?: string,
): string {
  const id = confirmBaseMission(response);
  const subject = response.mission_subject as { iss?: unknown; sub?: unknown } | undefined;
  if (intent === undefined ||
      response.mission_intent_hash !== intentHash(issuer, intent as never) ||
      subject?.iss !== issuer || typeof subject.sub !== "string" || !subject.sub ||
      (expectedAccount !== undefined && subject.sub !== expectedAccount)) {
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
