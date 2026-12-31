/**
 * @spec authzen#context-audience-freshness, authzen#mission-status-composition
 * (#1004): the PEP's Mission state observation as the AuthZEN profile carries
 * it, at `context.mission_state_observation`. It conveys the runtime
 * profile's state and freshness inputs on the wire; the trusted state source
 * and its staleness bound are the deployment's declaration, never a request
 * member.
 */

import { errors, type JWTPayload, type JWTVerifyGetKey, jwtVerify } from "jose";

/**
 * The observation's members. Typed `string` where the profile names a closed
 * set or a timestamp: a value outside the set, or one that does not parse, is
 * refused at evaluation rather than admitted by the type system.
 */
export interface MissionStateObservation {
  /** REQUIRED. The lifecycle state the PEP established; only exactly `active` is active. */
  state: string;
  /** OPTIONAL. The Mission's state version, compared against the PDP's tracked version. */
  version?: number;
  /** REQUIRED. `fresh`, `cached`, or `event_driven`. */
  mode: string;
  /** REQUIRED in every mode. When the PEP's view of the Mission state was current. */
  freshness_at: string;
  /** REQUIRED for `cached` and `event_driven`. When the relied-on state was issued. */
  mission_status_issued_at?: string;
  /** REQUIRED for `cached` and `event_driven`. When reliance on the observed state ends. */
  mission_status_expires_at?: string;
  /** OPTIONAL. The signed Mission Status Response the PEP obtained `state` and `version` from. */
  assertion?: string;
}

/** @spec authzen#mission-status-composition: how the PEP obtained state. */
export const STATE_OBSERVATION_MODES: ReadonlySet<string> = new Set(["fresh", "cached", "event_driven"]);

const RFC3339 = /^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$/;

/** An RFC 3339 timestamp as epoch milliseconds, or `undefined` for anything else. */
export function rfc3339Ms(value: unknown): number | undefined {
  if (typeof value !== "string" || !RFC3339.test(value)) return undefined;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : undefined;
}

/** A well-formed observation, its timestamps as epoch milliseconds. */
export interface ParsedStateObservation {
  state: string;
  version?: number;
  mode: string;
  freshnessAtMs: number;
  issuedAtMs?: number;
  expiresAtMs?: number;
  assertion?: string;
}

/**
 * @spec authzen#context-audience-freshness: the observation with every member
 * its `mode` REQUIRES present and every member it carries well-formed, or
 * `undefined`. `state`, `mode` and `freshness_at` are REQUIRED in every mode;
 * `mission_status_issued_at` and `mission_status_expires_at` are REQUIRED for
 * `cached` and `event_driven`; `version` is an integer and `assertion` a string
 * where present. Shape only: the time comparisons against the decision
 * instant, the clock skew and the class bound are the PDP's.
 *
 * One rule for both components: the PEP refuses to send an observation this
 * rejects, and the PDP refuses to rely on one.
 */
export function parseStateObservation(value: unknown): ParsedStateObservation | undefined {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return undefined;
  const o = value as Record<string, unknown>;
  if (typeof o.state !== "string") return undefined;
  if (typeof o.mode !== "string" || !STATE_OBSERVATION_MODES.has(o.mode)) return undefined;
  const freshnessAtMs = rfc3339Ms(o.freshness_at);
  if (freshnessAtMs === undefined) return undefined;
  if (o.version !== undefined && !(Number.isSafeInteger(o.version) && (o.version as number) >= 0)) return undefined;
  if (o.assertion !== undefined && typeof o.assertion !== "string") return undefined;
  const issuedAtMs = rfc3339Ms(o.mission_status_issued_at);
  const expiresAtMs = rfc3339Ms(o.mission_status_expires_at);
  if (o.mission_status_issued_at !== undefined && issuedAtMs === undefined) return undefined;
  if (o.mission_status_expires_at !== undefined && expiresAtMs === undefined) return undefined;
  if (o.mode !== "fresh" && (issuedAtMs === undefined || expiresAtMs === undefined)) return undefined;
  return {
    state: o.state,
    mode: o.mode,
    freshnessAtMs,
    ...(o.version !== undefined ? { version: o.version as number } : {}),
    ...(issuedAtMs !== undefined ? { issuedAtMs } : {}),
    ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
    ...(typeof o.assertion === "string" ? { assertion: o.assertion } : {}),
  };
}

/** @spec status#mission-status-response: the signed Status envelope's `typ`. */
const MISSION_STATUS_RESPONSE_TYP = "mission-status-response+jwt";

/** A Mission Status Response that verified: its claims, its `mission` object, and the signed bounds on relying on it. */
export interface VerifiedMissionStatus {
  payload: JWTPayload;
  mission: Record<string, unknown>;
  /** The signed `mission.fresh_until`, epoch milliseconds. */
  freshUntilMs: number;
  /** The signed `exp`, epoch milliseconds. */
  expMs: number;
  /** For a reported `active` state, the signed `mission.expires_at`, epoch milliseconds; absent for any other state. */
  activeUntilMs?: number;
  /**
   * The response's own reliance bound, epoch milliseconds: the earliest of
   * `mission.fresh_until`, `exp` and, for a reported `active` state,
   * `mission.expires_at`. The advertised `mission_max_stale_seconds` ceiling
   * is the caller's to add: it is issuer metadata, not a response member.
   */
  relianceBoundMs: number;
  /**
   * Present, and `true`, only when the caller asked for expiry to be reported
   * ({@link MissionStatusVerifyOptions}) and the verification time is on or
   * after `exp`, whatever the tolerance: every other check passed.
   */
  expired?: true;
}

/**
 * How {@link verifyMissionStatusResponse} treats a response whose `exp` has
 * passed (consumer check 9). `refuse`, the default, fails it once past the
 * tolerance. `report` runs every other check, and marks the result `expired`
 * whenever the verification time is on or after `exp`, inside the tolerance
 * or beyond it, for a Lifecycle client that MAY accept a replay of its own
 * retained request as confirmation of that request's outcome
 * (@spec status#idempotency), never as the Mission's current state.
 */
export interface MissionStatusVerifyOptions {
  expired?: "refuse" | "report";
}

/**
 * @spec status#mission-status-response (consumer checks 1, 3, 4, 5, 8, 10 and
 * the `exp` half of 9), status#mission-status-caching (the reliance bound):
 * the ONE verifier of a signed Mission Status Response, shared by the
 * PEP-carried `assertion` ({@link verifyStateAssertion}) and the PDP's own
 * read of the declared state source (`mission-status-resolver.ts`), so the
 * two never disagree about what verifies or how long it is relied on.
 *
 * Verified means: a JWS of the Status media type, signed by one of `keys`,
 * issued by `expected.issuer`, audienced to `expected.audience` (the
 * enforcement scope), carrying `iat` and `exp` and not expired, its `mission` object naming
 * `expected.missionId` under that same issuer (check 4: `mission.issuer`
 * equals `iss`), and carrying a signed `mission.fresh_until` no later than
 * `exp` (check 10), and a signed `mission.expires_at` that parses.
 * `keys` are the declared state source's published status-response keys;
 * absent, nothing can be verified. Each caller adds the checks its own input
 * needs; this function adds none of theirs.
 *
 * Checks 6 (`sub` is the requesting client) and 7 (`nonce`) are the
 * requester's, so they are not here (#1407). The PDP's own read requested its
 * response and makes both (`mission-status-resolver.ts`). A PEP-carried
 * `assertion` was requested by the PEP, which makes them when it obtains it;
 * the PDP did not request it and cannot check its nonce, so it does not check
 * its `sub` either, and relies on what binds the snapshot to its decision.
 * The reference Lifecycle client requested its response and makes both too
 * (demo `lifecycle-client.ts`).
 *
 * `clockToleranceSeconds` is check 9's receipt-time allowance on `exp`: it
 * decides whether the response is accepted, never how long it is relied on.
 * The returned reliance bound carries no allowance. With `options.expired`
 * `report`, a response verified on or after its `exp` is verified by every
 * other check and returned marked `expired`, the tolerance playing no part in
 * that classification; the default refuses it once past the tolerance.
 */
export async function verifyMissionStatusResponse(
  jws: string,
  expected: { missionId: string; issuer: string; audience: string },
  keys: JWTVerifyGetKey | undefined,
  now: Date,
  clockToleranceSeconds: number,
  options: MissionStatusVerifyOptions = {},
): Promise<VerifiedMissionStatus | undefined> {
  if (keys === undefined) return undefined;
  const verifyAt = (currentDate: Date) =>
    jwtVerify(jws, keys, {
      typ: MISSION_STATUS_RESPONSE_TYP,
      issuer: expected.issuer,
      audience: expected.audience,
      currentDate,
      clockTolerance: clockToleranceSeconds,
      // Consumer check 9 compares both: a response without either is not
      // one whose lifetime can be established, so it does not verify.
      requiredClaims: ["exp", "iat"],
    });
  try {
    let payload: JWTPayload;
    try {
      ({ payload } = await verifyAt(now));
    } catch (e) {
      // Only an expiry is reported, and only on request: the signature and
      // every claim check then run again at the last second of the
      // response's lifetime, `exp` minus one, which JWT validation admits at
      // any tolerance, zero included (a JWT is expired "on or after" its
      // `exp`, RFC 7519 Section 4.1.4). An expired response that fails any
      // other check is still refused.
      if (options.expired !== "report" || !(e instanceof errors.JWTExpired) || typeof e.payload.exp !== "number") throw e;
      ({ payload } = await verifyAt(new Date((e.payload.exp - 1) * 1000)));
    }
    // @spec status#idempotency (#1757 review): whether the response is
    // expired is decided by its verified `exp` and the verification time
    // alone, never by the tolerance, which only decides whether a response
    // is accepted. One received on or after its `exp`, inside the skew
    // allowance or beyond it, is reported expired.
    const expired = options.expired === "report" && now.getTime() >= (payload.exp as number) * 1000;
    const mission = payload.mission;
    if (mission === null || typeof mission !== "object" || Array.isArray(mission)) return undefined;
    const m = mission as Record<string, unknown>;
    if (m.id !== expected.missionId || m.issuer !== expected.issuer) return undefined;
    // The signed state ceiling. A status response with none bounds nothing
    // the PDP could rely on, so it does not verify.
    const freshUntilMs = rfc3339Ms(m.fresh_until);
    if (freshUntilMs === undefined) return undefined;
    // Consumer check 10: the signed state ceiling never outlives the signed
    // response that carries it. `exp` is present and numeric: jose required it.
    const expMs = (payload.exp as number) * 1000;
    if (freshUntilMs > expMs) return undefined;
    // @spec status#mission-status-response `expires_at` (REQUIRED),
    // status#mission-status-caching: a consumer "MUST NOT rely on a reported
    // `active` state at or after `mission.expires_at`". One that is absent or
    // does not parse leaves that bound unknowable, so it does not verify.
    const expiresAtMs = rfc3339Ms(m.expires_at);
    if (expiresAtMs === undefined) return undefined;
    const activeUntilMs = m.state === "active" ? expiresAtMs : undefined;
    const relianceBoundMs = Math.min(freshUntilMs, expMs, activeUntilMs ?? Number.POSITIVE_INFINITY);
    return {
      payload,
      mission: m,
      freshUntilMs,
      expMs,
      ...(activeUntilMs !== undefined ? { activeUntilMs } : {}),
      relianceBoundMs,
      ...(expired ? { expired: true as const } : {}),
    };
  } catch {
    return undefined;
  }
}

/**
 * @spec status#mission-status-response (consumer checks 1 and 3 to 10): a
 * signed Mission Status Response verified as the answer to a read the caller
 * made itself. {@link verifyMissionStatusResponse}, then the requester's own
 * checks: `sub` is the requesting client (6), `nonce` is the request's (7),
 * and `iat` is not in the future beyond the tolerance (9's other half). Check
 * 2's algorithms and check 3's key authorization are the `keys` the caller
 * passes: only the keys its trusted configuration authorizes for the
 * issuer's Status responses. The PDP's state-source read and the
 * revocation-evidence read both use it, so they verify alike (D1458 review).
 */
export async function verifyMissionStatusRead(
  jws: string,
  expected: { missionId: string; issuer: string; audience: string; requester: string; nonce: string },
  keys: JWTVerifyGetKey | undefined,
  now: Date,
  clockToleranceSeconds: number,
): Promise<{ ok: true; verified: VerifiedMissionStatus } | { ok: false; reason: "signature or claims" | "sub" | "nonce" | "iat" }> {
  const verified = await verifyMissionStatusResponse(
    jws,
    { missionId: expected.missionId, issuer: expected.issuer, audience: expected.audience },
    keys,
    now,
    clockToleranceSeconds,
  );
  if (verified === undefined) return { ok: false, reason: "signature or claims" };
  const { payload } = verified;
  if (payload.sub !== expected.requester) return { ok: false, reason: "sub" };
  if (payload.nonce !== expected.nonce) return { ok: false, reason: "nonce" };
  // `iat` is present and numeric: the verifier requires it.
  if ((payload.iat as number) * 1000 - now.getTime() > clockToleranceSeconds * 1000) return { ok: false, reason: "iat" };
  return { ok: true, verified };
}

/**
 * @spec authzen#context-audience-freshness `assertion`: verify the signed
 * Mission Status Response "the PEP obtained `state` and `version` from", so
 * the PDP relies on the snapshot rather than on an unsigned PEP assertion.
 * `keys` are the declared state source's published status-response keys;
 * absent, nothing can be verified and the assertion is refused.
 *
 * Verified means: the response verifies ({@link verifyMissionStatusResponse})
 * and agrees with the observation it rides in: the same `state`, the same
 * `version` where the observation names one, an `iat` equal to
 * `mission_status_issued_at`, and a `fresh_until` no earlier than
 * `mission_status_expires_at` ("its `mission.fresh_until`, never its `exp`,
 * or an earlier end deployment policy sets").
 *
 * Returns the response's signed reliance bound (epoch milliseconds: the
 * earliest of its `fresh_until`, its `exp` and, for `active`, the Mission's
 * `expires_at`, @spec status#mission-status-caching) when verified, and
 * `undefined` otherwise. The caller enforces it whether or not the
 * observation repeats it (#1049 review P2-a): `mission_status_expires_at` is
 * OPTIONAL in `fresh` mode, and omitting the repeat must never discard the
 * signed ceiling.
 */
export async function verifyStateAssertion(
  observation: ParsedStateObservation & { assertion: string },
  expected: { missionId: string; issuer: string; audience: string },
  keys: JWTVerifyGetKey | undefined,
  now: Date,
  clockToleranceSeconds: number,
): Promise<number | undefined> {
  const verified = await verifyMissionStatusResponse(observation.assertion, expected, keys, now, clockToleranceSeconds);
  if (verified === undefined) return undefined;
  const { payload, mission: m, freshUntilMs, relianceBoundMs } = verified;
  if (m.state !== observation.state) return undefined;
  if (observation.version !== undefined && m.version !== observation.version) return undefined;
  if (
    observation.issuedAtMs !== undefined &&
    (typeof payload.iat !== "number" || payload.iat * 1000 !== observation.issuedAtMs)
  ) {
    return undefined;
  }
  // A repeated expiry later than the signed one is a mismatch, as for state
  // and version; an earlier one is a deployment-policy end and stands.
  if (observation.expiresAtMs !== undefined && observation.expiresAtMs > freshUntilMs) return undefined;
  return relianceBoundMs;
}
