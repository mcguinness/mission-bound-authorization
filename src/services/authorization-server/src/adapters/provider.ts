/**
 * Thin adapters over node-oidc-provider 9.10.0 (decision D30): the provider
 * and custom routes call the mission-kernel only through its interface.
 * Wiring facts verified by the pre-flight spike (src/spikes/SPIKE-REPORT.md).
 */

import { recordEndAuthorized, serveRecord, validateRecordPolicy } from "./mission-record.js";
import { renewalNoneReachable } from "./renewal-form.js";
import {
  DEFAULT_MISSION_STATUS_RATE_LIMIT,
  type MissionStatusRateLimit,
  MissionStatusRateLimiter,
} from "./status-rate-limit.js";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { MISSION_MAX_STALE_SECONDS, type TransformationCapabilities } from "@mission/demo-data";
import { APPROVAL_SUBJECT_HEADER, ApprovalSessionStore, MISSION_APPROVAL_SCOPE, validApprovalPrincipal, type ApprovalPrincipal } from "./approval-resolution.js";
import {
  approvalContext,
  candidateHash,
  changedParts,
  currentRenderRevision,
  decisionExpiry,
  RENDER_REVISION_HEADER,
  type RenderRevision,
  retainRenderRevision,
  retireRenderRevision,
  serializeApprovalEvent,
  serviceRenderKey,
} from "./approval-render-revision.js";
import { APPROVER_LOGIN_CALLBACK_PATH, ApproverLoginError, type ApproverLoginRelyingParty } from "./approver-login.js";
import { RefreshRotations } from "./refresh-rotation.js";
import { ApprovalHolds, approvalHoldsOf, missionProviderAdapter, registerApprovalHolds } from "./approval-hold.js";
import {
  EndedMissionCredentials,
  type EndedMissionRefusal,
  type LineageReuse,
  REVOCATION_UNRECORDED,
} from "./ended-mission-credentials.js";
import { credentialDigest } from "../kernel/credential-associations.js";
import {
  consumedInteractionGuard,
  DECISION_RESULT,
  decisionStanding,
  type DecisionRecord,
  recordResumeOutcome,
  recoveredOutcome,
  registerResumeTracker,
  ResumeTracker,
  resumeTrackerOf,
  withinInteractionSection,
} from "./decision-outcome.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  DERIVATION_POLICY,
  DEV_SERVICE_TOKEN,
  type IntrospectionPrincipal,
  DISPATCH_PROHIBITED_ACTIONS,
  PROGRESSIVE_PROFILE,
  USERS,
  type ActionApprovalPolicy,
  type ApprovalFloorPolicy,
} from "@mission/demo-data";
import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  jwtVerify,
  SignJWT,
  type CryptoKey,
  type JWK,
} from "jose";
import Provider, {
  errors,
  type Configuration,
  type KoaContextWithOIDC,
  type ResourceServer,
} from "oidc-provider";
import revokeGrant from "oidc-provider/lib/helpers/revoke.js";
import instance from "oidc-provider/lib/helpers/weak_cache.js";
import { loadReusableGrant, missionInteractionPolicy, ORDINARY_REQUEST_REFUSAL } from "./interaction-policy.js";
import { acceptsBaseOnly, implementsLayers, layersOf, type MissionLayers, missionRequested } from "./mission-layers.js";
import { type GovernedResourcePolicy, governedResourceRefusal, isMissionGovernedResource } from "./governed-resources.js";
import {
  actionsOf,
  type ActivationPolicyRef,
  delegatedRoutingRefusal,
  earlyScopeRefusal,
  entryOverlapsResource,
  isSubsetEntry,
  isSubsetSetUnderIgnoringCapabilitySources,
  type MissionAccessProfile,
  namesActions,
  projectScope,
  readMissionAccessProfile,
  type RegisteredEntryTypes,
  type RequestedScope,
  requestedScopeEntries,
  type ScopeProjectionMapping,
  type ScopeProjectionOutcome,
  splitScope,
  withoutCapabilitySources,
} from "@mission/core";

/**
 * @spec mission#authority-proposal, mission#scope-projection — the reserved
 * stored-interaction key marking an `authorization_details` value the AS
 * wrote itself (the Intent-only completion workaround in `decide`). It is not
 * an oidc-provider parameter, so a client can never send it: the provider's
 * parameter allow-list drops it from every PAR and authorization request.
 */
export const DERIVED_AUTHORIZATION_DETAILS_MARKER = "__mission_derived_authorization_details";
/** Interaction-result member marking an approval that completes isolated
 *  from the user agent's provider session (#826): a headless approval
 *  service's, or a browser approval in a user agent whose session belongs to
 *  another account. */
const HEADLESS_APPROVAL_RESULT = "mission_headless_approval";

/**
 * @spec mission#authority-proposal — the client's authority proposal as the
 * stored interaction carries it: the `authorization_details` string the
 * client pushed, or undefined when it pushed none. A value the AS injected
 * for oidc-provider's completion check is never a proposal.
 */
export function clientProposalParam(params: Record<string, unknown>): string | undefined {
  if (params[DERIVED_AUTHORIZATION_DETAILS_MARKER] === true) return undefined;
  return typeof params.authorization_details === "string" ? params.authorization_details : undefined;
}

/**
 * @spec mission#derivation-modes, mission#scope-projection — the
 * configured-mapping key a request's `scope` values supply: the entries they
 * stand for at its `scope`-only targets ({@link requestedScopeEntries}), the
 * targets being the pushed RFC 8707 `resource` values or, absent those, the
 * Intent's `target_resources`. Read from the same pushed parameters at the
 * rendering and the decision, so both derive the same Authority Set.
 * Undefined when no value names a `scope`-only target; the derivation reads it
 * only when no proposal was submitted.
 */
export function requestedScopeKey(
  mapping: ScopeProjectionMapping | undefined,
  params: Record<string, unknown>,
  intent: MissionIntent | undefined,
): AuthorityEntry[] | undefined {
  const requested = splitScope(params.scope).resource;
  if (!requested.length) return undefined;
  const resourceParam = params.resource;
  const audiences =
    typeof resourceParam === "string"
      ? [resourceParam]
      : Array.isArray(resourceParam)
        ? (resourceParam as string[])
        : // @spec mission-base#requesting (#2095, D1415): only a Mission Intent's
          // resources stand in for an absent `resource`; a base-only request names its own.
          (intent?.target_resources ?? []);
  const entries = requestedScopeEntries(mapping, audiences, requested);
  return entries.length ? entries : undefined;
}

/**
 * @spec mission#error-mapping — a scope-projection refusal as the OAuth error
 * the core's error-mapping table names for it: `invalid_scope` for an
 * explicitly requested value the issuance cannot grant, `invalid_target` for
 * an unknown mapping, the delegated-routing rule, or no safe projection.
 */
export function scopeProjectionError(outcome: Extract<ScopeProjectionOutcome, { outcome: "refuse" }>) {
  return outcome.error === "invalid_scope"
    ? // No `scope` member on the error body (@types require one; the runtime does not).
      new (errors.InvalidScope as unknown as new (description: string) => errors.OIDCProviderError)(
        outcome.reason,
      )
    : new errors.InvalidTarget(outcome.reason);
}

// @types/oidc-provider (9.5) predates InvalidAuthorizationDetails, present at
// runtime in 9.10 (spec traceability: SPEC_VERSIONS O-2 note). Typed alias
// (exported for the token-exchange proposal intake in continuation-grant.ts).
export const InvalidAuthorizationDetails = (errors as unknown as {
  InvalidAuthorizationDetails: new (message?: string) => Error;
}).InvalidAuthorizationDetails;

// @spec mission#error-mapping — `access_denied` ({{RFC6749}}) for the
// configured-mapping-mode derivation refusal (no `authorization_details`
// proposal was submitted, so AS policy alone yields no Authority Set).
// Standard oidc-provider error, same @types-lag pattern as the alias above.
export const AccessDenied = (errors as unknown as {
  AccessDenied: new (message?: string) => Error;
}).AccessDenied;

/**
 * @spec mission#intent-submission-evidence — `invalid_mission_intent_evidence`,
 * the core-registered OAuth error for Intent Submission Evidence dispatch
 * failures (an entry of an unsupported `type`, an entry failing its type's
 * validation, a policy-required type absent). Envelope STRUCTURAL failures
 * (bare shape, unknown member, missing `type`, bounds) stay invalid_request.
 */
export class InvalidMissionIntentEvidence extends errors.CustomOIDCProviderError {
  constructor(description?: string) {
    super("invalid_mission_intent_evidence", description);
  }
}

/**
 * @spec mission#issuance-gating, mission#error-mapping — `invalid_grant` plus
 * the `mission_error` token-error-response extension member. oidc-provider
 * 9.10's `InvalidGrant` hardcodes `error_description` to a generic constant
 * and its renderer (`err_out.js`) copies only `error`/`error_description`/
 * `scope`/`state` from a thrown error onto the wire body, so no property added
 * to a thrown `InvalidGrant` instance reaches the client. `mission_error` is
 * therefore carried by the `grant.error` event instead (below), which fires
 * synchronously after the generic body is set but before the response is
 * flushed: this class is the marker the listener keys on, and `missionError`
 * is the value it splices in. This is the fix for the wrong wire carrier the
 * conformance manifest recorded (this member previously never reached the
 * client at all).
 */
export class MissionGrantError extends errors.InvalidGrant {
  constructor(
    message: string,
    readonly missionError?: MissionErrorValue,
  ) {
    super(message);
  }
}

/**
 * @spec mission#issuance-gating (#1154, D369): a Token Exchange refused
 * because its Mission is not `active`. The Mission makes the subject token
 * unacceptable for the exchange, so the refusal is `invalid_request` (RFC 8693
 * Section 2.2.2), with the same `mission_error` diagnostic as
 * {@link MissionGrantError}, the refusal every other grant keeps.
 */
export class MissionExchangeError extends errors.InvalidRequest {
  constructor(
    message: string,
    readonly missionError?: MissionErrorValue,
  ) {
    super(message);
  }
}

/** The gate reasons that are lifecycle refusals (the Mission is not `active`), not a limit or an empty authority. */
const LIFECYCLE_GATE_REASONS: ReadonlySet<string> = new Set(["mission_not_active", "mission_expired"]);

/** Whether `ctx` is a token-endpoint request on the RFC 8693 Token Exchange grant. */
export function isTokenExchangeRequest(ctx: unknown): boolean {
  return (
    (ctx as { oidc?: { params?: { grant_type?: unknown } } } | undefined)?.oidc?.params?.grant_type ===
    TOKEN_EXCHANGE_GRANT_TYPE
  );
}

/**
 * @spec mission-base#gating. Select the OAuth exception for a validated
 * gate refusal. The response hook applies the protocol-specific code
 * and the terminal or continuing member before the body is sent.
 */
export function tokenEndpointGateRefusal(
  reason: GateError["reason"],
  message: string,
  missionError: MissionErrorValue | undefined,
  exchange: boolean,
): Error {
  return exchange && (LIFECYCLE_GATE_REASONS.has(reason) || reason === "derivation_cap_exhausted")
    ? new MissionExchangeError(message, missionError)
    : new MissionGrantError(message, missionError);
}

/** The refusal vocabulary of a token-endpoint mint: a Token Exchange's, or every other grant's. */
function mintSurface(ctx: unknown): "token-endpoint" | "token-exchange" {
  return isTokenExchangeRequest(ctx) ? "token-exchange" : "token-endpoint";
}

/** @spec mission-base#gating. Keep terminal reasons opaque, including future registrations. */
export type MissionErrorValue = string;

export function lifecycleMissionError(
  observed: { state: string; termination?: { reason: string } } | undefined,
): MissionErrorValue | undefined {
  if (observed?.state === "suspended") return "suspended";
  if (observed?.state !== "terminated") return undefined;
  // @spec mission-base#gating (#2095): `mission_error` is the reason the
  // record holds. The kernel's sentinel for an unreadable stored lifecycle is
  // none, so that refusal carries neither Mission member.
  const reason = observed.termination?.reason;
  return reason === UNKNOWN_TERMINATION_REASON ? undefined : reason;
}

/**
 * @spec mission-base#gating (#2095): a stored lifecycle the AS cannot read
 * (the kernel's sentinel) establishes no state, so the token endpoint refuses
 * it as transient: 503 `temporarily_unavailable`, neither Mission member, and
 * the presented grant kept.
 */
export function unreadableLifecycle(observed: { state: string; termination?: { reason: string } } | undefined): boolean {
  return observed?.state === "terminated" && observed.termination?.reason === UNKNOWN_TERMINATION_REASON;
}

/** The token endpoint's refusal of a grant whose Mission is not active. */
export function inactiveMissionRefusal(
  message: string,
  observed: { state: string; termination?: { reason: string } } | undefined,
): Error {
  return unreadableLifecycle(observed)
    ? sourceUnavailableError("the Mission's stored lifecycle could not be read")
    : new MissionGrantError(message, lifecycleMissionError(observed));
}

/** Apply only after validation of the grant and the presenting party. */
export function refusalMembers(reason: string, grant: unknown): Record<string, string> {
  const continuing = reason === "suspended" || reason === "ancestor_suspended" || reason === "derivations_exhausted";
  if (!continuing) {
    return { mission_error: reason, ...(grant === DEFERRED_GRANT_TYPE ? { error: "access_denied" } : {}) };
  }
  const error = grant === TOKEN_EXCHANGE_GRANT_TYPE ? "invalid_request"
    : grant === DEFERRED_GRANT_TYPE ? "authorization_pending" : "mission_refused";
  return { error, mission_refusal: reason };
}

/**
 * @spec derivation-limits#counted-operations (#935, D772): the derivations a
 * token request counted without a reservation, by request, for
 * {@link settleCountedDerivations}.
 */
const derivationsCountedBy = new WeakMap<object, string[]>();

/** Record that the token request `ctx` counted one derivation against `missionId`; nothing outside a request. */
export function noteCountedDerivation(ctx: unknown, missionId: string): void {
  if (!ctx || typeof ctx !== "object") return;
  const counted = derivationsCountedBy.get(ctx);
  if (counted) counted.push(missionId);
  else derivationsCountedBy.set(ctx, [missionId]);
}

/**
 * @spec derivation-limits#counted-operations (#935, D942): the FRESH derivation
 * reservations a token request made and has not yet released, by request, for
 * {@link settleCountedDerivations}.
 */
const reservationsMadeBy = new WeakMap<object, Array<{ reservationId: string; artifactId: string }>>();

/**
 * Record that the token request `ctx` made a fresh derivation reservation for
 * `artifactId`, to be released as accepted when the request answers 200, or
 * settled as not accepted when it fails in process before delivery (#935,
 * D942). Only a fresh reservation is noted: a held or replayed one is
 * released where it is used, since an earlier attempt may already have
 * counted against it. Outside a request, the reservation is released at once.
 */
export function noteReservedDerivation(
  kernel: MissionKernel,
  ctx: unknown,
  reservation: { reservationId: string; artifactId: string },
): void {
  if (!ctx || typeof ctx !== "object") {
    kernel.releaseDerivation(reservation.reservationId, { artifactId: reservation.artifactId });
    return;
  }
  const made = reservationsMadeBy.get(ctx);
  if (made) made.push(reservation);
  else reservationsMadeBy.set(ctx, [reservation]);
}

/**
 * @spec derivation-limits#counted-operations (#935, D772, D942): settle the
 * derivations `ctx` counted: a response other than 200, or an exception that
 * escaped the request after its response was prepared (Koa then answers 500),
 * delivered no token, so each one failed in process before any artifact left
 * and is returned: a count taken without a reservation is refunded, and a
 * fresh reservation is settled as not accepted, which returns its count once.
 * A 200 that completed releases each fresh reservation as accepted and
 * settles nothing else, a 200 the release fence then refuses included: that
 * Mission has ended, and the fence refunds nothing (D771). Its counts stay
 * reachable for the release: a refresh rotation lost after the 200 delivers
 * no token, and the fence returns them ({@link refundUndelivered}, #2095).
 */
function settleCountedDerivations(kernel: MissionKernel, ctx: { status: number }, threw: boolean): void {
  const counted = derivationsCountedBy.get(ctx);
  const reserved = reservationsMadeBy.get(ctx);
  if (!counted && !reserved) return;
  derivationsCountedBy.delete(ctx);
  reservationsMadeBy.delete(ctx);
  if (ctx.status === 200 && !threw) {
    for (const r of reserved ?? []) kernel.releaseDerivation(r.reservationId, { artifactId: r.artifactId });
    if (counted) countedForRelease.set(ctx, counted);
    return;
  }
  for (const missionId of counted ?? []) kernel.refundDerivation(missionId);
  for (const r of reserved ?? []) {
    kernel.reconcileDerivation(r.reservationId, { accepted: false, authority: IN_PROCESS_NON_ACCEPTANCE });
  }
}

/**
 * @spec mission#mission-bound-tokens (#2095, the principle of owner ruling
 * D1379 (4)): the `exp` of a provider Grant a Mission binds: the first whole
 * second at or after `expiresAt`, and at least a second from now. A
 * Mission's Grant lives as long as the Mission: otherwise its lineage dies
 * with the Grant while the Mission is active, and the client can neither
 * refresh under it nor end it. oidc-provider sets a Grant's `exp` at its
 * first save from `ttl.Grant` (14 days by default) unless the Grant already
 * has one, and a lazily bound Grant is saved before it is bound, so no
 * `ttl.Grant` function could resolve its Mission: each Mission path
 * constructs its Grant with this `exp`. Every other Grant keeps the default.
 * A refresh token of the lineage also lives to the Mission's `expires_at`
 * (D1384).
 */
export function missionGrantExp(expiresAt: string): number {
  return Math.max(Math.ceil(Date.parse(expiresAt) / 1000), Math.floor(Date.now() / 1000) + 1);
}

/**
 * @spec mission-base#token-response, child-delegation#grant-type (#2095,
 * owner ruling D1379 (1)): a refresh token of `record`'s own grant lineage,
 * for a creation path whose token response starts that lineage. Its
 * authority is the lineage grant's, the Mission's issuable set, so a refresh
 * is bounded by the Approved Authority (D1379 (2)); its `resource` is every
 * resource of that set, a string for one and an array for several; its
 * `scope` is {@link lineageScope}; it is bound to the request's DPoP key
 * `jkt`; and its lifetime is `ttl.RefreshToken`, clamped to the Mission.
 * Saving it counts nothing: only an access token's save is gated and
 * counted. It is an ordinary lineage refresh token, so refresh, rotation,
 * reuse detection and RFC 7009 apply. `scope` is the scope of the access
 * token the same response issued.
 *
 * @spec mission-base#token-response, mission-base#lineage (#2095, D1409,
 * D1411): undefined, with nothing saved, for a Mission whose renewal form is
 * not `refresh`: its token responses carry no refresh token. Every caller
 * runs after the counted access token is saved, so it omits the member
 * rather than failing a response whose derivation is already counted.
 */
export async function mintLineageRefreshToken(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  d: { record: MissionRecord; grantId: string; jkt: string; gty: string; scope?: string },
): Promise<string | undefined> {
  const renewal = opts.kernel.renewalOf(d.record.id);
  if (!renewal) throw new Error(`mission ${d.record.id} is not recorded`);
  if (renewal.form !== "refresh") return undefined;
  const rar = opts.kernel.issuableAuthoritySet(d.record);
  const resources = [
    ...new Set(rar.map((entry) => (entry as { resource?: unknown }).resource).filter((r): r is string => typeof r === "string")),
  ];
  const scope = lineageScope(opts, ctx, d.record, rar, resources, d.scope);
  const RefreshTokenCtor = (provider as unknown as {
    RefreshToken: new (props: Record<string, unknown>) => { jkt?: string; save(): Promise<string> };
  }).RefreshToken;
  const rt = new RefreshTokenCtor({
    accountId: d.record.subject.sub,
    client: ctx.oidc.client,
    grantId: d.grantId,
    gty: d.gty,
    rar,
    ...(resources.length === 1 ? { resource: resources[0] } : resources.length > 1 ? { resource: resources } : {}),
    rotations: 0,
    ...(scope ? { scope } : {}),
  });
  rt.jkt = d.jkt;
  return rt.save();
}

/**
 * @spec mission-base#lineage, mission-base#gating, mission-base#subset
 * (#2095, D1411): answer a presentation of a creating credential under a
 * Mission that does not renew by refresh tokens, whose first response another
 * presentation claimed. The state half of the issuance gate runs first, so an
 * ended, suspended or exhausted Mission is refused as its mint would refuse it
 * (`refuseGate`). The delivered response is then replayed, unchanged but for
 * its remaining lifetime, only while it has not expired, to a presenter
 * holding the key it is bound to, with the Mission's lineage grant live, for
 * the audience the presentation would be issued for now, and with every entry
 * it carries within each of `bounds` (the presented grant's authority and the
 * authority currently carried for that audience): true. Otherwise nothing is
 * answered (false), and the caller refuses with its own error.
 *
 * @spec mission-base#another-client, mission-base#lineage (#2095, D1415):
 * the delivered token is replayed only where it expires no later than the
 * presented grant's `exp`, as a token minted at this redemption would. A
 * grant that expires earlier is answered nothing (false): the stored token's
 * signed `exp` cannot be shortened, so nothing is minted and nothing counted.
 */
export async function replayFirstDelivery(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  missionId: string,
  first: { kind: "in-progress" } | { kind: "delivered"; response: Record<string, unknown>; jkt: string; exp: number },
  presented: { jkt: string; audience: string; bounds: readonly (readonly unknown[])[]; exp: number },
  refuseGate: (e: GateError) => unknown,
): Promise<boolean> {
  const { kernel } = opts;
  try {
    kernel.gateReplay(missionId);
  } catch (e) {
    if (e instanceof GateError) throw refuseGate(e);
    throw e;
  }
  const nowS = Math.floor(kernel.nowDate().getTime() / 1000);
  if (first.kind !== "delivered" || first.jkt !== presented.jkt || first.exp <= nowS) return false;
  if (!(first.exp <= presented.exp)) return false;
  const lineage = kernel.get(missionId)?.grant_id;
  if (!lineage || !(await isGrantLive(opts, provider, lineage))) return false;
  const token = first.response.access_token;
  const entries = first.response.authorization_details;
  if (typeof token !== "string" || !Array.isArray(entries) || !entries.length) return false;
  if (decodeJwt(token).aud !== presented.audience) return false;
  const narrowing = kernel.narrowingDeclaration();
  if (!presented.bounds.every((bound) => isSubsetSetUnderIgnoringCapabilitySources(narrowing, entries as never, bound as never))) {
    return false;
  }
  ctx.status = 200;
  ctx.body = { ...first.response, expires_in: first.exp - nowS };
  ctx.set("cache-control", "no-store");
  return true;
}

/**
 * @spec mission-base#lineage (#2095, D1411): the refusal text for a
 * presentation that neither claimed nor replayed `subject`'s first response.
 */
export function firstResponseRefusal(subject: string, first: { kind: "in-progress" } | { kind: "delivered" }): string {
  return first.kind === "in-progress"
    ? `${subject} renews by nothing: its first token response is being delivered`
    : `${subject} renews by nothing: its first token response was delivered and cannot be replayed to this presentation`;
}

/**
 * @spec mission#scope-projection, mission-base#token-response (#2095,
 * design-q2 L6): the scope a lineage's refresh token records. A request that
 * names resource scope values is granted the scope the access token was
 * issued (`issued`), and the refresh token records it, as a code's refresh
 * token records the values its authorization request named. A request that
 * names none is granted the lineage's whole authority, so the refresh token
 * records every value that authority projects to, each resource projected on
 * its own: a refresh naming any resource of the lineage, a scope-only one
 * included, then inherits a scope that resource can grant.
 */
function lineageScope(
  opts: AdapterOptions,
  ctx: KoaContextWithOIDC,
  record: MissionRecord,
  rar: readonly unknown[],
  resources: readonly string[],
  issued: string | undefined,
): string | undefined {
  const params = (ctx.oidc.params ?? {}) as Record<string, unknown>;
  if (splitScope(params.scope).resource.length) return issued;
  const values = new Set<string>();
  for (const resource of resources) {
    let entries: AuthorityEntry[];
    try {
      entries = audienceCarriedEntries(record, [resource], rar, false, opts.kernel.deploymentTypes());
    } catch {
      continue;
    }
    const outcome = projectScope({
      mapping: opts.scopeProjection,
      audiences: [resource],
      entries,
      projectionDeclared: (type) => opts.kernel.projectionDeclared(type),
    });
    if (outcome.outcome === "emit") for (const value of outcome.values) values.add(value);
  }
  return values.size ? [...values].sort().join(" ") : undefined;
}

/**
 * @spec mission-intent#confirming, mission-approval-ceremony#confirming
 * (#2095, D1383 D): the members the token response that first issues tokens
 * under a Mission carries, on every creation path, and every redemption of a
 * child-bound grant or a Dispatch Handoff grant carries again, never a
 * refresh: the Mission's `intent_hash`, and its Subject as this AS
 * identifies it.
 *
 * @spec intent#confirming, approval-ceremony#confirming, mission-base#requesting
 * (#2095, D1415): each member is its own layer's. `mission_intent_hash` is
 * carried exactly when the Mission records an Intent, so a base-only Mission
 * confirms none. `mission_subject` is carried where this deployment
 * implements the Approval Ceremony (`ceremony`), which the base-only
 * configuration does not; every other creation path runs only where it does.
 */
export function firstIssuanceConfirmations(
  record: MissionRecord,
  ceremony = true,
): {
  mission_intent_hash?: string;
  mission_subject?: { iss: string; sub: string };
} {
  const intentHash = resolvedAnchors(record).intent_hash;
  return {
    ...(intentHash !== undefined ? { mission_intent_hash: intentHash } : {}),
    ...(ceremony ? { mission_subject: { iss: record.issuer, sub: record.subject.sub } } : {}),
  };
}

/** The derivations a 200 counted without a reservation, by request, until the release decides (#2095). */
const countedForRelease = new WeakMap<object, string[]>();

/**
 * @spec derivation-limits#counted-operations (#2095): return the derivations
 * a 200 counted when the refresh rotation it answered is lost before release:
 * the token never left, an in-process non-acceptance (D772).
 */
function refundUndelivered(kernel: MissionKernel, ctx: object): void {
  const counted = countedForRelease.get(ctx);
  countedForRelease.delete(ctx);
  for (const missionId of counted ?? []) kernel.refundDerivation(missionId);
}

/**
 * @spec mission-base#gating (#2095): whether a token response is a refusal
 * that leaves the presented grant usable: a continuing Mission refusal, a
 * refusal because of the audience or authority the request asks for, or a
 * transient one, since an unavailable check establishes no state. A known
 * dependency refusal at a first code redemption keeps the code too
 * ({@link knownDependencyRefusals}), and so does a token-lifetime refusal
 * ({@link lifetimeRefusals}). A first authorization code redemption also
 * keeps its code on any other refusal that carries neither Mission member
 * and arrives before the Mission issuance gate ran ({@link gateRan}). Code
 * replay is refused before oidc-provider consumes the code, so it holds
 * nothing.
 */
function leavesGrantUsable(ctx: { status: number; body: unknown }): boolean {
  const body = ctx.body as { error?: unknown; mission_error?: unknown; mission_refusal?: unknown } | undefined;
  const error = body?.error;
  if (ctx.status === 503) return error === "temporarily_unavailable";
  if (ctx.status !== 400) return false;
  if (error === "mission_refused" || REQUEST_LEVEL_ERRORS.has(error as string)) return true;
  if (body?.mission_error !== undefined || body?.mission_refusal !== undefined) return false;
  if (isAuthorizationCodeRedemption(ctx) && !gateRan.has(ctx)) return true;
  return error === "invalid_grant" && (knownDependencyRefusals.has(ctx) || lifetimeRefusals.has(ctx));
}

/**
 * @spec mission-base#gating (#2095): the token requests the Mission issuance
 * gate ran for. A refusal after it may follow a count or a transition, so
 * only a refusal before it keeps a first authorization code.
 */
const gateRan = new WeakSet<object>();

/** @spec mission-base#gating (#2095): record that the Mission issuance gate runs for the token request `ctx`. */
function markGateRan(ctx: unknown): void {
  if (ctx && typeof ctx === "object") gateRan.add(ctx);
}

/** A first issuance through an authorization code, never a device code. */
function isAuthorizationCodeRedemption(ctx: unknown): boolean {
  return (ctx as { oidc?: { params?: { grant_type?: unknown } } } | undefined)?.oidc?.params?.grant_type === "authorization_code";
}

/**
 * @spec runtime#input-authority-dependency, mission-base#gating (#2095,
 * D1378 ruling 5): the dependency failures that are known state, a
 * withdrawal or an observed invalidation such as a disabled Subject. Every
 * other kind (stale, unavailable, unresolved, an overdue reconciliation, or
 * none named) is state the gate cannot establish.
 */
export const KNOWN_DEPENDENCY_FAILURES: ReadonlySet<string> = new Set(["withdrawn", "invalidated"]);

/**
 * @spec runtime#input-authority-dependency (#2095, D1378 ruling 5): the
 * grants whose dependency refusal the token endpoint answers by its kind:
 * the authorization code, the device code, refresh, the JWT-bearer
 * redemption, the deferred grant's resolving polls, and a Token Exchange
 * whose dependency fails at the save-time gate, after the exchange's own.
 */
const DEPENDENCY_CLASSIFIED_GRANTS: ReadonlySet<unknown> = new Set([
  "authorization_code",
  DEVICE_CODE_GRANT_TYPE,
  "refresh_token",
  CHILD_JWT_BEARER_GRANT_TYPE,
  DEFERRED_GRANT_TYPE,
  // TOKEN_EXCHANGE_GRANT_TYPE, spelled out: continuation-grant.ts imports
  // this module, so its binding can be uninitialized while this one loads.
  "urn:ietf:params:oauth:grant-type:token-exchange",
]);

/** Token requests refused for a known dependency state at a first code redemption: the code stays usable. */
const knownDependencyRefusals = new WeakSet<object>();

/** Code redemptions refused because no token lifetime fits before `expires_at`: the code stays usable. */
const lifetimeRefusals = new WeakSet<object>();

/**
 * @spec mission#mission-bound-tokens (#2095, D1384 G): a Mission still
 * `active` with under one whole second before its `expires_at` leaves no
 * lifetime a token can carry. That is a condition of the request, not of the
 * Mission: the refusal carries neither `mission_error` nor `mission_refusal`,
 * spends no grant and counts nothing. Once `expires_at` passes, the Mission's
 * expiry refuses instead. `invalid_request` at a Token Exchange (RFC 8693
 * Section 2.2.2), `invalid_grant` at every other grant.
 */
export function lifetimeRefusal(exchange: boolean, ctx?: unknown): Error {
  const message = "no token lifetime fits before the Mission's expires_at";
  if (exchange) return new MissionExchangeError(message);
  if (ctx && typeof ctx === "object" && isCodeRedemption(ctx)) lifetimeRefusals.add(ctx);
  return new MissionGrantError(message);
}

/**
 * @spec runtime#input-authority-dependency, mission-base#gating (#2095,
 * D1378 ruling 5): the token endpoint's refusal of a declared authority
 * dependency on the grants it classifies. Known state refuses
 * `invalid_grant`, or `invalid_request` at a Token Exchange (RFC 8693
 * Section 2.2.2: the subject token is not acceptable), and state the gate
 * cannot establish refuses 503 `temporarily_unavailable`; none carries a
 * Mission member, and none changes the Mission. At a first code redemption
 * both leave the code usable. Undefined for any other refusal or grant.
 */
function dependencyRefusal(e: unknown, ctx: unknown): Error | undefined {
  if (!(e instanceof GateError) || e.reason !== "authority_dependency") return undefined;
  const grant = (ctx as { oidc?: { params?: { grant_type?: unknown } } } | undefined)?.oidc?.params?.grant_type;
  if (!DEPENDENCY_CLASSIFIED_GRANTS.has(grant)) return undefined;
  if (e.failure === undefined || !KNOWN_DEPENDENCY_FAILURES.has(e.failure)) return sourceUnavailableError(e.message);
  if (isCodeRedemption(ctx)) knownDependencyRefusals.add(ctx as object);
  return isTokenExchangeRequest(ctx) ? new MissionExchangeError(e.message) : new MissionGrantError(e.message);
}

/** @spec mission-base#gating (#2095): the error codes of a refusal because of what the request asks for. */
const REQUEST_LEVEL_ERRORS: ReadonlySet<string> = new Set(["invalid_target", "invalid_authorization_details"]);

/** A first issuance through a code: an authorization code or a device code. */
function isCodeRedemption(ctx: unknown): boolean {
  const grant = (ctx as { oidc?: { params?: { grant_type?: unknown } } } | undefined)?.oidc?.params?.grant_type;
  return grant === "authorization_code" || grant === DEVICE_CODE_GRANT_TYPE;
}

/**
 * @spec mission-base#gating (#2095): at a first issuance through a code,
 * authority the request cannot carry refuses the request, with the error
 * code its own parameter names and neither Mission member.
 */
function requestLevelAuthorityRefusal(ctx: unknown, message: string): Error {
  return namesRequestedRar(ctx) ? new InvalidAuthorizationDetails(message) : new errors.InvalidTarget(message);
}

/** A request that reads no Mission state: discovery metadata or the key set (#250 step 3). */
function isRecoveryDiagnostic(ctx: { method: string; path: string }): boolean {
  return (ctx.method === "GET" || ctx.method === "HEAD") && (ctx.path === "/jwks" || ctx.path.startsWith("/.well-known/"));
}

/**
 * @spec mission#issuance-gating, status#mission-lifecycle-endpoint — map a
 * kernel {@link GateError} onto the `mission_error` diagnostic value, where
 * one applies. `reason` alone is not enough: `mission_not_active` covers
 * every termination reason and Mission Status's `suspended`, each with its
 * own value, and the ancestor-lineage-walk refusal (also
 * `mission_not_active`) names an ancestor's state, not `missionId`'s own.
 * `observed`, the OBSERVED record of `missionId` itself (read after the
 * throw: its own expiry, and the ancestor-termination projection, apply
 * whether or not either was persisted), resolves both: the value is
 * `missionId`'s own termination reason, so a terminated Mission reports its
 * RECORDED cause (never `expired` over an earlier one), a child under a
 * terminated parent reports `parent_terminated`, and a lineage-refused
 * Mission whose own observed state is still `active` (under a suspended
 * ancestor) gets the continuing refusal `ancestor_suspended`. A child
 * that a parent's suspension projects to `suspended` holds that state as its
 * own, so it gets `suspended`. `authority_contained` and
 * `authority_exhausted` are not `mission_error` values (the former rides the
 * Containment companion's own `mission_denial_reason`; the latter has no
 * diagnostic), so both also fall through to plain `invalid_grant`, which the
 * SHOULD permits.
 */
export function gateErrorToMissionError(
  reason: GateError["reason"],
  observed: { state: string; termination?: { reason: string } } | undefined,
): MissionErrorValue | undefined {
  switch (reason) {
    case "mission_expired":
      return "expired";
    case "mission_not_active":
      return observed?.state === "active" ? "ancestor_suspended" : lifecycleMissionError(observed);
    case "derivation_cap_exhausted":
      return "derivations_exhausted";
    default:
      return undefined;
  }
}

/**
 * @spec mission#issuance-gating (#250): the release fence's Mission check.
 * The AS answers a derivation when it decides to release the result, so a
 * token whose Mission ended after the save-time gate is refused here, at the
 * last synchronous point before the response leaves. Only an ended Mission
 * refuses: `terminated` by any cause, its own expiry or an ancestor's
 * termination included, and a revocation schedule of the Mission or an
 * ancestor whose deadline has passed (#1659, D771), as
 * {@link MissionKernel.observedForRelease} projects it. A suspension committed
 * after the gate still releases, and so does a due `resume`. The check is a
 * read and commits nothing, not even an expiry or a due schedule it observes.
 *
 * A refusal here leaves the derivation the gate counted spent. Whether such a
 * refusal returns the count is #935's, and nothing here returns it.
 */
export function releaseFenceRefusal(kernel: MissionKernel, missionId: string): GateError | undefined {
  const observed = kernel.observedForRelease(missionId);
  if (!observed) return new GateError("mission_not_active", `mission ${missionId} does not resolve at release`);
  if (observed.state !== "terminated") return undefined;
  return new GateError(
    observed.termination?.reason === "expired" ? "mission_expired" : "mission_not_active",
    `mission ${missionId} ended (${observed.termination?.reason ?? "terminated"}) before its token was released`,
  );
}

/** Map an intake {@link IntentError} onto its OAuth error class. */
export function intentErrorToOidc(e: IntentError): Error {
  switch (e.code) {
    case "invalid_authorization_details":
      return new InvalidAuthorizationDetails(e.message);
    case "invalid_mission_intent_evidence":
      return new InvalidMissionIntentEvidence(e.message);
    case "access_denied":
      return new AccessDenied(e.message);
    // @spec mission-base#lineage, mission-base#lifecycle (#2095, D1411).
    case "unauthorized_client":
      return new errors.UnauthorizedClient(e.message);
    default:
      return new errors.InvalidRequest(e.message);
  }
}

/**
 * @spec mission#intent-submission-evidence — resolve the policy-REQUIRED
 * evidence types for a submission (the anti-downgrade hook), BEFORE
 * derivation: the deployment-global set
 * ({@link AdapterOptions.requiredIntentEvidenceTypes}) unioned with the
 * presenting client's registered `required_intent_evidence_types` metadata.
 */
export function requiredEvidenceTypesFor(opts: AdapterOptions, clientMeta?: unknown): string[] {
  const set = new Set(opts.requiredIntentEvidenceTypes ?? []);
  const per = (clientMeta as { required_intent_evidence_types?: unknown } | undefined)
    ?.required_intent_evidence_types;
  if (Array.isArray(per)) {
    for (const t of per) if (typeof t === "string") set.add(t);
  }
  return [...set];
}
import {
  ApprovalFloorRefusedError,
  DEFERRED_GRANT_TYPE,
  DeferralError,
  type DeferralReview,
  type DeferralStore,
  type PendingDeferral,
  type DeferredToken,
  EXPANSION_DEFERRAL_PREFIX,
  type ExpansionDeferralStore,
} from "../kernel/deferred.js";
import { bindingDisclosures, renderBindingDisclosures } from "./capability-disclosure.js";
import {
  deciding,
  type DeferralBudgetExposure,
  type DeferralContext,
  deferralChildGrants,
  deferralContext,
  deferralNoticePage,
  deferralPagePath,
  renderDeferralPage,
  shownExpiry,
} from "./expansion-deferral-surface.js";
import type { ExpansionRateLimiter } from "../kernel/expansion.js";
import {
  type ChildDenialReason,
  childMissionClaim,
} from "../kernel/child-delegation.js";
import { CreationIdempotencyStore } from "../kernel/creation-idempotency.js";
import { INTERACTION_TTL_S, PROVIDER_CLOCK_TOLERANCE_S } from "../kernel/interaction-lifetime.js";
import {
  HISTORICAL_JWKS_PATH,
  HISTORICAL_KEY_SET_MEDIA_TYPE,
} from "../kernel/historical-key-set.js";
import { JWKS_MAX_AGE_SECONDS } from "../kernel/signing-key-ring.js";
import { type DpopNonceSource, type DpopProofReplay, newDpopProofReplay, refuseTokenEndpointProof } from "./dpop-replay.js";
import {
  handleTransactionAuthorization,
  newTxnWorkflows,
  type TxnAuthorizationOptions,
} from "./transaction-authorization.js";
export type { TxnArs } from "./transaction-authorization.js";
import { successorMissionClaim } from "../kernel/expansion.js";
import {
  type CeilingConsent,
  ceilingAdjudicationLine,
  ceilingConsentOf,
  consentedCeilingEntries,
  assembledCeilingOffer,
  consentsOffer,
  type ProgressiveDrawdownOptions,
} from "../kernel/progressive.js";
import { verifiedActivationPolicy } from "../kernel/activation-policy.js";
import {
  childGrantDisclosures,
  committedPerChildMaximum,
  establishedLimitLines,
  figureMaximum,
  NO_FINITE_MAXIMUM,
  progressiveInheritanceLine,
  renderedChildMaxima,
  standingConsentLines,
  standingConsentMaximumOf,
} from "../kernel/standing-consent-limit.js";
import { ID_JAG_TOKEN_TYPE, IN_PROCESS_NON_ACCEPTANCE, type DestinationClientRegistration } from "../kernel/cross-domain.js";
import {
  authorizationDetailsTypesMetadata,
  delegationLimitViolation,
  entryTypeViolation,
  malformedMatcherInRequest,
  refusedMemberInRequest,
  validateMissionResourceAccessSchema,
  type WrittenNumbers,
} from "../kernel/authorization-details-metadata.js";
import { withTransaction } from "@mission/store";
import {
  assertContainmentSelectors,
  ContainmentSelectorError,
  type ContainmentSelector,
  UnknownProtectedEventError,
} from "../kernel/containment.js";
import {
  DIGEST_PREFIX,
  DISCHARGE_EVENT_ID_RE,
  DISCHARGE_RECEIPT_MEDIA_TYPE,
  DischargeConflictError,
  DischargeNotFoundError,
  type DischargeRequest,
  type DischargeTargetForm,
  EVIDENCE_REF_MAX_CHARS,
} from "../kernel/discharge.js";
import { CONDITION_SELECTOR_RE } from "../kernel/discharge-selector-store.js";
import {
  LIFECYCLE_ENDPOINT_KEY,
  type LifecycleDisclosure,
  type LifecycleNonceKey,
  type LifecycleResponseMaterial,
  LifecycleResponseStore,
  NO_LIFECYCLE_DISCLOSURE,
  type RetainedLifecycleResponse,
} from "../kernel/lifecycle-idempotency.js";
import {
  type EffectiveAuthoritySource,
  isSubsetSet,
  issuedWhole,
  type OriginProjection,
  projectRarThroughMission,
  projectThroughEffective,
  SourceUnavailableError,
} from "../kernel/derive.js";
import type { IssuerEvidenceStore } from "../kernel/issuer-evidence.js";
import { ExpiryPassedError, IntentError, roundedIntegersByEntry, roundedLimitRefusal } from "../kernel/intent.js";
import { actionClassesAt, classifyEntry, evaluateApprovalFloor, isWriteBearing, violatesWriteSeparation } from "../kernel/approval-floor.js";
import { ActivationRefusedError, DefinitiveSourceRefusalError } from "../kernel/authority-source.js";
import { audienceProjection, audienceReferences, intentAudienceRefusal, unapprovedCarriage } from "../kernel/approved-audience.js";
import {
  type DischargeReceiptObservation,
  type FirstDeliveryChannel,
  FirstDeliveryClaimLostError,
  GateError,
  LifecycleConflictError,
  type ApproveInput,
  type MissionKernel,
  MissionNotFoundError,
  MissionStateUnavailableError,
  type PreparedApproval,
  StaleVersionError,
  STATUS_SIGNING_ALG,
  type StatusObservation,
} from "../kernel/kernel.js";
import { resolvedAnchors } from "../kernel/anchors.js";
import { UNKNOWN_TERMINATION_REASON } from "../kernel/termination.js";
import {
  STATUS_LIST_ID,
  STATUS_LIST_MEDIA_TYPE,
  type StatusListPublisher,
} from "../kernel/status-list.js";

import type {
  AuthorityEntry,
  AuthoritySource,
  IntentSubmissionEvidenceEntry,
  LifecycleOperation,
  LineageRevocationSource,
  TransitionActingParty,
  MissionIntent,
  MissionRecord,
} from "../kernel/types.js";
import { CHILD_GRANT_TYP, CHILD_JWT_BEARER_GRANT_TYPE } from "./child-grant.js";
import {
  enrolleeOf,
  JOIN_ASSERTION_ENDPOINT_PATH,
  type JoinAssertionService,
  type JoinEnrollmentConfig,
  readJoinAssertionBody,
} from "./join-assertion.js";
import {
  authenticateLifecycleForm,
  LIFECYCLE_CLIENT_ASSERTION_ALGS,
  LIFECYCLE_ENDPOINT_AUTH_METHODS,
  LIFECYCLE_ENDPOINT_PATH,
  parseTransitionMembers,
  readLifecycleForm,
  wellFormedNonce,
} from "./lifecycle-endpoint.js";
import { DISPATCH_HANDOFF_TYP, handleDispatchHandoffRedemption } from "./dispatch-handoff.js";
import type { CrossOrgOptions } from "./cross-org-grant.js";
import {
  cancelExpansionDeferralOnRevocation,
  type ContinuationReplay,
  handleTokenExchangeGrant,
  pollDeferredExpansion,
  REFRESH_TOKEN_TOKEN_TYPE,
  refuseContinuationGate,
  type SubjectResolver,
  TOKEN_EXCHANGE_GRANT_TYPE,
  verifyTokenEndpointDpop,
} from "./continuation-grant.js";
import type { ContinuationIssuer } from "../kernel/continuation-assertion.js";
import type { ContinuationStore } from "../kernel/continuation-store.js";
import { RETIRED_DELEGATION_KINDS } from "../kernel/mission-bound-grant-store.js";
import {
  assertTemplateBody,
  approverApprovesForSubjects,
  createTemplate,
  dispatchFromTemplate,
  DispatchError,
  DispatchMismatchError,
  findDispatch,
  pinDispatchPolicy,
  recordDispatchDelivery,
  TemplateError,
  type CreateTemplateInput,
  type DispatchInput,
  type DispatchPolicies,
  type DispatchReason,
  type TemplateProposalBody,
  templateCeiling,
  templateContracts,
  templateSubject,
} from "../kernel/template.js";
import {
  renderTemplateConsentPage,
  TemplateConsentProposals,
  templateConsentDisclosure,
  templateConsentRendering,
  type TemplateConsentContext,
  type TemplateProposal,
} from "./template-consent.js";
import {
  assertStandingPaymentCoverage,
  assertStandingPaymentExactProfile,
  deploymentCrossDomain,
  type ProhibitedPredicateMapping,
  publishedProhibitedPredicateMapping,
  standingPaymentRootOf,
  standingPaymentTermsOf,
  type TemplateConsentProvenance,
} from "../kernel/standing-payment.js";
import {
  type BudgetExposurePort,
  BudgetExposureUnavailableError,
  instanceKey,
  meteringUnitOf,
  readCounterExposure,
  standingConsentKey,
} from "../kernel/budget-exposure.js";
import type { TemplateStore } from "../kernel/template-store.js";
import { TokenIssuanceStore } from "../kernel/token-issuance-store.js";
import {
  capabilityEnabled,
  capabilityServed,
  type ProviderCapability,
  INTENT_DIRECT_SUBMISSION_CAPABILITIES,
  ALL_PROVIDER_CAPABILITIES,
  OPT_IN_PROVIDER_CAPABILITIES,
  MISSION_BASE_VERIFIED_CAPABILITIES,
  MISSION_BASE_ONLY_VERIFIED_CAPABILITIES,
  TOKEN_EXCHANGE_CAPABILITIES,
} from "./capabilities.js";
import {
  claimDeviceDecision,
  DEVICE_CODE_GRANT_TYPE,
  DEVICE_CODE_GTY,
  deviceAuthorizationIntake,
  deviceClientView,
  deviceDecisionPage,
  deviceFlowFeature,
  DeviceRedemption,
  DeviceVerificationThrottle,
  type DeviceVerificationState,
  type DeviceVerificationThrottleOptions,
  deviceThrottledPage,
  devicePending,
  formatUserCode,
  loadDeviceSession,
  releaseDeviceDecision,
  renderDeviceClient,
  takeDeviceIntake,
  type DeviceClientView,
} from "./device-authorization.js";
import {
  pushedRequestAdmission,
  pushedRequestAdmissionFor,
  pushedRequestIntake,
  pushedRequestIntakeWithoutIntent,
  requestObjectIntake,
  takeParIntake,
  takeRequestObjectIntake,
} from "./par-intake.js";
import type { MissionApprovalDeferralStore } from "../kernel/mission-approval-deferral.js";
import {
  cancelOnRevocation,
  completeDeferredAuthorization,
  DEFERRAL_CODE_TOKEN_TYPE,
  DeferredAuthorizationCodes,
  MISSION_APPROVAL_DEFERRAL_PREFIX,
  pollMissionApprovalDeferral,
  registerDeferredAuthorizationCodeGrant,
  requestsDeferral,
} from "./deferred-mission-approval.js";

/**
 * @spec mission-template#dispatch — the impl-local grant type a dispatcher
 * redeems at /token to instantiate an ordinary Mission from a Mission
 * Template (dispatchFromTemplate). Mirrors DEFERRED_GRANT_TYPE's shape (an
 * implementation choice on top of "no new endpoints when /token carries it");
 * distinct from the child-redemption grant type.
 */
export const MISSION_DISPATCH_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:mission-dispatch";

/**
 * @spec mission-template#template-consent (#813): the marker a template
 * consent rendering's render revision carries in place of a client, so a
 * revision rendered for another surface never approves a template consent.
 */
const TEMPLATE_CONSENT_RENDERING = "template-consent";

/**
 * @spec status#mission-status-authentication — the scope the Mission-state
 * lifecycle operations (`suspend`, `resume`, `complete`, and this
 * deployment's `contain`) require at the Mission Lifecycle endpoint.
 */
export const MISSION_LIFECYCLE_SCOPE = "mission_lifecycle";

/**
 * @spec discharge#discharge-authority — the DISTINCT scope `discharge` requires.
 * Possession of {@link MISSION_LIFECYCLE_SCOPE}, or being the Mission's
 * Subject, Approver, or an administrator, MUST NOT by itself imply it: a
 * `terminal_when` condition is asserted by a resource or event authority, not by
 * whoever may revoke, suspend, resume, or complete the Mission.
 */
export const MISSION_DISCHARGE_SCOPE = "mission_discharge";

/**
 * @spec status#lifecycle-authorization: the distinct grant a deployment that
 * sets `distinctResumeGrant` requires for `resume`, beside
 * {@link MISSION_LIFECYCLE_SCOPE}: the distinct or elevated authorization the
 * profile says a deployment SHOULD require, since `resume` undoes the
 * containment a `suspend` established. The same grant then governs a
 * `suspend` whose `on_expiry` is `resume`, which schedules that resume.
 */
export const MISSION_RESUME_SCOPE = "mission_resume";

/**
 * @spec status#mission-status-authentication — the explicit read authorization
 * the Mission Status operation requires of an authenticated caller. A caller
 * without it is refused with the not-found response. The same grant decides
 * whether a discharge forwarded after carryover is answered with the
 * replacement's Status envelope or with a Discharge Receipt
 * (@spec discharge#discharge-carryover, "Response").
 */
export const MISSION_STATUS_SCOPE = "mission_status";

/**
 * @spec status#lifecycle-authorization: the grants a directly authenticated
 * client can hold at the Mission Lifecycle endpoint (`lifecycleClientGrants`).
 */
const LIFECYCLE_CLIENT_GRANTS: ReadonlySet<string> = new Set([
  MISSION_LIFECYCLE_SCOPE,
  MISSION_RESUME_SCOPE,
  MISSION_DISCHARGE_SCOPE,
  MISSION_STATUS_SCOPE,
]);

/**
 * @spec status#lifecycle-authorization (#1535): the operations
 * `mission_lifecycle` governs, which a lifecycle client's policy may name.
 * The endpoint serves no `revoke` (D1441), so a policy naming it fails the
 * boot like any other operation outside this set (D1463).
 */
const LIFECYCLE_GRANT_OPERATIONS: ReadonlySet<string> = new Set(["suspend", "resume", "complete", "contain"]);

/**
 * @spec status#lifecycle-authorization (#1535): the Missions a lifecycle
 * client may act on. A Mission is within the scope when it matches every
 * member present.
 */
export interface LifecycleMissionScope {
  /**
   * The Mission's Subject. An entry naming `iss` alone covers every Subject
   * that issuer asserts, the tenant boundary the Mission record carries; one
   * naming `sub` as well covers that Subject only.
   */
  subjects?: ReadonlyArray<{ iss: string; sub?: string }>;
  /** The Mission's requesting client (`client_id`). */
  clients?: readonly string[];
}

/**
 * @spec status#lifecycle-authorization (#1535): a lifecycle client's grants
 * with the deployment's policy for them: the operations it may request and
 * the Missions it may act on. Each member present narrows what
 * `mission_lifecycle` authorizes; an absent one leaves that grant reaching
 * every operation it governs on every Mission, as a bare grant list does.
 */
export interface LifecycleClientPolicy {
  grants: readonly string[];
  /** Among `suspend`, `resume`, `complete` and `contain`. */
  operations?: readonly string[];
  missions?: LifecycleMissionScope;
  /**
   * @spec status#mission-status-response (#1682, D795): the disclosure
   * privileges the deployment binds to this client. `provenance` admits
   * `mission.authority_hash` on its Mission Status Responses, the audit or
   * correlation use the profile authorizes. Absent, none: no grant confers it.
   */
  disclose?: readonly string[];
}

/** A client's lifecycle grants: the grant list alone, or with the deployment's policy for it. */
export type LifecycleClientGrants = readonly string[] | LifecycleClientPolicy;

/** The grant list of a client's lifecycle grants, read at the time of the request. */
function lifecycleGrantList(entry: LifecycleClientGrants | undefined): readonly string[] {
  if (entry === undefined) return [];
  return "grants" in entry ? entry.grants : entry;
}

/** The disclosure privileges a client's lifecycle grants bind; a bare grant list binds none. */
function lifecycleDisclosures(entry: LifecycleClientGrants | undefined): readonly string[] {
  if (entry === undefined || !("grants" in entry)) return [];
  return entry.disclose ?? [];
}

/** @spec status#lifecycle-authorization (#1535): whether a Mission lies within a client's Mission scope. */
function withinLifecycleMissionScope(scope: LifecycleMissionScope | undefined, record: MissionRecord): boolean {
  if (scope?.subjects !== undefined) {
    const { iss, sub } = record.subject;
    if (!scope.subjects.some((s) => s.iss === iss && (s.sub === undefined || s.sub === sub))) return false;
  }
  return scope?.clients === undefined || scope.clients.includes(record.client_id);
}

/**
 * A registered service-token caller of the AS's operational surfaces: the
 * principal identity the AS records and checks discharge authority against, and
 * the scopes the token carries. This is the minimal stand-in for the profile's
 * mTLS / sender-constrained-token / private-key-JWT mechanism set; what matters
 * for conformance is that the two grants are DISTINCT and neither implies the
 * other.
 */
export interface ServiceTokenPrincipal {
  principal_id: string;
  scopes: string[];
  approver?: ApprovalPrincipal;
}

/**
 * The shipped development principal: a public constant (`config/topology.json`)
 * carrying every operational grant (lifecycle, resume, discharge, status read).
 * A deployment without the record policy loads it by default, beneath the
 * tokens it registers. A deployment with the record policy never loads it
 * (D1466): its service-token principals are exactly those it registers, so no
 * publicly known credential authorizes a Lifecycle operation there unless the
 * deployment names it.
 */
export const DEFAULT_SERVICE_TOKEN_PRINCIPALS: Readonly<Record<string, ServiceTokenPrincipal>> = {
  [DEV_SERVICE_TOKEN]: {
    principal_id: "svc:console",
    scopes: [MISSION_LIFECYCLE_SCOPE, MISSION_RESUME_SCOPE, MISSION_DISCHARGE_SCOPE, MISSION_STATUS_SCOPE],
  },
};

export interface AdapterOptions {
  issuer: string;
  kernel: MissionKernel;
  /**
   * @spec discharge#discharge-authority — service-token principals and their
   * scopes, merged OVER {@link DEFAULT_SERVICE_TOKEN_PRINCIPALS} where the
   * deployment sets no record policy, and alone where it does (D1466). A caller
   * holding `mission_lifecycle` alone is refused `discharge` with the
   * endpoint's `not_found` (an authorization failure never distinguishes
   * itself, @spec discharge#discharge-anti-oracle).
   */
  serviceTokenPrincipals?: Record<string, ServiceTokenPrincipal>;
  /**
   * @spec authority-server#join-disclosure (#818): the PDPs enrolled for each
   * enforcement scope, the deployment configuration the MAS holds, keyed by
   * the authenticated caller's identifier (the Status response's `sub`): a
   * client's `client_id` at the Mission Record endpoint's signed read, each
   * naming the enforcement scopes (the read's `Mission-Audience`) it is
   * enrolled for. A Status
   * response to an enrolled principal for one of its scopes discloses the
   * Mission's `subject` and `client_id`; every other response omits both.
   * Absent (the default), no caller is enrolled. Each enrollee holds the
   * PEP role, the PDP role, or both; only the PDP role discloses (#1591, D708).
   */
  joinEnrollment?: JoinEnrollmentConfig;
  /**
   * @spec authority-server#join-assertion (#1454): the MAS's Join Assertion
   * endpoint, where the deployment serves one (`buildAuthorizationServer`'s
   * `joinAssertions`). Absent, it is neither served nor advertised.
   */
  joinAssertionService?: JoinAssertionService;
  /**
   * @spec status#lifecycle-authorization: the deployment-defined grants bound
   * to a client that authenticates to the Mission Lifecycle endpoint by
   * private-key JWT, keyed by `client_id`: `mission_lifecycle` for
   * `suspend`, `resume` and `complete`, `mission_discharge` for `discharge`,
   * and `mission_status` deciding a forwarded discharge's response and
   * authorizing another client's signed read at the Mission Record endpoint
   * (W2, D1441 A). Absent (the
   * default), no client holds any, and every authenticated client is refused
   * as an unknown Mission. A client's entry may instead carry its grants with
   * the deployment's policy for them ({@link LifecycleClientPolicy}): the
   * operations and the Missions `mission_lifecycle` reaches for that client.
   */
  lifecycleClientGrants?: Record<string, LifecycleClientGrants>;
  /**
   * @spec status#lifecycle-authorization: require the distinct
   * {@link MISSION_RESUME_SCOPE} grant, beside `mission_lifecycle`, for a
   * direct `resume` and for a `suspend` whose `on_expiry` is `resume`. Absent
   * (the default), `mission_lifecycle` alone authorizes both, so this
   * deployment departs from the profile's SHOULD until it sets this.
   */
  distinctResumeGrant?: boolean;
  /**
   * @spec status#mission-lifecycle-endpoint ("Operations"): this deployment
   * adopts `suspend_until` and `on_expiry`, and runs the suspension
   * scheduler that applies them. Absent (the default), a `suspend` carrying
   * them is refused `invalid_request`.
   */
  suspensionSchedules?: boolean;
  clients: Record<string, unknown>[];
  jwks: { keys: Record<string, unknown>[] };
  publicJwks: { keys: Record<string, unknown>[] };
  /**
   * @spec #831 (role binding): the public half of the access-token signing
   * key alone, the only key a Mission access token presented as a
   * `subject_token` verifies under. `publicJwks` holds every AS role's key.
   */
  accessTokenJwks: { keys: Record<string, unknown>[] };
  /**
   * @spec #831 B2: the key ring revision the AS loaded, served as the
   * `/jwks` `ETag` so verification can confirm which revision is running.
   * Absent with keys generated at boot.
   */
  jwksRevision?: number;
  /**
   * @spec status#historical-key-set (#831 B3): the historical key set, signed
   * at boot under the active Mission Status signing key, present while it
   * lists a key. Served at `HISTORICAL_JWKS_PATH` and advertised as
   * `mission_historical_jwks_uri`; absent, neither is.
   */
  historicalKeySet?: string;
  /** Accept a scoped approver service principal, never skip authentication. */
  allowHeadlessAdjudication?: boolean;
  approvalSessions?: ApprovalSessionStore;
  /**
   * RFC 8628 Section 5.1 (#1202, D1121): the verification page's throttle of
   * codes that match no session, per verification user agent address. The
   * default allows 10 such codes per 10 minutes, and tracks 10,000
   * addresses apart before new ones share one overflow key.
   */
  deviceVerificationThrottle?: DeviceVerificationThrottleOptions;
  /**
   * @spec mission#approval-authentication (#1320, D496): the approval
   * surface's login as an OpenID Connect relying party to an upstream
   * provider. Its validated ID Token records the login in `approvalSessions`.
   */
  approverLogin?: ApproverLoginRelyingParty;
  approverApprovesFor: Map<string, Set<string>>;
  knownSubjects: Set<string>;
  /**
   * @spec mission#intent-submission-evidence — the GLOBAL policy-required
   * Intent Submission Evidence types (the anti-downgrade hook): resolved
   * BEFORE derivation on every submission carrier, unioned with the
   * presenting client's registered `required_intent_evidence_types`. A
   * required type absent from a submission refuses it
   * (invalid_mission_intent_evidence); success without evidence never
   * satisfies a requirement. Empty as shipped (no evidence types exist).
   */
  requiredIntentEvidenceTypes?: string[];
  approverRoleSubs: Set<string>;
  /**
   * @spec mission#approval-authentication (#826, D425) — the published
   * approval-authentication floor, evaluated over the complete derived
   * Authority Set at every approval decision (kernel/approval-floor.ts).
   */
  approvalFloor: ApprovalFloorPolicy;
  /** Access-token lifetime (seconds) for issued mission tokens. Default 300. */
  accessTokenTTL?: number;
  /**
   * @spec mission-base#exchange (Stage 3 W1a RC4, D1424): whether the
   * same-Mission Token Exchange admits a request with no DPoP proof, from an
   * authenticated confidential client, for a subject token that is not
   * sender-constrained, and issues it a Bearer token. Default off: every such
   * exchange presents DPoP, as before. A client registered
   * `dpop_bound_access_tokens` presents DPoP whatever this says.
   */
  bearerTokenExchange?: boolean;
  /**
   * @spec mission#caller-authorization-and-minimization — the registered RFC
   * 7662 introspection principals (config-driven): each caller's authorized
   * audiences and disclosure privileges. Empty means no caller can introspect.
   */
  introspectionPrincipals?: IntrospectionPrincipal[];
  /**
   * @spec mission#designation (#869, D449): the clients a designation may
   * name (config/delegation.json), the deployment's statement that no
   * resource server accepts their identifiers as an audience.
   */
  designableClients?: readonly string[];
  /**
   * @spec cross-org-delegation#projection-exchange — the destination Resource
   * AS configuration for accepting Cross-Organizational Delegation Chains.
   * Absent (the default) the chain subject_token_type is refused.
   */
  crossOrg?: CrossOrgOptions;
  /**
   * @spec txn-authorization#challenge-redemption — the
   * transaction_authorization_endpoint's configuration (accepted challenge
   * issuers and their published keys, the approval service, the token signing
   * key, the two independent lifetimes). When unset the endpoint replies 501.
   */
  txnAuthorization?: TxnAuthorizationOptions;
  /**
   * AROP Deferred Token Response store. When set, the deferred grant type is
   * wired onto the real /token endpoint (initiation + poll/redeem). Injected so
   * tests/exhibit can drive open/approve/deny headlessly.
   */
  deferrals?: DeferralStore;
  /**
   * @spec expansion — the DTR deferred-completion store for Mission EXPANSION.
   * When set, a widening expansion exchange (fresh approval required) completes via
   * the Deferred Token Response path (authorization_pending -> poll -> successor).
   * Distinct from `deferrals` (AROP, which never widens per D42). When unset a
   * widening exchange replies invalid_request.
   */
  expansionDeferrals?: ExpansionDeferralStore;
  /**
   * @spec expansion#policy-probing (#1177): the per-predecessor, per-client
   * bound on expansion requests. Unset, expansion requests are unbounded.
   */
  expansionRateLimiter?: ExpansionRateLimiter;
  /**
   * @spec deferred-approval#deferred-approval: the Deferred Mission Approval
   * store, served where the opt-in `deferred-approval` capability is on (the
   * PAR hint, the pending-request code, the `mdfr_` poll, cancellation by
   * revocation). REQUIRED with that capability; ignored without it.
   */
  missionApprovalDeferrals?: MissionApprovalDeferralStore;
  /**
   * Mission Status List republisher. When set, GET /statuslist/{id} serves the
   * current whole-list token (@spec status-list#status-list).
   */
  statusListPublisher?: StatusListPublisher;
  /**
   * @spec child-delegation#child-client-identity — child-grant signing key + kid.
   * Signs the child-bound RFC 7523 JWT authorization grant the AS hands back on
   * child creation. Wired to the AS token key so the assertion verifies on the
   * jwks_uri under the token kid. When unset, the child-creation route replies
   * 501 (the child leg cannot be minted).
   */
  childGrantKey?: CryptoKey;
  childGrantKid?: string;
  childGrantAlg?: string;
  /**
   * @spec authority-server#mission-join (#557) — DEV ONLY. When set, this AS
   * serves `POST /dev/ordinary-token`, minting an ORDINARY DPoP-bound access
   * token: a `scope`, the configured audience, and NO `mission` claim. The
   * MAS Join's premise is an UNCHANGED authorization server issuing ordinary
   * tokens, and no other path in this deployment mints one, so a MAS-governed
   * route would have no credential to be presented with. This is not an OAuth
   * grant: it mints on a registered service token's authority, with no client
   * authentication, no user interaction, and no Mission. Unset (the default,
   * and any deployment that is not the demo): the route does not exist.
   */
  devOrdinaryIssuance?: { key: CryptoKey; kid: string; alg: string; audience: string };
  /**
   * @spec mission#authority-proposal (#1531, D741): the resources this AS
   * treats as Mission-governed (adapters/governed-resources.ts). A token
   * request with no Mission binding whose audience is one of them is refused
   * `invalid_target` on every grant type and on the dev ordinary-token route.
   * Absent: no resource is governed.
   */
  governedResources?: GovernedResourcePolicy;
  /**
   * TEST-ONLY: enable oidc-provider's `client_credentials` grant, so the
   * governed-resource rule can be exercised on it (#1531, D741). The
   * reference implements no client-credentials issuance; production callers
   * MUST omit this.
   */
  testClientCredentials?: boolean;
  /** Enable the base record endpoint and require bounded Mission requests at PAR. */
  missionRecords?: import("./mission-record.js").RecordPolicy;
  /**
   * @spec mission-base#requesting, mission-base#metadata (#2095, D1415): the
   * Mission documents this Mission Record assembly implements, and whether it
   * accepts a base-only Mission request ({@link MissionLayers}). Default
   * `intent-required`.
   */
  missionLayers?: MissionLayers;
  /**
   * @spec mission-base#metadata, runtime#input-authority-dependency (#2095):
   * a declared authority dependency is configured. Its gates refuse outside
   * every capability, and its reconciler can suspend a Mission, so the base
   * and its layers are not advertised beside it.
   */
  authorityDependencyDeclared?: boolean;
  /**
   * @spec id-continuation-assertion — the RFC 8693 token-exchange continuation
   * grant wiring. All are composed in src/index.ts; when any is unset the grant
   * (registered unconditionally) refuses with invalid_request.
   */
  continuationStore?: ContinuationStore;
  /** Trusted Continuation Assertion Issuers of ICAs (iss + jwks + the RAS audiences each attests for). */
  continuationAssertionIssuers?: ContinuationIssuer[];
  /**
   * @spec cross-domain#pre-established-trust (#1166, D510);
   * id-continuation-assertion (ICA -02 5.5.5) — the destination-scoped mapping
   * the onward grant's `client_id` is resolved from. Unset means no client is
   * mapped, so every onward grant is refused `invalid_target`.
   */
  crossDomainClients?: DestinationClientRegistration[];
  /** Shared (iss, jti) ICA replay cache (from newReplayCache()). */
  continuationReplay?: ContinuationReplay;
  /**
   * @spec id-continuation-assertion — the finite per-chain hop-count limit (ICA
   * -02 6.3). Defaults to DEFAULT_CONTINUATION_HOP_LIMIT.
   */
  continuationHopLimit?: number;
  /** Resource -> authoritative AS map (reused from the demo cross-domain wiring). */
  resourceToAs?: (resource: string) => string;
  /** Deterministic audience-local subject resolver. */
  subjectResolver?: SubjectResolver;
  /**
   * ES256 signing key + kid for the continuation ID-JAG, published on the AS
   * jwks_uri and trusted by the RAS. issueCrossDomainGrant hardcodes an ES256
   * header, so the RS256 AS token key cannot sign it; index.ts wires the
   * dedicated ES256 as-continuation key here (D39 per-purpose).
   */
  continuationGrantKey?: CryptoKey;
  continuationGrantKid?: string;
  /** Template store backing mission-dispatch + the /templates admin routes. */
  templateStore?: TemplateStore;
  /**
   * @spec mission-template#the-mission-template — the deployment's Dispatch
   * Policies: the Agent selection rule of a template listing several Agents.
   */
  dispatchPolicies?: DispatchPolicies;
  /**
   * @spec runtime#action-approval, mission-template#prohibited-classes
   * (#813): the deployment's action-approval predicate (which actions need an
   * action-bound approval, and who gives it), rendered by a standing-payment
   * consent. Absent, no action is declared to need one.
   */
  actionApprovalPolicy?: ActionApprovalPolicy;
  /**
   * @spec mission-template#standing-payment-exception, metering#aggregate-bounds
   * (#813, #816, D830 ruling 7, D877): the deployment's read port onto the
   * co-resident PDP's budget counters, read by the standing-payment consent
   * and successor approval pages. Required where the
   * `standing-payment-dispatch` capability is on.
   */
  budgetExposure?: BudgetExposurePort;
  /**
   * @spec mission-template#standing-payment-exception (#813, #816): the
   * deployment's Enforcement Scope Statement, as its runtime enforces it.
   * Read only under the `standing-payment-dispatch` capability, for its
   * `budget_metering` declaration: construction refuses a designating
   * Dispatch Policy whose budget it does not declare under the Exact profile
   * (`assertStandingPaymentExactProfile`). Absent, every such policy refuses.
   */
  enforcementScopeStatement?: unknown;
  /**
   * @spec containment#protected-events — the trusted protected-event source
   * registry, keyed by source IDENTITY (NOT the transport origin). An incoming
   * report's JWS is verified against the resolved source's key, and the source
   * must be trusted FOR the reported `event_type`. When unset, POST
   * /missions/:id/protected-events replies 501 (ingestion is not wired).
   */
  protectedEventSources?: ReadonlyMap<string, ProtectedEventSource>;
  /**
   * @spec containment#containment-plane — the issuer-side evidence store. Holds
   * the `ingestion` records (accepted AND rejected) and the retained Containment
   * Evidence. When unset, the ingestion endpoint replies 501.
   */
  issuerEvidence?: IssuerEvidenceStore;
  /**
   * @spec expansion#creation-idempotency — the durable creation-idempotency
   * store (child creation + expansion). Lives over the KERNEL database so the
   * reservation commits atomically with Mission creation. Defaulted by
   * buildProvider when unset (instances over the same kernel share the table).
   */
  creationIdempotency?: CreationIdempotencyStore;
  /**
   * @spec RFC 9449 — the shared proof-jti replay cache for the token
   * endpoint's manually verified DPoP proofs (custom grants). Defaulted by
   * buildProvider when unset; a reused jti within the window refuses with
   * invalid_dpop_proof.
   */
  dpopProofReplay?: DpopProofReplay;
  /**
   * TEST-ONLY (D1470): require a DPoP nonce (RFC 9449 Section 8) at the
   * token endpoint, from a secret drawn at boot, so a test can exercise the
   * `use_dpop_nonce` challenge on every grant. Production callers MUST omit
   * this.
   */
  testDpopNonces?: boolean;
  /**
   * Set by buildProvider when `testDpopNonces` is on: oidc-provider's nonce
   * source, which the custom grants' proof verifier checks too.
   */
  dpopNonces?: DpopNonceSource;
  /**
   * @spec status#security-considerations (#1686): the per-consumer limit on
   * the Mission Status operation, both routes. Defaults to
   * DEFAULT_MISSION_STATUS_RATE_LIMIT.
   */
  missionStatusRateLimit?: MissionStatusRateLimit;
  /**
   * @spec mission#introspection (issue #541 P1-2) — the (iss, jti) -> grantId
   * issuance index, consulted by introspection's per-token individual-
   * revocation check (never `record.grant_id`, which is only the Mission's
   * OWN approval grant). Defaulted by buildProvider when unset, matching the
   * `creationIdempotency`/`dpopProofReplay` idiom: a caller that omits it
   * still gets a working (if throwaway, per-instance) index, rather than every
   * access token silently introspecting bare `active: false`.
   */
  tokenIssuanceStore?: TokenIssuanceStore;
  /**
   * @spec issuance-grant#effective-set-projection (#617 review 1) — the
   * Effective Authority Set resolution seam ({@link EffectiveAuthoritySource}).
   * Defaults to the local kernel, which IS the authoritative record here. A
   * consuming AS whose source is remote (a MAS Mission Status client) injects
   * it and raises {@link SourceUnavailableError} for the TRANSIENT class
   * (unreachable, unverifiable, rolled-back state `version`), which the token
   * endpoint refuses `temporarily_unavailable` with HTTP 503 instead of
   * `invalid_grant`, consuming neither the presented grant nor the refresh
   * token.
   */
  authoritySource?: EffectiveAuthoritySource;
  /**
   * @spec issuance-grant#effective-set-projection — the `Retry-After` value
   * (seconds) stamped on a `temporarily_unavailable` refusal: the deployment's
   * declared state-recovery policy. Defaults to 5.
   */
  stateRecoveryRetryAfter?: number;
  /**
   * @spec mission#scope-projection — the trusted, versioned scope-projection
   * mapping (step 2: authenticated out-of-band configuration). Read at every
   * Mission-bound issuance, never snapshotted, so a replaced mapping is seen
   * by the next issuance. Absent: no audience is known, so every
   * Mission-bound access token is refused (fail closed).
   */
  scopeProjection?: ScopeProjectionMapping;
  /**
   * @spec mission#transformation-capabilities (#1377, D1025): the declared
   * transformation capabilities, emitted as each type's
   * `mission_transformation_capabilities` in its metadata entry. Absent: no
   * carrier member, so every capability falls through to deployment
   * documentation.
   */
  transformationCapabilities?: TransformationCapabilities;
  /**
   * The deployment's enabled capabilities (`adapters/capabilities.ts`).
   * Absent: every capability is on, which is the full reference provider. A
   * disabled capability refuses with its path's standard error.
   */
  capabilities?: ReadonlySet<ProviderCapability>;
  /**
   * @spec #831: this AS process's boot identity, random per build. A
   * single-use artifact this AS signed, whose consumption it records only in
   * memory, names the process that issued it and is refused by any other:
   * with signing keys that survive a restart (a key ring) it would otherwise
   * verify again after the restart, its consumption forgotten. An identity,
   * not a start time, so a restart within the second of issuance is still
   * caught. Today that is the Dispatch Handoff grant. Absent, no check applies.
   */
  processBootId?: string;
  /**
   * @spec progressive#in-ceiling-expansion: the policy-adjudicated drawdown
   * path, default off. Absent, an approval decision's ceiling members are
   * ignored and an expansion of a Mission that carries a ceiling takes the
   * ordinary fresh-approval path.
   */
  progressive?: ProgressiveDrawdownOptions;
  /**
   * @spec mission-base#approval, commitments#approval-event (#2095): the keys
   * the provider signs its cookies with (oidc-provider `cookies.keys`, a
   * Keygrip list): the first signs, each verifies. Absent, 32 random bytes
   * generated at each build: the interactions and sessions those cookies name
   * are held in memory and do not survive a restart.
   */
  cookieKeys?: Array<string | Buffer>;
}

/**
 * @spec containment#protected-events — a resolved trusted source: the public
 * key its reports are verified against, the protected-event types it is trusted
 * to report, and whether it is a LOW-TRUST advisory source (a harness-forwarded
 * egress reporter, whose records are marked advisory; the PEP/PDP remain the
 * backstop).
 */
export interface ProtectedEventSource {
  key: CryptoKey;
  eventTypes: ReadonlySet<string>;
  advisory: boolean;
}


function lifetimeCeiling(params: Record<string, unknown>): { requestedLifetimeS?: number } {
  return params.mission_expires_in === undefined ? {} : { requestedLifetimeS: Number(params.mission_expires_in) };
}

/**
 * @spec mission-base#requesting, intent#record (#2095, D1415): what an
 * interaction's Mission request carries beyond the base: its Submission
 * envelope's Intent and evidence, or nothing for a base-only request.
 */
type MissionRequestContent = { intent?: MissionIntent; evidence?: IntentSubmissionEvidenceEntry[] };

/**
 * The one reading of an interaction's Mission request, for the approval
 * rendering and the decision alike: the pushed Submission envelope, parsed
 * again, where the request carries one; otherwise, where the configuration
 * accepts a base-only request, no Intent. Never an Intent the client did not
 * submit. A request with neither never reaches an approval under
 * `intent-required` (the intake refuses it); it is refused here too.
 */
function readMissionRequest(kernel: MissionKernel, layers: MissionLayers, params: Record<string, unknown>): MissionRequestContent {
  if (params.mission_intent !== undefined) return kernel.validateSubmission(String(params.mission_intent));
  if (acceptsBaseOnly(layers) && params.mission_expires_in !== undefined) return {};
  throw new IntentError("invalid_request", "a Mission request requires a Mission Intent");
}

export interface KoaCtx {
  method: string;
  path: string;
  status: number;
  body: unknown;
  query: Record<string, string | string[] | undefined>;
  req: IncomingMessage;
  res: ServerResponse;
  set: (name: string, value: string) => void;
  get: (name: string) => string;
}

/** A response the release fence inspects: the token route's carries `oidc`, the transaction endpoint's does not. */
type ReleaseCtx = KoaCtx & { oidc?: KoaContextWithOIDC["oidc"] };

/**
 * @spec issuance-grant#effective-set-projection (#617 review 1) — the
 * token-endpoint refusal for the TRANSIENT authority-source class: the OAuth
 * `temporarily_unavailable` error code with HTTP status 503, which a client
 * reads as "retry this same credential" WITHOUT parsing `error_description`.
 *
 * Two oidc-provider mechanics are pinned here. Its own
 * `errors.TemporarilyUnavailable` is a 400 (the E() factory pins 400 for every
 * generated code), so the status is set explicitly; and
 * `OIDCProviderError` computes `expose = status < 500`, while
 * lib/helpers/err_out.js replaces every non-exposed error with a generic
 * `server_error` body, so `expose` is re-asserted or the 503 would render as
 * `server_error`. `Retry-After` cannot ride the error object (the error
 * handler renders a body, never headers); the middleware in buildProvider
 * stamps it.
 */
export function sourceUnavailableError(description: string): errors.OIDCProviderError {
  const err = new errors.TemporarilyUnavailable(description);
  err.status = 503;
  err.statusCode = 503;
  err.expose = true;
  return err;
}

/**
 * @spec mission#approval-authentication (#826): the provider's account
 * lookup. An unknown id is no account. An interactive login is always the
 * authenticated Approver, a configured user; a workload principal stays
 * resolvable only because the Mission-bound mint paths record a Mission's
 * Subject as the token account, and a workload Subject never obtains
 * `openid`, so it never reaches UserInfo.
 */
export function accountFinder(knownSubjects: ReadonlySet<string>) {
  return async (_ctx: unknown, id: string) => {
    const user = USERS.find((u) => u.sub === id);
    if (!user && !knownSubjects.has(id)) return undefined;
    return {
      accountId: id,
      claims: async () => ({
        sub: id,
        ...(user ? { name: user.name, email: user.email, preferred_username: user.sub } : {}),
      }),
    };
  };
}

/**
 * @spec mission-base#approval, commitments#approval-event (#2095): the options
 * the provider sets and reads its interaction and resume cookies with
 * (`cookies.short`) and its session cookie with (`cookies.long`). `signed`:
 * each cookie travels with a `.sig` cookie, an HMAC of its name and value
 * under the provider's cookie keys, and a read with these options returns a
 * value only when that signature verifies. An `approval_event_id` exposes
 * its interaction's uid, so a cookie the provider did not set names no
 * interaction.
 */
const SIGNED_COOKIE_OPTIONS = { httpOnly: true, sameSite: "lax", signed: true } as const;

/**
 * @spec mission-base#approval, commitments#approval-event (#2095): the
 * interaction uid the request's `interaction` or `resume` cookie names, read
 * as oidc-provider reads it: the provider's own cookie name and
 * {@link SIGNED_COOKIE_OPTIONS}. A cookie without a signature the provider's
 * keys verify names nothing.
 */
function interactionCookieValue(
  provider: Provider,
  cookies: { get(name: string, opts?: { signed: boolean }): string | undefined },
  type: "interaction" | "resume",
): string | undefined {
  // `cookieName` is the provider's own resolver (configured names
  // included); oidc-provider's types omit it.
  const name = (provider as unknown as { cookieName(type: "interaction" | "resume"): string }).cookieName(type);
  return cookies.get(name, SIGNED_COOKIE_OPTIONS);
}

/** The deployment's cookie keys, or 32 random bytes for this build. An empty list signs nothing, so it is refused. */
function cookieKeys(configured: Array<string | Buffer> | undefined): Array<string | Buffer> {
  if (configured === undefined) return [randomBytes(32)];
  if (configured.length === 0) throw new Error("cookieKeys names no key");
  return [...configured];
}

export function buildProvider(opts: AdapterOptions): Provider {
  const { kernel } = opts;
  // @spec mission#approval-event (step 7) (#1863, D1001): the direct
  // approval decisions held until their authorization code is saved, and the
  // provider this build creates, which the code fence serializes on.
  const approvalHolds = new ApprovalHolds(kernel);
  const rotations = new RefreshRotations();
  // @spec mission-base#gating (#2095): the retained association of each
  // Mission-bound refresh token and code, written by the provider's storage
  // and read by the wrapped token-endpoint handlers installed below.
  /**
   * @spec mission-base#gating, mission-base#lifecycle (#2095): end the
   * Mission whose approval grant is `grantId` `revoked`, once its lineage is
   * revoked, unless it already ended: the kernel decides the report with the
   * Mission's other endings at the report's instant (D1482) and records
   * nothing when an earlier ending wins, which commits with its own time and
   * attribution. Otherwise the request is recorded first, so the end holds
   * when the transition cannot commit.
   * Shared by the `grant.revoked` listener and the reuse the credential
   * associations detect ({@link lineageReuse}).
   */
  const revokeLineage = (grantId: string, source: LineageRevocationSource | undefined): void => {
    const record = kernel.findByGrant(grantId);
    if (!record || record.state === "terminated") return;
    kernel.requestLineageRevocation(grantId, source);
    try {
      kernel.transition(record.id, "revoke");
    } catch {
      // A recorded request already ends the Mission at every read, and the
      // next read commits it; a Mission that had already ended keeps that
      // ending, which the clock committed or every read still reports.
    }
  };
  /**
   * @spec mission-base#gating (#2095): reuse decided from the credential
   * associations (ended-mission-credentials.ts). The kernel's end is
   * recorded first; oidc-provider's own revocation then removes whatever of
   * the lineage the provider still holds, and its `grant.revoked` finds the
   * Mission ended. A failure of that removal leaves the refusal as it is:
   * the ended Mission refuses every token of the lineage.
   */
  const lineageReuse: LineageReuse = async (grantId, ctx) => {
    revokeLineage(grantId, lineageRevocationSource(ctx));
    await revokeGrant(ctx, grantId).catch(() => undefined);
  };
  const endedCredentials = new EndedMissionCredentials({
    retryAfterSeconds: opts.stateRecoveryRetryAfter ?? 5,
    store: kernel.credentialAssociations,
    missionBound: (grantId) =>
      kernel.findByGrant(grantId) !== undefined || kernel.missionBoundGrants.resolve(grantId) !== undefined,
  });
  let built: Provider | undefined;
  // @spec expansion#creation-idempotency — idempotency is NOT optional wiring:
  // default the store over the kernel database (any instance over the same
  // kernel sees the same table, so a caller-supplied store is equivalent).
  opts.creationIdempotency ??= new CreationIdempotencyStore(kernel);
  // @spec RFC 9449 — proof-jti replay protection for the manual DPoP blocks.
  opts.dpopProofReplay ??= newDpopProofReplay();
  // @spec status#lifecycle-authorization: a lifecycle grant names one of the
  // endpoint's authorizations, and a policy's operation one that
  // `mission_lifecycle` governs; anything else is a configuration error.
  for (const [clientId, entry] of Object.entries(opts.lifecycleClientGrants ?? {})) {
    for (const grant of lifecycleGrantList(entry)) {
      if (!LIFECYCLE_CLIENT_GRANTS.has(grant)) {
        throw new Error(`lifecycleClientGrants: ${clientId} names unknown grant ${grant}`);
      }
    }
    for (const operation of "grants" in entry ? (entry.operations ?? []) : []) {
      if (!LIFECYCLE_GRANT_OPERATIONS.has(operation)) {
        throw new Error(`lifecycleClientGrants: ${clientId} names unknown operation ${operation}`);
      }
    }
    // @spec status#mission-status-response (#1682): `provenance` is the one
    // disclosure privilege a Mission Status Response honors.
    for (const privilege of lifecycleDisclosures(entry)) {
      if (privilege !== "provenance") {
        throw new Error(`lifecycleClientGrants: ${clientId} names unknown disclosure privilege ${privilege}`);
      }
    }
  }
  // @spec mission#introspection (issue #541 P1-2) — the issuance index is NOT
  // optional wiring either: default it so a caller that omits it still gets
  // correct (fail-closed) individual revocation, never a silent "every access
  // token introspects active:false" footgun.
  opts.tokenIssuanceStore ??= new TokenIssuanceStore();

  // Deployment capability controls (adapters/capabilities.ts). A custom grant
  // whose capability is off is never registered, so its URN answers
  // `unsupported_grant_type`. It is also removed from every client's
  // `grant_types`, since a registered client naming an unregistered grant type
  // fails as invalid_client_metadata at its first lookup.
  const enabled = (c: ProviderCapability): boolean => capabilityEnabled(opts, c);
  // @spec deferred-approval#deferred-approval: Deferred Mission Approval needs
  // its store, and the deferred substrate's cancellation: a revocation at the
  // RFC 7009 endpoint, served where token-revocation is configured or the
  // Mission Record policy serves it (capabilityServed, D1460), and handled by
  // the cancellation hook mounted beside the store (cancelOnRevocation).
  const missionApproval = enabled("deferred-approval") ? opts.missionApprovalDeferrals : undefined;
  if (enabled("deferred-approval") && !missionApproval) {
    throw new Error("the deferred-approval capability needs missionApprovalDeferrals");
  }
  if (missionApproval && !capabilityServed(opts, "token-revocation")) {
    throw new Error(
      "the deferred-approval capability needs the RFC 7009 revocation endpoint, served by token-revocation or the Mission Record policy (the deferred substrate's cancellation)",
    );
  }
  // @spec expansion#completion-modes (#1177): a deferred expansion is polled
  // on the deferred grant and cancelled at the revocation endpoint, which the
  // substrate requires (DTR -00 Section 7.2), as for Deferred Mission Approval:
  // served where token-revocation is configured or the Mission Record policy
  // serves it (D1460), and handled by cancelExpansionDeferralOnRevocation.
  const expansionDeferrals = enabled("expansion") ? opts.expansionDeferrals : undefined;
  if (expansionDeferrals && !capabilityServed(opts, "token-revocation")) {
    throw new Error(
      "the expansion capability's deferred completion needs the RFC 7009 revocation endpoint, served by token-revocation or the Mission Record policy (the deferred substrate's cancellation)",
    );
  }
  // @spec mission#optional-capabilities (#2018): an introspecting consumer
  // needs the `/introspect` route, so a configured introspection principal
  // with Introspection off is a configuration error, refused at construction.
  // The reference issues JWT access tokens only, so no opaque-token setting
  // can need it.
  if (!enabled("introspection") && (opts.introspectionPrincipals?.length ?? 0) > 0) {
    throw new Error(
      "introspection principals are configured, but the introspection capability is off: an introspecting consumer needs the /introspect route",
    );
  }
  // @spec authority-server#discovery (#2018): a Mission Authority Server's
  // metadata requires `mission_max_stale_seconds`, the one bound join rule 2
  // fails closed against, and Revocation propagation owns that member. An AS
  // serving join (enrolled join callers or Join Assertions) needs it on.
  if (!enabled("revocation-propagation") && (opts.joinEnrollment !== undefined || opts.joinAssertionService !== undefined)) {
    throw new Error(
      "this AS serves Mission join (joinEnrollment or joinAssertions), whose metadata requires mission_max_stale_seconds, but the revocation-propagation capability is off",
    );
  }
  // @spec mission-template#prohibited-classes (#813, D814, D830): the
  // standing-payment dispatch workflow is a Mission Template workflow, and
  // every Dispatch Policy designating it names an operation the published
  // mapping covers, or construction is refused.
  const standingPaymentOn = enabled("standing-payment-dispatch");
  if (standingPaymentOn && !enabled("templates")) {
    throw new Error("the standing-payment-dispatch capability needs templates");
  }
  if (standingPaymentOn && opts.dispatchPolicies) {
    assertStandingPaymentCoverage(opts.dispatchPolicies, prohibitedPredicateMappingOf(opts));
    // @spec mission-template#standing-payment-exception (#813, #816): and
    // every such policy's budget is metered under the Exact profile, as the
    // deployment's Enforcement Scope Statement declares.
    assertStandingPaymentExactProfile(opts.issuer, opts.dispatchPolicies, opts.enforcementScopeStatement);
  }
  // @spec mission-template#standing-payment-exception (#813, D830 ruling 7,
  // D877): a standing-payment consent or successor approval discloses the
  // budget's consumption and outstanding reservations, read from the
  // co-resident claim domain, so a deployment that wires no read port could
  // approve nothing it renders: construction is refused instead.
  if (standingPaymentOn && !opts.budgetExposure) {
    throw new Error("the standing-payment-dispatch capability needs a budget exposure port (budgetExposure)");
  }
  const grantEnabled = new Map<string, boolean>([
    // The deferred grant polls an AROP deferral, a Mission approval deferral
    // and an expansion deferral.
    [DEFERRED_GRANT_TYPE, enabled("deferred") || missionApproval !== undefined || expansionDeferrals !== undefined],
    // The RFC 7523 grant redeems a child grant and a Dispatch Handoff grant.
    [CHILD_JWT_BEARER_GRANT_TYPE, enabled("child-delegation") || enabled("templates")],
    [MISSION_DISPATCH_GRANT_TYPE, enabled("templates")],
    [TOKEN_EXCHANGE_GRANT_TYPE, TOKEN_EXCHANGE_CAPABILITIES.some(enabled)],
    // @spec device-authorization (#1202): the device_code grant exists only
    // where the opt-in capability is on.
    [DEVICE_CODE_GRANT_TYPE, enabled("device-authorization")],
    // @spec mission-base#management (#2095, D1411): the client credentials
    // grant exists only where the Mission Record endpoint, or the test seam,
    // enables it. A registration lists it itself; nothing adds it.
    ["client_credentials", !!opts.missionRecords || opts.testClientCredentials === true],
  ]);
  // Filtered under an absent set too: the opt-in device grant is off there.
  if (opts.missionRecords) validateRecordPolicy(opts.missionRecords, opts.clients);
  const clients = opts.clients.map((c) => {
    const grantTypes = (c as { grant_types?: unknown }).grant_types;
    return Array.isArray(grantTypes)
      ? { ...c, grant_types: [...new Set([
          ...grantTypes.filter((g) => grantEnabled.get(String(g)) !== false),
        ])] }
      : c;
  });

  // Effective Authority Set projection (#589): a stored oidc grant copies its
  // rar at issuance, so a refresh (or a late code redemption) could echo
  // capability the Mission's current effective set no longer carries
  // (containment's "derivation MUST NOT carry a contained capability", and,
  // structurally, any future narrowing mechanism the kernel composes into
  // effectiveAuthoritySet). Token-response rar resolution therefore ALWAYS
  // re-projects the grant's rar through {@link projectRarThroughMission} once
  // a Mission resolves; it is never skipped on an absent containment record
  // (that record's absence means the mechanism narrows nothing, not that the
  // projection itself is skipped). The Mission resolves from the grant: a
  // Mission approval grant via kernel.findByGrant, else through the durable
  // bound-grant index. A grant
  // belonging to no Mission has no narrowing mechanism to apply and passes
  // through UNCHANGED; a Mission with nothing currently narrowed reaches the
  // same unchanged result THROUGH the primitive (a computed no-op, not a
  // bypassed one). A non-empty rar collapsing to empty is full narrowing:
  // the credential's authority is now entirely contained (or otherwise gone),
  // and every path that carries the grant's rar (an initial code exchange
  // reached late, or any refresh) MUST fail closed rather than echo an empty
  // authorization_details with a 200 (@spec containment#derivation-gating,
  // issuance-grant#effective-set-projection).
  // @spec issuance-grant#effective-set-projection (#617 review 1) — the
  // authority source: the local kernel unless a deployment injects a remote
  // one. Resolution is NOT memoized per request: a remote source owns its own
  // cache and published staleness bound, so two resolutions in one token
  // response are that source's concern, not this adapter's.
  const authoritySource: EffectiveAuthoritySource = opts.authoritySource ?? kernel;
  const rarThroughEffectiveSet = (
    grant?: { jti?: string; rar?: unknown },
    collapsedRefusal: (message: string) => Error = (message) => new errors.InvalidGrant(message),
  ): unknown => {
    const rar = grant?.rar;
    if (!Array.isArray(rar) || !grant?.jti) return rar;
    let record = kernel.findByGrant(grant.jti);
    if (!record) {
      // @spec issuance-grant#effective-set-projection (#617 review 3) — the
      // durable index, consulted as the LAST resolution step and then as the
      // discriminator. Index MISS: this grant was never Mission-bound, so its
      // rar carries no Mission narrowing and passes through (an ordinary OAuth
      // grant). Index HIT and the indexed Mission resolves: project through it
      // (this also covers a grant the Mission's own `grant_id` column has
      // moved on from, and a Dispatch handoff or delivery grant).
      // Index HIT and no Mission: the state integration this profile requires
      // cannot be performed, so it fails CLOSED. Returning the grant's
      // issuance-time rar here (the prior behavior) reissued a Mission-bound
      // credential's old authority with the Mission gone.
      const indexed = missionForBoundGrant(grant.jti);
      if (!indexed) return rar; // never Mission-bound: nothing narrows it
      record = indexed;
    }
    const { projected, collapsed } = projectMissionRar(record, rar as AuthorityEntry[]);
    if (collapsed) throw collapsedRefusal("mission-bound credential authority is fully contained");
    return projected;
  };

  /**
   * @spec issuance-grant#effective-set-projection (#617 review 3) — resolve a
   * grant the ordinary lookup (kernel.findByGrant) could not place, through
   * the durable Mission-bound grant index.
   *
   * Returns the indexed Mission where it resolves: the grant IS Mission-bound
   * and its Mission is live, which happens when the Mission's own `grant_id`
   * column has since moved to another grant, and for a Dispatch handoff or
   * delivery grant. Each must be GATED and PROJECTED, never passed through.
   * THROWS `invalid_grant` where the index knows the grant is Mission-bound
   * and no Mission record resolves at all: the state gate cannot be
   * evaluated, so the profile fails closed. It THROWS `invalid_grant` too for
   * a grant of a retired delegation kind (#2095, D1378 (1)), whatever its
   * Mission's state: that grant belongs to no live grant lineage. Returns
   * undefined only for an index MISS, the one case a token-plane hook may pass
   * through unchanged (an ordinary OAuth grant this AS never bound).
   *
   * @spec mission#approval-event (step 7) (#1863, D1001): a held approval
   * grant (its decision commits only when its code is issued) that no
   * Mission binds yet also refuses: before its commit, and for good after a
   * refused or failed one, it is Mission-bound with no Mission to gate.
   */
  function missionForBoundGrant(grantId: string): MissionRecord | undefined {
    const bound = kernel.missionBoundGrants.resolve(grantId);
    if (!bound) {
      if (kernel.missionBoundGrants.heldApproval(grantId)) {
        throw new errors.InvalidGrant("the grant's Mission approval has not committed");
      }
      return undefined;
    }
    // @spec mission-base#gating (#2095, D1378 (1)): a grant the retired
    // async delegation family or its handle bound belongs to no live grant
    // lineage, so nothing issues under it, whatever its Mission's state.
    if (RETIRED_DELEGATION_KINDS.has(bound.kind)) {
      throw new errors.InvalidGrant("the grant belongs to no live Mission grant lineage");
    }
    const record = kernel.get(bound.missionId);
    if (!record) {
      throw new errors.InvalidGrant("mission-bound grant's Mission no longer resolves");
    }
    return record;
  }

  /**
   * @spec mission#grant-binding-resolution (#1259): whether this AS ever bound
   * `grantId` to a Mission, by any of its three records: a Mission's own
   * grant, the durable bound-grant index (an entry whose Mission no longer
   * resolves included, and an entry of a retired delegation kind), and the
   * held approval grants (#1863: a decision whose Mission commits at code
   * issuance, pending, refused or failed).
   * Liveness plays no part, so a known binding never passes as an ordinary
   * grant, and nothing here throws.
   */
  function knownMissionBound(grantId: string): boolean {
    return (
      kernel.findByGrant(grantId) !== undefined ||
      kernel.missionBoundGrants.resolve(grantId) !== undefined ||
      kernel.missionBoundGrants.heldApproval(grantId) !== undefined
    );
  }

  /**
   * @spec mission#authority-proposal (#1531, D741): the governed-resource
   * rule at the token endpoint. A token request with no qualifying Mission
   * binding (its grant, if any, was never bound to a Mission) whose token
   * would carry a Mission-governed audience is refused `invalid_target`,
   * whatever the grant type. Every audience counts, named or inferred, and
   * one governed audience refuses the request whole.
   *
   * Precedence: the callers run after client authentication, request syntax
   * and grant validation, so those failures keep their errors. A grant the AS
   * bound to a Mission passes here whatever the Mission's state (the binding
   * is read from the AS's records, never from liveness), so a Mission that is
   * not `active` keeps the Issuance Gating refusal at the save-time gate.
   */
  function refuseGovernedOutsideMission(audiences: readonly string[], grantId: string | undefined): void {
    if (grantId !== undefined && knownMissionBound(grantId)) return;
    const policy = opts.governedResources;
    if (!policy) return;
    const governed = audiences.find((resource) => isMissionGovernedResource(policy, resource));
    if (governed !== undefined) throw new errors.InvalidTarget(governedResourceRefusal(governed));
  }

  /**
   * The audiences an oidc-provider refresh will issue for, decided before
   * the refresh token is consumed: the request's `resource`, else the
   * refresh token's own resource indicator (`useGrantedResource` is always
   * true here). Mirrors lib/helpers/resolve_resource.js (oidc-provider
   * 9.10.0 L3-28), which runs after consumption (refresh_token.js L216-221).
   * A list is returned whole: oidc-provider refuses more than one resolved
   * resource, and this gate refuses first if any of them is governed.
   */
  function refreshAudiences(ctx: { oidc: { params?: unknown } }, rt: { resource?: unknown } | undefined): string[] {
    const requested = (ctx.oidc.params as { resource?: unknown } | undefined)?.resource;
    const named = requested !== undefined && requested !== "" ? requested : rt?.resource;
    if (typeof named === "string") return [named];
    return Array.isArray(named) ? named.filter((r): r is string => typeof r === "string") : [];
  }

  /**
   * @spec mission#issuance-gating — the Mission a token minted under
   * `grantId` is gated against, and how, resolved ONCE for both the save-time
   * gate (`extraTokenClaims`) and the refresh pre-check (`rotateRefreshToken`):
   *
   * - `counted: true` — the Mission's own approval grant (`kernel.findByGrant`):
   *   each derivation counts against its `derivation_limit`;
   * - `counted: false` — a durable-index hit that is neither an approval nor a
   *   delivery grant (a Dispatch handoff grant, whose single count was spent
   *   at its redemption): live state only, never counted.
   *
   * An approval grant the index resolves (its Mission's `grant_id` no longer
   * names it) still counts (#916): a Mission's binding never moves
   * (`kernel.bindGrant` is compare-and-set), and if it ever did, an approval
   * grant must not escape the derivation limit. A Dispatcher's delivery grant
   * (`dispatch-delivery`, #2095) counts as an approval grant does, so the
   * Dispatch and each re-minted delivery are one derivation at save.
   *
   * Undefined for a grant that was never Mission-bound. An index hit with no
   * Mission, or of a retired delegation kind, refuses (`missionForBoundGrant`).
   */
  function missionGateTarget(grantId: string): { record: MissionRecord; counted: boolean } | undefined {
    const record = kernel.findByGrant(grantId);
    if (record) return { record, counted: true };
    const indexed = missionForBoundGrant(grantId);
    if (!indexed) return undefined;
    const kind = kernel.missionBoundGrants.resolve(grantId)?.kind;
    return { record: indexed, counted: kind === "approval" || kind === "dispatch-delivery" };
  }

  /**
   * @spec mission#issuance-gating — the Mission gate for `target`, throwing
   * the kernel's {@link GateError}. `issue` is the authoritative save-time gate
   * (`gateDerivation`, which counts, or `gateActive`); `precheck` runs the
   * same checks with nothing counted (`checkDerivation`, or the same
   * `gateActive`). Both map through {@link missionGateRefusal}, so the wire
   * refusal is identical.
   */
  function missionGate(
    target: { record: MissionRecord; counted: boolean },
    mode: "issue" | "precheck",
    token?: object,
  ): MissionRecord {
    if (!target.counted) return kernel.gateActive(target.record.id);
    if (mode !== "issue") return kernel.checkDerivation(target.record.id);
    // @spec mission-base#lineage (#2095, D1411): a first-response mint under
    // a `none` Mission counts only while it still holds its claim.
    const fence = token ? firstDeliveryFences.get(token) : undefined;
    if (!fence) return kernel.gateDerivation(target.record.id);
    return kernel.gateDerivation(target.record.id, () => kernel.fenceFirstDelivery(fence.missionId, fence.channel, fence.claim));
  }

  /**
   * A {@link GateError} as the token endpoint's refusal
   * ({@link tokenEndpointGateRefusal}): `invalid_request` for a lifecycle
   * refusal on a Token Exchange, otherwise `invalid_grant`, with
   * `mission_error` where a value applies. `ctx` is the token request, the
   * refresh pre-check's included; a dependency refusal on a grant
   * {@link dependencyRefusal} classifies is answered by its kind (a known
   * kind `invalid_grant`, or `invalid_request` at a Token Exchange).
   */
  function missionGateRefusal(e: unknown, missionId: string, ctx?: unknown, observed?: MissionRecord): unknown {
    // @spec status#mission-lifecycle-endpoint ("Operations") (#1659, D771): a
    // due schedule whose transition could not be persisted fails closed as a
    // transient refusal, never as the pre-deadline state.
    if (e instanceof MissionStateUnavailableError) return sourceUnavailableError(e.message);
    // @spec mission-base#lineage (#2095, D1411): a first-response mint whose
    // claim another presentation took over counted and issued nothing.
    if (e instanceof FirstDeliveryClaimLostError) {
      return new errors.InvalidGrant("the Mission renews by nothing: another presentation holds its first token response");
    }
    // @spec mission-base#gating (#2095): an unreadable stored lifecycle is
    // never ended or answered as an ending here.
    if (e instanceof GateError && unreadableLifecycle(observed ?? kernel.observedRecord(missionId))) {
      return sourceUnavailableError("the Mission's stored lifecycle could not be read");
    }
    // @spec mission-base#gating. Only a consumed creation code can strand
    // its own approval. Never revoke an upstream Mission for a handoff.
    const request = (ctx as {
      oidc?: { params?: { grant_type?: string; code?: unknown }; entities?: { Grant?: { jti?: string } } };
    })?.oidc;
    if (!observed && e instanceof GateError && request?.params?.grant_type === "authorization_code" &&
        (LIFECYCLE_GATE_REASONS.has(e.reason) || e.reason === "derivation_cap_exhausted")) {
      const grant = request.entities?.Grant?.jti;
      if (grant && kernel.findByGrant(grant)?.id === missionId) {
        const prior = kernel.observedRecord(missionId);
        // @spec mission-base#gating (#2095): "consumes the code and,
        // atomically with consuming it, records the Mission `terminated`":
        // the code's retained spent bit commits in the termination's own
        // transaction. The provider's in-memory copy is consumed when the
        // response settles its hold.
        const code = request.params?.code;
        const ended = prior?.state === "terminated" ? prior : withTransaction(kernel.db, () => {
          const revoked = kernel.transition(missionId, "revoke");
          if (typeof code === "string") kernel.credentialAssociations.markSpent(credentialDigest(code));
          return revoked;
        });
        return new MissionGrantError(e.message, lifecycleMissionError(ended));
      }
    }
    // @spec runtime#input-authority-dependency (#2095, D1378 ruling 5): a
    // dependency refusal by its kind, the Mission unchanged.
    const dependency = dependencyRefusal(e, ctx);
    if (dependency) return dependency;
    // @spec mission-base#gating (#2095): at a first issuance through a code,
    // authority left empty is the request's refusal. It leaves the code
    // usable and the Mission unchanged.
    if (e instanceof GateError && isCodeRedemption(ctx)) {
      if (e.reason === "authority_contained" || e.reason === "authority_exhausted") {
        return requestLevelAuthorityRefusal(ctx, e.message);
      }
    }
    return e instanceof GateError
      ? tokenEndpointGateRefusal(
          e.reason,
          e.message,
          gateErrorToMissionError(e.reason, observed ?? kernel.observedRecord(missionId)),
          isTokenExchangeRequest(ctx),
        )
      : e;
  }

  /**
   * @spec mission#issuance-gating, status#legal-transitions (#914) — the
   * Refuse known inactive state before any rotation work. If state or
   * remaining capacity changes before issuance, the save-time gate
   * refuses and the rotation adapter drops its provisional successor.
   * `ctx` is the refresh request, so a dependency refusal is answered by
   * its kind (#2095).
   */
  function preCheckRefreshMissionState(grantId: string | undefined, ctx: unknown): void {
    if (!grantId) return;
    const target = missionGateTarget(grantId);
    if (!target) return;
    rotations.enable();
    try {
      missionGate(target, "precheck");
    } catch (e) {
      throw missionGateRefusal(e, target.record.id, ctx);
    }
  }

  /**
   * @spec mission-base#gating (#2095): the refusal of a refresh token or
   * code under `grantId` whose Mission has ended, as the gate gives it:
   * `invalid_grant` with `mission_error` (ended-mission-credentials.ts).
   * Resolved as the gate resolves it, with nothing counted. Undefined when
   * the grant resolves no Mission (a held approval that has not committed, a
   * retired delegation kind or an index hit with no Mission included), when
   * the Mission has not ended, and for every refusal that carries no
   * `mission_error`: a continuing one (`mission_refused`), a dependency
   * refusal, or an unreadable lifecycle.
   */
  function endedMissionRefusal(grantId: string, ctx: unknown): Error | undefined {
    let target: ReturnType<typeof missionGateTarget>;
    try {
      target = missionGateTarget(grantId);
    } catch {
      return undefined;
    }
    // Read without a gate call first, so a presentation under a Mission that
    // has not ended reaches the original handler with nothing checked twice.
    if (!target || kernel.observedRecord(target.record.id)?.state !== "terminated") return undefined;
    try {
      missionGate(target, "precheck");
      return undefined;
    } catch (e) {
      const refusal = missionGateRefusal(e, target.record.id, ctx);
      if (!(refusal instanceof MissionGrantError) || refusal.missionError === undefined) return undefined;
      const grant = (ctx as { oidc?: { params?: { grant_type?: unknown } } }).oidc?.params?.grant_type;
      return "mission_error" in refusalMembers(refusal.missionError, grant) ? refusal : undefined;
    }
  }

  /**
   * @spec mission#mission-bound-tokens — the Mission whose `expires_at` bounds
   * a credential saved under `grantId`, resolved the way issuance resolves it:
   * the Mission's own grant, then the durable bound-grant index (which refuses
   * an index hit whose Mission is gone, or of a retired delegation kind).
   * Undefined for a grant that was never Mission-bound.
   */
  function missionForGrant(grantId: string | undefined): MissionRecord | undefined {
    if (!grantId) return undefined;
    const record = kernel.findByGrant(grantId);
    if (record) return record;
    return missionForBoundGrant(grantId);
  }

  /**
   * @spec mission#mission-bound-tokens — "A credential the Mission Issuer
   * derives MUST have an `exp` that does not exceed the Mission's
   * `expires_at`." The lifetime of a credential saved under a Mission-bound
   * grant is the configured lifetime or the Mission's remaining whole seconds,
   * whichever is shorter; with `untilExpiry`, the Mission's remaining whole
   * seconds alone. A non-Mission grant keeps `configured` unchanged.
   *
   * oidc-provider evaluates a token's lifetime BEFORE `extraTokenClaims` runs
   * the state gate (lib/models/formats/opaque.js 9.10.0 L28 before L39), and
   * saves a rotated refresh token before the access token is gated (the
   * refresh_token grant, L168 before L216). So this hook is reached for a
   * Mission at or past `expires_at`, and it never returns a 0 or negative
   * lifetime: it runs the state gate itself, which commits the expiry and
   * refuses exactly as the gate does. A Mission still active with under one
   * second left is refused rather than given a token that outlives it, with
   * neither Mission member ({@link lifetimeRefusal}, D1384 G).
   *
   * `surface` selects the refusal's error vocabulary. A token-endpoint mint
   * refuses `invalid_grant` (with `mission_error`), and a Token Exchange mint
   * `invalid_request` (with `mission_error`; @spec mission#issuance-gating,
   * #1154). The authorization code is
   * minted at the authorization endpoint's resume, whose response RFC 6749
   * Section 4.1.2.1 defines without `invalid_grant`, so it refuses
   * `access_denied` (@spec mission#error-mapping: an authorization decision
   * refused by AS policy). `ctx`, the token request, answers a dependency
   * refusal by its kind ({@link dependencyRefusal}).
   */
  function clampToMission(
    configured: number,
    grantId: string | undefined,
    surface: "token-endpoint" | "token-exchange" | "authorization-endpoint" = "token-endpoint",
    ctx?: unknown,
    untilExpiry = false,
  ): number {
    const authorization = surface === "authorization-endpoint";
    const exchange = surface === "token-exchange";
    const expiring = (): Error =>
      authorization
        ? new errors.AccessDenied("the Mission expires before the authorization can complete")
        : tokenEndpointGateRefusal(
            "mission_expired",
            "the Mission expires before a credential can be issued",
            "expired",
            exchange,
          );
    // @spec mission#approval-event (step 7) (#1863, D1001): a code under a
    // held approval grant is saved before its Mission exists, and commits it.
    // It is clamped to the `expires_at` that commit establishes, which is no
    // earlier than the one the held decision would establish now. A held
    // grant with no live hold resolves below, and refuses.
    const held = authorization && grantId ? approvalHolds.pending(grantId) : undefined;
    if (held) {
      const remaining = Math.floor((Date.parse(approvalHolds.prospectiveExpiresAt(held)) - Date.now()) / 1000);
      if (remaining >= 1) return Math.min(configured, remaining);
      throw expiring();
    }
    let record: MissionRecord | undefined;
    try {
      record = missionForGrant(grantId);
    } catch (e) {
      if (authorization && e instanceof errors.InvalidGrant) {
        // A held approval grant with no live hold names no Mission: its
        // decision lapsed, or was refused, before any Mission existed.
        throw new errors.AccessDenied(
          grantId && kernel.missionBoundGrants.heldApproval(grantId)
            ? "the approval decision is no longer pending"
            : "the Mission is not available",
        );
      }
      throw e;
    }
    if (!record) return configured;
    const remaining = Math.floor((Date.parse(record.expires_at) - Date.now()) / 1000);
    if (remaining >= 1) return untilExpiry ? remaining : Math.min(configured, remaining);
    // @spec mission-base#gating (#2095): the gate runs from here.
    markGateRan(ctx);
    try {
      kernel.gateActive(record.id);
    } catch (e) {
      if (e instanceof GateError) {
        if (authorization) {
          throw e.reason === "mission_expired" ? expiring() : new errors.AccessDenied("the Mission is not active");
        }
        // @spec runtime#input-authority-dependency (#2095): as at the gate.
        const dependency = dependencyRefusal(e, ctx);
        if (dependency) throw dependency;
        throw tokenEndpointGateRefusal(
          e.reason,
          e.message,
          gateErrorToMissionError(e.reason, kernel.observedRecord(record.id)),
          exchange,
        );
      }
      if (e instanceof MissionStateUnavailableError) throw sourceUnavailableError(e.message);
      throw e;
    }
    // @spec mission#mission-bound-tokens (D1384 G): still active, so no
    // lifetime fits; the authorization endpoint's resume answers access_denied.
    if (authorization) throw expiring();
    throw lifetimeRefusal(exchange, ctx);
  }

  /**
   * @spec issuance-grant#effective-set-projection (#617 review 1) — project
   * through the source, mapping the TRANSIENT class to
   * `temporarily_unavailable` (HTTP 503) rather than letting it read as a
   * collapse. A source outage says nothing about the credential's authority.
   */
  function projectMissionRar(
    record: MissionRecord,
    rar: AuthorityEntry[],
  ): { projected: AuthorityEntry[]; collapsed: boolean } {
    try {
      return projectRarThroughMission(authoritySource, record, rar, kernel.narrowingDeclaration());
    } catch (e) {
      if (e instanceof SourceUnavailableError) throw sourceUnavailableError(e.message);
      throw e;
    }
  }

  /**
   * @spec issuance-grant#effective-set-projection (#617 review 1) — resolve
   * the authority source for a grant BEFORE oidc-provider consumes anything,
   * so a transient outage refuses without spending the presented credential.
   * The resolved set is deliberately discarded: this is the availability
   * resolution, and the value is re-resolved at projection time (the source
   * owns its own staleness bound). A grant that resolves to no Mission has no
   * source to consult.
   */
  const probeAuthoritySource = (grantId?: string): void => {
    if (!grantId) return;
    const record = kernel.findByGrant(grantId);
    if (!record) return;
    try {
      authoritySource.effectiveAuthoritySet(record);
    } catch (e) {
      if (e instanceof SourceUnavailableError) throw sourceUnavailableError(e.message);
      throw e;
    }
  };

  // The tokens whose `scope` the projection decided, so the JWT customizer
  // below applies exactly that decision (and refuses any Mission-bound token
  // that did not pass through it), with the `scope` value the token response
  // reports for each (OIDC values granted plus the projected ones).
  const projectedTokens = new WeakSet<object>();
  const responseScopes = new WeakMap<object, string | undefined>();

  /**
   * @spec mission#scope-projection — THE shared projection for every
   * Mission-bound access token oidc-provider mints (authorization code,
   * refresh, Token Exchange families, deferred, child jwt-bearer, dispatch,
   * expansion). Runs from extraTokenClaims BEFORE the state and derivation
   * gates, so a refusal consumes no derivation, and is evaluated against the
   * mapping current at this issuance (no version pin: a changed mapping is
   * not by itself stale). Resolves the token's audience (step 1) and the
   * mapping (step 2), applies the subset condition (step 3) over the token's
   * own carried `authorization_details`, omits `scope` for an
   * `authorization_details` target (step 4), narrows to the requested
   * values, and refuses per the core's error mapping: `invalid_target` for
   * an unknown mapping or no safe projection, `invalid_scope` for an
   * explicitly requested value the issuance cannot grant. The decided value
   * replaces whatever oidc-provider computed on `token.scope`, so the JWT
   * claim (the customizer) carries it, and the token response reports the
   * granted values (the response middleware below).
   *
   * @spec mission#token-response, mission#error-mapping (#1503 finding 7,
   * D733): the fail-closed backstop of the audience-specific projection.
   * Every mint path computes its carried entries with
   * {@link audienceCarriedEntries} before it builds the token; a token that
   * still carries an entry one of its audiences is not an original approved
   * audience of is refused `invalid_target` ({@link unapprovedCarriage}),
   * never issued. `record` is the Mission the token is issued under; the
   * check reads its retained audiences, never the mapping current now.
   */
  function projectMissionBoundScope(
    ctx: unknown,
    token: {
      rar?: unknown;
      scope?: string | undefined;
      resourceServer?: { audience?: unknown };
    },
    record: MissionRecord,
  ): void {
    if (delegationHandles.has(token)) {
      // @spec mission#scope-projection step 4: a delegation handle's consumer
      // is this AS's own delegation exchange, which reads
      // `authorization_details`: no `scope` is emitted (#1157).
      token.scope = undefined;
      projectedTokens.add(token);
      responseScopes.set(token, undefined);
      return;
    }
    const aud = token.resourceServer?.audience;
    const audiences = typeof aud === "string" ? [aud] : Array.isArray(aud) ? (aud as string[]) : [];
    const carried = Array.isArray(token.rar) ? token.rar : [];
    const outsideIntent = intentAudienceRefusal(record, audiences);
    if (outsideIntent) throw new errors.InvalidTarget(outsideIntent);
    const unapproved = unapprovedCarriage(
      audienceReferences(record.authority_set, record.approved_audiences),
      audiences,
      carried,
      kernel.deploymentTypes(),
    );
    if (unapproved) throw new errors.InvalidTarget(unapproved);
    const { emitted, granted } = decideMissionScope(ctx, audiences, carried);
    token.scope = emitted.length ? emitted.join(" ") : undefined;
    projectedTokens.add(token);
    responseScopes.set(token, granted.length ? granted.join(" ") : undefined);
  }

  /**
   * @spec mission#scope-projection — the scope decision itself, shared by the
   * save-time projection and the refresh pre-check so the two cannot differ:
   * the projected resource values (`emitted`) and everything granted
   * (`granted`: the OIDC values plus `emitted`), or a thrown refusal. A
   * refresh omitting `scope` inherits the refresh token's granted scope; when
   * the current mapping no longer grants some of it (a changed mode, or a
   * value no longer safe), the narrowed grant is issued only while it still
   * holds a scope value the response can report, and refused `invalid_scope`
   * when it would hold none (RFC 6749 Section 3.3: a changed grant is
   * reported, and there is no empty scope).
   */
  function decideMissionScope(
    ctx: unknown,
    audiences: readonly string[],
    entries: readonly unknown[],
  ): { emitted: string[]; granted: string[] } {
    const request = missionScopeRequest(ctx);
    if (!request.oidcGrantable && request.oidc.length) {
      throw new errors.InvalidScope(
        `requested scope value ${request.oidc[0]} cannot be granted on this grant`,
        request.oidc[0] as string,
      );
    }
    const outcome = projectScope({
      mapping: opts.scopeProjection,
      audiences,
      entries,
      projectionDeclared: (type) => opts.kernel.projectionDeclared(type),
      ...(request.requested ? { requested: request.requested } : {}),
    });
    if (outcome.outcome === "refuse") throw scopeProjectionError(outcome);
    const emitted = outcome.outcome === "emit" ? outcome.values : [];
    const granted = [...request.oidcGranted, ...emitted];
    // @spec mission#scope-projection (#2095, design-q2 L6): a lineage's
    // refresh token records the values every resource of its authority
    // projects to (lineageScope), so a refresh naming one resource inherits
    // values another resource holds. Those are not this token's to grant or
    // report, so the refusal counts only an inherited value the current
    // mapping maps at no other resource of the refresh token's own
    // `resource`.
    const elsewhere = new Set(
      request.refreshResources
        .filter((resource) => !audiences.includes(resource))
        .flatMap((resource) => {
          const mapped = opts.scopeProjection?.audiences[resource];
          return mapped && "scopes" in mapped ? Object.keys(mapped.scopes) : [];
        }),
    );
    if (request.inherited.some((value) => !elsewhere.has(value)) && !granted.length) {
      throw scopeProjectionError({
        outcome: "refuse",
        error: "invalid_scope",
        reason: `the inherited scope ${request.inherited.join(" ")} can no longer be granted`,
      });
    }
    return { emitted, granted };
  }

  /**
   * @spec mission#scope-projection — what the current request names or
   * inherits as `scope`, split into OIDC values (their own semantics,
   * unaffected by the projection) and resource values (projected). A request
   * `scope` naming resource values is explicit; a code carries the resource
   * values its authorization request named (explicit), and so does a device
   * code (@spec device-authorization#request). A refresh inherits the
   * refresh token's granted scope (RFC 6749 Section 6, not explicit) only when
   * it omits `scope`; a refresh naming only OIDC values explicitly asks for no
   * resource value. Only the code, device code and refresh grants issue OIDC
   * artifacts.
   */
  function missionScopeRequest(ctx: unknown): {
    requested?: RequestedScope;
    oidc: string[];
    oidcGranted: string[];
    oidcGrantable: boolean;
    /** The granted scope a refresh omitting `scope` inherits (empty otherwise). */
    inherited: string[];
    /** A refresh's refresh token `resource` (empty otherwise). */
    refreshResources: string[];
  } {
    const oidc = (ctx as { oidc?: { params?: Record<string, unknown>; entities?: Record<string, unknown> } })
      .oidc;
    const params = oidc?.params ?? {};
    const entities = (oidc?.entities ?? {}) as {
      AuthorizationCode?: { scope?: string };
      DeviceCode?: { scope?: string };
      RefreshToken?: { scope?: string; resource?: unknown };
      Grant?: { getOIDCScope(): string };
    };
    const grantType = params.grant_type;
    const codeGrant =
      grantType === "authorization_code"
        ? entities.AuthorizationCode
        : grantType === DEVICE_CODE_GRANT_TYPE
          ? entities.DeviceCode
          : undefined;
    const oidcGrantable =
      grantType === "authorization_code" || grantType === DEVICE_CODE_GRANT_TYPE || grantType === "refresh_token";
    const explicit = splitScope(params.scope);
    let requested: RequestedScope | undefined;
    let oidcValues = explicit.oidc;
    let inherited: string[] = [];
    if (grantType === "refresh_token" && typeof params.scope === "string") {
      requested = { values: explicit.resource, explicit: true };
    } else if (explicit.resource.length) {
      requested = { values: explicit.resource, explicit: true };
    } else if (grantType === "authorization_code" || grantType === DEVICE_CODE_GRANT_TYPE) {
      const code = splitScope(codeGrant?.scope);
      if (code.resource.length) requested = { values: code.resource, explicit: true };
      if (typeof params.scope !== "string") oidcValues = code.oidc;
    } else if (grantType === "refresh_token") {
      const rt = splitScope(entities.RefreshToken?.scope);
      requested = { values: rt.resource, explicit: false };
      oidcValues = rt.oidc;
      inherited = [...rt.oidc, ...rt.resource];
    }
    const held = new Set((entities.Grant?.getOIDCScope() ?? "").split(" ").filter(Boolean));
    return {
      ...(requested ? { requested } : {}),
      oidc: explicit.oidc,
      oidcGranted: oidcGrantable ? oidcValues.filter((v) => held.has(v)) : [],
      oidcGrantable,
      inherited,
      refreshResources:
        grantType === "refresh_token"
          ? [entities.RefreshToken?.resource]
              .flat()
              .filter((resource): resource is string => typeof resource === "string")
          : [],
    };
  }

  /**
   * @spec mission#scope-projection, mission#refresh-preservation — the
   * refresh pre-check. oidc-provider's refresh_token grant calls
   * `rotateRefreshToken` after client authentication, the refresh token's
   * own client, expiry, sender-constraint and reuse checks, and the grant
   * lookup, and BEFORE it consumes or rotates the token
   * (lib/actions/grants/refresh_token.js 9.10.0 L60-133 then L137). The
   * projection is decided here with the same inputs the access token's save
   * will use, so a refusal caused solely by the projection leaves the
   * refresh token and its grant valid. `rar` is the set the access token
   * will carry, as {@link preCheckRefreshRar} decided it; where the refreshed
   * authority does not resolve, that failure is left to the ordinary path
   * and this is not called.
   */
  function preCheckRefreshProjection(ctx: unknown, rar: unknown): void {
    const c = ctx as {
      oidc: {
        params: Record<string, unknown>;
        entities: { RefreshToken?: { grantId?: string; resource?: unknown }; Grant?: { jti?: string; rar?: unknown } };
      };
    };
    const rt = c.oidc.entities.RefreshToken;
    const grant = c.oidc.entities.Grant;
    if (!rt?.grantId || !grant) return;
    const bound =
      kernel.findByGrant(rt.grantId) !== undefined ||
      kernel.missionBoundGrants.resolve(rt.grantId) !== undefined;
    if (!bound) return; // an ordinary OAuth grant: no projection applies
    const resource =
      typeof c.oidc.params.resource === "string" ? c.oidc.params.resource : rt.resource;
    if (typeof resource !== "string") return;
    // @spec mission#token-response, mission#error-mapping (#1503 finding 7,
    // #1604 review, D733 ruling 3): the audience-specific projection is
    // decided here, before consumption, by the same function and over the
    // same Mission the access token's rar hook uses, so its refusal never
    // spends a rotating refresh token; the scope projection then runs over
    // the entries the token will carry.
    const target = missionGateTarget(rt.grantId);
    const carried = target
      ? audienceCarriedEntries(
          target.record,
          [resource],
          Array.isArray(rar) ? rar : [],
          namesRequestedRar(ctx),
          kernel.deploymentTypes(),
        )
      : Array.isArray(rar)
        ? rar
        : [];
    decideMissionScope(ctx, [resource], carried);
  }

  /**
   * @spec mission#subset, mission#remediation-grains, mission#error-mapping,
   * mission#refresh-tokens (#1303, #1503): a token request's
   * `authorization_details` (Section 6 of RFC 9396) narrows the issued token.
   * `ceiling` is what the grant carries as the effective set narrows it
   * ({@link rarThroughEffectiveSet}); with no request the token carries the
   * ceiling. A requested entry that is not a subset of the ceiling under its
   * type's relation is refused `invalid_authorization_details`, never silently
   * re-narrowed. An admitted request issues the requested entries projected
   * through the ceiling, which keeps the ceiling's capability-source
   * provenance. The projection drops a pairing it cannot prove (a
   * `capability_sources` binding the ceiling does not record, a `max_amount`
   * that is not a decimal), so an admitted entry can fail to come out whole;
   * issuing the rest would be a narrower set than the one requested, so that
   * request is refused too. The refresh token keeps the grant, so a later
   * refresh may ask for the whole ceiling again. An empty array names nothing,
   * as in oidc-provider's checkRar.
   */
  function narrowToRequestedRar(ctx: unknown, ceiling: unknown): unknown {
    const raw = (ctx as { oidc: { params: Record<string, unknown> } }).oidc.params.authorization_details;
    if (typeof raw !== "string") return ceiling;
    const requested = JSON.parse(raw) as AuthorityEntry[];
    if (!Array.isArray(requested) || requested.length === 0) return ceiling;
    const granted = Array.isArray(ceiling) ? (ceiling as AuthorityEntry[]) : [];
    // Every requested entry is within the grant and issued whole, or the
    // request is refused (#1508, #1513).
    // @spec resource-access#qualified-narrowing (#1377, D1025): within the
    // grant under the declared `narrowing`, and only by equality where it is
    // not permitted for the pair.
    // @spec mission-base#subset (Stage 3 W1a, D1424): an entry of a
    // deployment-defined type is within the grant, and issued as it stands,
    // under its own type's relation.
    const types = opts.kernel.deploymentTypes();
    if (
      !isSubsetSetUnderIgnoringCapabilitySources(opts.kernel.narrowingDeclaration(), requested, granted) ||
      !issuedWhole(requested, granted, types)
    ) {
      throw new InvalidAuthorizationDetails("requested authorization_details are not within the authority of the grant");
    }
    return projectThroughEffective(requested, granted, types);
  }

  /**
   * @spec mission#token-response (#1503 finding 7, D733 ruling 1): the
   * code and refresh tokens' entries, limited to those whose original
   * approved audience includes the token's audience
   * ({@link audienceCarriedEntries}). `rar` is the effective set already
   * narrowed to a requested `authorization_details`; a grant that resolves no
   * Mission passes through.
   */
  /**
   * @spec intent#ceiling (Audiences): refuses `invalid_target` a resource
   * token for an Intent-bound Mission whose audience is not among the
   * Intent's recorded `target_resources` ({@link intentAudienceRefusal}).
   * A grant that resolves no Mission passes through.
   */
  function refuseOutsideIntentAudience(grantId: string | undefined, resourceServer: { audience?: unknown } | undefined): void {
    const target = grantId ? missionGateTarget(grantId) : undefined;
    if (!target) return;
    const aud = resourceServer?.audience;
    const audiences = typeof aud === "string" ? [aud] : Array.isArray(aud) ? (aud as string[]) : [];
    const refusal = intentAudienceRefusal(target.record, audiences);
    if (refusal) throw new errors.InvalidTarget(refusal);
  }

  function rarForAudience(ctx: unknown, resourceServer: { audience?: unknown } | undefined, rar: unknown): unknown {
    const grantId = (ctx as { oidc: { grant?: { jti?: string } } }).oidc.grant?.jti;
    const target = grantId ? missionGateTarget(grantId) : undefined;
    if (!target || !Array.isArray(rar)) return rar;
    const aud = resourceServer?.audience;
    const audiences = typeof aud === "string" ? [aud] : Array.isArray(aud) ? (aud as string[]) : [];
    return audienceCarriedEntries(target.record, audiences, rar, namesRequestedRar(ctx), kernel.deploymentTypes());
  }

  /**
   * @spec mission#subset, mission#error-mapping (#1303) — the refresh
   * pre-check for a requested `authorization_details`. oidc-provider's refresh
   * grant validates the parameter (checkRar, lib/actions/grants/refresh_token.js
   * 9.10.0 L190) and calls rarForRefreshTokenResponse (L212) only after it has
   * consumed the presented token and saved its successor (L136-167). A refusal
   * there spends a rotating lineage: the successor never reaches the client,
   * and a retry with the presented token is reuse, which revokes the grant.
   * This runs checkRar's checks (lib/shared/check_rar.js 9.10.0, same order,
   * same errors, then the type's own `validate`) and the subset decision
   * before consumption. It returns the grant's `ceiling` and the set the
   * access token will carry (`issued`), which the projection pre-check
   * decides over; undefined where the grant's authority does not resolve,
   * a failure left to the ordinary path. A projection that leaves the
   * credential nothing it may carry (fully contained, or modified where the
   * narrowing declaration does not permit it; #1377, D1025) refuses
   * `invalid_grant` here, before consumption, not after it.
   */
  function preCheckRefreshRar(ctx: unknown): { ceiling: unknown; issued: unknown } | undefined {
    const c = ctx as {
      oidc: {
        params: Record<string, unknown>;
        client?: { authorizationDetailsTypes?: string[] };
        entities: { Grant?: { jti?: string; rar?: unknown } };
      };
    };
    const raw = c.oidc.params.authorization_details;
    if (raw !== undefined) checkRequestedRar(ctx, raw, c.oidc.client);
    let ceiling: unknown;
    try {
      ceiling = rarThroughEffectiveSet(c.oidc.entities.Grant);
    } catch (e) {
      if (e instanceof errors.InvalidGrant) throw e;
      return undefined;
    }
    return { ceiling, issued: narrowToRequestedRar(ctx, ceiling) };
  }

  /** checkRar's own checks of a token request's `authorization_details` (lib/shared/check_rar.js 9.10.0). */
  function checkRequestedRar(ctx: unknown, raw: unknown, client: { authorizationDetailsTypes?: string[] } | undefined): void {
    let details: unknown;
    try {
      details = JSON.parse(String(raw));
    } catch {
      throw new errors.InvalidRequest("could not parse the authorization_details parameter JSON");
    }
    if (!Array.isArray(details)) {
      throw new errors.InvalidRequest("authorization_details parameter should be a JSON array");
    }
    // The configured types, read at call time (the configuration below).
    const types = (configuration.features as unknown as {
      richAuthorizationRequests: {
        types: Record<string, { validate(ctx: unknown, detail: unknown, client: unknown): void }>;
      };
    }).richAuthorizationRequests.types;
    details.forEach((detail: unknown, i) => {
      if (!detail || typeof detail !== "object" || Array.isArray(detail)) {
        throw new errors.InvalidRequest("authorization_details parameter members should be a JSON object");
      }
      const d = detail as Record<string, unknown> & { type: string };
      // @spec mission#other-types (D1494): the type rule a template ceiling's
      // checks read too (entryTypeViolation), a type supported where it has a
      // configuration here, as in checkRar. Its own configuration only
      // (D1497): a name the object prototype carries is no type.
      const typeRefusal = entryTypeViolation(d, (type) => Object.hasOwn(types, type));
      if (typeRefusal !== undefined) {
        throw new InvalidAuthorizationDetails(`${typeRefusal} (authorization details index ${i})`);
      }
      const config = (Object.hasOwn(types, d.type) ? types[d.type] : undefined) as (typeof types)[string];
      if (client?.authorizationDetailsTypes?.includes(d.type) === false) {
        throw new InvalidAuthorizationDetails(`authorization details type '${d.type}' is not allowed for this client`);
      }
      for (const field of ["locations", "actions", "datatypes", "privileges"]) {
        const v = d[field];
        if (field in d && (!Array.isArray(v) || v.some((x) => typeof x !== "string" || !x.length))) {
          throw new InvalidAuthorizationDetails(`'${field}' must be an array of non-empty strings (authorization details index ${i})`);
        }
      }
      if ("identifier" in d && (typeof d.identifier !== "string" || !d.identifier.length)) {
        throw new InvalidAuthorizationDetails(`'identifier' must be a non-empty string (authorization details index ${i})`);
      }
      config.validate(ctx, detail, client);
    });
  }

  /**
   * @spec mission#submission-processing (#1411): checkRar's checks of a
   * pushed Mission submission's `authorization_details` (lib/shared/
   * check_rar.js 9.10.0), run as step 3 of the Submission Processing Order,
   * after the envelope and the Intent. The PAR intake (par-intake.ts) kept
   * the proposal from the provider's own checkRar, which runs before the
   * `extraParams` validators. An empty array is no proposal, as there.
   */
  function checkPushedRar(ctx: unknown, params: Record<string, unknown>, client: { authorizationDetailsTypes?: string[] } | undefined): void {
    const responseType = typeof params.response_type === "string" ? params.response_type.split(" ") : undefined;
    if (responseType?.includes("code") === false || responseType?.includes("token") || params.response_type === "none") {
      throw new errors.InvalidRequest("authorization_details parameter is not supported for this response_type");
    }
    let details: unknown;
    try {
      details = JSON.parse(String(params.authorization_details));
    } catch {
      throw new errors.InvalidRequest("could not parse the authorization_details parameter JSON");
    }
    if (Array.isArray(details) && details.length === 0) {
      params.authorization_details = undefined;
      return;
    }
    checkRequestedRar(ctx, params.authorization_details, client);
  }

  /**
   * @spec mission#authority-proposal, mission#downgrade-by-omission: the
   * AS-side anti-downgrade rule every supported type's `validate` applies
   * first (stated at the `mission_resource_access` entry below): a client
   * registered Mission-governed is refused invalid_request when its
   * authorization request carries authorization_details without
   * mission_intent.
   * @spec mission#mission-governed, mission-base#requesting (#2095, D1415):
   * a base-only Mission request is no exception. A governed client's
   * request lacking `mission_intent` is refused under every configuration,
   * so a configuration that accepts base-only requests never lets a governed
   * client drop its Intent; and the base-only configuration, which ignores
   * `mission_intent`, refuses every such request of a governed client, since
   * it cannot bind the Intent that client must carry.
   */
  function refuseGovernedWithoutIntent(ctx: unknown, client: unknown): void {
    const oidc = (ctx as unknown as { oidc: { params: Record<string, unknown>; route?: string } }).oidc;
    const governed = (client as unknown as { mission_governed?: unknown }).mission_governed === true;
    const authorizationRoute =
      oidc.route === "pushed_authorization_request" || oidc.route === "authorization" || oidc.route === "resume";
    if (governed && authorizationRoute && (oidc.params.mission_intent === undefined || !implementsLayers(layersOf(opts)))) {
      throw new errors.InvalidRequest(
        "client is Mission-governed: authorization_details is accepted only as a proposal alongside mission_intent",
      );
    }
  }

  /**
   * @spec mission#other-types, mission#proposal-validation (#2019): each
   * deployment-defined type the kernel supports, checked against its own
   * documented definition, so checkRar admits it, it is listed in
   * `authorization_details_types_supported`, and a failing entry is refused
   * invalid_authorization_details.
   */
  const deploymentRarTypes = Object.fromEntries(
    Object.entries(kernel.deploymentTypes() ?? {}).map(([type, definition]) => [
      type,
      {
        validate: (ctx: unknown, detail: unknown, client: unknown) => {
          refuseGovernedWithoutIntent(ctx, client);
          const violation = definition.validate(detail as Record<string, unknown>, writtenNumbersOf(ctx, detail));
          if (violation) throw new InvalidAuthorizationDetails(violation);
        },
      },
    ]),
  );

  /**
   * @spec mission-base#subset (Stage 3 W1a RC3, D1424): how the request's
   * `authorization_details` text wrote `detail`'s numbers, for its type's
   * definition, which checkRar calls with the parsed value alone. The text's
   * entries equal to `detail` as parsed are read together, so a number any of
   * them rounded counts. Text the strict reader cannot read yields every
   * entry's numbers as rounded at the root, which a definition reading them
   * refuses.
   */
  function writtenNumbersOf(ctx: unknown, detail: unknown): WrittenNumbers {
    const text = (ctx as { oidc?: { params?: Record<string, unknown> } } | undefined)?.oidc?.params?.authorization_details;
    if (typeof text !== "string") return { roundedIntegers: new Set() };
    let entries: unknown;
    try {
      entries = JSON.parse(text);
    } catch {
      return { roundedIntegers: new Set() };
    }
    if (!Array.isArray(entries)) return { roundedIntegers: new Set() };
    const rounded = roundedIntegersByEntry(text);
    if (!rounded) return { roundedIntegers: new Set([""]) };
    const same = JSON.stringify(detail);
    const roundedIntegers = new Set<string>();
    for (const [i, entry] of entries.entries()) {
      if (JSON.stringify(entry) === same) for (const at of rounded[i] ?? []) roundedIntegers.add(at);
    }
    return { roundedIntegers };
  }

  const configuration: Configuration = {
    // @spec mission#approval-event (step 7) (#1863, D1001): oidc-provider's
    // in-memory storage for every model, its authorization codes fenced so a
    // held approval commits when, and only when, its code is stored
    // (approval-hold.ts).
    // @spec mission-base#approval (#2095): an interaction the resume consumed
    // is never stored again (decision-outcome.ts).
    adapter: consumedInteractionGuard(
      missionProviderAdapter({
        rotations,
        credentials: endedCredentials,
        kernel,
        holds: approvalHolds,
        provider: () => {
          if (!built) throw new Error("the provider is not built yet");
          return built;
        },
      }),
    ),
    clients: clients as never,
    jwks: opts.jwks as never,
    // @spec mission#scope-projection — the OIDC vocabulary only (the prior
    // list less the synthetic "payments"): a resource `scope` value is the
    // scope projection's, never a provider scope.
    scopes: ["openid", "profile", "email"],
    // OIDC claims by scope, sourced from the identity store; put them in the
    // id_token itself (not only at userinfo) so the token carries the subject's
    // identity for the demo. `sub` is always present.
    claims: { profile: ["name", "preferred_username"], email: ["email"] },
    conformIdTokenClaims: false,
    issueRefreshToken: async (ctx, client, source) => {
      // @spec mission-base#token-response, mission-base#lineage (#2095,
      // D1409): under a Mission the form recorded at its creation decides,
      // never the client's current registration. A `refresh` Mission's first
      // response carries a refresh token; a Mission of any other form gets
      // none. A grant that resolves no Mission keeps the registration's rule.
      const grantId = (source as { grantId?: unknown }).grantId;
      let missionId: string | undefined;
      try {
        missionId = typeof grantId === "string" ? missionGateTarget(grantId)?.record.id : undefined;
      } catch {
        return false;
      }
      if (missionId !== undefined ? kernel.renewalOf(missionId)?.form !== "refresh" : !client.grantTypeAllowed("refresh_token")) {
        return false;
      }
      // @spec mission#scope-projection — the refresh token records the scope
      // actually granted (the code's OIDC values plus the projected ones), so
      // a later refresh naming a subset is checked against it, and one
      // naming nothing inherits it (RFC 6749 Section 6).
      const at = (ctx.oidc.entities as { AccessToken?: object }).AccessToken;
      const s = source as { scope?: string | undefined };
      if (at && projectedTokens.has(at)) {
        const projected = splitScope((at as { scope?: string }).scope).resource;
        const kept = splitScope(s.scope).oidc;
        const recorded = [...kept, ...projected];
        s.scope = recorded.length ? recorded.join(" ") : undefined;
      }
      return true;
    },
    // @spec mission#approval-authentication (#826): a headless approval's
    // code has no End-User session to bind to (its resume session is torn
    // down, see the headless-resume middleware), so it and the tokens it
    // yields are not session-bound. Owner ruling D1379 (4): a Mission is an
    // approval independent of the browser session, so a code or device code
    // on a Mission-bound grant is not session-bound either. oidc-provider
    // then marks the session's authorization for the client `persistsLogout`
    // (helpers/process_response_types.js, device_user_flow_response.js,
    // 9.10.0), and logout neither expires the Mission's tokens nor revokes
    // its grant. Otherwise oidc-provider's default.
    expiresWithSession: async (ctx, code) => {
      if ((ctx.oidc.result as Record<string, unknown> | undefined)?.[HEADLESS_APPROVAL_RESULT] === true) return false;
      const grantId = (code as { grantId?: unknown }).grantId;
      if (typeof grantId === "string" && knownMissionBound(grantId)) return false;
      return !code.scopes.has("offline_access");
    },
    pkce: { required: () => true },
    // @spec mission#submission-via-par (#1503): the one Request Object
    // signing algorithm (features.requestObjects below); every other
    // algorithm list keeps the provider's default. The provider's keystore
    // holds the access-token key alone (#831 role binding), so it signs no
    // ID Token or other JWT under another role's key, and a client registered
    // for another algorithm is refused.
    enabledJWA: { requestObjectSigningAlgValues: ["ES256"] },
    // @spec mission-base#approval, commitments#approval-event (#2095): every
    // provider cookie is signed and verified under the deployment's keys
    // (AdapterOptions.cookieKeys) or this build's own.
    cookies: {
      keys: cookieKeys(opts.cookieKeys),
      short: { ...SIGNED_COOKIE_OPTIONS },
      long: { ...SIGNED_COOKIE_OPTIONS },
    },
    interactions: {
      url: (_ctx, interaction) => `/interaction/${interaction.uid}`,
      // @spec mission#approval-event (#1247), device-authorization#approval
      // (#1202): a Mission submission always reaches its own approval
      // interaction, whatever Grant the session already holds, on the
      // authorization-code flow and the device flow alike.
      policy: missionInteractionPolicy(layersOf(opts)),
    },
    // @spec mission#grant-binding-resolution (#1259): a request carrying no
    // `mission_intent` never reuses a Mission-bound grant.
    loadExistingGrant: (ctx) => loadReusableGrant(ctx, knownMissionBound, layersOf(opts)),
    // @spec mission#downgrade-by-omission — the per-client Mission-governance
    // flag (a deployment MAY register a client as Mission-governed). Declared so
    // oidc-provider retains it on the client registration; read by the RAR
    // validate hook below to refuse a governed client's authorization
    // request that carries authorization_details without mission_intent.
    extraClientMetadata: { properties: ["mission_governed", "required_intent_evidence_types"] },
    findAccount: accountFinder(opts.knownSubjects) as never,
    features: {
      // We serve our own approval interaction (the mission-kernel adapter).
      devInteractions: { enabled: false },
      // @spec #831 B2: admits the verify-only keys for the access-token
      // role's overlap generations (VerifyOnlySigningKey) in `jwks`.
      externalSigningSupport: { enabled: true, ack: "experimental-01" },
      pushedAuthorizationRequests: { enabled: true, requirePushedAuthorizationRequests: true },
      // @spec mission#submission-via-par (#1503): the second carriage of the
      // Submission envelope, a `mission_intent` claim in a signed Request
      // Object (RFC 9101) pushed through PAR. Signed only: `enabledJWA` above
      // accepts the ES256 every registered client already signs its client
      // assertion with, verified against the client's registered JWKS, so an
      // unsigned (`alg` none) object fails the provider's algorithm check
      // with invalid_request_object. requireSignedRequestObject stays off, so
      // the form-encoded carriage stays available. The hook (par-intake.ts)
      // keeps the device authorization endpoint refusing a Request Object.
      // @spec mission#submission-processing (#1512): the hook runs before
      // the provider's RAR check, so it validates a carried Submission
      // envelope and its Intent (steps 1 and 2), including each evidence
      // entry's structure and size (step 1), before a proposal inside the
      // object is checked (step 3); evidence type dispatch waits for step 6.
      requestObjects: {
        enabled: true,
        requireSignedRequestObject: false,
        // @spec mission-base#requesting (#2095, D1415): where no Mission
        // Intent is implemented the hook ignores the `mission_intent` claim,
        // as the validator below ignores the form's value.
        assertJwtClaimsAndHeader: requestObjectIntake((submission) => {
          try {
            kernel.validateSubmission(submission, undefined, { deferEvidenceDispatch: true });
          } catch (e) {
            if (e instanceof IntentError) throw intentErrorToOidc(e);
            throw e;
          }
        }, implementsLayers(layersOf(opts))),
      },
      richAuthorizationRequests: {
        enabled: true,
        ack: "experimental-01",
        // Issuer-derived RAR (@spec mission#authorization-derivation): the
        // grant's rar IS the Mission's Authority Set; every surface projects it.
        // Token responses re-project through the effective set (containment),
        // then narrow to a requested `authorization_details` (#1303).
        rarForAuthorizationCode: (ctx: { oidc: { grant?: { rar?: unknown } } }) =>
          ctx.oidc.grant?.rar as never,
        // @spec mission#token-response (#1503 finding 7, D733 ruling 1): then
        // limit it to the entries approved for the token's audience
        // (oidc-provider passes the access token's resource server), so the
        // token, the response and the issuance record carry the same set.
        // @spec mission-base#gating (#2095): a first code whose authority is
        // fully contained refuses the request, never the code.
        // @spec intent#ceiling (Audiences): the Intent's audience bound comes
        // first, with the audience checks, so a request outside both it and
        // the subset rule is refused invalid_target and the code stays usable.
        rarForCodeResponse: (ctx: { oidc: { grant?: { jti?: string; rar?: unknown } } }, resourceServer?: { audience?: unknown }) => {
          refuseOutsideIntentAudience(ctx.oidc.grant?.jti, resourceServer);
          return rarForAudience(
            ctx,
            resourceServer,
            narrowToRequestedRar(ctx, rarThroughEffectiveSet(ctx.oidc.grant, (m) => requestLevelAuthorityRefusal(ctx, m))),
          ) as never;
        },
        rarForRefreshTokenResponse: (
          ctx: { oidc: { grant?: { jti?: string; rar?: unknown } } },
          resourceServer?: { audience?: unknown },
        ) => rarForAudience(ctx, resourceServer, narrowToRequestedRar(ctx, rarThroughEffectiveSet(ctx.oidc.grant))) as never,
        types: {
          mission_resource_access: {
            // @spec mission#authority-proposal — a client MAY submit entries of
            // this advertised type on the standard authorization_details
            // parameter alongside mission_intent, as a PROPOSAL subject to
            // derivation. The submission is never authority: ISSUED details stay
            // issuer-derived (the rarFor* projections above read grant.rar, the
            // Mission's derived Authority Set, never this input). An entry of an
            // unadvertised type is already refused by oidc-provider's own
            // checkRar (no `types` config entry -> invalid_authorization_details),
            // which is the D60 advertised-type rule (for a pushed Mission
            // submission, checkPushedRar applies the same checks after the
            // Intent, #1411).
            // @types/oidc-provider (9.5) has no richAuthorizationRequests
            // types; parameters typed to the runtime 9.10 contract
            // (checkRar: validate(ctx, detail, client)).
            validate: (ctx: unknown, detail: unknown, client: unknown) => {
              // @spec mission#authority-proposal, mission#downgrade-by-omission —
              // the AS-side anti-downgrade hook: a client registered
              // Mission-governed (mission_governed on its registration) MUST NOT
              // obtain ungoverned tokens by stripping the Intent, so its
              // authorization request carrying authorization_details but no
              // mission_intent is refused invalid_request, the code Authority
              // Proposal names. Scoped to the authorization-request routes, as
              // that rule is (D585, #1448). oidc-provider 9.10.0 runs this hook
              // at PAR and at the authorization endpoint, which reads the pushed
              // request again; it does not run it on the resume route, which
              // restores the parameters the authorization endpoint admitted,
              // under the same static registration, so the omission cannot
              // first appear there. The `resume` arm keeps the rule should a
              // later version validate there. The hook also runs at the token
              // endpoint (the authorization_code and refresh_token grants),
              // where authorization_details is an RFC 9396 subset request under
              // an existing Mission-bound grant and needs no mission_intent; the
              // Token Exchange grant does not call it.
              refuseGovernedWithoutIntent(ctx, client);
              // @spec mission#authority-proposal (the D60 intake rule, re-pointed
              // at the standard parameter): each submitted entry MUST validate
              // against the type's published JSON Schema; a failing entry is
              // refused invalid_authorization_details, never silently kept. The
              // resource-containment cross-check against the Intent's resources
              // runs in the mission_intent extraParams handler below (it needs
              // the parsed Intent).
              const schemaError = validateMissionResourceAccessSchema(detail);
              if (schemaError) {
                throw new InvalidAuthorizationDetails(schemaError);
              }
              // @spec resource-access#entry-validation, child-delegation#fanout
              // (#2096, D1404): the hook reads each value as JSON.parse left it,
              // so a delegation limit the client wrote as a fraction binary64
              // reads as an integer (1.0000000000000001) is refused from the
              // request's text: at PAR, and at the token endpoint's subset
              // request on the authorization_code and refresh_token grants.
              const rounded = roundedLimitRefusal((ctx as { oidc: { params: Record<string, unknown> } }).oidc.params.authorization_details);
              if (rounded) {
                throw rounded.error === "invalid_request"
                  ? new errors.InvalidRequest(rounded.description)
                  : new InvalidAuthorizationDetails(rounded.description);
              }
            },
          },
          ...deploymentRarTypes,
        },
      },
      // TEST-ONLY (D1470): a nonce required at the token endpoint alone.
      dPoP:
        opts.testDpopNonces === true
          ? { enabled: true, nonceSecret: randomBytes(32), requireNonce: (ctx: KoaContextWithOIDC) => ctx.oidc?.route === "token" }
          : { enabled: true },
      // TEST-ONLY (#1531, D741): the reference implements no client
      // credentials issuance; a test enables the grant to exercise the
      // governed-resource rule on it.
      clientCredentials: { enabled: !!opts.missionRecords || opts.testClientCredentials === true },
      // @spec device-authorization (#1202): the RFC 8628 device flow carries
      // a Mission Intent only (the `mission_intent` validator below refuses
      // any other device request), and only where the opt-in capability is on.
      deviceFlow: deviceFlowFeature(enabled("device-authorization")),
      revocation: { enabled: capabilityServed(opts, "token-revocation") },
      // With OIDC off, no grant can carry `openid`; userinfo and RP-initiated
      // logout are removed too, so their routes answer 404.
      userinfo: { enabled: enabled("oidc") },
      rpInitiatedLogout: { enabled: enabled("oidc") },
      resourceIndicators: {
        enabled: true,
        defaultResource: () => opts.issuer,
        // @types/oidc-provider 9.5 types `scope` as required; the 9.10 runtime
        // treats an absent one as an empty vocabulary.
        // @spec mission#authority-proposal (#1531, D741): at the token
        // endpoint this runs once for each audience a token would carry,
        // named or defaulted: on the authorization_code, refresh_token and
        // device_code grants for the resolved resource, after grant
        // validation (lib/helpers/grant_common.js 9.10.0 L113-121), and on
        // client_credentials for every requested resource, before the
        // grant's single-resource check (lib/shared/check_resource.js
        // L58-73). The authorization routes call it too; the rule is the
        // token request's, so they pass.
        getResourceServerInfo: (ctx, resourceIndicator) => {
          const oidc = (ctx as unknown as {
            oidc?: { route?: string; params?: { grant_type?: unknown }; entities?: { Grant?: { jti?: string } } };
          }).oidc;
          if (opts.missionRecords && resourceIndicator === `${opts.issuer}/missions`) {
            const id = ctx.oidc.client?.clientId;
            const grant = opts.missionRecords.clients.find((c) => c.id === id);
            // @spec mission-base#lifecycle, mission-base#management (#2095,
            // D1411): only the record policy gives an endpoint token and its
            // scope values. Creating a Mission gives neither, whatever its
            // renewal form.
            if (!grant || oidc?.params?.grant_type !== "client_credentials") throw new errors.InvalidTarget();
            // This local resource accepts opaque bearer tokens only.
            if (ctx.get("dpop")) throw new errors.InvalidRequest("record tokens use bearer authentication");
            return { audience: resourceIndicator, scope: grant.scopes.join(" "), accessTokenTTL: 300, accessTokenFormat: "opaque" } as ResourceServer;
          }
          if (opts.missionRecords && oidc?.params?.grant_type === "client_credentials" && !opts.testClientCredentials) {
            throw new errors.InvalidTarget();
          }
          if (oidc?.route === "token") refuseGovernedOutsideMission([resourceIndicator], oidc.entities?.Grant?.jti);
          const info = resourceServerInfoFor(resourceIndicator, opts.accessTokenTTL ?? 300);
          // The test-only client_credentials grant reads the resource
          // server's `scope` unguarded (lib/actions/grants/client_credentials.js
          // 9.10.0 L55), so it gets the empty vocabulary explicitly.
          return (oidc?.params?.grant_type === "client_credentials" ? { ...info, scope: "" } : info) as unknown as ResourceServer;
        },
        useGrantedResource: () => true,
      },
    },
    extraParams: {
      // @spec deferred-approval#deferred-approval, DTR -00 (pre-token hints):
      // the substrate's opt-in, retained on the pushed request so the approval
      // interaction can complete it into the deferred state. Never refused:
      // an unrecognized value is ignored, and without the deferred-approval
      // capability the whole parameter is.
      completion_mode: null,
      // @spec mission#submission-via-par — PAR-only carriage. The parameter
      // VALUE is the Mission Intent Submission envelope {intent, evidence?}:
      // the bare-Intent shape is refused, presented evidence is typed and
      // bounded (unknown type refused, never silently ignored), and
      // intent_hash commits exactly the inner semantic `intent`. Concrete
      // authority is proposed via the standard authorization_details parameter
      // pushed alongside mission_intent (@spec mission#authority-proposal);
      // the Intent itself carries no authority members (an Intent with the
      // retired proposed_authority member fails the closed-top-level rule).
      // Validate the pair together, after lifting the signed submission.
      mission_expires_in() {},
      async mission_intent(ctx, value) {
        const oidc = (ctx as {
          oidc: { params: Record<string, unknown>; client?: { clientId: string } };
        }).oidc;
        const params = oidc.params;
        // Deployment capability controls (adapters/capabilities.ts): with OIDC
        // off, an OIDC scope value is refused on every authorization request,
        // with or without a Mission Intent (oidc-provider runs each extraParams
        // validator on PAR and the authorization endpoint whether or not the
        // parameter is present).
        if (!enabled("oidc")) {
          const oidcValues = splitScope(params.scope).oidc;
          if (oidcValues.length > 0) {
            throw new errors.InvalidScope("OIDC is not enabled on this deployment", oidcValues.join(" "));
          }
        }
        // @spec device-authorization#request (#1202): the device authorization
        // endpoint accepts a Mission submission or nothing. The intake lifted
        // the proposal off the form before the provider refused it there
        // (deviceAuthorizationIntake); it is restored here, after client
        // authentication, so it is validated with the envelope and stored
        // with the session. A request the intake never saw is refused.
        const device = (ctx as { oidc: { route?: string } }).oidc.route === "device_authorization";
        if (device) {
          if (value === undefined) {
            throw new errors.InvalidRequest("this device authorization endpoint accepts only a Mission submission");
          }
          const intake = takeDeviceIntake((ctx as { req: IncomingMessage }).req);
          if (!intake) throw new errors.InvalidRequest("device authorization request not recognized");
          if (intake.proposal !== undefined) params.authorization_details = intake.proposal;
        }
        // @spec mission#submission-processing (#1411): the PAR intake lifted
        // the proposal, so the envelope and the Intent (steps 1 and 2) are
        // validated before it (step 3), with each evidence entry's structure
        // and size (step 1, #1503 finding 12), and evidence type dispatch
        // waits for the evidence step (step 6). A lifted proposal is always
        // restored and checked, even where the provider reads no `mission_intent`.
        const lifted =
          (ctx as { oidc: { route?: string } }).oidc.route === "pushed_authorization_request"
            ? takeParIntake((ctx as { req: IncomingMessage }).req)
            : undefined;
        // @spec mission#submission-via-par (#1503): inside a client-signed
        // Request Object the claim's value is the Submission envelope itself,
        // a JSON object, which the Request Object hook read from the strictly
        // parsed payload (the provider keeps only `String(value)`) and
        // refused unless it is one. The envelope's serialization replaces the
        // parameter, at PAR and again where the authorization endpoint reads
        // the pushed object, so the envelope is validated, and its
        // intent_hash computed, exactly as a form value's, and the approval
        // reads it from the interaction as it reads a form value. A form
        // value is that serialization already.
        const requestObject = takeRequestObjectIntake((ctx as { req: IncomingMessage }).req);
        // @spec mission-base#requesting, intent#confirming (#2095, D1415):
        // the base-only configuration implements no Mission Intent, so it
        // ignores `mission_intent`, from the form or a Request Object, as an
        // unrecognized parameter (RFC 6749 Section 3.1): nothing reads,
        // validates or records it, and the client learns from the absent
        // `mission_intent_hash` that no Intent was bound.
        const layers = layersOf(opts);
        const submitted = !implementsLayers(layers) ? undefined : requestObject !== undefined ? requestObject.submission : value;
        if (requestObject !== undefined || !implementsLayers(layers)) params.mission_intent = submitted;
        if (requestObject?.lifetime !== undefined) params.mission_expires_in = String(requestObject.lifetime);
        const seconds = params.mission_expires_in;
        const wellFormedLifetime =
          typeof seconds === "string" && /^[1-9][0-9]*$/.test(seconds) && Number.isSafeInteger(Number(seconds));
        // @spec mission-base#requesting, binding-profile#conformance (#2095,
        // D1415): where a Mission Intent is required for every Mission, a
        // request without one is refused as it always was.
        if (!acceptsBaseOnly(layers) && seconds !== undefined && (submitted === undefined || !wellFormedLifetime)) {
          throw new errors.InvalidRequest("mission_expires_in requires a positive integer and a Mission Intent");
        }
        if (acceptsBaseOnly(layers) && seconds !== undefined && !wellFormedLifetime) {
          throw new errors.InvalidRequest("mission_expires_in must be a positive integer");
        }
        if (opts.missionRecords && !device && submitted !== undefined && seconds === undefined) {
          throw new errors.InvalidRequest("a Mission request requires mission_expires_in");
        }
        // @spec mission#scope-projection, mission#error-mapping — the early
        // requested-scope check (same error class as the issuance): under a
        // trusted mapping, a resource value for an `authorization_details`
        // target, or one a `scope`-only target's mapping does not name, can
        // never be granted. Values that depend on the derived authority are
        // checked at the decision; an unknown mapping at the token endpoint.
        const refuseEarlyScope = () => {
          const requested = splitScope(params.scope).resource;
          const resourceParam = params.resource;
          const audiences =
            typeof resourceParam === "string"
              ? [resourceParam]
              : Array.isArray(resourceParam)
                ? (resourceParam as string[])
                : [];
          const early = earlyScopeRefusal(opts.scopeProjection, audiences, requested);
          if (early) throw new errors.InvalidScope(early, requested.join(" "));
        };
        if (submitted === undefined) {
          if (lifted) {
            params.authorization_details = lifted.proposal;
            checkPushedRar(ctx, params, oidc.client as { authorizationDetailsTypes?: string[] } | undefined);
          }
          // @spec mission-base#requesting (#2095, D1415): a base-only Mission
          // request, where the configuration accepts one. The proposal gets
          // the intake checks a Submission's does, without an Intent to bound
          // its resources; the base-only configuration implements no
          // derivation specification, so it refuses a request without
          // `authorization_details`. Nothing stands in for an Intent.
          if (seconds !== undefined) {
            const clientId = oidc.client?.clientId ?? String(params.client_id ?? "");
            try {
              const proposalRaw = requestObject?.proposal ?? params.authorization_details;
              if (typeof proposalRaw === "string") {
                kernel.validateProposal(proposalRaw, undefined);
              } else if (!implementsLayers(layers)) {
                throw new errors.InvalidRequest("a Mission request requires authorization_details");
              }
            } catch (e) {
              if (e instanceof IntentError) throw intentErrorToOidc(e);
              throw e;
            }
            refuseEarlyScope();
            // @spec mission#mission-governed (#2095, D1415): a client
            // registered Mission-governed carries its Intent on every Mission
            // request, so a base-only one is refused even where it carries no
            // `authorization_details` for the type hook to refuse.
            if ((oidc.client as { mission_governed?: unknown } | undefined)?.mission_governed === true) {
              throw new errors.InvalidRequest("client is Mission-governed: a Mission request carries mission_intent");
            }
            // Evidence and deferred completion each ride a Submission envelope.
            if (requiredEvidenceTypesFor(opts, oidc.client).length > 0) {
              throw new errors.InvalidRequest("this client's Mission requests carry Intent Submission Evidence, which needs a Mission Intent");
            }
            if (requestsDeferral(params.completion_mode)) {
              throw new errors.InvalidRequest("deferred completion requires a Mission Intent");
            }
            // @spec mission-base#lineage, mission-base#lifecycle: as for a Submission below.
            if (!kernel.renewalFor(clientId)) {
              throw new errors.UnauthorizedClient(
                "this client receives no refresh token and cannot end a Mission at the Mission Record endpoint",
              );
            }
          }
          return;
        }
        try {
          const submission = kernel.validateSubmission(String(submitted), undefined, { deferEvidenceDispatch: true });
          const { intent } = submission;
          if (lifted) {
            params.authorization_details = lifted.proposal;
            checkPushedRar(ctx, params, oidc.client as { authorizationDetailsTypes?: string[] } | undefined);
          }
          // @spec mission#authority-proposal — the intake cross-check that needs
          // the parsed Intent: each proposed entry's resource MUST be among the
          // Intent's resources (invalid_request), the array strict-parses
          // (duplicate member names rejected before canonicalization), and each
          // entry is of an advertised type + schema-valid (the per-entry RAR
          // validate hook above also enforces the latter two).
          // A Request Object's claim keeps a rounded integer's text (#2096).
          const proposalRaw = requestObject?.proposal ?? params.authorization_details;
          if (typeof proposalRaw === "string") {
            const proposed = kernel.validateProposal(proposalRaw, intent.target_resources);
            // @spec device-authorization#request (#1202): the provider's RAR
            // check never runs at the device authorization endpoint, so the
            // client's registered `authorization_details_types` are applied
            // here, with the refusal it gives at PAR.
            const allowed = (oidc.client as { authorizationDetailsTypes?: string[] } | undefined)
              ?.authorizationDetailsTypes;
            const refused = device && allowed ? proposed.find((e) => !allowed.includes(e.type)) : undefined;
            if (refused) {
              throw new InvalidAuthorizationDetails(`authorization details type '${refused.type}' is not allowed for this client`);
            }
          }
          refuseEarlyScope();
          // @spec mission#intent-submission-evidence — STAGE-2 verification at
          // submission time (required types resolved BEFORE derivation; the
          // presenter is the PAR-authenticated client, no cnf at this carrier).
          // The verified FACTS recorded at approval are re-derived at decide()
          // from the interaction's immutable pushed parameters (the same
          // TOCTOU rule as the proposal re-derivation).
          const authenticatedClient = oidc.client?.clientId;
          const clientId = authenticatedClient ?? String(params.client_id ?? "");
          // @spec request-provenance#replay (#939 slice 2a-2, D1119 Q1): the
          // push itself admits the submission under its admission scope; the
          // authorization endpoint's re-validation of the stored pushed
          // request is a later step of that accepted submission, named by
          // the pushed request's jti. Both establish the presenter from the
          // client alone, never from a request parameter; the device
          // authorization endpoint is neither, so a type that reserves
          // refuses there.
          const route = (ctx as { oidc: { route?: string } }).oidc.route;
          const admission =
            route === "pushed_authorization_request" && authenticatedClient !== undefined
              ? pushedRequestAdmissionFor((ctx as { req: IncomingMessage }).req)
              : undefined;
          const pushedJti =
            route === "authorization" && authenticatedClient !== undefined
              ? (oidc as { entities?: { PushedAuthorizationRequest?: { jti?: unknown } } }).entities
                  ?.PushedAuthorizationRequest?.jti
              : undefined;
          await kernel.verifySubmissionEvidence({
            intent,
            ...(submission.evidence ? { evidence: submission.evidence } : {}),
            presenter: { clientId },
            required: requiredEvidenceTypesFor(opts, oidc.client),
            requestContext: { carrier: device ? "device-authorization" : "par" },
            ...(admission ? { admission } : {}),
            ...(typeof pushedJti === "string" ? { accepted: { ref: `par:${pushedJti}` } } : {}),
          });
          // @spec mission-base#lineage, mission-base#lifecycle (#2095,
          // D1409, D1411): a client this server issues no refresh tokens and
          // that the Mission Record policy does not let end its own Missions
          // gets no Mission. The request is refused here, at PAR and at the
          // authorization endpoint, after every check of its content and
          // before any approval: `unauthorized_client`, since the client is
          // not authorized to obtain a Mission by this grant (RFC 6749
          // Sections 4.1.2.1 and 5.2).
          if (!kernel.renewalFor(clientId)) {
            throw new errors.UnauthorizedClient(
              "this client receives no refresh token and cannot end a Mission at the Mission Record endpoint",
            );
          }
        } catch (e) {
          if (e instanceof IntentError) {
            throw intentErrorToOidc(e);
          }
          throw e;
        }
      },
      // @spec child-delegation#child-creation — child-creation no longer uses PAR:
      // its request side is an RFC 8693 token exchange (subject_token = the parent's
      // Mission access token; possession via DPoP). The former PAR front-channel
      // params (`parent`, the back-channel `parent_token`, `child_actor`) are gone;
      // the exchange carries `parent` (cross-check) and `child_actor` as token
      // grant params (declared in the token-exchange param set), parsed by
      // handleChildCreationExchange. The refresh-token `parent_token` carrier is
      // removed entirely (#448: a reusable bearer refresh credential MUST NOT carry
      // possession).
    },
    // @spec mission#the-mission-claim + state-gated issuance (mission#lifecycle):
    // every mission-bound access token carries the projection; a non-active
    // mission refuses issuance with invalid_grant.
    extraTokenClaims(_ctx, token) {
      const grantId = (token as { grantId?: string }).grantId;
      if (!grantId) return {};
      // The same resolution and gate the refresh pre-check runs
      // (missionGateTarget, missionGate), here in its authoritative mode.
      const target = missionGateTarget(grantId);
      // @spec mission#designation, mission#delegation (#869, D449): a
      // designation or a delegated token. Its exchange counted the derivation
      // once, so this re-checks the Mission's state without counting, under
      // whatever grant the token rides, and carries the claims its exchange
      // recorded (`may_act`, or the accounted `act` chain).
      const delegationClaims = delegationMints.get(token);
      if (delegationClaims) {
        if (!target) throw new errors.InvalidGrant("delegation mint whose grant resolves no Mission");
        projectMissionBoundScope(_ctx, token as Parameters<typeof projectMissionBoundScope>[1], target.record);
        markGateRan(_ctx);
        try {
          const gated = kernel.gateActive(target.record.id);
          const claim = gated.parent
            ? childMissionClaim(kernel, gated)
            : gated.predecessor
              ? successorMissionClaim(kernel, gated)
              : kernel.missionClaim(gated);
          return { mission: claim, ...delegationClaims };
        } catch (e) {
          throw missionGateRefusal(e, target.record.id, _ctx);
        }
      }
      if (!target) return {};
      // @spec device-authorization#issuance (#1202): oidc-provider's
      // device_code grant mints from the device code, which holds no
      // `authorization_details` (lib/actions/grants/device_code.js 9.10.0
      // L96-101), so the first redemption's authority is the Mission grant's,
      // projected through the effective set exactly as an authorization
      // code's is (rarForCodeResponse): a fully contained grant refuses.
      // Before the scope projection reads it; the JWT customizer carries it
      // into the token, and the response middleware into the response.
      const minted = token as { gty?: string; rar?: unknown };
      if (minted.gty === DEVICE_CODE_GTY && minted.rar === undefined) {
        const grant = (_ctx as { oidc?: { entities?: { Grant?: { jti?: string; rar?: unknown } } } } | undefined)
          ?.oidc?.entities?.Grant;
        if (grant?.jti !== grantId) throw new errors.InvalidGrant("device code grant does not resolve");
        // @spec mission#token-response (#1503 finding 7, D733 ruling 1): only
        // the entries approved for the token's audience.
        const deviceAud = (token as { resourceServer?: { audience?: unknown } }).resourceServer?.audience;
        minted.rar = audienceCarriedEntries(
          target.record,
          typeof deviceAud === "string" ? [deviceAud] : Array.isArray(deviceAud) ? (deviceAud as string[]) : [],
          (rarThroughEffectiveSet(grant, (m) => requestLevelAuthorityRefusal(_ctx, m)) as unknown[] | undefined) ?? [],
          false,
          kernel.deploymentTypes(),
        );
      }
      if (!target.counted) {
        // @spec issuance-grant#effective-set-projection (#617 review 3) — the
        // durable index as the LAST resolution step, then the discriminator.
        // `{}` is an access token with NO `mission` claim: for an ordinary
        // OAuth grant that is correct (index miss), for a Mission-bound grant
        // it silently strips the binding at exactly the moment the state gate
        // could not be evaluated. So an uncounted index hit whose Mission
        // resolves (a Dispatch handoff grant) is GATED here, and an index hit
        // with no Mission, or of a retired delegation kind, refuses
        // (missionForBoundGrant throws).
        const boundRecord = target.record;
        projectMissionBoundScope(_ctx, token as Parameters<typeof projectMissionBoundScope>[1], boundRecord);
        markGateRan(_ctx);
        try {
          // gateActive, never gateDerivation: the grant's single count was
          // spent once where it was minted (the Dispatch handoff's
          // redemption), so re-gating here checks live state without
          // recounting.
          missionGate(target, "issue");
          // @spec child-delegation#parent-member + expansion#predecessor-member —
          // as the gateDerivation dispatch below: a Child or Successor
          // Mission's token still carries that Mission's lineage member, not
          // just the base claim (#651).
          const claim = boundRecord.parent
            ? childMissionClaim(kernel, boundRecord)
            : boundRecord.predecessor
              ? successorMissionClaim(kernel, boundRecord)
              : kernel.missionClaim(boundRecord);
          return { mission: claim };
        } catch (e) {
          throw missionGateRefusal(e, boundRecord.id, _ctx);
        }
      }
      const record = target.record;
      projectMissionBoundScope(_ctx, token as Parameters<typeof projectMissionBoundScope>[1], record);
      // @spec mission-base#gating (#2095): the scope projection above is
      // decided before the gate, and a refusal there keeps a first code.
      markGateRan(_ctx);
      try {
        // @spec control-plane#serialization — THE UNCOUPLED COUNTER. This hook
        // is synchronous and runs inside oidc-provider's own token `save()`,
        // which offers no acceptance callback and no operation identity, so the
        // count cannot be reserved against the access token it pays for the way
        // the ID-JAG and AAT root paths do ({@link
        // MissionKernel.reserveDerivation}). The conditional write still
        // prevents cap overshoot; coupling the count to THIS artifact needs the
        // provider's issuance state recorded transactionally before delivery,
        // which this slice does not build. A failure this request observes
        // before the token leaves returns the count (#935, D772); a crash or
        // a lost response does not, and stays counted.
        const gated = missionGate(target, "issue", token);
        noteCountedDerivation(_ctx, record.id);
        // @spec child-delegation#parent-member + expansion#predecessor-member — a
        // Child Mission projects the `parent` lineage member; a successor Mission
        // projects the `predecessor` lineage member (its predecessor's mission_id),
        // so a resource server sees expansion lineage on the wire WITHOUT
        // introspecting; a root Mission (neither) projects the base claim. The two
        // lineage kinds are mutually exclusive on a record (a successor never carries
        // `parent`, a child never carries `predecessor`). gateDerivation already ran
        // the child active-state + ancestor-active gate and incremented
        // derivation_count EXACTLY ONCE (the child-redemption handler deliberately
        // does not gate, so there is no double-increment).
        const claim = gated.parent
          ? childMissionClaim(kernel, gated)
          : gated.predecessor
            ? successorMissionClaim(kernel, gated)
            : kernel.missionClaim(gated);
        return { mission: claim };
      } catch (e) {
        throw missionGateRefusal(e, record.id, _ctx);
      }
    },
    // The refresh pre-checks, decided before oidc-provider consumes or rotates
    // anything; the rotation decision itself is the oidc-provider default
    // (inlined below, because supplying this option replaces the default
    // entirely).
    rotateRefreshToken(ctx) {
      const rt = (ctx.oidc.entities as {
        RefreshToken?: {
          grantId?: string;
          totalLifetime(): number;
          isSenderConstrained(): boolean;
          ttlPercentagePassed(): number;
        };
      }).RefreshToken;
      // @spec mission-base#gating (#2095, D1378 (1)): a refresh token of the
      // retired async delegation family belongs to no Mission's grant
      // lineage. It is refused `invalid_grant` with neither Mission member
      // before any rotation, any check of the request's authority and any
      // gate.
      const bound = rt?.grantId ? kernel.missionBoundGrants.resolve(rt.grantId) : undefined;
      if (bound && RETIRED_DELEGATION_KINDS.has(bound.kind)) {
        throw new errors.InvalidGrant("the refresh token belongs to no Mission grant lineage");
      }
      // Resolve the local approval grant's authority source before attempting
      // any rotation.
      probeAuthoritySource(rt?.grantId);
      // @spec intent#ceiling (Audiences): at refresh the Intent's audience
      // bound follows issuance gating, so an ended Mission is refused by the
      // gate first, and precedes the subset rule's conditions, so a request
      // outside both is refused invalid_target. Decided before consumption.
      const intentTarget = rt?.grantId ? missionGateTarget(rt.grantId) : undefined;
      const outsideIntent = intentTarget
        ? intentAudienceRefusal(intentTarget.record, refreshAudiences(ctx, rt as { resource?: unknown } | undefined))
        : undefined;
      if (outsideIntent !== undefined) {
        preCheckRefreshMissionState(rt?.grantId, ctx);
        throw new errors.InvalidTarget(outsideIntent);
      }
      // @spec mission#subset, mission#error-mapping (#1303) — a requested
      // authorization_details is validated and decided before consumption.
      const decided = preCheckRefreshRar(ctx);
      // @spec mission#scope-projection — refusal before consumption, over the
      // set the access token will carry.
      if (decided) preCheckRefreshProjection(ctx, decided.issued);
      // @spec mission#issuance-gating (#914) — the Mission state, lineage,
      // effective-set and cap refusals, before staging the replacement.
      preCheckRefreshMissionState(rt?.grantId, ctx);
      // @spec mission#authority-proposal (#1531, D741): the governed-resource
      // refusal, decided before consumption over every audience the refresh
      // would issue for. getResourceServerInfo applies the same rule only
      // after the refresh token is consumed.
      refuseGovernedOutsideMission(refreshAudiences(ctx, rt as { resource?: unknown } | undefined), rt?.grantId);
      // Default: lib/helpers/defaults.js rotateRefreshToken (oidc-provider 9.10.0,
      // L528-546) — cap rotation at 1 year, rotate non-sender-constrained public
      // clients, else rotate once past 70% of lifetime.
      if (!rt) return false;
      const client = (ctx.oidc.entities as { Client?: { clientAuthMethod?: string } }).Client;
      if (rt.totalLifetime() >= 365.25 * 24 * 60 * 60) return false;
      if (client?.clientAuthMethod === "none" && !rt.isSenderConstrained()) return true;
      return rt.ttlPercentagePassed() >= 70;
    },
    // @spec mission#scope-projection — the JWT access-token claim follows the
    // projection's decision, never the `scope` oidc-provider computed from the
    // grant and the resource-server vocabulary. oidc-provider assembles the
    // payload (the `mission` claim included) before this hook and signs after
    // it. A Mission-bound token the projection did not decide is refused:
    // every Mission-bound mint passes through extraTokenClaims, so this is
    // the fail-closed backstop, not a path.
    formats: {
      customizers: {
        jwt: async (_ctx: unknown, token: unknown, jwt: { payload: Record<string, unknown> }) => {
          if (jwt.payload.mission === undefined) return;
          const t = token as { scope?: string; grantId?: string; gty?: string; rar?: unknown };
          if (!projectedTokens.has(t)) {
            throw new errors.InvalidTarget("Mission-bound token without a scope projection");
          }
          // @spec device-authorization#issuance: the payload was assembled
          // before extraTokenClaims set the device redemption's authority.
          if (t.gty === DEVICE_CODE_GTY) jwt.payload.authorization_details = t.rar;
          // @spec mission#mission-bound-tokens, mission#approval-authentication
          // (#826): a Mission-bound token's `sub` is the Mission's Subject.
          // oidc-provider writes `sub` from the grant's account, which is the
          // authenticated Approver; when the Approver approved for another
          // principal they differ. Resolved from the grant the `mission` claim
          // was gated on (no second count), failing closed when it no longer
          // resolves. ID Tokens never reach this hook.
          const target = t.grantId ? missionGateTarget(t.grantId) : undefined;
          if (!target) {
            throw new errors.InvalidGrant("Mission-bound token whose Mission no longer resolves");
          }
          jwt.payload.sub = target.record.subject.sub;
          if (t.scope) jwt.payload.scope = t.scope;
          else delete jwt.payload.scope;
          // @spec mission#rs-enforcement — the delegated-routing backstop. No
          // oidc-provider mint here carries `act` today (extraTokenClaims adds
          // only `mission`); should one ever, it reaches only audiences the
          // mapping classifies Mission-aware.
          if (jwt.payload.act !== undefined) {
            const aud = jwt.payload.aud;
            const audiences = typeof aud === "string" ? [aud] : Array.isArray(aud) ? (aud as string[]) : [];
            const refusal = delegatedRoutingRefusal(opts.scopeProjection, audiences);
            if (refusal) throw new errors.InvalidTarget(refusal);
          }
        },
      },
    } as never,
    // oidc-provider's own default, named so the kernel keeps an approval
    // reservation for at least the time an expired interaction is still
    // accepted (#1922).
    clockTolerance: PROVIDER_CLOCK_TOLERANCE_S,
    // @spec mission#mission-bound-tokens — every credential oidc-provider
    // issues under a Mission-bound grant is clamped to the Mission's
    // `expires_at` (clampToMission). Each configured lifetime is oidc-provider's
    // own default (lib/helpers/defaults.js, 9.10.0), so a non-Mission token is
    // unchanged. A partial ttl override deep-merges with the defaults. Regular
    // functions (not arrows) satisfy checkTTL.
    ttl: {
      ...(opts.missionRecords ? { ClientCredentials: 300 } : {}),
      // The resource server's lifetime (resourceServerInfoFor), or 1 hour.
      AccessToken: function AccessTokenTTL(_ctx, token) {
        const t = token as { grantId?: string; resourceServer?: { accessTokenTTL?: number } };
        return clampToMission(t.resourceServer?.accessTokenTTL || 60 * 60, t.grantId, mintSurface(_ctx), _ctx);
      },
      // Minted at the authorization endpoint's resume: its refusal is an
      // authorization-response error, never invalid_grant.
      AuthorizationCode: function AuthorizationCodeTTL(_ctx, code) {
        return clampToMission(60, (code as { grantId?: string }).grantId, "authorization-endpoint");
      },
      // An ID Token is not saved, but it is issued under the grant: its
      // AccessToken entity carries the grant id on both the code exchange and
      // refresh.
      IdToken: function IdTokenTTL(ctx) {
        const at = (ctx as { oidc?: { entities?: { AccessToken?: { grantId?: string } } } } | undefined)?.oidc
          ?.entities?.AccessToken;
        return clampToMission(60 * 60, at?.grantId, mintSurface(ctx), ctx);
      },
      // @spec mission-base#lineage, mission#mission-bound-tokens (#2095,
      // D1384): a refresh token of a Mission's grant lineage lives to the
      // Mission's `expires_at`, through the same clamp and refusal as every
      // other credential, so the client can refresh under, and end, an active
      // Mission of any length. A non-Mission grant keeps oidc-provider's 14 days.
      RefreshToken: function RefreshTokenTTL(_ctx, token) {
        const grantId = (token as { grantId?: string }).grantId;
        return clampToMission(14 * 24 * 60 * 60, grantId, mintSurface(_ctx), _ctx, true);
      },
      // The interaction's lifetime bounds every decision on it, so the kernel
      // prunes approval reservations past it (#1922): one value for both.
      Interaction: INTERACTION_TTL_S,
    },
  };

  const provider = new Provider(opts.issuer, configuration);
  built = provider;
  if (opts.testDpopNonces === true) {
    const nonces = instance(provider).DPoPNonces;
    if (!nonces) throw new Error("testDpopNonces: oidc-provider holds no DPoP nonce source");
    opts.dpopNonces = nonces;
  }
  registerApprovalHolds(provider, approvalHolds);
  const resumes = new ResumeTracker();
  registerResumeTracker(provider, resumes);

  // @spec mission#introspection (issue #541 P1-2) — record EVERY minted access
  // token's issuance binding: (iss, jti) -> the grantId it was ACTUALLY minted
  // under. A provider-level hook (not a per-callsite edit at each `new
  // provider.AccessToken(...)`) so it covers every mint path uniformly — the
  // standard authorization_code/refresh_token grant (oidc-provider mints these
  // internally, never through a call site this package controls), the token
  // exchanges, deferred, child-redemption, and mission-dispatch/expansion —
  // and any future one, without per-callsite wiring. oidc-provider's base
  // token model emits `${kind}.saved` when the adapter persists a payload and
  // `${kind}.issued` when it does not (a signed-only JWT access token, this
  // deployment's ONLY access-token format, stores no adapter payload); both
  // are subscribed so a future opaque/encrypted-format change stays covered.
  const recordTokenIssuance = (at: { jti?: string; grantId?: string; rar?: unknown }) => {
    if (!at.jti || !at.grantId) return;
    // @spec mission#delegation-constraints (#869): the Mission the minting
    // grant resolves to, so the delegation accounting is bound to it.
    let missionId: string | undefined;
    try {
      missionId = missionGateTarget(at.grantId)?.record.id;
    } catch {
      missionId = undefined;
    }
    opts.tokenIssuanceStore?.record({
      iss: opts.issuer,
      jti: at.jti,
      grantId: at.grantId,
      authorizationDetails: (Array.isArray(at.rar) ? at.rar : []) as AuthorityEntry[],
      missionId,
    });
  };
  provider.on("access_token.issued", recordTokenIssuance);
  provider.on("access_token.saved", recordTokenIssuance);

  // @spec mission#issuance-gating, mission#error-mapping — splice `mission_error`
  // onto the token endpoint's already-rendered `invalid_grant` body. `grant.error`
  // (oidc-provider's error-handler event for the /token route,
  // lib/helpers/initialize_app.js: `error(this, "grant.error")`) fires
  // synchronously right after `error_handler.js` sets `ctx.body` from the thrown
  // error and before the response is flushed, so mutating `ctx.body` here is the
  // only point at which a member `err_out.js` does not itself copy (it copies
  // only error/error_description/scope/state) can still reach the client.
  // @types/oidc-provider's `on()` overloads predate this event name (same
  // known drift as the InvalidAuthorizationDetails cast above); cast to the
  // generic EventEmitter shape rather than widen the typed overload set.
  (provider as unknown as { on(event: string, listener: (...args: unknown[]) => void): void }).on(
    "grant.error",
    (ctx: unknown, err: unknown) => {
      const body = (ctx as { body?: Record<string, unknown> }).body;
      // @spec mission#issuance-gating (#1154): the gate's `invalid_request` on
      // a Token Exchange carries the same diagnostic as its `invalid_grant`.
      if (
        (err instanceof MissionGrantError || err instanceof MissionExchangeError) &&
        err.missionError &&
        body?.error === (err instanceof MissionExchangeError ? "invalid_request" : "invalid_grant")
      ) {
        const grant = (ctx as { oidc?: { params?: { grant_type?: string } } }).oidc?.params?.grant_type;
        Object.assign(body, refusalMembers(err.missionError, grant));
      }
    },
  );

  // @spec mission-base#gating, mission-base#lifecycle (#2095): revoking the
  // lineage ends the Mission `revoked`. oidc-provider emits `grant.revoked`
  // once it has destroyed a Grant: on the token route when it detects a
  // replayed code or a presented replaced refresh token, and on the
  // revocation route when the client revokes a refresh token (RFC 7009).
  // Only the Mission's own approval grant ends it, so the grant resolves by
  // `grant_id` (`kernel.findByGrant`), never through the bound-grant index
  // the save-time gate also reads. A Mission whose stored state is
  // terminated keeps its recorded reason. The replay refusal stays the
  // provider's own `invalid_grant`, which carries no Mission member.
  // @spec mission-base#lifecycle (#2095, D1383 P0): the revocation is
  // recorded before its transition, so the end holds when the transition
  // cannot commit: every later read observes the Mission `revoked` and
  // commits it then (`kernel.applyExpiry`). On the revocation route, a
  // request the AS cannot record is answered 503 `temporarily_unavailable`
  // with Retry-After, never as done (RFC 7009 Section 2.2.1, D1482):
  // oidc-provider has destroyed the token before it emits this event, so the
  // client's retry finds it gone and revokes the lineage through its
  // retained association (EndedMissionCredentials.revocation). Logout
  // (end_session) revokes only a session's grants that do not persist
  // logout, and a Mission's grant persists it (`expiresWithSession` above,
  // owner ruling D1379 (4)); a logout revocation is never a lineage
  // revocation here.
  (provider as unknown as { on(event: string, listener: (...args: unknown[]) => void): void }).on(
    "grant.revoked",
    (ctx: unknown, grantId: unknown) => {
      const route = (ctx as { oidc?: { route?: string } }).oidc?.route;
      if ((route !== "token" && route !== "revocation") || typeof grantId !== "string") return;
      if (route === "token") {
        revokeLineage(grantId, lineageRevocationSource(ctx));
        return;
      }
      try {
        revokeLineage(grantId, lineageRevocationSource(ctx));
      } catch {
        throw sourceUnavailableError(REVOCATION_UNRECORDED);
      }
    },
  );

  /**
   * @spec mission#issuance-gating (#250): the Missions a response releases a
   * token for. The released `access_token`'s own `mission` claim names one
   * when it is a JWS this AS signed; a claim naming another
   * issuer is that issuer's to gate (the cross-org chain exchange), and a
   * value that is not a JWS names none. On the token route, the grant the
   * minted AccessToken rides names one too, resolved as the save-time gate
   * resolves it.
   */
  function releasedMissions(ctx: ReleaseCtx, accessToken: string): Set<string> {
    const ids = new Set<string>();
    let claim: { id?: unknown; issuer?: unknown } | undefined;
    try {
      claim = decodeJwt(accessToken).mission as typeof claim;
    } catch {
      claim = undefined;
    }
    if (claim && typeof claim === "object" && typeof claim.id === "string") {
      if (claim.issuer === undefined || claim.issuer === opts.issuer) ids.add(claim.id);
    }
    const grantId = (ctx.oidc?.entities as { AccessToken?: { grantId?: string } } | undefined)?.AccessToken?.grantId;
    if (grantId) {
      const target = missionGateTarget(grantId);
      if (target) ids.add(target.record.id);
    }
    return ids;
  }

  /**
   * @spec mission#issuance-gating (#250): the release fence's decision for one
   * response; registered below. Synchronous: nothing is awaited between the
   * Mission read and the return. A refusal replaces the whole body, so no
   * token member survives it, and it is the refusal the save-time gate gives
   * on the same request: `invalid_grant` with `mission_error`,
   * `invalid_request` on a Token Exchange (D369), the ICA continuation
   * exchange's own code, and on the transaction endpoint that endpoint's
   * `access_denied`. A Mission that cannot be resolved at release is not
   * released either.
   */
  function fenceRelease(ctx: ReleaseCtx): void {
    if (ctx.status !== 200) return;
    const body = ctx.body as Record<string, unknown> | undefined;
    if (!body || typeof body !== "object" || typeof body.access_token !== "string") return;
    let refused: { missionId: string; refusal: GateError } | undefined;
    try {
      for (const missionId of releasedMissions(ctx, body.access_token)) {
        const refusal = releaseFenceRefusal(kernel, missionId);
        if (refusal) {
          refused = { missionId, refusal };
          break;
        }
      }
    } catch (e) {
      const known = e instanceof errors.OIDCProviderError ? e : undefined;
      ctx.status = known?.statusCode ?? 500;
      ctx.body = known
        ? { error: known.error, ...(known.error_description !== undefined ? { error_description: known.error_description } : {}) }
        : { error: "server_error", error_description: "the token's Mission could not be read at release" };
      ctx.set("cache-control", "no-store");
      return;
    }
    if (!refused) return;
    const { missionId, refusal } = refused;
    // The fence's own observation (#1659): a due revocation it projected is the
    // refusal's `mission_error`, never the stored `suspended`.
    const observed = kernel.observedForRelease(missionId);
    if (ctx.oidc?.route !== "token") {
      // The transaction endpoint's own refusal for a Mission that is not active.
      ctx.status = 400;
      ctx.body = { error: "access_denied", error_description: refusal.message };
    } else if (isTokenExchangeRequest(ctx) && body.issued_token_type === ID_JAG_TOKEN_TYPE) {
      // @spec id-continuation-assertion: ICA -02 5.5.6's codes, as at the gate.
      refuseContinuationGate(ctx as unknown as KoaContextWithOIDC, refusal.reason, observed);
    } else {
      const err = missionGateRefusal(refusal, missionId, ctx, observed) as MissionGrantError | MissionExchangeError;
      ctx.status = err.statusCode;
      ctx.body = {
        error: err.error,
        ...(err.error_description !== undefined ? { error_description: err.error_description } : {}),
        ...(err.missionError ? refusalMembers(err.missionError, ctx.oidc.params?.grant_type) : {}),
      };
      // @spec mission-base#gating (#2095): a transient refusal counts nothing,
      // and carries the Retry-After the inner wrapper cannot add after the fence.
      if (err.statusCode === 503) {
        refundUndelivered(kernel, ctx);
        ctx.set("Retry-After", String(opts.stateRecoveryRetryAfter ?? 5));
      }
    }
    ctx.set("cache-control", "no-store");
  }

  /**
   * @spec control-plane#rollback (#250 step 3): answer 503
   * `temporarily_unavailable` in place of any response but discovery metadata
   * and the key set while the kernel is uncertain. True when it refused.
   */
  function refuseWhileUncertain(ctx: { method: string; path: string; status: number; body: unknown; set(field: string, value: string): void }): boolean {
    if (!kernel.recoveryUncertainty() || isRecoveryDiagnostic(ctx)) return false;
    ctx.status = 503;
    ctx.body = {
      error: "temporarily_unavailable",
      error_description: "the authorization server's durable state is uncertain and must be reconciled before it serves again",
    };
    ctx.set("cache-control", "no-store");
    return true;
  }

  // @spec mission#issuance-gating (#250): THE RELEASE FENCE, the AS's final
  // decision to release a token. It must stay the first `provider.use` here.
  // Provider#use splices each middleware ahead of the route dispatcher in
  // registration order, so the first registered is the outermost: its code
  // after `next()` runs after every other wrapper's, the request-path drain's
  // `await` included, and nothing in the AS awaits after it before Koa's
  // `respond` writes the body. A revocation that commits before this point is
  // refused here; one that commits after it is acknowledged after the token
  // was answered. It covers every 200 that releases an `access_token` naming
  // a Mission this AS issues: every grant on the token route and the
  // transaction endpoint, a stored result served again included.
  provider.use(async (ctx, next) => {
    // @spec device-authorization#issuance (#2095): the device code a request
    // presents is consumed only once its response is decided.
    const redemption = new DeviceRedemption();
    try {
      const settled = await rotations.run(() => redemption.run(next), () => {
        // A termination can destroy the family during the request drain.
        // Give it precedence over a missing refresh row, then check again
        // after the adapter finishes and before the response leaves.
        fenceRelease(ctx);
        if (refuseWhileUncertain(ctx)) return false;
        const body = ctx.body as { access_token?: unknown; refresh_token?: unknown } | undefined;
        return ctx.status === 200 && typeof body?.access_token === "string" && typeof body.refresh_token === "string";
      });
      if (!settled) {
        // @spec mission-base#gating (#2095): a rotation lost after the 200
        // delivers nothing. The fence decides on current state first, so a
        // Mission that ended meanwhile is refused with its mission_error and
        // keeps its count (D771); otherwise the count is returned.
        fenceRelease(ctx);
        if (ctx.status === 200) {
          refundUndelivered(kernel, ctx);
          ctx.status = 400;
          ctx.body = { error: "invalid_grant" };
          ctx.set("cache-control", "no-store");
        }
      }
      // @spec mission-base#gating (#2095): the fence decides before a held
      // code settles, so a transient refusal at release keeps the code; the
      // check after the settle stays the last one before the response.
      fenceRelease(ctx);
      await redemption.settle(leavesGrantUsable(ctx));
      fenceRelease(ctx);
      // @spec control-plane#rollback (#250 step 3): uncertainty that began while
      // this request was in flight (a write elsewhere, the request-path drain)
      // still refuses its response, here where nothing awaits after.
      refuseWhileUncertain(ctx);
    } finally {
      redemption.release();
    }
  });
  // RFC 8628 Section 5.1 (#1202, D1121): the verification page refuses a user
  // agent's entries, before any code lookup, once its codes that matched no
  // session reach the throttle's limit, and ends no session doing so. The
  // key is the request's address (`ctx.ip`): behind a proxy, a deployment
  // sets the provider's proxy trust so it names the user agent.
  const verificationThrottle = new DeviceVerificationThrottle(opts.deviceVerificationThrottle);
  provider.use(async (ctx, next) => {
    if (ctx.method !== "POST" || ctx.path !== "/device" || !enabled("device-authorization")) return next();
    // The entry reserves its place before the lookup, so overlapping entries
    // never pass the limit together; it settles once the lookup answered.
    const ticket = verificationThrottle.admit(ctx.ip);
    if (!ticket) {
      ctx.status = 429;
      ctx.set("content-type", "text/html; charset=utf-8");
      ctx.set("cache-control", "no-store");
      ctx.body = deviceThrottledPage();
      return;
    }
    let counted = false;
    try {
      await next();
      counted = (ctx.state as DeviceVerificationState).deviceCodeUnknown === true;
    } finally {
      verificationThrottle.settle(ticket, counted);
    }
  });
  // @spec #831 (role binding): the provider's keystore holds the access-token
  // key alone (`jwks`), so it signs nothing under another role's key. The
  // jwks_uri still publishes every role's public key: the provider serves the
  // route, with its CORS handling and content type, and only the key set it
  // answered with is replaced by `publicJwks`.
  // @spec #831 B2: the response declares an explicit freshness lifetime, the
  // interval a pending generation is published before it activates.
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.method === "GET" && ctx.path === "/jwks" && ctx.status === 200) {
      ctx.body = { keys: opts.publicJwks.keys };
      ctx.set("cache-control", `max-age=${JWKS_MAX_AGE_SECONDS}`);
      if (opts.jwksRevision !== undefined) ctx.set("etag", `"${opts.jwksRevision}"`);
    }
  });
  // @spec status#historical-key-set (#831 B3): the historical key set, while
  // it lists a key. Its `typ` is `jwk-set+jwt`, served as that media type;
  // it declares the same explicit freshness as `/jwks`, and the ring
  // revision as its `ETag`, since it changes only with the ring.
  provider.use(async (ctx, next) => {
    if (ctx.path !== HISTORICAL_JWKS_PATH || opts.historicalKeySet === undefined) return next();
    if (ctx.method !== "GET" && ctx.method !== "HEAD") {
      ctx.status = 405;
      ctx.set("allow", "GET, HEAD");
      return;
    }
    ctx.status = 200;
    ctx.set("content-type", HISTORICAL_KEY_SET_MEDIA_TYPE);
    ctx.set("cache-control", `max-age=${JWKS_MAX_AGE_SECONDS}`);
    if (opts.jwksRevision !== undefined) ctx.set("etag", `"${opts.jwksRevision}"`);
    ctx.body = opts.historicalKeySet;
  });

  // @spec control-plane#rollback (#250 step 3): a witnessed kernel whose durable
  // state became uncertain while running (a witness write that failed, or a
  // write that bypassed its guard) refuses every state-dependent request until
  // it is reconciled offline. Only discovery metadata and the key set, which
  // read no Mission state, still answer.
  provider.use(async (ctx, next) => {
    if (refuseWhileUncertain(ctx)) return;
    await next();
  });

  // @spec derivation-limits#counted-operations (#935, D772): settles the
  // derivations a request counted without a reservation. Registered after the
  // fence, so it runs inside it: its code after `next()` sees the response the
  // grant produced, or the exception that escaped it, before the fence
  // decides, and awaits nothing.
  provider.use(async (ctx, next) => {
    let threw = false;
    try {
      await next();
    } catch (e) {
      threw = true;
      throw e;
    } finally {
      settleCountedDerivations(kernel, ctx, threw);
    }
  });

  // @spec device-authorization#request (#1202): the device authorization
  // intake, before the provider parses the request (Provider#use splices it
  // ahead of the route dispatcher).
  if (enabled("device-authorization")) provider.use(deviceAuthorizationIntake);
  // @spec request-provenance#replay (#939 slice 2a-2, D1119 Q1): the PAR
  // admission scope, outside the intake: it commits on the provider's 201
  // with the saved request's request_uri and releases on anything else. The
  // wrappers outside it change a PAR response only for a witnessed kernel
  // store, on which the type that reserves under it is refused (Q5).
  provider.use(pushedRequestAdmission);
  // @spec mission#submission-processing (#1411): the PAR intake, before the
  // provider's own RAR check (par-intake.ts).
  provider.use(implementsLayers(layersOf(opts)) ? pushedRequestIntake : pushedRequestIntakeWithoutIntent);

  // @spec DTR (draft-gerber-oauth-deferred-token-response-00): the deferred
  // grant on the REAL /token endpoint, for an AROP deferral (capability
  // `deferred`) and a Mission approval deferral (`deferred-approval`).
  // Registered AFTER construction so the URN is in configuration.grantTypes
  // before any client is validated (clients are validated lazily on first
  // Client.find, i.e. at request time). `deferral_code` (poll) and
  // `deferred_authorization` (AROP initiation) are declared so the token
  // endpoint does not strip them from ctx.oidc.params.
  const arop = opts.deferrals && enabled("deferred") ? opts.deferrals : undefined;
  if (grantEnabled.get(DEFERRED_GRANT_TYPE) && (arop || missionApproval || expansionDeferrals)) {
    provider.registerGrantType(
      DEFERRED_GRANT_TYPE,
      (ctx) => handleDeferredGrant(opts, arop, missionApproval, expansionDeferrals, provider, ctx),
      // `scope` (@spec mission#scope-projection) is read on the redeeming request.
      new Set(["deferral_code", "deferred_authorization", "scope"]),
    );
  }

  // @spec deferred-approval#deferred-approval: a pending-request code is
  // redeemed through the wrapped authorization_code grant, and a deferral
  // code is cancelled at the revocation endpoint.
  if (missionApproval) {
    registerDeferredAuthorizationCodeGrant(provider, opts, missionApproval, new DeferredAuthorizationCodes(missionApproval));
    provider.use(cancelOnRevocation(missionApproval));
  }
  if (expansionDeferrals) {
    provider.use(cancelExpansionDeferralOnRevocation(expansionDeferrals));
  }
  // @spec mission-base#lifecycle (#2095; R5-T2, D1466, D1470): a refresh
  // token the provider's memory no longer holds is revoked through its
  // retained association, its lineage ended as reuse ends it.
  provider.use(endedCredentials.revocation(lineageReuse));

  // @spec child-delegation#child-client-identity — the RFC 7523 JWT-bearer
  // authorization grant a Child Mission's actor redeems AS ITSELF. Registered
  // whenever child delegation is on (the default; not behind a wiring option) so
  // the URN is in configuration.grantTypes
  // before the child client is validated (clients validate lazily at Client.find),
  // and so a child client that lists this grant type is not rejected as
  // invalid_client_metadata. `assertion` is declared in the params set or the
  // token endpoint strips it; client_assertion/_type are auth params and survive.
  // @spec mission-template#dispatch-handoff (#1158): the same grant type
  // redeems a Dispatch Handoff grant, selected by the assertion's own `typ`;
  // each branch verifies its own `typ`, so neither accepts the other's grant.
  if (grantEnabled.get(CHILD_JWT_BEARER_GRANT_TYPE)) {
    provider.registerGrantType(
      CHILD_JWT_BEARER_GRANT_TYPE,
      (ctx) => handleJwtBearerGrant(opts, provider, ctx),
      // `scope` (@spec mission#scope-projection) narrows the projected scope.
      new Set(["assertion", "scope"]),
    );
  }

  // @spec child-delegation#child-creation — Child Mission CREATION is now an RFC
  // 8693 token exchange (grant_type=token-exchange, requested_token_type=jwt),
  // handled by handleChildCreationExchange (adapters/continuation-grant.ts). The
  // legacy PAR + refresh-token `parent_token` creation grant is removed: the
  // parent is resolved FROM the subject_token (its Mission access token) and
  // possession is a DPoP proof over that token's cnf, never a reusable bearer
  // refresh credential (#448).

  // @spec mission-template#dispatch — instantiate an ordinary Mission from a
  // Mission Template at /token. Every param the handler reads MUST be
  // declared here or stripGrantIrrelevantParams removes it from
  // ctx.oidc.params (pinned empirically on the other custom grants).
  if (grantEnabled.get(MISSION_DISPATCH_GRANT_TYPE)) {
    provider.registerGrantType(
      MISSION_DISPATCH_GRANT_TYPE,
      (ctx) => serializeDispatch(opts.kernel, ctx, () => handleMissionDispatchGrant(provider, opts, ctx)),
      // `authorization_details` carries the dispatcher's authority proposal
      // (@spec mission#authority-proposal), the same standard carriage as PAR
      // and the child/expansion exchanges; it MUST be declared here or
      // stripGrantIrrelevantParams removes it.
      // `scope` (@spec mission#scope-projection) narrows the projected scope.
      new Set(["template_id", "mission_intent", "dispatch_event_id", "authorization_details", "scope"]),
    );
  }

  // @spec id-continuation-assertion — the RFC 8693 token-exchange grant: an ICA
  // subject token in, a Mission-rooted continuation ID-JAG out. Registered
  // whenever any token-exchange profile is on (the default; mirrors
  // CHILD_JWT_BEARER_GRANT_TYPE) so a client listing the URN is not rejected as
  // invalid_client_metadata; the handler validates the
  // wiring lazily. Every param the handler reads MUST be in this set or the token
  // endpoint strips it. PINNED empirically by the integration test: `resource` IS
  // stripped for this custom grant unless declared here (the resourceIndicators
  // machinery does NOT retain it), so it is declared. `scope` is not read by the
  // handler and so is not declared. client_assertion/_type are auth params and
  // survive independently. Each profile's branch is gated again inside
  // handleTokenExchangeGrant.
  if (grantEnabled.get(TOKEN_EXCHANGE_GRANT_TYPE)) {
    provider.registerGrantType(
      TOKEN_EXCHANGE_GRANT_TYPE,
      (ctx) => handleTokenExchangeGrant(opts, provider, ctx),
      new Set([
        "subject_token",
        "subject_token_type",
        "actor_token",
        "actor_token_type",
        "audience",
        "resource",
        "requested_token_type",
        "authorization_details",
        // @spec discovery#adjudication (#1469 stage 1): the encounter hints,
        // kept as the agent's claim, never identity.
        "encountered_resource",
        "resource_declaration_digest",
        // @spec mission-base#exchange (#2095, D1378 ruling 1): declared so the
        // token exchange can refuse it `invalid_request` (an exchange issues no
        // refresh token); undeclared, the token endpoint would strip it and the
        // request would pass as if it had not been sent.
        "request_refresh_token",
        // @spec expansion / child-delegation — the possession-fixed delegation
        // exchanges read these; each MUST be declared here or stripGrantIrrelevantParams
        // removes it. `mission_intent` (widened/child intent), `child_actor`
        // (child-creation), `parent` (non-authoritative cross-check), `deferral_code`
        // (expansion deferred poll).
        "mission_intent",
        "child_actor",
        "parent",
        // @spec expansion#submission — the non-authoritative
        // `predecessor` cross-check (mirrors `parent`) and the REQUIRED
        // `creation_request_id`; each MUST be declared here or
        // stripGrantIrrelevantParams removes it.
        "predecessor",
        "creation_request_id",
        // Refused on the exchange: a deferred expansion is polled on the
        // deferred grant (#1177).
        "deferral_code",
        // @spec expansion#completion-modes (#1177): the deferred token
        // response's opt-in.
        "completion_mode",
        // @spec child-delegation#carryover-commit — the carryover result
        // retrieval mode of the child-creation completion surface (no new
        // endpoint and no new metadata member).
        "carryover_replacement",
        // @spec mission#scope-projection — declared so an exchange's requested
        // `scope` is honored or refused, never stripped unseen.
        "scope",
      ]),
      // @spec id-continuation-assertion — the ICA continuation exchange takes
      // zero or more `resource` (ICA -02 5.5.3 rule 1). @spec mission-base#exchange
      // (Stage 3 W1a re-review): the same-Mission exchange refuses several
      // targets at step 6. So `resource` and `audience` are repeatable here,
      // and every other exchange refuses a repeated one itself
      // (handleTokenExchangeGrant), with oidc-provider's error, as before.
      new Set(["resource", "audience"]),
    );
  }

  // @spec issuance-grant#effective-set-projection (#617 review 1) — stamp
  // `Retry-After` on the transient refusal. oidc-provider's error handler
  // renders a body from the error object and never reads headers off it, so
  // the header is applied here: Provider#use splices each middleware BEFORE
  // the internal route dispatcher, so this wrapper observes the rendered
  // response body of every route, custom grant included. An explicit
  // Retry-After set by a handler wins.
  provider.use(async (ctx, next) => {
    await next();
    const body = ctx.body as { error?: unknown } | undefined;
    if (body?.error === "temporarily_unavailable" && !ctx.response.get("Retry-After")) {
      ctx.set("Retry-After", String(opts.stateRecoveryRetryAfter ?? 5));
    }
  });

  // @spec mission#scope-projection — the token response reports the scope
  // actually granted (RFC 6749 Section 5.1): the OIDC values granted plus the
  // projected ones, and no member when nothing was granted. Applied to every
  // Mission-bound issuance oidc-provider or a custom grant rendered, keyed on
  // the minted AccessToken the projection decided.
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.oidc?.route !== "token" || ctx.status !== 200) return;
    const body = ctx.body as Record<string, unknown> | undefined;
    const at = (ctx.oidc.entities as { AccessToken?: object } | undefined)?.AccessToken;
    if (!body || typeof body.access_token !== "string" || !at || !responseScopes.has(at)) return;
    const granted = responseScopes.get(at);
    if (granted) body.scope = granted;
    else delete body.scope;
  });

  // @spec mission#grant-binding — `mission_expires_at` (and `mission_id`) on the
  // DIRECT-creation success response. Direct creation completes as the native
  // `authorization_code` token response, which oidc-provider renders internally,
  // so the members are stamped here: Provider#use splices this middleware BEFORE
  // the internal route dispatcher, so it observes the rendered token body (the
  // seam the Retry-After wrapper above already relies on) with
  // `ctx.oidc.entities.AccessToken` populated and its `grantId` bound.
  //
  // The creation-completing grants: `authorization_code`, whose single-use
  // redemption IS the creation-completing body, where the member is a MUST,
  // and (@spec device-authorization#issuance, #1202) the device access token
  // response that creates the Mission, the same single-use body. Every custom
  // grant (dispatch, the token exchanges, DTR) rides the same route and stamps
  // its own body at its own handler. A grant with no Mission (an ordinary
  // OAuth grant) is left untouched.
  //
  // @spec mission-base#token-response (Stage 3 W1a RC5, D1424): a successful
  // `refresh_token` redemption under a Mission is another token response,
  // where the two members are a SHOULD this deployment takes up: the same
  // committed values, and nothing more. The first-issuance confirmations
  // (and the device grant's `authorization_details`) stay on the
  // creation-completing grants alone.
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.oidc?.route !== "token") return;
    const grantType = ctx.oidc.params?.grant_type;
    const firstIssuance = grantType === "authorization_code" || grantType === DEVICE_CODE_GRANT_TYPE;
    if (!firstIssuance && grantType !== "refresh_token") return;
    const body = ctx.body as Record<string, unknown> | undefined;
    if (ctx.status !== 200 || !body || typeof body.access_token !== "string") return;
    const at = ctx.oidc.entities?.AccessToken as { grantId?: string; rar?: unknown } | undefined;
    const grantId = at?.grantId;
    if (!grantId) return;
    // A refresh lineage resolves its Mission as its gate does: the Mission
    // whose grant it is, or the one its grant is bound to.
    const record = firstIssuance ? opts.kernel.findByGrant(grantId) : missionGateTarget(grantId)?.record;
    if (!record) return;
    // @spec device-authorization#issuance: oidc-provider's device_code grant
    // renders no `authorization_details` (lib/actions/grants/device_code.js
    // 9.10.0 L118-120); the granted ones are what the token carries.
    if (grantType === DEVICE_CODE_GRANT_TYPE) body.authorization_details = at.rar;
    body.mission_id = record.id;
    // @spec mission#grant-binding — the COMMITTED record value, verbatim: the
    // effective expiry is read back from the record, never recomputed while
    // rendering, so a replayed or recovered completion returns the same string.
    body.mission_expires_at = record.expires_at;
    if (!firstIssuance) return;
    // @spec mission-intent#confirming, mission-approval-ceremony#confirming
    // @spec mission-base#token-response (#2095, D1415): only the layers this
    // configuration implements, so a base-only configuration adds none.
    Object.assign(body, firstIssuanceConfirmations(record, implementsLayers(layersOf(opts))));
  });

  // @spec control-plane#fanout — the request-path drain. Durable subscriber
  // deliveries are awaited HERE, once per request, after the handler returned
  // and before the response is flushed: the commit path is synchronous, so an
  // awaited drain launched from it would be the floating promise with a
  // swallowed rejection this replaces. One central seam rather than a call at
  // every terminal funnel, because a terminal transition can also be
  // materialized lazily by the expiry clock inside an ordinary gate. Provider#use
  // splices each middleware BEFORE the internal route dispatcher, so this
  // observes every route, custom grant included. A publication or delivery
  // failure leaves its own durable row pending for the next drain rather than
  // being discarded.
  provider.use(async (ctx, next) => {
    await next();
    await opts.kernel.drainLifecycleOutbox();
  });

  // @spec mission-base#approval, commitments#approval-event (#2095): the
  // resume that answers a decision records the authorization response it
  // gives the client, so a retried or duplicate delivery of that decision
  // receives the same response or the same refusal (decision-outcome.ts).
  // Registered from the resume cookie before anything is awaited, so a
  // decision that finds the interaction consumed waits for this record. The
  // resume is recognized by its cookie, as the middleware below recognizes it.
  // A decision request, which waits for the resumes, is never one itself.
  provider.use(async (ctx, next) => {
    const resumeId = interactionCookieValue(provider, ctx.cookies, "resume");
    if (!resumeId || (ctx.method === "POST" && /^\/interaction\/[^/]+\/decide$/.test(ctx.path))) return next();
    await resumes.track(resumeId, async () => {
      await next();
      recordResumeOutcome(opts.kernel, (uid) => `apev_${uid}`, ctx as never);
    });
  });

  // @spec mission#approval-authentication (#826): a headless approval, and a
  // browser approval in a user agent whose provider session belongs to
  // another account, leave the user agent's session as it was and add none:
  // `decide()` marks both alike. The resume runs
  // without the session cookie this user agent holds, so that session is
  // neither read nor modified. Once the route returns, before the response is
  // flushed, the session the resume's login created is destroyed and its
  // cookie removed, on success or error, so the user agent never holds it.
  // The code it issued is not session-bound (expiresWithSession). The
  // headless marker is read from the stored interaction, written only by
  // `decide()`, on every completion of a headless approval: a success, a
  // refusal or a denial.
  //
  // The resume is recognized by the interaction it resumes, not by its path.
  // oidc-provider's resume action loads the interaction named by the resume
  // cookie and never by the path's `:uid`, and its router is neither strict
  // about a trailing slash nor case-sensitive, and serves HEAD on the GET
  // route. A client that owns the user agent controls all of these, so any
  // request whose resume cookie names a headless interaction gets this
  // treatment. The cookie is read exactly as the resume action reads it
  // (same name, signed, interactionCookieValue).
  provider.use(async (ctx, next) => {
    const resumeId = interactionCookieValue(provider, ctx.cookies, "resume");
    const interaction = resumeId ? await provider.Interaction.find(resumeId) : undefined;
    const result = interaction?.result as Record<string, unknown> | undefined;
    if (result?.[HEADLESS_APPROVAL_RESULT] !== true) return next();
    const sessionCookie = /^_session(?:\.sig)?$/;
    const kept = (ctx.req.headers.cookie ?? "")
      .split(";")
      .filter((c) => c.trim() && !sessionCookie.test(c.trim().split("=")[0] ?? ""));
    if (kept.length) ctx.req.headers.cookie = kept.join(";");
    else delete ctx.req.headers.cookie;
    try {
      await next();
    } finally {
      const set = ctx.response.get("set-cookie") as unknown as string[] | string | undefined;
      const lines = typeof set === "string" ? [set] : set ?? [];
      for (const line of lines) {
        const [name, value] = (line.split(";")[0] ?? "").split("=");
        if (name?.trim() === "_session" && value) await (await provider.Session.find(value.trim()))?.destroy();
      }
      const rest = lines.filter((l) => !sessionCookie.test((l.split("=")[0] ?? "").trim()));
      if (rest.length !== lines.length) {
        if (rest.length) ctx.set("set-cookie", rest);
        else ctx.remove("set-cookie");
      }
    }
  });

  provider.use(makeRoutes(provider, opts));
  // @spec mission-base#gating (#2095): the refresh_token and
  // authorization_code handlers, wrapped after every registration of either
  // grant type, so a credential of an ended Mission is refused with its
  // `mission_error` once its presenter passes the checks before the gate.
  endedCredentials.install(provider, endedMissionRefusal as EndedMissionRefusal, lineageReuse);
  return provider;
}

/**
 * @spec mission#scope-projection — what a custom-grant mint passes for
 * oidc-provider's typed `scope` member. Never emitted: save() replaces it with
 * the scope-projection decision (projectMissionBoundScope in buildProvider).
 */
export const SCOPE_DECIDED_AT_SAVE = "";

/**
 * @spec mission#designation, core scope-projection step 4 (#1157): the
 * tokens this AS mints for a client audience, which only the designation
 * mints: an access token audienced to the designated client, which presents
 * it back to this AS's delegated exchange. That exchange consumes the
 * token's `authorization_details`, so the scope projection omits `scope` for
 * it instead of seeking a resource mapping for a client audience. Only AS
 * code marks a token; nothing a client sends can.
 */
const delegationHandles = new WeakSet<object>();

/** Mark `token` (an unsaved AccessToken) as a delegation handle; see {@link delegationHandles}. */
export function markDelegationHandle(token: object): void {
  delegationHandles.add(token);
}

/**
 * @spec mission#designation, mission#delegation (#869, D449): the designations
 * and delegated tokens the delegation exchanges mint, each with the claims its
 * accounting dictates. The save-time gate re-checks the Mission's state for
 * them without counting. Only AS code marks a token; nothing a client sends can.
 */
const delegationMints = new WeakMap<object, Record<string, unknown>>();

/**
 * @spec mission-base#lineage (#2095, D1411): an unsaved access token whose
 * save-time count is fenced on a claim on a `none` Mission's first response
 * ({@link MissionKernel.fenceFirstDelivery}); see {@link markFirstDeliveryFence}.
 */
const firstDeliveryFences = new WeakMap<object, { missionId: string; channel: FirstDeliveryChannel; claim: string }>();

/** Fence the count of `token` (an unsaved AccessToken) on the first-response claim `fence`. */
export function markFirstDeliveryFence(token: object, fence: { missionId: string; channel: FirstDeliveryChannel; claim: string }): void {
  firstDeliveryFences.set(token, fence);
}

/** Mark `token` (an unsaved AccessToken) as a delegation mint carrying `claims`; see {@link delegationMints}. */
export function markDelegationMint(token: object, claims: Record<string, unknown>): void {
  delegationMints.set(token, claims);
}

/**
 * The resource-server info the AS attaches to every resource-bound JWT access
 * token: audience = the resource, JWT format, TTL. Shared by the
 * resourceIndicators config and the custom-grant mints so all project an
 * identical, resource-bound (not opaque) token.
 *
 * It declares no resource-server `scope` vocabulary: authority is the
 * token's `authorization_details`, and a Mission-bound token's `scope` is the
 * scope-projection decision alone (@spec mission#scope-projection,
 * projectMissionBoundScope in buildProvider).
 */
/**
 * @spec mission#token-response, mission#error-mapping (#1503 finding 7, D733
 * ruling 1): the entries a Mission-bound token issued under `record` for
 * `audiences` carries, out of `carried`, the set its mint path computed. Only
 * an entry whose original approved audience includes every token audience is
 * carried; an entry approved for another audience is left out, never carried
 * along. Refused `invalid_target` where no entry is carried, where an entry
 * the token request explicitly names (`explicit`) is not approved for every
 * audience, or where several audiences permit different entries
 * ({@link audienceProjection}). Every Mission-bound mint path applies it
 * before it builds the token, so the token, its response and its issuance
 * record carry the same set; the save-time check is the backstop.
 */
export function audienceCarriedEntries(
  record: Pick<MissionRecord, "authority_set" | "approved_audiences"> & { intent?: MissionRecord["intent"] | undefined },
  audiences: readonly string[],
  carried: readonly unknown[],
  explicit = false,
  types?: RegisteredEntryTypes,
): AuthorityEntry[] {
  // @spec intent#ceiling (Audiences): no resource token for an Intent-bound
  // Mission outside the Intent's audience bound, on any mint path.
  const outsideIntent = intentAudienceRefusal(record, audiences);
  if (outsideIntent !== undefined) throw new errors.InvalidTarget(outsideIntent);
  const projected = audienceProjection(
    audienceReferences(record.authority_set, record.approved_audiences),
    audiences,
    carried,
    explicit,
    types,
  );
  if (projected.refusal !== undefined) throw new errors.InvalidTarget(projected.refusal);
  return projected.issued;
}

/**
 * Whether the token request names a non-empty `authorization_details` (RFC
 * 9396 Section 6), so its entries are explicitly requested ones.
 */
export function namesRequestedRar(ctx: unknown): boolean {
  const raw = (ctx as { oidc?: { params?: Record<string, unknown> } } | undefined)?.oidc?.params?.authorization_details;
  if (typeof raw !== "string") return false;
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) && parsed.length > 0;
  } catch {
    return false;
  }
}

export function resourceServerInfoFor(resource: string, accessTokenTTL: number) {
  return {
    audience: resource,
    accessTokenFormat: "jwt" as const,
    accessTokenTTL,
  };
}

/**
 * Construct the runtime ResourceServer (oidc-provider 9.10 exposes it on the
 * provider instance; @types 9.5 declares ResourceServer as an interface only, so
 * this narrow cast bridges the gap — matrix SPEC_VERSIONS Notes).
 */
export function newResourceServer(
  provider: Provider,
  resource: string,
  info: ReturnType<typeof resourceServerInfoFor>,
): ResourceServer {
  const Ctor = (provider as unknown as {
    ResourceServer: new (identifier: string, data: unknown) => ResourceServer;
  }).ResourceServer;
  return new Ctor(resource, info);
}

/**
 * The AROP Deferred Token Response grant handler, on the real /token endpoint.
 * Runs AFTER client authentication, so `ctx.oidc.client` is set. Two branches:
 *
 *  - Initiation: `deferred_authorization` (JSON `{mission_id, requested}`) and no
 *    `deferral_code` -> open a deferral and return the DTR initiation body
 *    (HTTP 400 authorization_pending + deferral_code/expires_in/interval,
 *    Cache-Control: no-store). This is set directly on ctx because the OAuth
 *    error renderer (err_out) drops any member other than error/error_description.
 *    Only the Mission's own client may open one, and the deferral records that
 *    client and its DPoP key (#1348).
 *  - Poll/redeem: `deferral_code` present -> `deferrals.redeem(code)`, once
 *    the poller is the recording client (else `invalid_grant`, as an unknown
 *    code) and its proof is under the recorded key (else `invalid_dpop_proof`). Error
 *    states map to the RFC 8628-shaped OAuth errors (all HTTP 400); a
 *    DeferredToken mints a REAL resource-bound mission JWT (see mintDeferredToken).
 *
 * @spec deferred-approval#deferred-sequencing (step 5): an `mdfr_` code is a
 * Mission approval deferral, polled by {@link pollMissionApprovalDeferral}.
 * Each kind is served only where its capability is on; a code of a kind this
 * deployment does not serve is unknown (`invalid_grant`).
 */
async function handleDeferredGrant(
  opts: AdapterOptions,
  deferrals: DeferralStore | undefined,
  missionApproval: MissionApprovalDeferralStore | undefined,
  expansionDeferrals: ExpansionDeferralStore | undefined,
  provider: Provider,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const params = ctx.oidc.params as Record<string, unknown>;

  // @spec expansion#completion-modes (#1177): a deferred expansion's poll.
  if (typeof params.deferral_code === "string" && params.deferral_code.startsWith(EXPANSION_DEFERRAL_PREFIX)) {
    if (!expansionDeferrals) throw new errors.InvalidGrant("unknown or already-redeemed deferral_code");
    await pollDeferredExpansion(opts, provider, ctx, params.deferral_code);
    return;
  }

  if (typeof params.deferral_code === "string" && params.deferral_code.startsWith(MISSION_APPROVAL_DEFERRAL_PREFIX)) {
    if (!missionApproval) throw new errors.InvalidGrant("unknown or already-redeemed deferral_code");
    await pollMissionApprovalDeferral(opts, provider, missionApproval, ctx, params.deferral_code);
    return;
  }
  if (!deferrals) {
    if (typeof params.deferral_code === "string" && params.deferral_code) {
      throw new errors.InvalidGrant("unknown or already-redeemed deferral_code");
    }
    throw new errors.InvalidRequest("deferral_code required");
  }

  // --- Poll/redeem: the client presents the deferral_code. ---
  if (typeof params.deferral_code === "string" && params.deferral_code) {
    // @spec RFC 9449 Section 4.3 (#1173, #1199 review): the proof is verified
    // BEFORE the deferral is redeemed, so a refused proof (a retryable refusal
    // at the replay cache's bound included) leaves an approved deferral
    // redeemable. The verified key binds the minted token. The token endpoint
    // does not pre-validate DPoP for custom grants; where the AS requires a
    // nonce, the shared verifier checks it (D1470).
    const proofJws = ctx.get("DPoP");
    // D1419 (5), D1478: a missing required proof is a failed proof.
    if (!proofJws) {
      refuseTokenEndpointProof(ctx, { description: "DPoP proof JWT required" });
      return;
    }
    const verified = await verifyTokenEndpointDpop(opts, proofJws);
    if (!verified.ok) {
      refuseTokenEndpointProof(ctx, verified);
      return;
    }
    // Both checks run before redeem, so a refused poll leaves the deferral and
    // the Mission's derivation count unchanged (#1348).
    const recorded = deferrals.recorded(params.deferral_code);
    if (recorded) {
      // @spec DTR -00 Sections 5.5.1 and 5.6: a code issued to another client
      // is answered as an unknown one, and so is a deferral whose recorded
      // client is not the Mission's own client. Checked first, so a refusal
      // to any other client never reveals that the code exists.
      const mission = opts.kernel.get(recorded.missionId);
      if (
        recorded.clientId !== ctx.oidc.client?.clientId ||
        (mission !== undefined && mission.client_id !== recorded.clientId)
      ) {
        throw new errors.InvalidGrant("unknown or already-redeemed deferral_code");
      }
      // @spec DTR -00 Section 10.1: the code is this client's, so a proof
      // under another key is invalid_dpop_proof; the deferral stays
      // redeemable under the key that opened it.
      if (recorded.jkt !== verified.proof.jkt) {
        refuseTokenEndpointProof(ctx, { description: "DPoP proof key is not the key bound to this deferral_code" });
        return;
      }
    }
    // @spec runtime#input-authority-dependency (#2095, D1378 ruling 5): the
    // Mission's declared dependency is decided once the deferral resolves and
    // before it is spent, so a refusal by its kind (503, or known state
    // `invalid_grant`) leaves the deferral redeemable and a later poll
    // delivers. A pending, denied or expired deferral keeps its own answer,
    // and every other gate refusal is the save-time gate's.
    const r = deferrals.redeem(params.deferral_code, (mission) => {
      try {
        opts.kernel.checkDerivation(mission.id);
      } catch (e) {
        const dependency = dependencyRefusal(e, ctx);
        if (dependency) throw dependency;
      }
    });
    if ("error" in r) {
      switch (r.error) {
        case "authorization_pending":
          throw new errors.AuthorizationPending();
        case "slow_down":
          throw new errors.SlowDown();
        case "expired_token":
          throw new errors.ExpiredToken();
        case "access_denied":
          throw new errors.AccessDenied();
        case "mission_not_active":
          // @spec mission#issuance-gating: refused as any grant other than a
          // Token Exchange is, with the Mission's own mission_error.
          throw inactiveMissionRefusal("mission is not active", r.observed);
        default:
          throw new errors.InvalidGrant("unknown or already-redeemed deferral_code");
      }
    }
    await mintDeferredToken(opts, provider, ctx, r, verified.proof.jkt);
    return;
  }

  // --- Initiation: the client submits the mission subset it wants deferred. ---
  const raw = params.deferred_authorization;
  if (typeof raw === "string" && raw) {
    // @spec mission#scope-projection — no token is issued here, so a
    // requested `scope` is refused rather than dropped: it belongs on the
    // redeeming request, whose issuance it narrows.
    if (params.scope !== undefined) {
      throw new errors.InvalidRequest("scope is accepted on the deferral_code redemption that issues the token");
    }
    let intent: { mission_id?: unknown; requested?: unknown };
    try {
      intent = JSON.parse(raw) as { mission_id?: unknown; requested?: unknown };
    } catch {
      throw new errors.InvalidRequest("deferred_authorization must be a JSON object");
    }
    if (typeof intent.mission_id !== "string" || !Array.isArray(intent.requested)) {
      throw new errors.InvalidRequest("deferred_authorization requires mission_id and requested[]");
    }
    // @spec resource-access#entry-validation, child-delegation#fanout (#2096,
    // D1404): per requested entry, the numbers the client wrote as fractions
    // that binary64 read as integers; text the strict reader cannot read is
    // refused as text that does not parse.
    const roundedByEntry = roundedIntegersByEntry(raw, ["requested"]);
    if (!roundedByEntry) throw new errors.InvalidRequest("deferred_authorization must be a JSON object");
    // @spec resource-access#entry-validation (#1278, D457): the requested
    // entries are minted onto the deferred token as submitted, and the subset
    // check below reads no `locations`, so an entry of this type carrying it
    // is refused here, before any deferral opens.
    const refusedMember = refusedMemberInRequest(intent.requested);
    if (refusedMember) throw new InvalidAuthorizationDetails(refusedMember);
    // @spec resource-access#matching-allowed-delegates (#1373): the deferred
    // token carries the requested entries as submitted, and the subset check
    // reads a delegate matcher's `sub` and `sub_profile` only, so a matcher
    // carrying another member is refused before any deferral opens.
    const malformedMatcher = malformedMatcherInRequest(intent.requested);
    if (malformedMatcher) throw new InvalidAuthorizationDetails(malformedMatcher);
    // @spec DTR -00 Section 10.1 (#1348): the deferral is bound to this
    // request's key, which every poll must prove. Required here because the
    // poll requires it.
    const proofJws = ctx.get("DPoP");
    // D1419 (5), D1478: a missing required proof is a failed proof.
    if (!proofJws) {
      refuseTokenEndpointProof(ctx, { description: "DPoP proof JWT required" });
      return;
    }
    const verified = await verifyTokenEndpointDpop(opts, proofJws);
    if (!verified.ok) {
      refuseTokenEndpointProof(ctx, verified);
      return;
    }
    // #1348: the deferred token is a token of this Mission, minted on its own
    // grant, so only the Mission's own client may open a deferral on it. Another
    // client gets the same answer as for an unknown Mission, and gets it before
    // the store's state and subset checks, so the refusal discloses neither the
    // Mission's state nor its authority (#1740, D862).
    const clientId = ctx.oidc.client?.clientId as string;
    if (opts.kernel.get(intent.mission_id)?.client_id !== clientId) {
      throw new errors.InvalidRequest("mission is not active");
    }
    const requested = intent.requested as AuthorityEntry[];
    let pending;
    try {
      pending = deferrals.open({
        missionId: intent.mission_id,
        requested,
        clientId,
        jkt: verified.proof.jkt,
        // @spec mission#token-response, mission#error-mapping (#1503 finding
        // 7, D733 ruling 1): the deferred token is issued for the first
        // requested entry's audience and carries exactly the requested
        // entries, which the request names explicitly, so one whose original
        // approved audience does not include that audience is refused
        // invalid_target, once the request is within the Mission and before
        // any deferral opens.
        admit: (mission) => {
          const first = requested[0]?.resource;
          if (typeof first === "string") audienceCarriedEntries(mission, [first], requested, true);
          // @spec resource-access#entry-validation, child-delegation#fanout
          // (#2096, D1404): the deferred token carries the requested entries
          // as submitted, so a requested delegation limit is the client's,
          // read as at creation, once the Mission is active and the request
          // within it.
          for (const [i, entry] of requested.entries()) {
            const refused = delegationLimitViolation(entry, roundedByEntry[i]);
            if (refused) throw new InvalidAuthorizationDetails(refused);
          }
        },
      });
    } catch (e) {
      // @spec mission#subset, mission#error-mapping (#1720 item 3, D859): AROP
      // never widens, so requested authority the comparison cannot establish
      // as a subset of the active Mission, whether it exceeds it or the
      // comparison cannot decide, is refused invalid_authorization_details,
      // as the originating grant's own validation would refuse it (DTR -00
      // Section 5.3.1). The ownership and authentication refusals above keep
      // their codes.
      if (e instanceof DeferralError) {
        if (e.code === "out_of_authority") throw new InvalidAuthorizationDetails(e.message);
        // @spec mission#issuance-gating, mission#error-mapping (#1740, D862,
        // D863): only the Mission's own client reaches the store, so a Mission
        // that is not active, suspension included, is refused invalid_grant,
        // as any grant other than a Token Exchange is. The refusal carries no
        // mission_error: that diagnostic goes only to a client presenting the
        // Mission's grant, and this initiation presents none.
        throw new errors.InvalidGrant(e.message);
      }
      throw e;
    }
    // DTR initiation body (HTTP 400). Set on ctx directly: the OAuth error
    // renderer would strip deferral_code/expires_in/interval. Status BEFORE body
    // (Koa forces 200 if body is set first).
    ctx.status = 400;
    ctx.body = {
      error: pending.error,
      deferral_code: pending.deferral_code,
      expires_in: pending.expires_in,
      interval: pending.interval,
    };
    ctx.set("cache-control", "no-store");
    return;
  }

  throw new errors.InvalidRequest("deferral_code (poll) or deferred_authorization (initiation) required");
}

/**
 * Mint the REAL mission token on redemption. The token MUST be resource-bound
 * (JWT, aud = the resource), not opaque, or the RS rejects it: that requires a
 * ResourceServer. Setting grantId lets the existing extraTokenClaims hook attach
 * the `mission` claim (D42: the ACTIVE Mission, unchanged) and re-gate on active
 * state — the claim is never hand-set here. The credential never outlives the
 * recorded approval expiry (approved_until bounds the TTL).
 */
async function mintDeferredToken(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  deferred: DeferredToken,
  /** The verified DPoP proof key's thumbprint (handleDeferredGrant): the minted token's binding. */
  jkt: string,
): Promise<void> {
  const record = opts.kernel.get(deferred.mission.id);
  if (!record || !record.grant_id) {
    throw new errors.InvalidGrant("mission grant not found for deferral");
  }

  // Containment: derive the resource fallback from the EFFECTIVE set (a fresh
  // mission has no containment, so this is the approved set as-is).
  const resource =
    deferred.authorization_details[0]?.resource ??
    opts.kernel.effectiveAuthoritySet(record)[0]?.resource ??
    opts.issuer;
  const info = resourceServerInfoFor(resource, opts.accessTokenTTL ?? 300);
  // TTL MUST NOT outlive approved_until (D42: the credential is bounded by the
  // recorded approval expiry).
  info.accessTokenTTL = Math.min(
    info.accessTokenTTL,
    Math.max(1, Math.floor((Date.parse(deferred.approved_until) - Date.now()) / 1000)),
  );

  const at = new provider.AccessToken({
    accountId: record.subject.sub,
    client: ctx.oidc.client as NonNullable<typeof ctx.oidc.client>,
    grantId: record.grant_id,
    gty: DEFERRED_GRANT_TYPE,
    rar: deferred.authorization_details,
    scope: SCOPE_DECIDED_AT_SAVE,
  });
  at.resourceServer = newResourceServer(provider, resource, info);
  at.jkt = jkt; // sender-constrain to the DPoP key (tokenType -> DPoP)
  ctx.oidc.entity("AccessToken", at);
  const jwt = await at.save();

  ctx.status = 200;
  ctx.body = {
    access_token: jwt,
    token_type: "DPoP",
    expires_in: at.expiration,
    // @spec mission#scope-projection — the projected value save() decided.
    ...(at.scope ? { scope: at.scope } : {}),
    authorization_details: deferred.authorization_details,
  };
  ctx.set("cache-control", "no-store");
}

/**
 * @spec child-delegation#child-client-identity — the RFC 7523 JWT-bearer
 * authorization-grant handler on the real /token endpoint. Client authentication
 * (private_key_jwt) runs BEFORE this handler, so `ctx.oidc.client` is the
 * AUTHENTICATED child actor. The child presents the child-bound assertion the AS
 * handed its parent on child creation (mintChildGrant) and redeems it AS ITSELF
 * for a DPoP-bound child access token. Mirrors mintDeferredToken for the DPoP
 * binding, the resource-server mint, and the mission re-gating (via
 * extraTokenClaims, which runs the child active-state + ancestor-active gate and
 * increments derivation_count exactly once — this handler deliberately does not
 * gate). The load-bearing control is step 3: the assertion's `client_id` MUST
 * equal the authenticated client, which is what makes conveying the assertion
 * through the parent safe (the parent, a different client, cannot redeem it).
 */
async function handleJwtBearerGrant(opts: AdapterOptions, provider: Provider, ctx: KoaContextWithOIDC): Promise<void> {
  const assertion = (ctx.oidc.params as Record<string, unknown>).assertion;
  let typ: unknown;
  try {
    typ = typeof assertion === "string" ? decodeProtectedHeader(assertion).typ : undefined;
  } catch {
    typ = undefined;
  }
  if (typ === DISPATCH_HANDOFF_TYP) {
    if (!capabilityEnabled(opts, "templates")) throw new errors.InvalidGrant("invalid dispatch handoff grant");
    await handleDispatchHandoffRedemption(opts, provider, ctx, assertion as string);
    return;
  }
  if (!capabilityEnabled(opts, "child-delegation")) throw new errors.InvalidGrant("invalid child-bound grant assertion");
  await handleChildJwtBearerGrant(opts, provider, ctx);
}

async function handleChildJwtBearerGrant(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const { kernel } = opts;

  // 1. The assertion is the child-bound grant. The client is already authenticated.
  const params = ctx.oidc.params as Record<string, unknown>;
  const assertion = params.assertion;
  if (typeof assertion !== "string" || !assertion) {
    throw new errors.InvalidRequest("assertion (the child-bound JWT authorization grant) required");
  }

  // 2. Verify the assertion. It is signed by the AS token key, and verifies
  //    under that key alone (#831 role binding); iss = the AS, aud = the token
  //    endpoint, typ = the child-grant typ.
  let claims: Record<string, unknown>;
  try {
    const verified = await jwtVerify(assertion, createLocalJWKSet(opts.accessTokenJwks as never), {
      issuer: opts.issuer,
      audience: `${opts.issuer}/token`,
      typ: CHILD_GRANT_TYP,
    });
    claims = verified.payload as Record<string, unknown>;
  } catch {
    throw new errors.InvalidGrant("invalid child-bound grant assertion");
  }
  const assertedClientId = claims.client_id;
  const missionRef = claims.mission as { id?: unknown; issuer?: unknown; authority_hash?: unknown } | undefined;
  const missionId = missionRef?.id;
  const assertedIssuer = missionRef?.issuer;
  const assertedHash = missionRef?.authority_hash;

  // 3. SECURITY GATE — the assertion names its only authorized redeemer in
  //    `client_id`; it MUST equal the authenticated client. This is the load-bearing
  //    control (it is what makes conveying the assertion through the parent safe).
  //    Set on ctx DIRECTLY (status before body): oidc-provider's invalid_grant
  //    renderer replaces any thrown error_description with the generic "grant
  //    request is invalid", but this gate MUST be distinguishable from the several
  //    other invalid_grant returns, so the DISTINCT error_description is emitted
  //    directly (same technique handleChildCreationExchange uses for mission_denial_reason).
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  if (typeof assertedClientId !== "string" || assertedClientId !== client.clientId) {
    ctx.status = 400;
    ctx.body = {
      error: "invalid_grant",
      error_description: "child grant redeemer does not match the authenticated client",
    };
    ctx.set("cache-control", "no-store");
    return;
  }

  // 4. Resolve the Child Mission; the record is authoritative. Cross-check its
  //    client_id and (#702: (issuer, id) is now the complete Mission identity)
  //    issuer against the assertion (defence in depth against a stale or
  //    tampered assertion); `authority_hash` (#702: not on the baseline
  //    `mission` claim `childMissionClaim` projects) is checked only when the
  //    assertion happens to carry it — present-then-check, never required,
  //    mirroring the AuthZEN/MAS wire-consistency pattern.
  if (typeof missionId !== "string") {
    throw new errors.InvalidGrant("child grant assertion missing mission.id");
  }
  const record = kernel.get(missionId);
  if (!record) {
    throw new errors.InvalidGrant("child mission not found");
  }
  if (
    record.client_id !== assertedClientId ||
    assertedIssuer !== record.issuer ||
    // @spec mission#integrity-anchors (#1917, D1061): the record's anchor,
    // recorded or implied.
    (assertedHash !== undefined && resolvedAnchors(record).authority_hash !== assertedHash)
  ) {
    throw new errors.InvalidGrant("child grant assertion does not match the mission record");
  }
  // 5. DPoP-bind — mirror mintDeferredToken EXACTLY. This proof is the CHILD's own
  //    key; its thumbprint becomes the token's cnf.jkt.
  const proofJws = ctx.get("DPoP");
  // D1419 (5), D1478: a missing required proof is a failed proof.
  if (!proofJws) {
    refuseTokenEndpointProof(ctx, { description: "DPoP proof JWT required" });
    return;
  }
  // @spec RFC 9449 Section 4.3 (#1173): a complete, fresh proof, through the
  // shared token-endpoint verifier (iat window and jti replay included).
  const verified = await verifyTokenEndpointDpop(opts, proofJws);
  if (!verified.ok) {
    refuseTokenEndpointProof(ctx, verified);
    return;
  }
  const { jkt } = verified.proof;

  // @spec mission-base#lineage (#2095, D1411): a Child Mission that does not
  // renew by refresh tokens renews by nothing. The child grant carries no
  // single-use identifier, so its first response is claimed in the kernel,
  // atomically: one presentation mints it; any other replays the delivered
  // response while it is valid, under the key it is bound to, and only where
  // it expires no later than the presented grant (D1415), or is refused.
  // A first redemption that mints nothing releases the claim, and a lost
  // first response is recovered by replay.
  let claim: string | undefined;
  if (kernel.renewalOf(record.id)?.form !== "refresh") {
    const first = kernel.claimFirstDelivery(record.id);
    if (first.kind !== "claimed") {
      const current = kernel.get(record.id) ?? record;
      const issuable = kernel.issuableAuthoritySet(current);
      const audience = issuable[0]?.resource ?? opts.issuer;
      const replayed = await replayFirstDelivery(
        opts,
        provider,
        ctx,
        record.id,
        first,
        {
          jkt,
          audience,
          bounds: [
            audienceCarriedEntries(current, [audience], issuable, false, kernel.deploymentTypes()),
            Array.isArray(claims.authorization_details) ? claims.authorization_details : [],
          ],
          exp: claims.exp as number,
        },
        (e) => tokenEndpointGateRefusal(e.reason, e.message, gateErrorToMissionError(e.reason, kernel.observedRecord(record.id)), false),
      );
      if (replayed) return;
      throw new errors.InvalidGrant(firstResponseRefusal("the Child Mission", first));
    }
    claim = first.claim;
  }
  try {
    const body = await mintChildRedemption(opts, provider, ctx, record, client, jkt, claim, claim ? (claims.exp as number) : undefined);
    if (claim) {
      kernel.recordFirstDelivery(record.id, "client", claim, {
        response: body,
        jkt,
        exp: decodeJwt(body.access_token as string).exp as number,
      });
    }
    ctx.status = 200;
    ctx.body = body;
    ctx.set("cache-control", "no-store");
  } catch (e) {
    if (claim) kernel.releaseFirstDelivery(record.id, "client", claim);
    throw e;
  }
}

/**
 * Steps 6 to 10 of a child grant's redemption: the Child Mission's token
 * response, minted and counted, under the child's key `jkt`. For a Child
 * Mission that does not renew by refresh tokens, `claim` is the first-response
 * claim its count is fenced on, and `grantExp`, the child grant's expiry,
 * bounds the token it issues.
 */
async function mintChildRedemption(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  record: MissionRecord,
  client: NonNullable<KoaContextWithOIDC["oidc"]["client"]>,
  jkt: string,
  claim: string | undefined,
  grantExp: number | undefined,
): Promise<Record<string, unknown>> {
  const { kernel } = opts;
  // 6. Bind an oidc Grant to the child LAZILY (mirror the `decide` path). Do NOT
  //    call gateDerivation here: extraTokenClaims runs it during save() and a
  //    second call would double-increment derivation_count. Binding the grant is
  //    what makes findByGrant(grantId) resolve to the child inside that hook, so
  //    the child `mission` claim is attached (never hand-set). The Grant and the
  //    AccessToken name the SAME client (record.client_id == the authenticated
  //    client, guaranteed by steps 3-4), which oidc-provider requires.
  // Containment: every copy of the child's authority into rar/authorization_
  // details projects the ISSUABLE set: the effective set (approved minus the
  // containment overlay) as far as the narrowing declaration lets issuance
  // carry it (#1377, D1025).
  const effective = kernel.issuableAuthoritySet(record);
  const resource = effective[0]?.resource ?? opts.issuer;
  let grantId: string;
  if (record.grant_id) {
    grantId = record.grant_id;
  } else {
    const grant = new provider.Grant({
      accountId: record.subject.sub,
      clientId: record.client_id,
      exp: missionGrantExp(record.expires_at),
    } as never);
    for (const entry of effective) {
      (grant as unknown as { addRar: (d: unknown) => void }).addRar(entry);
    }
    grantId = kernel.bindFirstGrant(record.id, await grant.save());
  }

  // 7. Resource + TTL — mirror mintDeferredToken; clamp the TTL to the child's
  //    expires_at so the child token never outlives the Child Mission.
  // @spec mission-base#another-client (#2095, D1411): under the `none` form
  //    the token also expires no later than the child grant it redeems.
  const info = resourceServerInfoFor(resource, opts.accessTokenTTL ?? 300);
  info.accessTokenTTL = Math.min(
    info.accessTokenTTL,
    Math.max(1, Math.floor((Date.parse(record.expires_at) - Date.now()) / 1000)),
    ...(grantExp !== undefined ? [Math.max(1, grantExp - Math.floor(Date.now() / 1000))] : []),
  );

  // 8. Mint — mirror mintDeferredToken. save() fires extraTokenClaims, which gates
  //    the derivation and attaches the child `mission` claim exactly once.
  // @spec mission#token-response (#1503 finding 7, D733 ruling 1): only the
  // entries approved for the token's audience.
  const carried = audienceCarriedEntries(record, [resource], effective);
  const at = new provider.AccessToken({
    accountId: record.subject.sub,
    client,
    grantId,
    gty: CHILD_JWT_BEARER_GRANT_TYPE,
    rar: carried,
    scope: SCOPE_DECIDED_AT_SAVE,
  });
  at.resourceServer = newResourceServer(provider, resource, info);
  at.jkt = jkt; // sender-constrain to the child DPoP key (tokenType -> DPoP)
  if (claim) markFirstDeliveryFence(at, { missionId: record.id, channel: "client", claim });
  ctx.oidc.entity("AccessToken", at);
  const jwt = await at.save();

  // 9. The lineage's refresh token, after the gated and counted access token
  // is saved: @spec child-delegation#grant-type, mission-base#token-response
  // (#2095, owner ruling D1379 (1)), on every redemption that answers.
  const refreshToken = await mintLineageRefreshToken(opts, provider, ctx, {
    record,
    grantId,
    jkt,
    gty: CHILD_JWT_BEARER_GRANT_TYPE,
    ...(at.scope ? { scope: at.scope } : {}),
  });

  // 10. Response — mirror mintDeferredToken.
  return {
    access_token: jwt,
    token_type: "DPoP",
    expires_in: at.expiration,
    ...(refreshToken ? { refresh_token: refreshToken } : {}),
    // @spec mission#scope-projection — the projected value save() decided.
    ...(at.scope ? { scope: at.scope } : {}),
    authorization_details: carried,
    // @spec mission-base#token-response: the committed record values.
    mission_id: record.id,
    mission_expires_at: record.expires_at,
    // @spec child-delegation#child-client-identity, mission-intent#confirming
    // (#2095, D1383 D): every redemption confirms the Child Mission's Intent
    // and Subject, so a child that missed an earlier response confirms both
    // from a later one.
    ...firstIssuanceConfirmations(record),
  };
}

/**
 * @spec mission#introspection (issue #541 P1-2) — liveness of the grant that
 * ACTUALLY minted a credential (never `record.grant_id` by default): the
 * oidc-provider Grant's own existence. RFC 7009 revocation of a lineage's
 * refresh token destroys its Grant, so every credential minted under it is
 * no longer live.
 *
 * @spec mission-base#gating (#2095, D1378 (1)): a grant the retired async
 * delegation family or its delegation handle bound is never live, whether or
 * not its Grant still exists: introspection answers inactive, and an
 * exchange refuses its tokens as subjects.
 */
export async function isGrantLive(opts: AdapterOptions, provider: Provider, grantId: string): Promise<boolean> {
  const bound = opts.kernel.missionBoundGrants.resolve(grantId);
  if (bound && RETIRED_DELEGATION_KINDS.has(bound.kind)) return false;
  return !!(await provider.Grant.find(grantId).catch(() => undefined));
}

/**
 * @spec mission-base#gating (#2095, D1383 P0): whether `grantId`, the grant a
 * request for `record` presents a token of or issues under, is no longer
 * live while the Mission reads active. The Mission's own gate comes first: a
 * Mission that does not read active is refused by that gate, with its
 * `mission_error`, so this answers only for a grant revoked or lost under an
 * active Mission.
 */
export async function grantEndedUnderActiveMission(
  opts: AdapterOptions,
  provider: Provider,
  record: MissionRecord,
  grantId: string,
): Promise<boolean> {
  if (opts.kernel.observedRecord(record.id)?.state !== "active") return false;
  return !(await isGrantLive(opts, provider, grantId));
}

/**
 * @spec mission#caller-authorization-and-minimization (cleanup, issue #541) —
 * map each disclosed audience to the RESOURCE identifiers it authorizes
 * disclosure for, via the principal's registered `audience_resources`
 * (config/introspection.json). An OAuth `aud`/resource-indicator value is NOT
 * required to be byte-equal to an Authority Set entry's `resource` (the core
 * explicitly allows a deployment's own audience-to-resource mapping); an
 * audience absent from the map defaults to IDENTITY (itself).
 */
export function resourcesForAudiences(
  audiences: readonly string[],
  mapping: Record<string, string[]> | undefined,
): Set<string> {
  const out = new Set<string>();
  for (const aud of audiences) {
    const mapped = mapping?.[aud];
    if (mapped?.length) {
      for (const r of mapped) out.add(r);
    } else {
      out.add(aud);
    }
  }
  return out;
}

/**
 * @spec mission#caller-authorization-and-minimization, resource-access#resource-matching
 * (#1440): whether introspection discloses `entry` to a caller authorized for
 * `resources`: the entry's resource tree overlaps one of them, through the
 * shared matcher ({@link entryOverlapsResource}), as at token emission. A
 * finer or `prefix` entry the caller's resource serves is disclosed, and a
 * sibling sharing its characters is not.
 *
 * @spec mission-base#subset condition 3 (Stage 3 W1a RC1, D1424): an entry of
 * a deployment-defined type (`types`) is disclosed where its `locations`
 * name one of them.
 */
function disclosedFor(resources: ReadonlySet<string>, entry: AuthorityEntry, types?: RegisteredEntryTypes): boolean {
  for (const resource of resources) if (entryOverlapsResource(entry, resource, types)) return true;
  return false;
}

/**
 * The capability that enables each lifecycle-endpoint operation. `revoke` is
 * none of them: the Mission Record endpoint's `DELETE` is the revocation
 * surface (mission-base#management, W2 slice 7, D1441).
 */
const LIFECYCLE_OPERATION_CAPABILITY: Readonly<Record<string, ProviderCapability>> = {
  suspend: "lifecycle-extended",
  resume: "lifecycle-extended",
  complete: "lifecycle-extended",
  contain: "containment",
  discharge: "discharge",
};

function makeRoutes(provider: Provider, opts: AdapterOptions) {
  const { kernel } = opts;
  const enabled = (c: ProviderCapability): boolean => capabilityEnabled(opts, c);
  /** @spec mission-template#prohibited-classes (#813): the opt-in standing-payment dispatch workflow is on. */
  const standingPaymentOn = enabled("standing-payment-dispatch");
  /**
   * @spec mission-template#standing-payment-exception (#813, D877): the unit
   * the budget counters count in, as the Enforcement Scope Statement declares
   * it; a reading is refused when it declares none.
   */
  const exposureUnit = meteringUnitOf(opts.enforcementScopeStatement);
  // @spec status#security-considerations (#1686): one window per client for
  // the signed Mission Status read.
  const statusLimiter = new MissionStatusRateLimiter(
    opts.missionStatusRateLimit ?? DEFAULT_MISSION_STATUS_RATE_LIMIT,
    () => kernel.nowDate().getTime(),
  );
  // @spec #831 (role binding): introspection resolves an access token under
  // the access-token key alone, never another AS role's key.
  const jwksResolver = createLocalJWKSet(opts.accessTokenJwks as never);
  // @spec txn-authorization#two-phase-expiry — the admitted pending workflows.
  const txnWorkflows = newTxnWorkflows();
  // @spec deferred-approval#front-channel: where Deferred Mission Approval is
  // served, the pending-request codes its interactions issue.
  const deferredCodes =
    enabled("deferred-approval") && opts.missionApprovalDeferrals
      ? new DeferredAuthorizationCodes(opts.missionApprovalDeferrals)
      : undefined;

  /**
   * @spec RFC 6749 Appendix B — decode HTTP Basic client credentials: the
   * scheme token is case-insensitive ("Basic"/"basic"/"BASIC" all valid), the
   * credentials are base64, split on the FIRST colon (a secret MAY itself
   * contain one), and each half is percent-DECODED per the Appendix B
   * application/x-www-form-urlencoded profile (`%20` for space; `+` is never
   * special here, unlike a query-string decoder). A malformed percent-
   * sequence fails closed (undefined), never throws.
   */
  const parseBasicAuth = (raw: string): { id: string; secret: string } | undefined => {
    const m = /^Basic\s+(.+)$/i.exec(raw);
    if (!m) return undefined;
    const decoded = Buffer.from(m[1] as string, "base64").toString("utf8");
    const sep = decoded.indexOf(":");
    const rawId = sep >= 0 ? decoded.slice(0, sep) : decoded;
    const rawSecret = sep >= 0 ? decoded.slice(sep + 1) : "";
    try {
      return { id: decodeURIComponent(rawId), secret: decodeURIComponent(rawSecret) };
    } catch {
      return undefined;
    }
  };

  /**
   * @spec mission#caller-authorization-and-minimization — authenticate the RFC
   * 7662 caller as a REGISTERED introspection principal (HTTP Basic against
   * the config-registered secret, compared timing-safely, via {@link
   * parseBasicAuth}). The principal's authorized audiences and disclosure
   * privileges come from that server-side registration, never from a
   * caller-supplied value. On failure the 401 is written and no token
   * processing occurs.
   */
  const authenticateIntrospection = (ctx: KoaCtx): IntrospectionPrincipal | undefined => {
    const creds = parseBasicAuth(ctx.get("authorization") ?? "");
    if (creds) {
      const principal = (opts.introspectionPrincipals ?? []).find(
        (p) => p.principal_id === creds.id,
      );
      if (principal) {
        const a = Buffer.from(creds.secret);
        const b = Buffer.from(principal.secret);
        if (a.length === b.length && timingSafeEqual(a, b)) return principal;
      }
    }
    ctx.status = 401;
    ctx.set("WWW-Authenticate", 'Basic realm="introspection"');
    ctx.body = { error: "invalid_client" };
    return undefined;
  };

  // Null-prototype registry + own-property lookup below: a presented token
  // must NEVER authenticate through an inherited Object.prototype name
  // (`__proto__`, `constructor`, `toString`, ...), which a plain object
  // lookup would resolve for an unregistered token.
  //
  // @spec status#mission-status-authentication, mission-base#management
  // (D1466): the shipped development principal is a public constant, so a
  // deployment with the record policy never loads it; there the registry is
  // exactly the principals the deployment registers.
  const serviceTokenPrincipals: Record<string, ServiceTokenPrincipal> = Object.assign(
    Object.create(null) as Record<string, ServiceTokenPrincipal>,
    opts.missionRecords === undefined ? DEFAULT_SERVICE_TOKEN_PRINCIPALS : {},
    opts.serviceTokenPrincipals ?? {},
  );

  /**
   * @spec status#mission-status-authentication, discharge#discharge-authority —
   * AUTHENTICATE the operational caller and resolve the principal its token is
   * registered for, with the scopes that token carries. AUTHENTICATION failure
   * (an absent or unregistered token) is the endpoint's only `unauthorized`
   * (401); every AUTHORIZATION failure is the caller's to discover as
   * `not_found`, decided per operation against these scopes.
   */
  const authenticateService = (ctx: KoaCtx): ServiceTokenPrincipal | undefined => {
    const presented = ctx.get("x-service-token");
    const principal =
      presented && Object.hasOwn(serviceTokenPrincipals, presented)
        ? serviceTokenPrincipals[presented]
        : undefined;
    if (!principal) {
      ctx.status = 401;
      ctx.body = { error: "unauthorized" };
      return undefined;
    }
    return principal;
  };

  const requireServiceToken = (ctx: KoaCtx): boolean => authenticateService(ctx) !== undefined;

  /**
   * @spec mission#approval-authentication (#826, #1320): the Approver of one
   * decision, keyed by what it decides (an interaction uid or a template
   * proposal id): the login this user agent established for that key, on a
   * same-origin request carrying its CSRF secret (in the `x-csrf-token`
   * header unless the caller passes the one a form submitted), or a trusted
   * headless approval service. `interactive` is true for the browser login.
   */
  const approvalPrincipal = (
    ctx: KoaCtx,
    key: string,
    csrf: string = ctx.get("x-csrf-token"),
  ): { principal: ApprovalPrincipal; interactive: boolean; service?: string } | undefined => {
    const origin = ctx.get("origin");
    const browser = (!origin || origin === new URL(opts.issuer).origin)
      ? opts.approvalSessions?.resolve(ctx.get("cookie"), csrf, key)
      : undefined;
    const token = ctx.get("x-service-token");
    const service = token && Object.hasOwn(serviceTokenPrincipals, token) ? serviceTokenPrincipals[token] : undefined;
    // @spec mission#approval-event (step 2) (#826): a trusted headless
    // approval service names the Subject it resolved on its own
    // authenticated request; a browser session carries the selection its
    // trusted login recorded. Neither comes from the client.
    const headless = !browser && opts.allowHeadlessAdjudication && service?.scopes.includes(MISSION_APPROVAL_SCOPE) &&
      validApprovalPrincipal(service.approver) ? service.approver : undefined;
    const selected = ctx.get(APPROVAL_SUBJECT_HEADER);
    const principal = browser ?? (headless ? { ...headless, ...(selected ? { subject: selected } : {}) } : undefined);
    if (!principal || principal.auth_time > Math.floor(opts.kernel.nowDate().getTime() / 1000)) return undefined;
    // @spec mission-base#approval (#2095): a headless decision is made by the
    // service the token authenticates, which the Mission keeps apart from
    // its record (kernel.approvalDecisionProvenance).
    return { principal, interactive: browser !== undefined, ...(!browser && service ? { service: service.principal_id } : {}) };
  };

  /**
   * @spec mission#approval-context-changes (#1446, D583): who an approval
   * rendering is made to, so its revision can bind to them: this user agent's
   * approval session for the interaction, or a trusted headless approval
   * service with the Subject it names. Read-only, so no CSRF: it authorizes
   * nothing, and the decision authenticates its principal itself and must
   * present the same key. Undefined when neither authenticates the request:
   * the Mission approval page then renders nothing (#1802). The achieved
   * context (`acr`, `auth_time`) and whether it is the browser login
   * (`interactive`) are the trusted surface's, as the decision reads them.
   */
  const renderPrincipal = (
    ctx: KoaCtx,
    uid: string,
  ):
    | { key: string; subject: string; sub: string; selected?: string; acr: string; auth_time: number; interactive: boolean }
    | undefined => {
    const cookie = ctx.get("cookie");
    const sessionKey = opts.approvalSessions?.sessionKey(cookie, uid);
    const session = opts.approvalSessions?.principalFor(cookie, uid);
    if (sessionKey && session) {
      return {
        key: sessionKey,
        subject: session.subject ?? session.sub,
        sub: session.sub,
        ...(session.subject ? { selected: session.subject } : {}),
        acr: session.acr,
        auth_time: session.auth_time,
        interactive: true,
      };
    }
    const token = ctx.get("x-service-token");
    const service = token && Object.hasOwn(serviceTokenPrincipals, token) ? serviceTokenPrincipals[token] : undefined;
    if (!opts.allowHeadlessAdjudication || !service?.scopes.includes(MISSION_APPROVAL_SCOPE) || !validApprovalPrincipal(service.approver)) {
      return undefined;
    }
    const selected = ctx.get(APPROVAL_SUBJECT_HEADER);
    const subject = selected || service.approver.sub;
    return {
      key: serviceRenderKey(token, service.approver.sub, subject),
      subject,
      sub: service.approver.sub,
      ...(selected ? { selected } : {}),
      acr: service.approver.acr,
      auth_time: service.approver.auth_time,
      interactive: false,
    };
  };

  /**
   * @spec mission-template#instance-composition, metering#capacity-across-missions
   * (#813, #816, D877): the budget exposure a deferral's successor continues,
   * or `null` outside every standing-payment lineage: the dispatched
   * instance's counter and the shared budget's, each read through the
   * deployment's port. Throws {@link BudgetExposureUnavailableError} when a
   * counter cannot be read.
   */
  const deferralBudgetExposure = (review: DeferralReview): DeferralBudgetExposure | null => {
    const root = standingPaymentRootOf(kernel, review.predecessor);
    if (!root) return null;
    return {
      instance: root.mission_id,
      budget: root.budget,
      counters: [
        readCounterExposure(opts.budgetExposure, instanceKey(opts.issuer, root), exposureUnit),
        readCounterExposure(opts.budgetExposure, standingConsentKey(root.budget), exposureUnit),
      ],
    };
  };

  /**
   * @spec expansion#completion-modes (#1558): who may decide an expansion
   * deferral. The successor's Subject is its predecessor's, so a Subject the
   * principal selected is that one, and the Approver is that Subject or holds
   * approve-for authority over it. Read from the stored request alone, so a
   * denial is authorized without deriving anything (#1633 review). The
   * reason, or undefined when the principal may.
   */
  const deferralSubjectRefusal = (request: PendingDeferral, approver: string, selected: string | undefined): string | undefined => {
    const subject = request.predecessor.subject.sub;
    if (selected !== undefined && selected !== subject) return "the Subject of an expansion is its predecessor's";
    if (!opts.knownSubjects.has(subject) || (approver !== subject && !opts.approverApprovesFor.get(approver)?.has(subject))) {
      return "this Approver may not approve for the expansion's Subject";
    }
    return undefined;
  };
  /**
   * Who may approve, beyond {@link deferralSubjectRefusal}: write-bearing
   * authority needs a distinct Approver with the approver role (D37), as at the
   * Mission approval, read from the successor's derived authority and any
   * ceiling the decision re-consents (D1494). An entry naming no action is
   * write-bearing ({@link violatesWriteSeparation}, D1435, D1497).
   */
  const deferralWriteRefusal = (review: DeferralReview, approver: string, ceiling: readonly AuthorityEntry[] = []): string | undefined => {
    if (writeSeparationOf(opts)(approver, [review.predecessor.subject.sub], [...review.successor, ...ceiling])) {
      return "write-bearing authority requires a distinct approver";
    }
    return undefined;
  };

  /**
   * @spec derivation-limits#approval-rendering (#2040): what the deferral
   * page's per-child disclosure reads beside the review: whether the
   * deployment implements Derivation Limits, and the activation policies it
   * holds.
   */
  const deferralChildGrantInputs = () => ({
    derivationLimits: enabled("derivation-limits"),
    held: (ref: ActivationPolicyRef) => verifiedActivationPolicy(opts.issuer, kernel.activationPolicies(), ref),
  });

  /** @spec mission-template#template-consent: template proposals and their decisions. */
  const templateProposals = new TemplateConsentProposals(() => kernel.nowDate().getTime());
  /**
   * @spec mission#approval-event (step 2), mission#approval-authentication,
   * mission-template#template-consent (Governance D37, D1497): why `approver`
   * may not consent to the proposal whatever they authenticated with, or
   * undefined when they may: a listed Subject of another issuer, a listed
   * Subject they may not approve for, or a write-bearing ceiling they may not
   * approve. Read from the stored proposal alone, so the consent page refuses
   * before rendering anything of the request and the decision refuses alike.
   */
  const templateApproverRefusal = (
    proposal: TemplateProposal,
    approver: string,
  ): { status: 400 | 403; error: string; description: string } | undefined => {
    // @spec mission#authority-sources (#829): a listed Subject of another
    // issuer is refused as the consent's source resolution refuses it.
    if (proposal.body.recipients.subjects.some((s) => s.iss !== opts.issuer)) {
      return { status: 400, error: "invalid_request", description: "the subject is not a principal of this deployment's issuer namespace" };
    }
    if (!approverApprovesForSubjects({ iss: opts.issuer, sub: approver }, proposal.body.recipients.subjects, opts.approverApprovesFor, opts.knownSubjects)) {
      return { status: 403, error: "access_denied", description: "the Approver is not authorized to approve for a listed Subject" };
    }
    const listed = proposal.body.recipients.subjects.map((s) => s.sub);
    if (writeSeparationOf(opts)(approver, listed, proposal.body.ceiling)) {
      return { status: 403, error: "access_denied", description: "write-bearing missions require a distinct approver" };
    }
    return undefined;
  };
  /**
   * A proposal's consent disclosure against this issuer's current Dispatch
   * Policies and capability catalog. `authenticated` is true only once the
   * viewer authenticated as an Approver: only then are the budget counters
   * read and shown (#813, D877).
   */
  const templateDisclosure = (proposal: TemplateProposal, authenticated: boolean) => {
    const { capabilityResolver } = kernel.authoritySourceOptions();
    return templateConsentDisclosure(proposal, opts.dispatchPolicies, {
      issuer: opts.issuer,
      derivationLimits: enabled("derivation-limits"),
      ...(capabilityResolver ? { capabilityResolver } : {}),
      ...(standingPaymentOn ? { standingPayment: true } : {}),
      ...(opts.actionApprovalPolicy ? { actionApprovalPolicy: opts.actionApprovalPolicy } : {}),
      ...(authenticated ? { budgetExposure: { port: opts.budgetExposure, unit: exposureUnit } } : {}),
      resourceContracts: kernel.resourceContracts(),
      // @spec derivation-limits#approval-rendering (#2040): the per-child
      // figure now, against the one the proposal pinned.
      perChild: {
        figure: figureMaximum(kernel.resolveDerivationLimit(undefined)),
        held: (ref) => verifiedActivationPolicy(opts.issuer, kernel.activationPolicies(), ref),
      },
    });
  };
  /**
   * @spec mission#approval-context-changes, mission-template#template-consent
   * (#2057, D1293): a disclosure's committed rendering context, with the
   * Dispatch Policies and activation policies this issuer holds now.
   */
  const templateRendering = (proposal: TemplateProposal, disclosed: ReturnType<typeof templateDisclosure>) =>
    templateConsentRendering(proposal, disclosed, {
      dispatchPolicies: opts.dispatchPolicies,
      activationPolicies: kernel.activationPolicies(),
    });
  /**
   * @spec mission-template#prohibited-classes, mission-template#template-consent
   * (#813): under the `standing-payment-dispatch` capability, what a template
   * consent needs: the kernel's budget store, and the registered clients a
   * consenting principal must not be. The consent provenance itself comes
   * only from the approval surface's decision.
   */
  const standingPaymentConsent = (consent?: TemplateConsentProvenance) =>
    standingPaymentOn
      ? {
          standingPayment: {
            budgets: kernel.standingPayments,
            isClient: (sub: string) => opts.clients.some((c) => c.client_id === sub),
            now: () => kernel.nowDate(),
            ...(consent ? { consent } : {}),
          },
        }
      : {};

  /**
   * @spec status#mission-status-authentication — the Mission Status operation's
   * authorization check, in ONE place: the deployment SERVES the operation
   * (the signed read at the Mission Record endpoint, so the `status`
   * capability beside the record policy, capabilityServed; D1466 R5-R2) and
   * the authenticated caller carries the `mission_status` grant. The record
   * endpoint's signed read, the forwarded-discharge response choice and the
   * provenance disclosure on Lifecycle and discharge envelopes all call this,
   * so none of them discloses under a read the deployment does not serve.
   */
  const mayReadStatus = (principal: ServiceTokenPrincipal): boolean =>
    capabilityServed(opts, "status") && principal.scopes.includes(MISSION_STATUS_SCOPE);

  /**
   * @spec status#mission-status-authentication (#1724 D1, D847): the Missions
   * a reader's read authorization covers, under the deployment's policy: the
   * `missions` its client policy binds, or every Mission at this AS where its
   * policy binds none (this reference's documented default). The read grant
   * alone establishes nothing more. A Mission outside the coverage gets the
   * not-found response an unknown Mission gets.
   */
  const readCovers = (principal: ServiceTokenPrincipal, missionId: string): boolean => {
    const entry = Object.hasOwn(lifecycleClientGrants, principal.principal_id)
      ? lifecycleClientGrants[principal.principal_id]
      : undefined;
    if (entry === undefined || !("grants" in entry) || entry.missions === undefined) return true;
    const record = kernel.get(missionId);
    return record !== undefined && withinLifecycleMissionScope(entry.missions, record);
  };

  /**
   * @spec status#mission-status-response (#1682, D795): whether the
   * authenticated caller holds the deployment's audit-or-correlation
   * disclosure privilege, `provenance`, in ONE place for every Mission Status
   * Response this AS builds: the signed read at the Mission Record endpoint,
   * the lifecycle confirmation and the discharge envelope. Read from the client's configured disclosure
   * privileges only: the `mission_status` and `mission_lifecycle` grants and
   * join enrollment confer none. An own property lookup, so no inherited name
   * resolves a client.
   */
  // @spec mission-base#disclosure (#2095, D1415): the members the privilege
  // discloses (`authority_hash` among them) are Commitments', so the
  // base-only configuration, which implements no layer, discloses none of
  // them on any Status or Lifecycle response, as at introspection.
  const discloseProvenance = (principal: ServiceTokenPrincipal): boolean =>
    implementsLayers(layersOf(opts)) &&
    Object.hasOwn(lifecycleClientGrants, principal.principal_id) &&
    lifecycleDisclosures(lifecycleClientGrants[principal.principal_id]).includes("provenance");

  /**
   * @spec status#mission-status-response, mission-base#disclosure (W2, D1460
   * R-F1, D1463): this reference deployment's disclosure policy for the
   * members the provenance privilege discloses, `authority_hash` among them,
   * on a Lifecycle confirmation and a discharge envelope as on the signed
   * read: the caller's Status read grant, its coverage of the Mission the
   * response describes, and the privilege. Each operation's own
   * authorization is decided before and apart from it.
   */
  const provenanceDisclosed = (principal: ServiceTokenPrincipal, missionId: string): boolean =>
    mayReadStatus(principal) && readCovers(principal, missionId) && discloseProvenance(principal);

  /**
   * @spec status#idempotency, status#lifecycle-processing (D1466): whether the
   * caller retransmitting a Lifecycle request may receive the response
   * retained for it. A replay is the original response unchanged, never
   * re-executed or re-disclosed, so the caller's CURRENT authorization must
   * cover everything that response discloses beyond the operation's own
   * authorization (decided before deduplication): the Status read of each
   * Mission whose signed state it reports under that grant (the replacement a
   * forwarded discharge answers with its envelope), its coverage of that
   * Mission included, and the provenance privilege for each Mission whose
   * `authority_hash` it carries. A broader caller receives exactly the
   * original disclosure. A disclosure that cannot be read is not authorized.
   */
  const replayDisclosable = (principal: ServiceTokenPrincipal, stored: RetainedLifecycleResponse): boolean => {
    const disclosure = stored.disclosure ?? retainedDisclosure(stored);
    if (disclosure === undefined) return false;
    return (
      disclosure.statusRead.every((id) => mayReadStatus(principal) && readCovers(principal, id)) &&
      disclosure.provenance.every((id) => provenanceDisclosed(principal, id))
    );
  };

  /**
   * @spec authority-server#join-disclosure (#818; #1591, D708): whether the
   * authenticated caller is enrolled in the PDP role for the requested
   * enforcement scope, read from the deployment's enrollment configuration
   * (`joinEnrollment`). All three decide it: an enrollee holding only the PEP
   * role, an enrolled principal asking for a scope it is not enrolled for,
   * and one naming no `audience` at all are each any other caller. An own
   * property lookup, so no inherited name resolves an enrollment.
   */
  const joinDisclosureFor = (principal: ServiceTokenPrincipal, audience: string | undefined): boolean => {
    const enrollee = enrolleeOf(opts.joinEnrollment, principal.principal_id);
    return audience !== undefined && enrollee !== undefined && enrollee.roles.includes("pdp") && enrollee.enforcementScopes.includes(audience);
  };

  /**
   * @spec discharge#condition-selectors — add `discharge_selectors` to an ACTIVE
   * introspection `mission` projection, for exactly the `authorization_details`
   * this response returns to this caller, and only where this deployment
   * exposes the `discharge` operation. Absent when there is nothing to
   * disclose, so a projection without a completing entry is unchanged. The
   * issuer-only rule and the record-target mapping live in the kernel
   * ({@link MissionKernel.dischargeSelectorsFor}).
   */
  const withDischargeSelectors = (
    record: MissionRecord,
    mission: Record<string, unknown>,
    returned: ReadonlyArray<OriginProjection<AuthorityEntry>>,
  ): Record<string, unknown> => {
    if (!enabled("discharge")) return mission;
    const selectors = kernel.dischargeSelectorsFor(record, returned);
    return selectors.length > 0 ? { ...mission, discharge_selectors: selectors } : mission;
  };

  /**
   * @spec discharge#discharge-idempotency — the lifecycle endpoint's `nonce`
   * replay store, constructed once per provider on the kernel's own database.
   */
  const lifecycleResponses = new LifecycleResponseStore(kernel.db, {
    now: () => kernel.nowDate(),
  });

  /**
   * @spec status#lifecycle-authorization: the lifecycle grants bound to a
   * client that authenticates directly (private-key JWT): never a scope, and
   * none unless the deployment registers them. Null-prototype for the reason
   * the service-token registry is.
   */
  const lifecycleClientGrants: Record<string, LifecycleClientGrants> = Object.assign(
    Object.create(null) as Record<string, LifecycleClientGrants>,
    opts.lifecycleClientGrants ?? {},
  );

  /**
   * @spec status#lifecycle-authorization (#1535): the authorization this
   * deployment requires for one `mission_lifecycle` operation on one Mission,
   * in ONE place: a direct operation and a `suspend` whose `on_expiry`
   * schedules it both call it, so scheduling a `resume` never needs less than
   * performing it does. A `revoke` schedule is held instead to the record
   * `DELETE`'s authorization (D1460), since `revoke` is not a Lifecycle
   * operation. `mission_lifecycle`; for `resume`,
   * where the deployment sets `distinctResumeGrant`, `mission_resume` too;
   * and, where the deployment binds a policy to the acting party, the
   * operation among its `operations` and the Mission within its `missions`.
   * Without such a policy the grant reaches every Mission.
   */
  const mayPerform = (principal: ServiceTokenPrincipal, operation: string, record: MissionRecord): boolean => {
    if (!principal.scopes.includes(MISSION_LIFECYCLE_SCOPE)) return false;
    if (operation === "resume" && opts.distinctResumeGrant === true && !principal.scopes.includes(MISSION_RESUME_SCOPE)) {
      return false;
    }
    const entry = lifecycleClientGrants[principal.principal_id];
    if (entry === undefined || !("grants" in entry)) return true;
    if (entry.operations !== undefined && !entry.operations.includes(operation)) return false;
    return withinLifecycleMissionScope(entry.missions, record);
  };

  /**
   * @spec status#mission-lifecycle-endpoint, status#as-metadata: the endpoint
   * is served, and advertised, exactly where the deployment enables one of its
   * operations (adapters/capabilities.ts).
   */
  const lifecycleServed = Object.values(LIFECYCLE_OPERATION_CAPABILITY).some((cap) => enabled(cap));

  return async (ctx: KoaCtx, next: () => Promise<void>) => {
    if (opts.missionRecords && ctx.method === "GET" && ctx.path === "/.well-known/oauth-protected-resource/missions") {
      ctx.status = 200;
      ctx.body = { resource: `${opts.issuer}/missions`, authorization_servers: [opts.issuer],
        scopes_supported: ["mission:read", "mission:end"], bearer_methods_supported: ["header"] };
      return;
    }
    // --- Approval interaction (minimal approver surface + headless path) ---
    const interactionMatch = ctx.path.match(/^\/interaction\/([^/]+)$/);
    if (interactionMatch && ctx.method === "GET") {
      const details = await provider.interactionDetails(ctx.req, ctx.res);
      const params = details.params as Record<string, unknown>;
      // @spec mission#grant-binding-resolution (#1259): this surface serves
      // only the Mission approval. An interaction for a request carrying no
      // `mission_intent` (a login, or consent no eligible grant supplies)
      // finishes refused, through the provider's authorization response.
      // @spec mission-base#requesting (#2095, D1415): a base-only Mission
      // request is a Mission request too, where the configuration accepts one.
      if ((details as { deviceCode?: string }).deviceCode === undefined && !missionRequested(layersOf(opts), params)) {
        await provider.interactionFinished(ctx.req, ctx.res, ORDINARY_REQUEST_REFUSAL, { mergeWithLastSubmission: false });
        return;
      }
      // @spec deferred-approval#front-channel: a pushed request that opted in
      // to deferral completes into the deferred state here, with no user
      // interaction and no approval decision.
      if (
        deferredCodes &&
        details.uid === interactionMatch[1] &&
        (details as { deviceCode?: string }).deviceCode === undefined &&
        params.mission_intent !== undefined &&
        requestsDeferral(params.completion_mode)
      ) {
        await completeDeferredAuthorization(provider, opts, ctx as never, details, deferredCodes);
        return;
      }
      // @spec device-authorization#approval (#1202): an interaction a verified
      // `user_code` started renders only while its session is pending, and
      // only for an authenticated Approver: entering the code selected the
      // session and established neither the Approver nor the Subject.
      const uid = interactionMatch[1] as string;
      const deviceJti = (details as { deviceCode?: string }).deviceCode;
      const deviceSession = deviceJti ? await loadDeviceSession(provider, deviceJti) : undefined;
      if (deviceJti && !devicePending(deviceSession)) {
        ctx.status = 400;
        ctx.body = { error: "invalid_request", error_description: "the device authorization session is no longer pending" };
        return;
      }
      // @spec mission#direct-approval-steps, mission#approval-preparation
      // (steps 1 to 3, #1802): nothing of the request renders before the AS
      // has established the Approver, the Subject with the Approver's
      // authority to approve for it, and the authority source with the
      // Approver's authority to activate it. A refusal answers a notice that
      // carries nothing from the request and mints no revision. One that
      // concerns this Approver alone (403) leaves the interaction pending, so
      // another Approver can sign in. The decision runs every check again
      // (#1446): authority withdrawn after the rendering still refuses there.
      const loginHref = (selected?: string) =>
        opts.approverLogin && opts.approvalSessions
          ? `/interaction/${encodeURIComponent(uid)}/approver-login${selected ? `?${new URLSearchParams({ subject: selected })}` : ""}`
          : undefined;
      const notice = (status: 401 | 403, error: string, message: string, href?: string) => {
        ctx.status = status;
        ctx.set("cache-control", "no-store");
        ctx.set("content-type", "text/html; charset=utf-8");
        ctx.body = approvalNoticePage(error, message, href);
      };
      // Step 1: the Approver, from this user agent's approval session for the
      // interaction or a trusted headless approval service, never from the
      // interaction cookie, which the initiating client also holds. A device
      // approval is made on the verification user agent alone.
      // @spec mission#approval-context-changes (#1446, D583): the principal
      // this rendering is made to, whose revision a decision must name.
      type Principal = NonNullable<ReturnType<typeof renderPrincipal>>;
      const nowS = () => Math.floor(kernel.nowDate().getTime() / 1000);
      const authenticated = (p: Principal | undefined): p is Principal =>
        p !== undefined && !(deviceJti && !p.interactive) && p.auth_time <= nowS();
      const unauthenticated = () => notice(401, "unauthorized", "Sign in as the Approver to review this request.", loginHref());
      const rendering = renderPrincipal(ctx, uid);
      if (!authenticated(rendering)) {
        unauthenticated();
        return;
      }
      // @spec mission#approval-authentication (#826): the Subject is the one
      // the authenticated approval surface selected, or the Approver for a
      // self-approval; never `login_hint`, which concerns the Approver.
      const approver = rendering.sub;
      const subject = rendering.subject;
      // The checks of steps 1 to 3 that concern the Approver, each the
      // decision's own: the client's requested `acr_values`, `max_age` and
      // `prompt=login`, the published floor, approve-for authority over the
      // Subject, the distinct-Approver rule (D37) and source activation.
      const prompts = typeof params.prompt === "string" ? params.prompt.split(" ") : [];
      const strengthMet = (p: Principal) =>
        approverAuthenticationSatisfies(
          {
            ...(typeof params.acr_values === "string" ? { acrValues: params.acr_values } : {}),
            ...(typeof params.max_age === "string" ? { maxAge: params.max_age } : {}),
            ...(params.max_age === undefined && prompts.includes("login") ? { forceFreshLogin: true } : {}),
          },
          { acr: p.acr, authTime: p.auth_time },
          nowS(),
        );
      const floorFor = (p: Principal, entries: readonly AuthorityEntry[]) =>
        evaluateApprovalFloor(opts.approvalFloor, entries, { acr: p.acr, auth_time: p.auth_time }, { interactive: p.interactive, nowSeconds: nowS() });
      const approvesFor = (p: Principal) =>
        opts.knownSubjects.has(p.subject) && (p.subject === p.sub || opts.approverApprovesFor.get(p.sub)?.has(p.subject) === true);
      // An entry naming no action, its `actions` absent (which RFC 9396
      // permits) or empty, may write: it needs the distinct Approver too
      // (Stage 3 W1a review, D1435).
      const distinct = (p: Principal, entries: readonly AuthorityEntry[]) => !writeSeparationOf(opts)(p.sub, [p.subject], entries);
      const parties = (p: Principal) => ({
        clientId: String(params.client_id),
        subject: { iss: opts.issuer, sub: p.subject },
        approver: { iss: opts.issuer, sub: p.sub },
      });
      // @spec mission#approval-preparation (#1802): a refusal no Approver can
      // lift (a request that no longer validates or derives, an unresolvable
      // capability binding, authority the floor's classification does not
      // name, a source gate other than activation) can name what the request
      // carries. It names its cause only to a principal who passes every
      // check above over the derived set: the requested strength, the floor
      // over its classified authority, approve-for, D37, and, on a resolved
      // source, activation. It fails closed: with no derived set, or a check
      // that cannot run, the principal gets the status and the error code,
      // which name the failure class, and nothing from the request.
      const mayLearn = (p: Principal, derived?: readonly AuthorityEntry[]): boolean => {
        if (!derived || !strengthMet(p) || !approvesFor(p) || !distinct(p, derived)) return false;
        // An entry the deployment declares a class for (D1497) is classified whole.
        const classified = derived.flatMap((e) =>
          classifyEntry(opts.approvalFloor, e).by === "declared"
            ? [e]
            : [{ ...e, actions: (actionsOf(e) ?? []).filter((a) => actionClassesAt(opts.approvalFloor, e, a) !== undefined) }].filter((c) => c.actions.length > 0),
        );
        if (floorFor(p, classified).outcome === "refused") return false;
        try {
          kernel.resolveAuthoritySource(parties(p));
        } catch {
          return false;
        }
        try {
          kernel.establishAuthoritySource(parties(p));
        } catch (e) {
          // Gates 4 and 5 run after activation: their refusal leaves it passed.
          if (e instanceof ActivationRefusedError || !(e instanceof IntentError)) return false;
        }
        return true;
      };
      const refuse = (p: Principal, e: IntentError, derived?: readonly AuthorityEntry[]) => {
        ctx.status = 400;
        ctx.set("cache-control", "no-store");
        ctx.body = { error: e.code, error_description: mayLearn(p, derived) ? e.message : REFUSAL_WITHHELD };
      };
      /**
       * @spec approval-ceremony#errors (#2095): a source refusal no Approver
       * can lift, found by step 3 for a principal who passed steps 1 and 2,
       * completes the request `access_denied` through the authorization
       * response or the device session, as the decision's refusal does. Its
       * description follows the disclosure rule above.
       */
      let terminal: { error: string; error_description: string } | undefined;
      const completeTerminal = async () => {
        const result = terminal as { error: string; error_description: string };
        if (deviceJti) {
          await endDeviceSessionRefused(provider, ctx, details, deviceJti, result, false);
          return;
        }
        const sessionAccount = details.session?.accountId;
        const isolated = !rendering?.interactive || (sessionAccount !== undefined && sessionAccount !== rendering.sub);
        await completeAuthorization(provider, ctx, details, isolated, result);
      };
      /**
       * Steps 1 to 3 for principal `p` over the derived set, in the order the
       * decision runs them; the established source on success. Otherwise the
       * page has answered: a step-up notice (401) or a refusal of this
       * Approver (403), each carrying nothing from the request and leaving the
       * interaction pending; a refusal no Approver can lift (400), leaving it
       * pending too; or a source refusal no Approver can lift, which sets
       * `terminal` for the caller to complete the request with.
       */
      const steps1to3 = (p: Principal, derived: readonly AuthorityEntry[]) => {
        // Step 1, continued (@spec mission#approval-authentication, #826,
        // D425): the requested strength and the floor over the derived set,
        // against the trusted surface's achieved context. A headless
        // service's registration never meets a browser-only floor.
        const floor = floorFor(p, derived);
        if (floor.outcome === "refused" && floor.unclassified) {
          refuse(p, new IntentError("access_denied", floor.reason), derived);
          return undefined;
        }
        if (!strengthMet(p) || floor.outcome === "refused") {
          notice(
            401,
            "insufficient_user_authentication",
            "Sign in again, with the authentication this request requires, to review it.",
            loginHref(p.selected),
          );
          return undefined;
        }
        // Step 2: approve-for authority over the Subject, then D37.
        if (!approvesFor(p)) {
          notice(403, "approval_forbidden", "This Approver may not approve for the Subject this approval selected.");
          return undefined;
        }
        if (!distinct(p, derived)) {
          notice(403, "approval_forbidden", "This Approver may not approve this request.");
          return undefined;
        }
        // Step 3: the source, established from the trusted catalog for this
        // Subject, Approver and client (gates 1, 2, 4 and 5), and the derived
        // set within its authority (gate 3), on one resolution.
        try {
          const resolved = kernel.establishAuthoritySource(parties(p));
          kernel.assertAuthorityWithinSource(resolved, derived);
          return resolved;
        } catch (e) {
          if (e instanceof ActivationRefusedError) {
            notice(403, "access_denied", "This Approver may not activate the authority this request draws on.");
            return undefined;
          }
          if (e instanceof DefinitiveSourceRefusalError) {
            terminal = { error: "access_denied", error_description: mayLearn(p, derived) ? e.message : REFUSAL_WITHHELD };
            return undefined;
          }
          if (e instanceof IntentError) {
            refuse(p, e, derived);
            return undefined;
          }
          throw e;
        }
      };
      // @spec mission#submission-via-par — the pushed parameter is the
      // Submission envelope; the approval renders the SEMANTIC intent (the
      // object intent_hash commits), never the envelope.
      // @spec mission#authority-proposal — the proposal rides the pushed
      // authorization_details parameter; the rendering distinguishes the
      // submitted proposal (untrusted) from the derived Authority Set (what
      // approval grants).
      // @spec mission#error-mapping (#1610): both are re-read here, and what
      // depends on time or configuration can stop holding after the push (the
      // request's own `expires_at` passes, or a proposed contract is no longer
      // current): a refusal, mapped like the derivation refusal below, never a
      // 500.
      const proposalRaw = clientProposalParam(params);
      let submission: MissionRequestContent;
      let proposal: AuthorityEntry[] | undefined;
      try {
        submission = readMissionRequest(kernel, layersOf(opts), params);
        proposal =
          proposalRaw !== undefined
            ? kernel.validateProposal(proposalRaw, submission.intent?.target_resources)
            : undefined;
      } catch (e) {
        if (e instanceof IntentError) {
          refuse(rendering, e);
          return;
        }
        throw e;
      }
      const intent = submission.intent;
      // @spec mission#error-mapping — a well-formed Intent this AS's policy
      // (or the client's own proposal) derives no Authority Set from is a
      // refusal at render time too, not only at decide(): surface it the same
      // way (400, the mapped error code) rather than let it propagate uncaught.
      // @spec capability-binding#capability-approval (#1447, D584): the
      // candidate is then bound from the trusted catalog before the
      // rendering, so the Approver consents to the concrete tool each
      // catalog-sourced action invokes, and the rendering presents what each
      // binding means. A binding that cannot be resolved is refused against
      // the derived set it was binding (#1802), so the disclosure checks still
      // see that set's authority.
      // @spec approval-ceremony#presentation (#2095): the entries the client
      // requested, compared with the derived set to state any narrowing.
      const scopeRequested = requestedScopeKey(opts.scopeProjection, params, intent);
      let derived: AuthorityEntry[];
      try {
        derived = kernel.derive(intent, proposal, scopeRequested);
      } catch (e) {
        if (e instanceof IntentError) {
          refuse(rendering, e);
          return;
        }
        throw e;
      }
      let authority: ReturnType<typeof kernel.derive>;
      let bindings: string;
      try {
        authority = kernel.resolveFreshCapabilities(derived);
        bindings = renderBindingDisclosures(bindingDisclosures(authority));
      } catch (e) {
        if (e instanceof IntentError) {
          refuse(rendering, e, derived);
          return;
        }
        throw e;
      }
      if (!steps1to3(rendering, authority)) {
        if (terminal) await completeTerminal();
        return;
      }
      // @spec mission#intent-submission-evidence — MATERIAL verified
      // provenance is INPUT to the approval rendering: the Approver sees the
      // normalized verified facts (never the raw artifacts), re-verified from
      // the interaction's immutable pushed parameters. Evidence whose validity
      // LAPSED since the push (freshness/status) refuses here, before render.
      let provenance: Awaited<ReturnType<typeof kernel.verifySubmissionEvidence>> = [];
      let evidenceRefusal: IntentError | undefined;
      // @spec mission-base#requesting (#2095, D1415): evidence rides a
      // Submission envelope, so a base-only request has none to verify.
      if (intent !== undefined) {
        try {
          provenance = await kernel.verifySubmissionEvidence({
            intent,
            ...(submission.evidence ? { evidence: submission.evidence } : {}),
            presenter: { clientId: String(params.client_id ?? "") },
            required: requiredEvidenceTypesFor(
              opts,
              opts.clients.find((c) => c.client_id === params.client_id),
            ),
            requestContext: { carrier: deviceJti ? "device-authorization" : "par" },
            // @spec request-provenance#replay (#939 slice 2a-2): a later step
            // of the pushed submission this interaction began from.
            ...acceptedPushedSubmission(details),
          });
        } catch (e) {
          if (!(e instanceof IntentError)) throw e;
          evidenceRefusal = e;
        }
      }
      // @spec mission#approval-event (step 5, #1503): the rendering identifies
      // the OAuth client that receives the authority from this AS's
      // registration of the interaction's client, the one the decision
      // commits, never from a value the request supplies.
      // @spec device-authorization#approval: the verification page names the
      // same client from the same registration, with whether the AS
      // authenticated it, the Subject, and the `user_code` to confirm.
      const registeredClient = await provider.Client.find(String(params.client_id));
      // @spec mission#direct-approval-steps (#1802): the checks above held
      // before those awaits; the login, its achieved context and the
      // Approver's authority can have changed during them. After the last
      // await, and before any detail or revision, the same principal must
      // still be authenticated and pass steps 1 to 3 again; otherwise the
      // page answers as the first gate would, with nothing from the request.
      const current = renderPrincipal(ctx, uid);
      if (!authenticated(current) || current.key !== rendering.key || current.sub !== approver || current.subject !== subject) {
        unauthenticated();
        return;
      }
      const established = steps1to3(current, authority);
      if (!established) {
        if (terminal) await completeTerminal();
        return;
      }
      if (evidenceRefusal) {
        ctx.status = 400;
        ctx.body = { error: evidenceRefusal.code, error_description: evidenceRefusal.message };
        return;
      }
      if (!registeredClient) {
        ctx.status = 400;
        ctx.body = { error: "invalid_client", error_description: "the requesting client is no longer registered" };
        return;
      }
      // @spec mission#approval-event (step 5) — the rendering MUST identify the
      // authority source and, for `organizational`, the governed policy it
      // draws on: the source step 3 established. A catalog change before the
      // decision re-establishes the source there, and refuses rather than
      // committing what was never rendered.
      const authoritySource: AuthoritySource = established.provenance;
      // @spec progressive#progressive-authorization (#1017, #1255, #1802): the
      // ceiling this deployment's approval surface offers, rendered for the
      // Approver; the decision consents only exactly this offer, and
      // classifies it with the derived set. It is offered only to a login
      // that meets the floor over both: any other sees the page without it,
      // can consent no ceiling, and still approves the derived set it may. A
      // device approval offers none (#1256).
      // @spec resource-access#resource-contract (#249, D875): its references
      // assembled from configuration before the floor classifies it and the
      // page renders it; an offer configuration cannot assemble is not offered.
      const deploymentOffer = assembledCeilingOffer(
        // @spec progressive#progressive-authorization: the deployment's
        // offer is keyed on the request's Mission Intent, so a base-only
        // request is offered none.
        !deviceJti && intent !== undefined && opts.progressive?.ceilingOffer
          ? opts.progressive.ceilingOffer({ clientId: String(params.client_id), intent })
          : undefined,
        kernel.resourceContracts(),
      );
      let ceilingOffer: CeilingConsent | undefined;
      if (deploymentOffer) {
        let offered: AuthorityEntry[];
        try {
          offered = consentedCeilingEntries(deploymentOffer);
        } catch (e) {
          if (e instanceof IntentError) {
            ctx.status = 400;
            ctx.body = { error: e.code, error_description: e.message };
            return;
          }
          throw e;
        }
        // Governance (D37, D1494): nor offered to a login the distinct-Approver
        // rule refuses over both, which still approves the derived set it may.
        if (floorFor(current, [...authority, ...offered]).outcome !== "refused" && distinct(current, [...authority, ...offered])) {
          ceilingOffer = deploymentOffer;
        }
      }
      // @spec derivation-limits#approval-rendering, child-delegation#subtree-rendering,
      // progressive#derivation-limits (#1119, D327): the established limit,
      // and for each entry whose policy-created children this approval
      // consents to, the subtree figures and the per-child rule, computed by
      // the same reader the decision and child creation use
      // (committedPerChildMaximum). The figures are a view, not bound to the
      // decision: the decision re-derives and refuses an approval whose
      // per-child figure cannot be disclosed, and child creation re-verifies
      // the committed policy. For an entry with no child_creation_policy the
      // figure is `deploymentCeiling`, the read the approval retains with the
      // Mission (kernel.establishedChildMaxima, #2026); the decision is bound
      // to this rendering's derivation policy content (#1446), so the
      // retained figure is the one shown.
      // @spec derivation-limits#approval-rendering, progressive#progressive-authorization
      // (#2040): the same for each delegable entry of the offered ceiling,
      // whose figure the ceiling consent retains with the ceiling; the
      // decision consents exactly this offer (retainRenderedOffer) under the
      // same derivation policy content.
      const derivation = approvalDerivationRendering({
        derivationLimits: enabled("derivation-limits"),
        limit: kernel.resolveDerivationLimit(intent?.requested_derivation_limit),
        deploymentCeiling: kernel.resolveDerivationLimit(undefined),
        authority,
        held: (ref) => verifiedActivationPolicy(opts.issuer, kernel.activationPolicies(), ref),
        progressive: opts.progressive !== undefined,
        ...(ceilingOffer ? { ceiling: ceilingOffer.authority_ceiling } : {}),
      });
      // The decision is bound to this rendering, never to an offer computed
      // afresh. A rendering that withheld the offer leaves the one an earlier
      // rendering retained, which this login cannot consent at the decision.
      if (ceilingOffer || !deploymentOffer) retainRenderedOffer(provider, uid, ceilingOffer, details.exp);
      // @spec mission#approval-context-changes (#1446, D583): the context this
      // page shows, committed under a revision bound to the principal it is
      // rendered to, superseding that principal's earlier rendering. The page
      // shows the effective `expires_at` an approval now commits, the one a
      // decision on this revision commits.
      // @spec approval-ceremony#presentation (#2095): one clock read, so the
      // requested lifetime is measured from the instant the expiry is.
      const renderedAt = kernel.nowDate();
      const lifetime = lifetimeCeiling(params);
      const expiresAt = kernel.resolveEffectiveExpiry({
        ...(intent !== undefined ? { requested: intent.expires_at } : {}),
        createdAt: renderedAt.toISOString(),
        ceilings: lifetime,
      });
      const requestedExpiry = laterRequestedExpiry(expiresAt, renderedAt, {
        ...(intent !== undefined ? { deadline: intent.expires_at } : {}),
        lifetimeS: lifetime.requestedLifetimeS,
      });
      const requestedEntries = proposal ?? scopeRequested;
      const narrowed = requestedEntries !== undefined && requestNarrowed(opts.issuer, requestedEntries, authority);
      const requestedScope = proposal ? [] : splitScope(params.scope).resource;
      let rendered: ReturnType<typeof approvalContext>;
      try {
        rendered = approvalContext({
          kernel,
          issuer: opts.issuer,
          ...(intent !== undefined ? { intent } : {}),
          proposal,
          authority,
          clientId: String(params.client_id),
          subject,
          resolved: established,
          scopeProjection: opts.scopeProjection,
          expiresAt,
          ...(provenance ? { submissionEvidence: provenance } : {}),
        });
      } catch (e) {
        if (e instanceof IntentError) {
          ctx.status = 400;
          ctx.body = { error: e.code, error_description: e.message };
          return;
        }
        throw e;
      }
      const revision = retainRenderRevision(
        provider,
        uid,
        rendering.key,
        { clientId: String(params.client_id), ...rendered },
        details.exp,
      );
      ctx.set(RENDER_REVISION_HEADER, revision);
      ctx.set("cache-control", "no-store");
      ctx.status = 200;
      ctx.set("content-type", "text/html; charset=utf-8");
      ctx.body = renderApprovalPage(
        uid,
        intent,
        authority,
        { clientId: registeredClient.clientId, clientName: registeredClient.clientName },
        proposal,
        provenance,
        authoritySource,
        deviceSession
          ? {
              userCode: formatUserCode(deviceSession.userCode),
              client: deviceClientView(registeredClient),
              subject,
            }
          : undefined,
        derivation,
        ceilingOffer,
        {
          revision,
          changed: ctx.query.changed === "1",
          expiresAt,
          bindings,
          ...(subject !== approver ? { subject } : {}),
          requestedExpiry,
          requestedScope,
          narrowed,
        },
      );
      return;
    }
    // @spec mission#approval-authentication (#1320, D496): the Approver's
    // login for one approval interaction, through the upstream provider. The
    // Approver's user agent starts it, naming the Subject it selects for an
    // approval on another principal's behalf; the selection takes effect only
    // with the login the provider authenticates, and `decide()` still checks
    // that this Approver approves for that Subject.
    const loginStartMatch = ctx.path.match(/^\/interaction\/([^/]+)\/approver-login$/);
    if (loginStartMatch && ctx.method === "GET" && opts.approverLogin && opts.approvalSessions) {
      const uid = loginStartMatch[1] as string;
      const subject = ctx.query.subject;
      if (!(await provider.Interaction.find(uid)) || (subject !== undefined && (typeof subject !== "string" || subject.length === 0))) {
        ctx.status = 400;
        ctx.body = { error: "invalid_request", error_description: "no approval interaction to log in for" };
        return;
      }
      const started = await opts.approverLogin.start(uid, subject);
      ctx.res.setHeader("set-cookie", started.cookie);
      ctx.set("cache-control", "no-store");
      ctx.set("location", started.location);
      ctx.status = 303;
      ctx.body = "";
      return;
    }
    // The provider's authorization response. A refused login records nothing,
    // so the interaction stays pending and no decision can rest on it.
    if (ctx.path === APPROVER_LOGIN_CALLBACK_PATH && ctx.method === "GET" && opts.approverLogin && opts.approvalSessions) {
      let completed: Awaited<ReturnType<ApproverLoginRelyingParty["complete"]>>;
      try {
        completed = await opts.approverLogin.complete(ctx.query, ctx.get("cookie"));
      } catch (e) {
        if (!(e instanceof ApproverLoginError)) throw e;
        ctx.status = 401;
        ctx.set("cache-control", "no-store");
        ctx.body = { error: "access_denied", error_description: e.message };
        return;
      }
      const { uid, principal } = completed;
      const session = opts.approvalSessions.establish(uid, principal);
      // A template proposal's login returns to its consent page, an expansion
      // deferral's to its approval page (#1558); every other login, to its
      // interaction.
      const base = templateProposals.get(uid)
        ? "/templates/proposals"
        : uid.startsWith(EXPANSION_DEFERRAL_PREFIX)
          ? "/expansions/deferrals"
          : "/interaction";
      ctx.res.setHeader("set-cookie", `${session.cookie}; Path=${base}/${uid}; HttpOnly; SameSite=Lax`);
      ctx.set("cache-control", "no-store");
      ctx.set("content-type", "text/html; charset=utf-8");
      ctx.status = 200;
      ctx.body = `<!doctype html><html><head><meta charset="utf-8"><meta name="mission-approval-csrf" content="${session.csrf}"><title>Signed in</title></head><body><p>Signed in. <a href="${base}/${encodeURIComponent(uid)}">Continue to the approval</a>.</p></body></html>`;
      return;
    }
    const decideMatch = ctx.path.match(/^\/interaction\/([^/]+)\/decide$/);
    if (decideMatch && ctx.method === "POST") {
      const body = await readJsonBody(ctx.req);
      if (["approver", "subject", "approver_acr", "approver_auth_time"].some(k => Object.hasOwn(body, k)) ||
          (body.decision !== "approve" && body.decision !== "deny")) {
        ctx.status = 400;
        ctx.body = { error: "invalid_request", error_description: "decide accepts a decision, not resolving identity" };
        return;
      }
      const uid = decideMatch[1]!;
      const resolved = approvalPrincipal(ctx, uid);
      if (!resolved) {
        ctx.status = 401;
        ctx.body = { error: "unauthorized" };
        return;
      }
      // @spec mission#approval-context-changes (#1446, D583): the decision's
      // principal, keyed as its rendering was.
      const principalKey = resolved.interactive
        ? opts.approvalSessions?.sessionKey(ctx.get("cookie"), uid)
        : serviceRenderKey(ctx.get("x-service-token"), resolved.principal.sub, resolved.principal.subject ?? resolved.principal.sub);
      try {
        await decide(provider, opts, ctx, body, resolved.principal, resolved.interactive, principalKey, resolved.service);
      } catch (e) {
        // @spec mission-base#approval, commitments#approval-event (#2095): a
        // decision that finds its interaction consumed, here or while it
        // runs, receives the authorization response the first decision
        // produced (the same Location, or the same form_post page), for the
        // same decision by the same Approver and Subject, authenticated on
        // the same channel, on this interaction (its cookie and its uid).
        // Anything else is refused as an unknown interaction is, with the
        // same error. Nothing is written.
        if (!(e instanceof errors.SessionNotFound)) throw e;
        const recovered = await recoveredOutcome({
          kernel: opts.kernel,
          resumes: resumeTrackerOf(provider),
          uid,
          approvalEventId: `apev_${uid}`,
          // Read as oidc-provider reads it (same name, signed): a cookie
          // without the provider's signature names no interaction.
          interactionCookie: interactionCookieValue(
            provider,
            (ctx as unknown as { cookies: Parameters<typeof interactionCookieValue>[1] }).cookies,
            "interaction",
          ),
          decision: body.decision,
          approver: { iss: opts.issuer, sub: resolved.principal.sub },
          subject: { iss: opts.issuer, sub: resolved.principal.subject ?? resolved.principal.sub },
          channel: resolved.interactive ? "interactive" : "service",
        });
        if (recovered === undefined) throw e;
        ctx.status = recovered.status;
        ctx.set("cache-control", "no-store");
        if ("location" in recovered) {
          ctx.set("location", recovered.location);
          ctx.body = "";
        } else {
          ctx.set("content-type", "text/html; charset=utf-8");
          if (recovered.contentSecurityPolicy) ctx.set("content-security-policy", recovered.contentSecurityPolicy);
          ctx.body = recovered.html;
        }
      }
      return;
    }

    // --- Signed Status (@spec status#mission-status-response) ---
    // A deployment with Mission Status off serves no such route (404).
    // @spec status#security-considerations, status#mission-status-errors
    // (#1686): an authenticated client over its limit is answered
    // `rate_limited` (429) with when to retry, before any Mission is read, so
    // the answer is the same whichever Mission it asked about.
    const statusRateLimited = (client: string, nonce: string | undefined): boolean => {
      const retryAfter = statusLimiter.admit(client);
      if (retryAfter === undefined) return false;
      ctx.status = 429;
      ctx.set("cache-control", "no-store");
      ctx.set("Retry-After", String(retryAfter));
      ctx.body = {
        error: "rate_limited",
        error_description: "Consumer is rate-limited.",
        retry_after: retryAfter,
        ...(nonce ? { nonce } : {}),
      };
      return true;
    };
    const recordPath = ctx.path.match(/^\/missions\/([^/]+)$/);
    if (opts.missionRecords && recordPath?.[1] && (ctx.method === "GET" || ctx.method === "DELETE")) {
      return serveRecord(ctx, recordPath[1], opts.missionRecords, provider, kernel, opts.issuer,
        capabilityServed(opts, "status") ? MISSION_STATUS_RESPONSE_MEDIA_TYPE : undefined, statusRateLimited,
        // @spec mission-base#disclosure (#2095, D1417 call 2): Commitments'
        // member only where Commitments is implemented.
        { commitments: implementsLayers(layersOf(opts)) },
        // @spec mission-base#management, status#mission-status-authentication
        // (W2, D1441 A, D1460 R-F1): a signed read under the Status read
        // policy, from the client's configured grants read now, never from
        // the token's scope values. The Mission's own client reads its
        // signed state by its record grant. Any other client, and every
        // disclosure beyond that state for the owner too (an audience's
        // projection, `authority_hash`, the join members), needs the read
        // grant and the Missions it covers, then that disclosure's own
        // privilege: ownership bypasses no configured restriction.
        (client, missionId, audience, owner) => {
          const principal: ServiceTokenPrincipal = {
            principal_id: client,
            scopes: [...lifecycleGrantList(lifecycleClientGrants[client])],
          };
          if (!mayReadStatus(principal) || !readCovers(principal, missionId)) return owner ? {} : undefined;
          return {
            projectAudience: true as const,
            ...(joinDisclosureFor(principal, audience) ? { joinDisclosure: true as const } : {}),
            ...(provenanceDisclosed(principal, missionId) ? { discloseProvenance: true as const } : {}),
          };
        });
    }


    // --- Mission Join Assertion endpoint (@spec authority-server#join-assertion) (#1454) ---
    // A JSON body; the caller authenticated as at the Lifecycle endpoint, its
    // assertion's `aud` this endpoint. The error body is the MAS's
    // (authority-server#submission-errors): no `nonce`.
    if (ctx.path === JOIN_ASSERTION_ENDPOINT_PATH && ctx.method === "POST" && opts.joinAssertionService) {
      const raw = await readJoinAssertionBody(ctx.req);
      const answer =
        raw === undefined
          ? { status: 400, body: { error: "invalid_join_request", error_description: "request body is too large" } as Record<string, unknown> }
          : await opts.joinAssertionService.handle(raw, ctx.get("content-type") ?? "", ctx.get("authorization") ?? "");
      ctx.status = answer.status;
      ctx.set("content-type", "application/json");
      ctx.set("cache-control", "no-store");
      if (answer.status === 429 && typeof answer.body.retry_after === "number") ctx.set("Retry-After", String(answer.body.retry_after));
      ctx.body = answer.body;
      return;
    }

    // --- Mission Status List whole-list fetch (@spec status-list#status-list) ---
    // Deliberately unauthenticated (NOT behind requireServiceToken): the fetch
    // covers every opaque index at once and reveals no per-mission interest, so
    // it is anti-oracle-safe by design (@spec status#mission-status-anti-oracle).
    // The per-mission status_list.uri and the token's `sub` both equal this URL.
    const statusListMatch = ctx.path.match(/^\/statuslist\/([^/]+)$/);
    if (statusListMatch && ctx.method === "GET") {
      if (statusListMatch[1] !== STATUS_LIST_ID || !opts.statusListPublisher || !enabled("status-list")) {
        ctx.status = 404;
        ctx.body = { error: "not_found" };
        return;
      }
      ctx.status = 200;
      ctx.set("content-type", STATUS_LIST_MEDIA_TYPE);
      ctx.body = await opts.statusListPublisher.current();
      return;
    }

    // --- Authorization Details Types Metadata (@spec mission#other-types,
    // I-D.draft-zehavi-oauth-rar-metadata) ---
    // Public discovery, like the endpoints above: no consent or per-mission
    // state is disclosed, only the AS's published authorization_details type
    // registry (schema/version/description/examples per type).
    if (ctx.path === "/authorization-details-types" && ctx.method === "GET") {
      ctx.status = 200;
      ctx.set("content-type", "application/json");
      ctx.body = authorizationDetailsTypesMetadata(opts.transformationCapabilities?.declared, kernel.deploymentTypes());
      return;
    }

    // --- Mission Lifecycle endpoint (@spec status#mission-lifecycle-endpoint) ---
    // Two routes and ONE engine (the block after them): they differ only in how
    // the caller authenticates and how its members arrive, so the nonce rule,
    // the operation refusals, the lifecycle authorization, the anti-oracle
    // refusal, the signed response and the transient-failure rule are shared.
    let lifecycleCall:
      | {
          principal: ServiceTokenPrincipal;
          missionId: string | undefined;
          body: Record<string, unknown>;
          digest: string;
          /** Authenticated as the registered client `principal_id` names (private-key JWT), not by a service token. */
          clientAuthenticated: boolean;
        }
      | undefined;
    // The advertised `mission_lifecycle_endpoint`: a form body carrying
    // `mission_id`, the caller authenticated by private-key JWT.
    if (ctx.path === LIFECYCLE_ENDPOINT_PATH && ctx.method === "POST" && lifecycleServed) {
      const form = await readLifecycleForm(ctx.req, ctx.get("content-type") ?? "");
      // @spec status#lifecycle-processing step 1 (#1535 Item C, D704): a body
      // that cannot be parsed is refused invalid_request whatever credential
      // it carries; no nonce can be read from it, and none is retained.
      if (!form.ok) {
        ctx.status = 400;
        ctx.set("cache-control", "no-store");
        ctx.body = { error: "invalid_request", error_description: form.description };
        return;
      }
      // @spec status#mission-status-errors: every refusal before the engine
      // echoes the request's `nonce` when it carried a well-formed one, and
      // none is retained: the nonce key needs an authenticated client.
      const echo = wellFormedNonce(form.params.nonce);
      // @spec status#mission-status-authentication, status#mission-status-auth-failures
      // a failed private-key-JWT authentication, a repeated authentication
      // parameter included (D708), or no credential where no access-token
      // scheme is accepted, is HTTP 400 `invalid_client` with no challenge,
      // decided before any Mission is read.
      const auth = await authenticateLifecycleForm(
        {
          issuer: opts.issuer,
          clients: opts.clients,
          replay: opts.dpopProofReplay as DpopProofReplay,
          now: () => kernel.nowDate(),
        },
        form,
        ctx.get("authorization") ?? "",
      );
      if (!auth.ok) {
        ctx.set("cache-control", "no-store");
        if (auth.retryAfterS !== undefined) {
          ctx.status = 503;
          ctx.set("Retry-After", String(auth.retryAfterS));
          ctx.body = { error: "unavailable", error_description: auth.description, ...(echo ? { nonce: echo } : {}) };
        } else {
          ctx.status = 400;
          ctx.body = { error: "invalid_client", error_description: auth.description, ...(echo ? { nonce: echo } : {}) };
        }
        return;
      }
      // @spec status#lifecycle-processing step 2 (#1535 Item C, D708): any
      // other repeated parameter makes the request malformed, refused before
      // the engine and retained nowhere.
      const repeatedParameter = form.repeated[0];
      if (repeatedParameter !== undefined) {
        ctx.status = 400;
        ctx.set("cache-control", "no-store");
        ctx.body = {
          error: "invalid_request",
          error_description: `${repeatedParameter} MUST NOT appear more than once`,
          ...(echo ? { nonce: echo } : {}),
        };
        return;
      }
      lifecycleCall = {
        principal: { principal_id: auth.clientId, scopes: [...lifecycleGrantList(lifecycleClientGrants[auth.clientId])] },
        missionId: form.params.mission_id ? form.params.mission_id : undefined,
        body: form.params,
        digest: requestMembersDigest(form.params),
        clientAuthenticated: true,
      };
    }
    // DEV ONLY, and not advertised: the path-parameter route, a development
    // convenience over the shipped service-token stand-in. It takes the
    // Mission from the path and a JSON (or form) body, then runs the same
    // engine as the advertised endpoint.
    // @spec status#mission-status-authentication, mission-base#management
    // (D1468): a deployment with the record policy does not serve it, whatever
    // service tokens it registers. The path is left unmatched before any
    // authentication, so every caller gets the not-served answer and nothing
    // is read or changed; the advertised endpoint and the record `DELETE`
    // remain the Lifecycle and revocation surfaces.
    const lifecycleMatch = opts.missionRecords === undefined ? ctx.path.match(/^\/missions\/([^/]+)\/lifecycle$/) : null;
    if (lifecycleMatch && ctx.method === "POST") {
      const principal = authenticateService(ctx);
      if (!principal) return;
      const pathMissionId = lifecycleMatch[1] as string;
      // Read the body ONCE and keep the digest of its operation members: the
      // `nonce` rule of @spec status#idempotency compares those, not the bytes.
      const { body, digest } = await readBodyWithDigest(ctx.req);
      if (body.mission_id !== undefined && body.mission_id !== pathMissionId) {
        const echo = wellFormedNonce(body.nonce);
        ctx.status = 400;
        ctx.set("cache-control", "no-store");
        ctx.body = {
          error: "invalid_request",
          error_description: "mission_id does not match the path",
          ...(echo ? { nonce: echo } : {}),
        };
        return;
      }
      lifecycleCall = { principal, missionId: pathMissionId, body, digest, clientAuthenticated: false };
    }

    // --- Lifecycle operations (@spec status#legal-transitions) ---
    if (lifecycleCall) {
      const { principal, body, digest, clientAuthenticated } = lifecycleCall;
      const nonce = wellFormedNonce(body.nonce);
      /**
       * Deliver a JSON body WITHOUT retaining it: a refusal no nonce key can
       * hold, or a transient failure.
       */
      const deliver = (status: number, json: Record<string, unknown>): void => {
        ctx.status = status;
        ctx.set("content-type", "application/json");
        ctx.set("cache-control", "no-store");
        ctx.body = JSON.stringify(json);
      };
      // @spec status#mission-lifecycle-endpoint ("Operations"), status#idempotency
      // `nonce` is REQUIRED: an absent, empty, longer or non-string one is
      // malformed and refused with no `nonce` echoed.
      if (nonce === undefined) {
        deliver(400, {
          error: "invalid_request",
          error_description: "nonce is REQUIRED: a string of 1 to 255 Unicode code points",
        });
        return;
      }
      if (lifecycleCall.missionId === undefined) {
        deliver(400, { error: "invalid_request", error_description: "mission_id is REQUIRED", nonce });
        return;
      }
      const missionId = lifecycleCall.missionId;
      const nonceKey: LifecycleNonceKey = {
        endpoint: LIFECYCLE_ENDPOINT_KEY,
        principal: principal.principal_id,
        missionId,
        nonce,
      };
      /**
       * @spec status#mission-status-errors: send and REMEMBER this response
       * for the request's nonce. The store is first-writer-wins, so a later
       * divergent-retry refusal never overwrites the response a
       * retransmission must replay.
       */
      const send = (status: number, contentType: string, text: string): void => {
        // @spec control-plane#serialization — RETENTION PRECEDES DELIVERY: the
        // exact bytes are durable before they are handed to the network, so a
        // crash between the two replays the same response instead of
        // re-executing the operation.
        //
        // @spec status#idempotency: what is delivered is what was retained. A
        // retransmit that found this exchange's claim still `committed` may
        // have finalized it first, from the same observation; this exchange
        // then delivers those bytes, so the nonce has one response.
        const retained = lifecycleResponses.record(nonceKey, { requestDigest: digest, status, contentType, body: text });
        ctx.status = retained.status;
        ctx.set("content-type", retained.contentType);
        ctx.set("cache-control", "no-store");
        ctx.body = retained.body;
      };
      const sendJson = (status: number, json: Record<string, unknown>): void =>
        send(status, "application/json", JSON.stringify(json));
      /**
       * @spec status#mission-status-errors, discharge#discharge-anti-oracle — the
       * ONE not-found shape every unknown, invisible, and unauthorized reference
       * collapses to. `error_description` is diagnostic and identical across the
       * cases; `nonce` is echoed whenever the request carried a well-formed one.
       */
      const notFound = (): Record<string, unknown> => ({
        error: "not_found",
        error_description: "Mission reference is not found or not visible.",
        ...(nonce ? { nonce } : {}),
      });
      const sendNotFound = (): void => sendJson(404, notFound());
      /**
       * @spec status#lifecycle-processing (#1535): the refusals decided BEFORE
       * deduplication (request syntax, the served operation, authorization)
       * carry the same bodies, and are delivered WITHOUT retention. Such a
       * request never reached deduplication, so its refusal is not the
       * nonce's response: retained, it would finalize a committed claim made
       * under the same request digest by an exchange that had passed
       * authorization, replacing a committed success with this refusal.
       */
      const refuseNotFound = (): void => deliver(404, notFound());
      const refuseInvalidRequest = (description: string): void =>
        deliver(400, { error: "invalid_request", error_description: description, nonce });
      const sendInvalidRequest = (description: string, echoNonce = true): void =>
        sendJson(400, {
          error: "invalid_request",
          error_description: description,
          // A request whose `nonce` is absent or malformed echoes none.
          ...(echoNonce && nonce ? { nonce } : {}),
        });
      /**
       * @spec status#idempotency — the DIVERGENT-RETRY refusal: delivered, and
       * RETAINED NOWHERE (issue #250, owner review). This refusal exists
       * precisely because a row claimed under a DIFFERENT request digest
       * already holds this nonce, so the refusal is not that nonce's response
       * and must never be written where the retained one belongs. Every other
       * refusal goes through `send` and is retained first-writer-wins.
       */
      const sendDivergentRetry = (): void => {
        ctx.status = 400;
        ctx.set("content-type", "application/json");
        ctx.set("cache-control", "no-store");
        ctx.body = JSON.stringify({
          error: "invalid_request",
          error_description: "nonce was already used with a different request",
          ...(nonce ? { nonce } : {}),
        });
      };
      /**
       * @spec status#mission-status-errors, status#idempotency: an UNEXPECTED
       * failure (a lookup, storage or signing fault) is `unavailable`, never
       * the unknown-Mission answer, and is delivered WITHOUT retention, so a
       * retry is processed as a new request. A commit that preceded the fault
       * left its claim behind, and that retry recovers the committed outcome.
       */
      const sendUnavailable = (): void =>
        deliver(503, {
          error: "unavailable",
          error_description: "The authorization server cannot serve this request now.",
          nonce,
        });
      // @spec status#lifecycle-processing (#1535): the request syntax and the
      // operation, then its authorization, all BEFORE deduplication, so a
      // caller not authorized for the Mission receives the not-found response,
      // never a replay, `stale_version` or `conflict`. Nothing here retains.
      //
      // @spec status#mission-lifecycle-endpoint ("Operations"): an operation this
      // deployment does not serve, one it does not recognize (an absent value or
      // an unadopted extension) or one its capability controls disabled
      // (adapters/capabilities.ts), is refused `invalid_request` before any
      // Mission is looked up, so the refusal names the deployment, never the
      // Mission.
      const operation = String(body.operation);
      const operationCapability = Object.hasOwn(LIFECYCLE_OPERATION_CAPABILITY, operation)
        ? LIFECYCLE_OPERATION_CAPABILITY[operation]
        : undefined;
      if (operationCapability === undefined) {
        refuseInvalidRequest(`operation ${operation} is not supported`);
        return;
      }
      if (!enabled(operationCapability)) {
        refuseInvalidRequest(`operation ${operation} is not enabled on this deployment`);
        return;
      }
      // @spec status#mission-lifecycle-endpoint ("Operations"), status#idempotency:
      // the members every operation shares, parsed ONCE, before dispatch, so
      // an extension never silently drops the stale-version guard or a
      // schedule (adapters/lifecycle-endpoint.ts).
      const members = parseTransitionMembers(operation, body);
      if (!members.ok) {
        refuseInvalidRequest(members.description);
        return;
      }
      const { expectedVersion, schedule } = members.value;
      // Mission Containment: `contain` carries `{ event, remove }`, JSON
      // values; on the form-encoded endpoint each arrives JSON-encoded.
      let containment:
        | {
            event: { type: string; source: string; observed_at: string; event_id: string };
            remove: ContainmentSelector[];
          }
        | undefined;
      if (operation === "contain") {
        const event = jsonMember(body.event) as
          | { type?: unknown; source?: unknown; observed_at?: unknown; event_id?: unknown }
          | undefined;
        const remove = jsonMember(body.remove);
        if (
          !event ||
          typeof event.type !== "string" ||
          typeof event.source !== "string" ||
          typeof event.observed_at !== "string" ||
          typeof event.event_id !== "string" ||
          !Array.isArray(remove) ||
          remove.length === 0
        ) {
          refuseInvalidRequest("contain requires event {type, source, observed_at, event_id} and a non-empty remove[]");
          return;
        }
        // @spec containment#selector-matching (#1463): each removal is a
        // selector the matcher can decide (`exact` by default, `prefix` by
        // declaration); one it cannot would contain nothing, so the request
        // is refused before anything commits.
        try {
          assertContainmentSelectors(remove);
        } catch (e) {
          if (!(e instanceof ContainmentSelectorError)) throw e;
          refuseInvalidRequest(`contain ${e.message}`);
          return;
        }
        containment = {
          event: { type: event.type, source: event.source, observed_at: event.observed_at, event_id: event.event_id },
          remove: remove as ContainmentSelector[],
        };
      }
      // A schedule this deployment has not adopted is refused, never
      // accepted without effect.
      if (schedule && opts.suspensionSchedules !== true) {
        refuseInvalidRequest("suspend_until and on_expiry are not supported by this deployment");
        return;
      }
      // @spec discharge#discharge-operation: the discharge's own members are
      // request syntax too, validated before its authorization.
      let discharge: DischargeRequest | undefined;
      if (operation === "discharge") {
        const parsed = parseDischargeMembers(body);
        if (!parsed.ok) {
          refuseInvalidRequest(parsed.description);
          return;
        }
        // The AUTHENTICATED discharge authority, never a request-supplied value.
        discharge = { ...parsed.value, authority: principal.principal_id };
      }
      if (discharge !== undefined) {
        // @spec discharge#discharge-authority, discharge#discharge-anti-oracle:
        // the DISTINCT grant, then the whole not-found collapse (selector
        // existence, condition membership, the discharge authority mapping),
        // all before deduplication and read-only. A caller holding only
        // `mission_lifecycle` (or acting as the Subject, Approver, or an
        // administrator), and one outside the target's mapping, are refused
        // with the same indistinguishable not-found body every unauthorized
        // reference gets. A failed read is `unavailable`.
        if (!principal.scopes.includes(MISSION_DISCHARGE_SCOPE)) {
          refuseNotFound();
          return;
        }
        try {
          kernel.authorizeDischarge(missionId, discharge);
        } catch (e) {
          if (e instanceof DischargeNotFoundError) refuseNotFound();
          else sendUnavailable();
          return;
        }
      } else {
        // @spec status#lifecycle-authorization (#1535, D1460), status#mission-status-errors:
        // every other operation is authorized for its acting party, the
        // operation and the Mission it names, together with any transition a
        // `suspend` schedules: a `suspend` whose `on_expiry` is `resume` needs
        // the authorization a direct `resume` needs, whether it arms a
        // schedule, sends the recorded one again, or replaces one on a Mission
        // another party suspended. The direct revocation is the record
        // `DELETE`, so a `revoke` schedule needs the caller's client-wide
        // ending authorization for that Mission ({@link recordEndAuthorized})
        // beside its `suspend` authorization, and only a caller authenticated
        // as that client holds it: a service token's principal identifier
        // names no registered client. A deployment without the record policy
        // has no such authorization, so it arms no `revoke` schedule. Both are
        // decided before any change. The Mission is
        // read once, without the expiry clock, since authorization reads only
        // its immutable identity, and an unknown Mission and every refusal
        // take this one path and body, never a 403. A failed read is
        // `unavailable`.
        let authorized: boolean;
        try {
          const record = kernel.get(missionId);
          authorized =
            record !== undefined &&
            mayPerform(principal, operation, record) &&
            (schedule === undefined ||
              (schedule.onExpiry === "revoke"
                ? opts.missionRecords !== undefined &&
                  clientAuthenticated &&
                  recordEndAuthorized(opts.missionRecords, kernel, principal.principal_id, missionId)
                : mayPerform(principal, schedule.onExpiry, record)));
        } catch {
          sendUnavailable();
          return;
        }
        if (!authorized) {
          refuseNotFound();
          return;
        }
      }
      // @spec status#idempotency, control-plane#serialization — the
      // retransmission rule, evaluated after authorization and BEFORE ANY
      // STATE-DEPENDENT CHECK: it governs the HTTP exchange, so a request that
      // already succeeded replays its success even after the Mission moved
      // on. The `expected_version` precondition sits strictly AFTER this
      // lookup.
      try {
        const stored = lifecycleResponses.find(nonceKey);
        // ONE clock, the nonce window: both halves of the rule run on it. A
        // divergent retry is refused for the whole window, and a retransmit with
        // the original's operation members replays the original response for
        // the whole window, which the profile requires and the window is sized
        // to cover.
        if (stored?.requestDigest !== undefined && stored.requestDigest !== digest) {
          // Never answered with the unrelated original response, and never
          // retained in its place.
          sendDivergentRetry();
          return;
        }
        if (stored) {
          // @spec status#idempotency, status#lifecycle-processing (D1466): the
          // caller's authorization is checked before every replay, the
          // disclosure the original response carries included. A caller who
          // cannot receive it now is refused with the not-found response,
          // delivered WITHOUT retention, so the original response and the
          // nonce's reservation stay as they were.
          if (!replayDisclosable(principal, stored)) {
            refuseNotFound();
            return;
          }
          // @spec status#idempotency — a FINAL row replays its exact retained
          // bytes: the profile says the ORIGINAL response, and re-signing an
          // ECDSA envelope would produce different bytes every time.
          //
          // @spec control-plane#serialization — RECOVERY ACROSS THE SIGNING
          // BOUNDARY. A `committed` row is an operation that committed and a
          // response whose bytes are not yet retained: the process was lost
          // before finalizing it, or the original exchange is still signing
          // (@spec status#idempotency, a retransmit "while the original is
          // still being processed"). It is finalized from the retained
          // immutable material, never re-executed: for a signed envelope the
          // recorded observation is signed again, carrying its ORIGINAL `iat`
          // and `exp`, so recovery reports the state at the observation point
          // and re-dates nothing. Whichever exchange finalizes first wins, and
          // this one delivers what was retained, so the original exchange and
          // every retransmit answer with one response.
          const recovered =
            stored.state === "final"
              ? stored.body
              : await finalizeRetainedResponse(kernel, stored);
          if (recovered === undefined) {
            sendNotFound();
            return;
          }
          const replayed =
            stored.state === "final"
              ? { status: stored.status, contentType: stored.contentType, body: recovered }
              : lifecycleResponses.record(nonceKey, {
                  requestDigest: digest,
                  status: stored.status,
                  contentType: stored.contentType,
                  body: recovered,
                });
          ctx.status = replayed.status;
          ctx.set("content-type", replayed.contentType);
          ctx.set("cache-control", "no-store");
          ctx.body = replayed.body;
          return;
        }
      } catch {
        sendUnavailable();
        return;
      }
      // @spec discharge#discharge-operation, discharge#discharge-commit ("States")
      // — the fifth operation: it changes no
      // Mission state, so it is handled entirely outside the state machine
      // below, under its own DISTINCT authority.
      if (discharge !== undefined) {
        await handleDischarge({
          kernel,
          principal,
          // D1480 KF3: the caller, recorded with the latch it commits.
          actingParty: { id: principal.principal_id, kind: clientAuthenticated ? "client" : "service-principal" },
          missionId,
          request: discharge,
          nonce,
          mayReadStatus,
          readCovers,
          provenanceDisclosed: (id) => provenanceDisclosed(principal, id),
          // @spec control-plane#serialization — the discharge latch, the nonce
          // claim and the OBSERVATION (or receipt) the response reports commit
          // together; only the signature happens after.
          claimResponse: (material, contentType, validUntilMs, disclosure) => {
            lifecycleResponses.claimInCallerTx(nonceKey, {
              requestDigest: digest,
              status: 200,
              contentType,
              material,
              responseValidUntil: validUntilMs,
              disclosure,
            });
          },
          sendSigned: (contentType, jws) => send(200, contentType, jws),
          sendJson,
          sendNotFound,
          sendInvalidRequest,
        }).catch(sendUnavailable);
        return;
      }
      try {
        // Mission Containment: a metadata-only commit (state unchanged, version
        // incremented) carrying `{ event, remove }`, parsed above. Mirrors the
        // other operations' response shape plus containment_version; a
        // terminal-state contain maps to 409 through the shared
        // LifecycleConflictError catch.
        if (containment !== undefined) {
          // @spec control-plane#serialization — the containment commit, the
          // nonce claim and the committed outcome are ONE transaction, so a
          // committed narrowing always leaves a replayable record behind.
          const { event: containEvent, remove } = containment;
          // @spec control-plane#serialization — the expiry clock OUTSIDE the
          // operation's transaction, for the same reason the derivation gate
          // keeps it outside the counter's: `contain` is refused from a
          // terminal state, and a refusal must never roll back the `expired`
          // transition that discovering it committed.
          kernel.materializeExpiry(missionId);
          const contained = withTransaction(kernel.db, () => {
            // @spec status#idempotency: the guard is compared inside this
            // transaction, before the narrowing commits (kernel.contain).
            const { record, evidence } = kernel.contain(missionId, {
              event: containEvent,
              remove,
              ...(expectedVersion !== undefined ? { expectedVersion } : {}),
              // D1480 KF3: the caller, recorded with the narrowing.
              actingParty: { id: principal.principal_id, kind: clientAuthenticated ? "client" : "service-principal" },
            });
            const outcome = {
              id: record.id,
              state: record.state,
              version: record.version,
              containment_version: record.containment?.containment_version ?? 0,
            };
            lifecycleResponses.claimInCallerTx(nonceKey, {
              requestDigest: digest,
              status: 200,
              contentType: "application/json",
              material: { kind: "json", body: outcome },
              disclosure: NO_LIFECYCLE_DISCLOSURE,
            });
            return { evidence, outcome };
          });
          // Retain the returned Containment Evidence issuer-side (break-glass
          // path: its evidence `policy` is "manual"). Previously discarded.
          opts.issuerEvidence?.retainContainment(contained.evidence);
          sendJson(200, contained.outcome);
          return;
        }
        const lifecycleOperation = operation as LifecycleOperation;
        // A deadline already passed sets no deadline to wait for: refused as
        // a request this deployment cannot honor. It is checked after
        // deduplication, so an identical retry arriving after its deadline
        // still replays the original response.
        if (schedule && Date.parse(schedule.suspendUntil) <= kernel.nowDate().getTime()) {
          sendInvalidRequest("suspend_until must lie in the future");
          return;
        }
        // @spec control-plane#serialization — the expiry clock runs FIRST, in
        // its own transaction, and stays OUT of the transition's. The clock
        // MATERIALIZES a narrowing transition; the operation then requested may
        // be illegal from the state that commit left, and rolling the refusal
        // back would leave an expired Mission `active`, without the expiry
        // transition and without its publication. The counter path already
        // keeps the gate outside its transaction for exactly this reason.
        kernel.materializeExpiry(missionId);
        // @spec control-plane#serialization, control-plane#fresh-observation:
        // the transition, the observation the response reports and the nonce
        // claim are ONE transaction; only the signature happens after. Before
        // this, a process lost between the commit and the response answered a
        // retry 409 for an operation that had in fact succeeded. The grant
        // destruction stays OUTSIDE: it is asynchronous and reaches the
        // provider's own store, so it can neither join nor roll back with this
        // commit.
        // D1482: the transition and the observation it reports are one decision.
        const transitioned = kernel.decide(() => withTransaction(kernel.db, () => {
          // @spec status#lifecycle-authorization: the committing party of a
          // schedule is this request's acting party.
          const record = kernel.transition(missionId, lifecycleOperation, {
            ...(expectedVersion !== undefined ? { expectedVersion } : {}),
            // @spec status#lifecycle-authorization (D1478 K5): the acting
            // party is recorded with the commit, beyond the replay window.
            actingParty: { id: principal.principal_id, kind: clientAuthenticated ? "client" : "service-principal" },
            ...(schedule
              ? {
                  schedule: {
                    suspend_until: schedule.suspendUntil,
                    on_expiry: schedule.onExpiry,
                    committing_party: principal.principal_id,
                  },
                }
              : {}),
          });
          // @spec status#mission-lifecycle-endpoint, status#mission-status-response
          // the state-only Mission Status Response: the request names no
          // `audience`, so `aud` is the authenticated client and nothing
          // carries `authorization_details`; `sub` is the acting party
          // (status#lifecycle-authorization); `nonce` is the request's. An
          // idempotent success reports the current state.
          const disclosesProvenance = provenanceDisclosed(principal, missionId);
          const observation = kernel.observeInCallerTx(missionId, {
            requester: principal.principal_id,
            actingParty: principal.principal_id,
            nonce,
            ...(disclosesProvenance ? { discloseProvenance: true } : {}),
          });
          lifecycleResponses.claimInCallerTx(nonceKey, {
            requestDigest: digest,
            status: 200,
            contentType: MISSION_STATUS_RESPONSE_MEDIA_TYPE,
            material: { kind: "status-observation", observation: observation as unknown as Record<string, unknown> },
            responseValidUntil: observation.exp * 1000,
            disclosure: { statusRead: [], provenance: disclosesProvenance ? [missionId] : [] },
          });
          return { record, observation };
        }));
        const record = transitioned.record;
        // Revocation/terminal states also revoke the OAuth grant so refresh
        // fails structurally, not just by gating.
        if (record.state !== "active" && record.state !== "suspended" && record.grant_id) {
          const grant = await provider.Grant.find(record.grant_id);
          await grant?.destroy();
        }
        send(200, MISSION_STATUS_RESPONSE_MEDIA_TYPE, await kernel.signObservation(transitioned.observation));
      } catch (e) {
        if (e instanceof StaleVersionError) {
          // @spec status#idempotency: checked before the transition rule.
          sendJson(409, { error: "stale_version", error_description: e.message, nonce });
        } else if (e instanceof LifecycleConflictError) {
          sendJson(409, {
            error: "conflict",
            error_description: e.message,
            ...(nonce ? { nonce } : {}),
          });
        } else if (e instanceof MissionNotFoundError) {
          // @spec status#mission-status-errors — the endpoint's vocabulary is
          // `not_found` (the same body an unauthorized reference gets), never a
          // distinguishing symbol of its own.
          sendNotFound();
        } else {
          sendUnavailable();
        }
      }
      return;
    }

    // --- Protected-event ingestion (@spec containment#protected-events) ---
    // A trusted source reports a protected event as a COMPACT JWS
    // (application/protected-event+jwt by local agreement). The source is
    // authenticated by its SIGNATURE, resolved for the payload `source` IDENTITY
    // (NOT the transport origin) from the config-seeded trusted-source registry,
    // and must be trusted FOR the reported `type`. Containment then applies
    // DETERMINISTICALLY through the issuer-held policy (kernel.containOnEvent):
    // the caller supplies only the event, never what narrows. This is
    // deliberately NOT behind requireServiceToken: the JWS is the authenticator,
    // and "unknown/untrusted source -> 403 + recorded rejection" must be
    // reachable (a transport-secret gate would 401 first). BOTH outcomes are
    // recorded issuer-side; fail closed (never silently ignored).
    const protectedEventMatch = ctx.path.match(/^\/missions\/([^/]+)\/protected-events$/);
    if (protectedEventMatch && ctx.method === "POST") {
      const missionId = protectedEventMatch[1] as string;
      const sources = opts.protectedEventSources;
      const issuerEvidence = opts.issuerEvidence;
      if (!sources || !issuerEvidence || !enabled("containment")) {
        ctx.status = 501;
        ctx.body = { error: "temporarily_unavailable" };
        return;
      }
      const emitter = { id: opts.issuer, role: "issuer" as const };
      // Record one REJECTED ingestion (fail closed) and set the response.
      const reject = (
        status: number,
        reason: string,
        f: { event_type: string; source: string; event_id: string; advisory: boolean },
      ): void => {
        issuerEvidence.recordIngestion({
          kind: "ingestion",
          event_type: f.event_type,
          source: f.source,
          outcome: "rejected",
          rejection_reason: reason,
          mission_id: missionId,
          event_id: f.event_id,
          ...(f.advisory ? { advisory: true } : {}),
          emitter,
        });
        ctx.status = status;
        ctx.body = { error: "protected_event_rejected", rejection_reason: reason };
      };

      const raw = (await readTextBody(ctx.req)).trim();
      // Peek the payload to discover the claimed source (key lookup needs it).
      // NOT trusted until jwtVerify re-reads it from the verified payload below.
      let peek: Record<string, unknown>;
      try {
        peek = decodeJwt(raw) as Record<string, unknown>;
      } catch {
        reject(403, "malformed_jws", {
          event_type: "unknown",
          source: "unknown",
          event_id: "unknown",
          advisory: false,
        });
        return;
      }
      const claimedSource = typeof peek.source === "string" ? peek.source : "unknown";
      const claimedType = typeof peek.type === "string" ? peek.type : "unknown";
      const claimedEventId = typeof peek.event_id === "string" ? peek.event_id : "unknown";
      const entry = sources.get(claimedSource);
      if (!entry) {
        reject(403, "unknown_source", {
          event_type: claimedType,
          source: claimedSource,
          event_id: claimedEventId,
          advisory: false,
        });
        return;
      }
      // Verify the SIGNATURE against the resolved source's key (ES256 only).
      let payload: Record<string, unknown>;
      try {
        ({ payload } = await jwtVerify(raw, entry.key, { algorithms: ["ES256"] }));
      } catch {
        reject(403, "bad_signature", {
          event_type: claimedType,
          source: claimedSource,
          event_id: claimedEventId,
          advisory: entry.advisory,
        });
        return;
      }
      // Read the VERIFIED payload; assert the verified source is the one we keyed
      // on (closes a source-substitution hole) and is trusted for this `type`.
      const type = typeof payload.type === "string" ? payload.type : "";
      const source = typeof payload.source === "string" ? payload.source : "";
      const observed_at = typeof payload.observed_at === "string" ? payload.observed_at : "";
      const event_id = typeof payload.event_id === "string" ? payload.event_id : "";
      const advisory = entry.advisory;
      if (source !== claimedSource || !entry.eventTypes.has(type)) {
        reject(403, "source_not_trusted_for_type", {
          event_type: type || claimedType,
          source: source || claimedSource,
          event_id: event_id || claimedEventId,
          advisory,
        });
        return;
      }
      if (payload.mission_id !== missionId) {
        reject(403, "mission_mismatch", { event_type: type, source, event_id, advisory });
        return;
      }
      try {
        // D1482: one decision and one transaction for the narrowing and its
        // propagation to every Child Mission, after the event type and the
        // Mission are decided (kernel.containOnEvent).
        const { record, evidence } = kernel.containOnEvent(missionId, { type, source, observed_at, event_id });
        // Retain the returned Containment Evidence issuer-side (no longer dropped)
        // and record the ACCEPTED ingestion, carrying the rule_id that fired.
        issuerEvidence.retainContainment(evidence);
        issuerEvidence.recordIngestion({
          kind: "ingestion",
          event_type: type,
          source,
          outcome: "applied",
          ...(evidence.policy ? { rule_id: evidence.policy } : {}),
          mission_id: missionId,
          event_id,
          ...(advisory ? { advisory: true } : {}),
          emitter,
        });
        ctx.status = 200;
        ctx.body = {
          containment_version: record.containment?.containment_version ?? 0,
          removed: evidence.removed,
        };
      } catch (e) {
        // Order matters: UnknownProtectedEventError -> 422 must precede the
        // LifecycleConflictError -> 409 and the unknown-mission -> 404 arms, else
        // the headline reject-and-record behavior is shadowed by a 404.
        if (e instanceof UnknownProtectedEventError) {
          reject(422, "unknown_event_type", { event_type: type, source, event_id, advisory });
        } else if (e instanceof LifecycleConflictError) {
          reject(409, "mission_terminal", { event_type: type, source, event_id, advisory });
        } else if (e instanceof MissionNotFoundError) {
          reject(404, "unknown_mission", { event_type: type, source, event_id, advisory });
        } else {
          // D1482: any other fault is the AS's, not the event's: answered 503
          // with Retry-After, recording no rejection. A fault inside the
          // containment transaction rolls it back, so the source's retry of
          // the same event_id applies it once.
          ctx.status = 503;
          ctx.body = { error: "temporarily_unavailable" };
        }
      }
      return;
    }

    // --- Adapter introspection (@spec mission#introspection, #composite-active,
    // #caller-authorization-and-minimization; RFC 7662; issue #526) ---
    // JWT ATs cannot use the provider's introspection endpoint (spike finding),
    // so the adapter owns the RFC 7662 surface: an AUTHENTICATED introspection
    // principal (registered audiences + disclosure privileges), STRICT token
    // resolution (signature, expected issuer, at+jwt class, time validity,
    // stored-token presence, Mission resolution), caller visibility, and only
    // then the composite-active matrix over the audience-minimized projection.
    // @spec mission#optional-capabilities (#2018): with Introspection off the
    // route is not served, so the request falls through to the provider's 404.
    if (ctx.path === "/introspect" && ctx.method === "POST" && enabled("introspection")) {
      const principal = authenticateIntrospection(ctx);
      if (!principal) return;
      const body = await readJsonBody(ctx.req);
      const token = typeof body.token === "string" ? body.token : undefined;
      if (!token) {
        ctx.status = 400;
        ctx.body = { error: "invalid_request", error_description: "token is required" };
        return;
      }
      ctx.status = 200;
      const inactive = { active: false };
      // @spec mission-base#disclosure (#2095, D1415): every member the
      // `provenance` privilege discloses (the anchors, `approval_basis`,
      // `authority_source`) is a layer's, so a base-only configuration, which
      // implements none of them, discloses none.
      const caller = {
        disclose: new Set<string>(
          implementsLayers(layersOf(opts)) ? principal.disclose : principal.disclose.filter((p) => p !== "provenance"),
        ),
      };

      // A Mission-bound refresh token is an opaque value (no JWS segments) and
      // introspects under the SAME composite rule (@spec mission#composite-active).
      if (token.split(".").length !== 3) {
        const rt = (await provider.RefreshToken.find(token).catch(() => undefined)) as
          | {
              grantId?: string;
              consumed?: unknown;
              accountId?: string;
              clientId?: string;
              jti?: string;
              iat?: number;
              exp?: number;
              jkt?: string;
              resource?: unknown;
              rar?: unknown;
            }
          | undefined;
        // Unknown, expired, rotated-and-consumed, or revoked (destroyed): bare false.
        if (!rt?.grantId || rt.consumed) {
          ctx.body = inactive;
          return;
        }
        const record = kernel.findByGrant(rt.grantId);
        if (!record) {
          ctx.body = inactive;
          return;
        }
        // Caller visibility (@spec mission#caller-authorization-and-minimization
        // cleanup — issue #541): the TOKEN-VISIBLE audience is its own recorded
        // RFC 8707 `resource` when the refresh token carries one, narrowed by
        // the caller's registration — never the caller's FULL registration
        // regardless of what this particular token was scoped to. A refresh
        // token recording no resource (unscoped) falls back to the caller's
        // full registration (unchanged from the pre-#541 rule).
        const rtResource = typeof rt.resource === "string" ? rt.resource : undefined;
        const visibleAudiences = rtResource
          ? principal.audiences.includes(rtResource)
            ? [rtResource]
            : []
          : principal.audiences;
        if (visibleAudiences.length === 0) {
          ctx.body = inactive;
          return;
        }
        const mission = kernel.introspectionProjection(record, caller);
        // @spec mission#composite-active, mission#introspection (D1488 item 2):
        // a lifecycle that cannot be read, the Mission's own or an ancestor's,
        // establishes no state and no termination, so the token is inactive
        // with no `mission` member and no invented lifecycle facts.
        if (unreadableLifecycle(mission as { state: string; termination?: { reason: string } })) {
          ctx.body = inactive;
          return;
        }
        if (mission.state !== "active") {
          ctx.body = { active: false, mission };
          return;
        }
        // Individual revocation (@spec mission#introspection — issue #541
        // P1-2): the grant that issued THIS refresh token. Unlike the
        // stateless access-token branch below, a refresh token is a STORED
        // object, so `rt.grantId` is already the token's own actual minting
        // grant (no issuance-index lookup needed), and its liveness is
        // isGrantLive's answer.
        if (!(await isGrantLive(opts, provider, rt.grantId))) {
          ctx.body = inactive;
          return;
        }
        // Top-level authorization_details (@spec mission#introspection —
        // P1-1, RFC 9396 §9.2): intersect the refresh token's OWN recorded
        // rar with the Mission's CURRENT effective authority (approved minus
        // containment applied since issuance), then audience-minimize via
        // the caller's registered audience-to-resource mapping (cleanup: an
        // `aud`/resource-indicator value need not be byte-equal to a RAR
        // `resource`).
        const credentialAuthority = Array.isArray(rt.rar) ? (rt.rar as AuthorityEntry[]) : [];
        // The same projection as projectThroughEffective, keeping each
        // fragment's record-entry origin for discharge_selectors.
        const narrowed = kernel.projectCredentialWithOrigin(record, credentialAuthority);
        const resourceSet = resourcesForAudiences(visibleAudiences, principal.audience_resources);
        const returned = narrowed.filter((e) => disclosedFor(resourceSet, e.entry, kernel.deploymentTypes()));
        const authorization_details = returned.map((e) => e.entry);
        const disclosedMission = withDischargeSelectors(record, mission, returned);
        ctx.body = {
          active: true,
          iss: opts.issuer,
          // @spec mission#approval-authentication (#826): the Mission's Subject,
          // never the refresh token's provider account (the Approver).
          sub: record.subject.sub,
          ...(rt.clientId ? { client_id: rt.clientId } : {}),
          ...(typeof rt.exp === "number" ? { exp: rt.exp } : {}),
          ...(typeof rt.iat === "number" ? { iat: rt.iat } : {}),
          ...(rt.jti ? { jti: rt.jti } : {}),
          ...(rt.jkt ? { cnf: { jkt: rt.jkt } } : {}),
          authorization_details,
          mission: disclosedMission,
        };
        return;
      }

      try {
        // Strict resolution: signature over the published keys, the expected
        // issuer, the at+jwt token class, and time validity.
        const { payload, protectedHeader } = await jwtVerify(token, jwksResolver, {
          issuer: opts.issuer,
          typ: "at+jwt",
        });

        // @spec mission#introspection, runtime-oauth#token-validation (#825,
        // D402) — the Mission access-token profile, read by the resource's own
        // reader BEFORE any Mission resolution: the typed RFC 9068 claim set
        // and its clock bounds (jose checks exp and nbf only when present, and
        // never a future iat), the `mission` claim's profiled members, the
        // credential's authority read in full, and a present `cnf`'s
        // structure. A token the resource would refuse is malformed here too:
        // bare false, with no Mission or token detail recovered from failure.
        // The authority read only gates; the projection below still reads the
        // raw entries, delegation and capability bindings included. A token
        // with no `mission` claim is unresolvable, and answers the same way.
        // Possession of the `cnf` key stays the resource's to prove.
        let profile: MissionAccessProfile;
        try {
          // @spec mission-base#subset (Stage 3 W1a RC1, D1424): this server
          // reads its own tokens, so an entry of a deployment-defined type it
          // registers is read by that type's definition.
          profile = readMissionAccessProfile(
            protectedHeader.typ,
            payload,
            Math.floor(Date.now() / 1000),
            kernel.deploymentTypes(),
          );
        } catch {
          ctx.body = inactive;
          return;
        }
        const { jti, sub, clientId, exp, iat, confirmation, act } = profile;
        // @spec mission#composite-active, mission#designation (#869, D449): a
        // designation authorizes no resource access, so it is inactive to
        // every caller, with no Mission data, before its Mission is resolved.
        if (opts.tokenIssuanceStore?.resolve(opts.issuer, jti)?.kind === "designation") {
          ctx.body = inactive;
          return;
        }
        const credentialAuthority = payload.authorization_details as AuthorityEntry[];

        // Mission resolution: a token the AS cannot bind to a known Mission
        // is unresolvable; no Mission or token detail is recovered from
        // failure.
        const missionIdent = profile.mission;
        const missionId = missionIdent.id;
        const record = kernel.get(missionId);
        if (!record) {
          ctx.body = inactive;
          return;
        }
        // @spec mission#the-mission-claim (#702): (id, issuer) is now the
        // COMPLETE Mission identity, so both members MUST resolve the same
        // record; neither is silently preferred. Resolving by `id` alone and
        // returning the record's own issuer would let a locally-signed,
        // otherwise-valid token whose `mission.issuer` names a different
        // (or no longer accurate) issuer introspect active, silently
        // normalized to the record's issuer. This adapter only ever serves
        // introspection for Missions it itself holds, so `record.issuer`
        // is also always this AS's own issuer.
        if (missionIdent.issuer !== record.issuer) {
          ctx.body = inactive;
          return;
        }
        // @spec mission#delegation, child-delegation#attenuation,
        // mission-template#grant-type (#825, D402) — the profiles that require
        // sender constraint require the binding: a delegated token (`act`), a
        // Child Mission's token, and a dispatched template instance's token
        // (the record's template basis). A primary token may be a bearer
        // token, so its `cnf` may be absent.
        const senderConstrainedProfile =
          act !== undefined || record.parent !== undefined || record.approval_basis.type === "template";
        if (!confirmation && senderConstrainedProfile) {
          ctx.body = inactive;
          return;
        }
        // Caller visibility: the caller must be an audience of the token; the
        // disclosed `aud` is the caller-visible intersection.
        const aud = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
        const visible = aud.filter((a) => principal.audiences.includes(a));
        if (visible.length === 0) {
          ctx.body = inactive;
          return;
        }
        // @spec mission#introspection, mission#composite-active (#1531, D741):
        // the AS discloses `mission` only for a token it has established was
        // issued on a conforming path; here, by its own issuance record. A
        // token with none is unresolvable, so it answers bare false before
        // the Mission's state is consulted, whatever that state is.
        const issuance = opts.tokenIssuanceStore?.resolve(opts.issuer, jti);
        if (!issuance) {
          ctx.body = inactive;
          return;
        }
        const mission = kernel.introspectionProjection(record, caller);
        // @spec mission#composite-active, mission#introspection (D1488 item 2):
        // a lifecycle that cannot be read, the Mission's own or an ancestor's,
        // establishes no state and no termination, so the token is inactive
        // with no `mission` member and no invented lifecycle facts.
        if (unreadableLifecycle(mission as { state: string; termination?: { reason: string } })) {
          ctx.body = inactive;
          return;
        }
        if (mission.state !== "active") {
          // Composite non-active: the token is itself valid but the Mission is
          // not `active`; per the core's governed RFC 7662 deviation the
          // response carries ONLY the minimized `mission` projection with
          // `mission.state`, NEVER top-level token/authorization detail
          // (@spec mission#introspection — issue #541). Mission-level
          // revocation destroys the grant too, so the individual-revocation
          // check below never demotes a non-active Mission's REQUIRED state
          // report to bare false.
          ctx.body = { active: false, mission };
          return;
        }
        // Individual revocation (@spec mission#introspection — issue #541
        // P1-2): resolve the grant that ACTUALLY minted THIS token via the
        // issuance index — never `record.grant_id` (the Mission's own
        // approval grant), which stays live independent of another grant
        // minting under the same Mission (a Dispatch handoff or delivery
        // grant). Destroying that grant, or its being of a retired
        // delegation kind, must not leave its already-issued tokens
        // introspecting active. A token this AS has no issuance record for
        // was already answered as NOT VERIFIED above (the stateless-JWT
        // forgery/rogue-mint surface this index closes).
        if (!(await isGrantLive(opts, provider, issuance.grantId))) {
          ctx.body = inactive;
          return;
        }

        // Top-level authorization_details (@spec mission#introspection —
        // P1-1, RFC 9396 §9.2): intersect the credential's OWN authority
        // (its verified JWT claim, read above) with the Mission's CURRENT
        // effective authority (approved minus containment applied since
        // issuance), then audience-minimize via the caller's registered
        // audience-to-resource mapping. Never the Mission's full effective
        // set: a narrowed/attenuated token must never introspect as though
        // it held authority it was never issued.
        const narrowed = kernel.projectCredentialWithOrigin(record, credentialAuthority);
        const resourceSet = resourcesForAudiences(visible, principal.audience_resources);
        const returned = narrowed.filter((e) => disclosedFor(resourceSet, e.entry, kernel.deploymentTypes()));
        const authorization_details = returned.map((e) => e.entry);
        const disclosedMission = withDischargeSelectors(record, mission, returned);

        const cnf = confirmation ? (payload.cnf as Record<string, unknown>) : undefined;
        ctx.body = {
          active: true,
          iss: payload.iss,
          sub,
          aud: visible.length === 1 ? visible[0] : visible,
          client_id: clientId,
          exp,
          iat,
          jti,
          ...(typeof payload.scope === "string" ? { scope: payload.scope } : {}),
          ...(cnf ? { cnf } : {}),
          // @spec mission#introspected-consumption, RFC 8693 Section 4.1 (#904):
          // a delegated token's actor chain, validated by the profile reader and
          // carried unchanged. Only this active body carries it; every inactive
          // or unauthorized answer is built without it.
          ...(act !== undefined ? { act } : {}),
          token_type: confirmation?.jkt ? "DPoP" : "Bearer",
          authorization_details,
          mission: disclosedMission,
        };
      } catch {
        ctx.body = inactive;
      }
      return;
    }

    // --- @spec txn-authorization#challenge-redemption ---
    if (ctx.path === "/transaction" && ctx.method === "POST") {
      await handleTransactionAuthorization(
        {
          issuer: opts.issuer,
          kernel,
          clients: opts.clients,
          accessTokenJwks: opts.accessTokenJwks as { keys: JWK[] },
          dpopProofReplay: opts.dpopProofReplay as DpopProofReplay,
          // @spec txn-authorization#challenge-redemption — the SAME liveness
          // path introspection answers from: the issuance index resolves the
          // grant that actually minted this credential, and that grant's
          // fate is what makes it live or not.
          subjectTokenLive: async (jti: string) => {
            const issuance = opts.tokenIssuanceStore?.resolve(opts.issuer, jti);
            return !!issuance && (await isGrantLive(opts, provider, issuance.grantId));
          },
          now: () => new Date(),
          ...(opts.txnAuthorization && capabilityServed(opts, "transaction-authorization")
            ? { txn: opts.txnAuthorization }
            : {}),
          ...(opts.scopeProjection ? { scopeProjection: opts.scopeProjection } : {}),
        },
        ctx,
        txnWorkflows,
      );
      return;
    }

    // @spec child-delegation#child-creation, #request-processing — Child Mission
    // CREATION lives on the real /token endpoint as an RFC 8693 token exchange
    // (grant_type=token-exchange, requested_token_type=jwt; see
    // handleChildCreationExchange), authenticated by the parent's private_key_jwt
    // with possession proven via DPoP over the parent access token's cnf. The
    // bespoke back-channel POST /child-missions route and the earlier PAR +
    // refresh-token creation grant were both retired in favour of that surface.

    // --- Mission Template admin plane (@spec mission-template) ---
    // POST /templates -- create a Mission Template (service-token admin plane).
    // Demo/test stand-in: the service asserts the approver. The human consent
    // is POST /templates/proposals and its consent page, below.
    if (ctx.path === "/templates" && ctx.method === "POST") {
      if (!requireServiceToken(ctx)) return;
      if (!opts.templateStore || !enabled("templates")) {
        ctx.status = 501;
        ctx.body = { error: "temporarily_unavailable" };
        return;
      }
      const body = await readJsonBody(ctx.req);
      try {
        // @spec mission#authority-sources — the template's source is
        // established from the deployment's trusted catalog, keyed on the
        // recipients; a source member on the request body is ignored, exactly
        // as `authority_source` is never taken from client assertion.
        const template = createTemplate(opts.templateStore, body as unknown as CreateTemplateInput, {
          ...kernel.authoritySourceOptions(),
          // @spec resource-access#resource-contract (#249, D875): no consent page,
          // so the ceiling's references are assembled at this commit only.
          resourceContracts: kernel.resourceContracts(),
          // @spec mission#other-types (D1494): the types this deployment registers.
          deploymentTypes: kernel.deploymentTypes(),
          ...(opts.dispatchPolicies ? { dispatchPolicies: opts.dispatchPolicies } : {}),
          // @spec mission#transformation-capabilities (D733): retained at consent.
          entryAudiences: (entries) => kernel.mappedEntryAudiences(entries),
          // @spec derivation-limits#approval-rendering (#2040): the per-child
          // figure the disclosure below returns, retained at this commit.
          ceilingChildMaxima: (entries) => kernel.establishedChildMaxima(entries),
          // @spec mission-template#prohibited-classes (#813): this stand-in
          // asserts its approver and establishes no human consent at the
          // approval floor, so under the capability it creates no template
          // designating the standing payment.
          ...standingPaymentConsent(),
          // @spec mission#approval-authentication (D37, D1497): the asserted
          // approver is held to write separation as a human consent is.
          approverRoleSubs: opts.approverRoleSubs,
          approvalFloor: opts.approvalFloor,
          // @spec mission#approval-event (step 2) (D1497): and to its approve-for authority.
          approverApprovesFor: opts.approverApprovesFor,
          knownSubjects: opts.knownSubjects,
        });
        // @spec mission-template#template-consent, derivation-limits#approval-rendering
        // (#1119): the disclosure a human template-consent page would render,
        // returned by this stand-in: the per-instance derivation-limit rule and
        // maximum the committed Dispatch Policy states (consent refused a
        // malformed one), beside max_active and the dispatch rate.
        const heldPolicy = opts.dispatchPolicies?.[template.dispatch_policy.id];
        const maximum = (heldPolicy && standingConsentMaximumOf(heldPolicy)) || NO_FINITE_MAXIMUM;
        ctx.status = 201;
        ctx.body = {
          template_id: template.id,
          template_version: template.template_version,
          template_hash: template.template_hash,
          disclosure: {
            max_active: template.max_active,
            dispatch_rate: { limit: template.rate_per_min, window_s: 60 },
            // #2018: rendered only where the deployment implements Derivation Limits.
            ...(enabled("derivation-limits")
              ? {
                  derivation_limit: standingConsentLines(maximum, "dispatched instance"),
                }
              : {}),
            // @spec derivation-limits#approval-rendering (#2040): each delegable
            // ceiling entry's per-child rule, at the figure the template retains.
            ...(() => {
              const grants = childGrantDisclosures(template.ceiling, {
                ...(enabled("derivation-limits") ? {} : { derivationLimits: false }),
                figures: template.ceiling_child_derivation_maxima ?? [],
                held: (ref) => verifiedActivationPolicy(opts.issuer, kernel.activationPolicies(), ref),
              });
              return grants.length ? { child_grants: grants.map(({ label, lines }) => ({ label, lines })) } : {};
            })(),
          },
        };
      } catch (e) {
        if (e instanceof IntentError) {
          // @spec mission#other-types (D1494): answered as proposal intake
          // answers it, the code at its status and the description in a JSON
          // error response, never a body carrying the code alone.
          const refused = intentErrorToOidc(e) as unknown as { statusCode: number; error: string };
          ctx.status = refused.statusCode;
          ctx.body = { error: refused.error, error_description: e.message };
        } else if (e instanceof TemplateError) {
          ctx.status = 400;
          ctx.body = { error: "invalid_request", error_description: e.message };
        } else {
          throw e;
        }
      }
      return;
    }
    // @spec mission-template#template-consent: the human consent to a
    // Mission Template. An administrator proposes the body on the service-token
    // admin plane; the Approver reads the consent disclosure and decides. The
    // proposal id is the capability the consent URI carries.
    if (ctx.path === "/templates/proposals" && ctx.method === "POST") {
      if (!requireServiceToken(ctx)) return;
      if (!opts.templateStore || !enabled("templates")) {
        ctx.status = 501;
        ctx.body = { error: "temporarily_unavailable" };
        return;
      }
      const body = await readJsonBody(ctx.req);
      // The Mission Issuer and the consent supply these; a proposal names none.
      const supplied = ["issuer", "approver", "approval_event_id"].find((k) => Object.hasOwn(body, k));
      if (supplied) {
        ctx.status = 400;
        ctx.body = {
          error: "invalid_request",
          error_description: `a template proposal carries no ${supplied}: the Mission Issuer and the consent supply it`,
        };
        return;
      }
      try {
        const proposed = { ...body, issuer: opts.issuer } as unknown as TemplateProposalBody;
        // @spec mission#other-types (D1494): the types this deployment registers.
        assertTemplateBody(proposed, kernel.deploymentTypes());
        // @spec capability-binding#conformance: the ceiling as the template
        // will commit it, caller-supplied bindings discarded and the trusted
        // ones resolved, so the consent page renders what approval commits.
        // @spec resource-access#resource-contract (#249, D875): and its contract
        // references assembled from configuration, before the page renders it.
        const ceiling = templateContracts(
          templateCeiling(proposed.ceiling, kernel.authoritySourceOptions().capabilityResolver),
          kernel.resourceContracts(),
        );
        // @spec derivation-limits#approval-rendering (#2040 review): a
        // delegable ceiling entry whose committed child_creation_policy is not
        // held at its digest, or states a malformed maximum, could never be
        // shown, so the proposal is refused here: no later restoration of the
        // policy makes approvable a consent no page could show when proposed.
        if (enabled("derivation-limits")) {
          const undisclosed = childGrantDisclosures(ceiling, {
            figures: [],
            held: (ref) => verifiedActivationPolicy(opts.issuer, kernel.activationPolicies(), ref),
          }).find((g) => g.undisclosed)?.undisclosed;
          if (undisclosed) {
            ctx.status = 400;
            ctx.body = { error: "invalid_request", error_description: undisclosed };
            return;
          }
        }
        const proposal = templateProposals.propose(
          { ...proposed, ceiling },
          pinDispatchPolicy(opts.issuer, opts.dispatchPolicies, proposed.dispatch_policy),
          // @spec derivation-limits#approval-rendering (#2040): the per-child
          // figure the consent renders and the template retains, pinned now.
          figureMaximum(kernel.resolveDerivationLimit(undefined)),
        );
        ctx.status = 201;
        ctx.body = { proposal_id: proposal.id, consent_uri: `${opts.issuer}/templates/proposals/${proposal.id}` };
      } catch (e) {
        if (e instanceof IntentError) {
          // @spec mission#other-types (D1494): answered as at POST /templates.
          const refused = intentErrorToOidc(e) as unknown as { statusCode: number; error: string };
          ctx.status = refused.statusCode;
          ctx.body = { error: refused.error, error_description: e.message };
          return;
        }
        if (!(e instanceof TemplateError)) throw e;
        ctx.status = 400;
        ctx.body = { error: "invalid_request", error_description: e.message };
      }
      return;
    }
    const proposalMatch = ctx.path.match(/^\/templates\/proposals\/([^/]+)$/);
    if (proposalMatch && ctx.method === "GET" && opts.templateStore && enabled("templates")) {
      const proposal = templateProposals.get(proposalMatch[1] as string);
      ctx.set("cache-control", "no-store");
      if (!proposal) {
        ctx.status = 404;
        ctx.body = { error: "not_found" };
        return;
      }
      // The user agent holding the Approver's login for this proposal gets
      // that login's CSRF secret in the form; any other is offered the login.
      const csrf = opts.approvalSessions?.csrfFor(ctx.get("cookie"), proposal.id);
      // @spec mission#approval-context-changes, mission-template#template-consent
      // (#1446, D718; #813; #2057, D1293): a rendering to an authenticated
      // principal retains its own render revision committing what the page
      // showed, superseding that principal's earlier one; the decision names
      // it and approves exactly that. A rendering that refuses the disclosure
      // retains none, so it never approves. Under the
      // `standing-payment-dispatch` capability, only that rendering reads and
      // shows the budget counters (D877).
      let revision: string | undefined;
      const viewer = proposal.state === "pending" ? renderPrincipal(ctx, proposal.id) : undefined;
      // @spec mission#approval-event (step 2), mission#approval-authentication
      // (D37, D1497): an authenticated viewer the decision would refuse is
      // refused before the rendering shows anything of the request, as the
      // deferral page refuses, and no render revision is kept.
      const viewerRefusal = viewer ? templateApproverRefusal(proposal, viewer.sub) : undefined;
      if (viewerRefusal) {
        ctx.set("content-type", "text/html; charset=utf-8");
        ctx.status = viewerRefusal.status;
        ctx.body = renderTemplateConsentPage(proposal, { refusal: viewerRefusal.description }, {});
        return;
      }
      const disclosed = templateDisclosure(proposal, viewer !== undefined);
      const rendering = viewer ? templateRendering(proposal, disclosed) : undefined;
      if (viewer && rendering) {
        revision = retainRenderRevision<TemplateConsentContext>(
          provider,
          proposal.id,
          viewer.key,
          { clientId: TEMPLATE_CONSENT_RENDERING, ...rendering },
          Math.floor(proposal.expires / 1000),
        );
        ctx.set(RENDER_REVISION_HEADER, revision);
      }
      ctx.set("content-type", "text/html; charset=utf-8");
      // A page that cannot be decided until the counters can be read says so.
      ctx.status = "unavailable" in disclosed ? 503 : 200;
      ctx.body = renderTemplateConsentPage(proposal, disclosed, {
        ...(opts.approverLogin && opts.approvalSessions
          ? { loginHref: `/templates/proposals/${encodeURIComponent(proposal.id)}/approver-login` }
          : {}),
        ...(csrf ? { csrf } : {}),
        ...(revision ? { revision } : {}),
      });
      return;
    }
    // @spec mission#approval-authentication (#1320): the Approver's login for
    // one template consent. A template consent selects no Subject.
    const proposalLoginMatch = ctx.path.match(/^\/templates\/proposals\/([^/]+)\/approver-login$/);
    if (proposalLoginMatch && ctx.method === "GET" && opts.approverLogin && opts.approvalSessions && enabled("templates")) {
      const id = proposalLoginMatch[1] as string;
      if (templateProposals.get(id)?.state !== "pending" || ctx.query.subject !== undefined) {
        ctx.status = 400;
        ctx.body = { error: "invalid_request", error_description: "no pending template consent to log in for, with no Subject" };
        return;
      }
      const started = await opts.approverLogin.start(id, undefined);
      ctx.res.setHeader("set-cookie", started.cookie);
      ctx.set("cache-control", "no-store");
      ctx.set("location", started.location);
      ctx.status = 303;
      ctx.body = "";
      return;
    }
    const proposalDecideMatch = ctx.path.match(/^\/templates\/proposals\/([^/]+)\/decide$/);
    if (proposalDecideMatch && ctx.method === "POST" && opts.templateStore && enabled("templates")) {
      const body = await readJsonBody(ctx.req);
      const id = proposalDecideMatch[1] as string;
      // The consent page's form posts form-encoded with the login's CSRF
      // secret as a field; an approval service posts JSON with it in the
      // header. The form is answered with a redirect back to the page.
      const form = (ctx.get("content-type") ?? "").startsWith("application/x-www-form-urlencoded");
      const refuse = (status: number, error: string, description?: string, extra: Record<string, unknown> = {}) => {
        ctx.status = status;
        if (form) {
          ctx.set("content-type", "text/html; charset=utf-8");
          ctx.body = `<!doctype html><title>Template consent</title>\n<p class="decision-refused">${escapeHtml(description ?? error)}</p>`;
        } else {
          ctx.body = { error, ...(description ? { error_description: description } : {}), ...extra };
        }
      };
      const decided = (status: number, result: Record<string, unknown>) => {
        if (form) {
          ctx.status = 303;
          ctx.set("location", `/templates/proposals/${encodeURIComponent(id)}`);
          ctx.body = "";
        } else {
          ctx.status = status;
          ctx.body = result;
        }
      };
      if (["approver", "subject", "approver_acr", "approver_auth_time"].some(k => Object.hasOwn(body, k)) ||
          (body.decision !== "approve" && body.decision !== "deny")) {
        refuse(400, "invalid_request", "decide accepts a decision, not resolving identity");
        return;
      }
      const proposal = templateProposals.get(id);
      if (!proposal) {
        refuse(404, "not_found");
        return;
      }
      const resolved = approvalPrincipal(
        ctx,
        id,
        form ? (typeof body.csrf_token === "string" ? body.csrf_token : "") : ctx.get("x-csrf-token"),
      );
      if (!resolved) {
        refuse(401, "unauthorized");
        return;
      }
      const { principal } = resolved;
      // The template's recipients name its Subjects; its consent selects none.
      if (principal.subject !== undefined && principal.subject !== principal.sub) {
        refuse(400, "invalid_request", "a template consent selects no Subject");
        return;
      }
      if (proposal.state !== "pending") {
        refuse(400, "invalid_request", "the template proposal is no longer pending");
        return;
      }
      if (body.decision !== "approve") {
        templateProposals.settle(id, { state: "denied" });
        decided(200, { proposal_id: id, state: "denied" });
        return;
      }
      // @spec mission#approval-authentication (#826, D425): dispatch later
      // grants authority within the Template Ceiling under this consent's
      // `consent_principal` and `approved_at`, with no Approver authenticating,
      // so the consent itself meets the approval-authentication floor for
      // everything the ceiling admits, as a Progressive ceiling consent does.
      // @spec mission#approval-authentication (#2032): a template whose
      // trusted Dispatch Policy designates the standing payment yields
      // instances whose Intent carries max_budget, a consumption bound, so the
      // consent also meets every floor that bound invokes; a designation that
      // does not parse fails closed to requiring them.
      let consumptionBound = false;
      if (standingPaymentOn) {
        const held = opts.dispatchPolicies?.[proposal.body.dispatch_policy.id];
        try {
          consumptionBound = held !== undefined && standingPaymentTermsOf(held) !== undefined;
        } catch {
          consumptionBound = true;
        }
      }
      const floor = evaluateApprovalFloor(
        opts.approvalFloor,
        proposal.body.ceiling,
        { acr: principal.acr, auth_time: principal.auth_time },
        {
          interactive: resolved.interactive,
          nowSeconds: Math.floor(opts.kernel.nowDate().getTime() / 1000),
          consumptionBound,
        },
      );
      if (floor.outcome === "refused") {
        refuse(403, "access_denied", floor.reason);
        return;
      }
      // @spec mission#approval-authentication, mission-template#template-consent
      // (Governance D37, D1497): every instance acts for a listed Subject with
      // no Approver deciding, so a write-bearing ceiling needs an Approver who
      // is none of them and holds the approver role. Refused as the floor is;
      // the proposal stays pending.
      // @spec mission#approval-event (step 2), mission-template#template-consent
      // (D1497): the Approver approves for every listed Subject, read or
      // write. Refused as D37 is; the proposal stays pending.
      const approverRefusal = templateApproverRefusal(proposal, principal.sub);
      if (approverRefusal) {
        refuse(approverRefusal.status, approverRefusal.error, approverRefusal.description);
        return;
      }
      // @spec mission-template#template-consent, derivation-limits#approval-rendering
      // (#1119): no consent to a template whose disclosure cannot be
      // rendered, so a Dispatch Policy, or a trusted capability binding of
      // the ceiling, changed since the proposal refuses it.
      const rendered = templateDisclosure(proposal, true);
      if ("refusal" in rendered) {
        // @spec mission-template#standing-payment-exception (#813, D830
        // ruling 7): counters that cannot be read now decide nothing, and
        // the proposal stays pending.
        if (rendered.unavailable) refuse(503, "temporarily_unavailable", rendered.refusal);
        else refuse(403, "access_denied", rendered.refusal);
        return;
      }
      // @spec mission#approval-context-changes, mission-template#template-consent,
      // derivation-limits#approval-rendering (#1446, D718; #813; #2057,
      // D1293): the decision approves only the latest rendering made to this
      // principal, and only while the context it committed is unchanged. A
      // revision rendered to another principal, superseded, or never made
      // (a rendering that refused the disclosure retains none) approves
      // nothing; a changed context retires the revision.
      const renderKey = resolved.interactive
        ? opts.approvalSessions?.sessionKey(ctx.get("cookie"), id)
        : serviceRenderKey(ctx.get("x-service-token"), principal.sub, principal.subject ?? principal.sub);
      const held = renderKey ? currentRenderRevision<TemplateConsentContext>(provider, id, renderKey) : undefined;
      if (!held || body.render_revision !== held.revision || held.clientId !== TEMPLATE_CONSENT_RENDERING) {
        refuse(409, "rendering_required", "approve the latest rendering of this template consent made to you; it was not rendered, or was rendered again");
        return;
      }
      const current = templateRendering(proposal, rendered);
      if (!current || current.commitment !== held.commitment) {
        retireRenderRevision(provider, id, renderKey as string, held.revision);
        refuse(409, "approval_context_changed", "the template consent changed since it was rendered; review it again", {
          ...(current ? { changed: changedParts<TemplateConsentContext>(held.context, current.context) } : {}),
        });
        return;
      }
      // @spec mission#approval-authentication, mission-template#template-consent
      // (#813): under the `standing-payment-dispatch` capability, the
      // provenance of a human consent at the approval floor: only a browser
      // login that satisfied an invoked floor establishes it.
      let consent: TemplateConsentProvenance | undefined;
      if (standingPaymentOn && resolved.interactive && floor.outcome === "satisfied") {
        consent = {
          interactive: true,
          principal: { iss: opts.issuer, sub: principal.sub },
          acr: principal.acr,
          auth_time: principal.auth_time,
          floors: floor.floors,
          render_revision: held.revision,
          proposal_id: proposal.id,
          decided_at: kernel.nowDate().toISOString(),
        };
      }
      try {
        // The template commits the policy snapshot and the ceiling just
        // verified against the proposal: nothing runs between.
        const template = createTemplate(
          opts.templateStore,
          {
            ...proposal.body,
            approver: { iss: opts.issuer, sub: principal.sub },
            approval_event_id: `apev_${proposal.id}`,
          },
          {
            ...kernel.authoritySourceOptions(),
            resourceContracts: kernel.resourceContracts(),
            // @spec mission#other-types (D1494): the types this deployment registers.
            deploymentTypes: kernel.deploymentTypes(),
            ...(opts.dispatchPolicies ? { dispatchPolicies: opts.dispatchPolicies } : {}),
            // @spec mission#transformation-capabilities (D733): retained at consent.
            entryAudiences: (entries) => kernel.mappedEntryAudiences(entries),
            // @spec derivation-limits#approval-rendering, derivation-limits#effective-limit
            // (#2040): the per-child figure the page rendered for each
            // delegable ceiling entry, the one the proposal pinned and the
            // disclosure just re-checked, retained with the template.
            ceilingChildMaxima: (entries) => renderedChildMaxima(entries, proposal.child_derivation_figure.finite),
            ...standingPaymentConsent(consent),
            approverRoleSubs: opts.approverRoleSubs,
            approvalFloor: opts.approvalFloor,
            approverApprovesFor: opts.approverApprovesFor,
            knownSubjects: opts.knownSubjects,
          },
        );
        retireRenderRevision(provider, id, renderKey as string, held.revision);
        templateProposals.settle(id, { state: "approved", template_id: template.id });
        decided(201, {
          template_id: template.id,
          template_version: template.template_version,
          template_hash: template.template_hash,
        });
      } catch (e) {
        if (e instanceof IntentError) throw intentErrorToOidc(e);
        if (!(e instanceof TemplateError)) throw e;
        refuse(400, "invalid_request", e.message);
      }
      return;
    }
    // @spec expansion#completion-modes, progressive#fresh-approval,
    // discovery#adjudication (#1558): the approval surface for an expansion
    // deferral. The page renders the stored consent disclosure only to an
    // authenticated Approver who may decide it, under a render revision bound
    // to them; the decision approves exactly the deferral and the context
    // rendered.
    const deferrals = enabled("expansion") ? opts.expansionDeferrals : undefined;
    const deferralPageMatch = ctx.path.match(/^\/expansions\/deferrals\/([^/]+)$/);
    if (deferralPageMatch && ctx.method === "GET" && deferrals) {
      const code = deferralPageMatch[1] as string;
      ctx.set("cache-control", "no-store");
      ctx.set("content-type", "text/html; charset=utf-8");
      const viewer = renderPrincipal(ctx, code);
      if (!viewer) {
        ctx.status = 401;
        ctx.body = deferralNoticePage(
          "Sign in as the Approver to review this expansion request.",
          opts.approverLogin && opts.approvalSessions ? `${deferralPagePath(code)}/approver-login` : undefined,
        );
        return;
      }
      let review: DeferralReview | undefined;
      try {
        review = deferrals.pendingReview(code);
      } catch (e) {
        if (!(e instanceof IntentError)) throw e;
        ctx.status = 400;
        ctx.body = deferralNoticePage(e.message);
        return;
      }
      if (!review) {
        ctx.status = 404;
        ctx.body = deferralNoticePage("No expansion request with this code is pending.");
        return;
      }
      const refusal = deferralSubjectRefusal(review, viewer.sub, viewer.selected) ?? deferralWriteRefusal(review, viewer.sub);
      if (refusal) {
        ctx.status = 403;
        ctx.body = deferralNoticePage(refusal);
        return;
      }
      // @spec capability-binding#capability-approval (#1447): what each
      // binding of the successor means; one kept from the predecessor was
      // approved there.
      let bindings: string;
      try {
        bindings = renderBindingDisclosures(bindingDisclosures(review.successor, review.predecessor.authority_set));
      } catch (e) {
        if (!(e instanceof IntentError)) throw e;
        ctx.status = 400;
        ctx.body = deferralNoticePage(e.message);
        return;
      }
      // @spec mission-template#instance-composition (#813, #816, D877): a
      // standing-payment successor's page shows the budget it continues, read
      // now; a reading that cannot be made shows no decision at all.
      let exposure: DeferralBudgetExposure | null;
      try {
        exposure = deferralBudgetExposure(review);
      } catch (e) {
        if (!(e instanceof BudgetExposureUnavailableError)) throw e;
        ctx.status = 503;
        ctx.body = deferralNoticePage(
          `The standing-payment budget this successor continues cannot be read (${e.message}), so it cannot be approved now.`,
        );
        return;
      }
      // @spec derivation-limits#approval-rendering (#2040 review P2): the
      // per-child disclosure this page shows, committed with the rendering.
      const childGrants = deferralChildGrants(review, deferralChildGrantInputs());
      const rendered = deferralContext(review, shownExpiry(kernel, review), exposure, childGrants);
      const revision = retainRenderRevision<DeferralContext>(
        provider,
        code,
        viewer.key,
        { clientId: review.clientId, ...rendered },
        Math.floor(Date.parse(review.expiresAt) / 1000),
      );
      const csrf = opts.approvalSessions?.csrfFor(ctx.get("cookie"), code);
      const client = await provider.Client.find(review.clientId);
      ctx.set(RENDER_REVISION_HEADER, revision);
      ctx.status = 200;
      ctx.body = renderDeferralPage(review, rendered.context, {
        revision,
        bindings,
        // @spec derivation-limits#approval-rendering, child-delegation#subtree-rendering
        // (#2040): each delegable entry's per-child rule, at the figure the
        // rendering commits and the decision retains.
        childGrants,
        ...(csrf ? { csrf } : {}),
        changed: ctx.query.changed === "1",
        ...(client?.clientName ? { clientName: String(client.clientName) } : {}),
      });
      return;
    }
    // @spec mission#approval-authentication (#1320): the Approver's login for
    // one expansion deferral. Its Subject is the predecessor's, so the login
    // selects none.
    const deferralLoginMatch = ctx.path.match(/^\/expansions\/deferrals\/([^/]+)\/approver-login$/);
    if (deferralLoginMatch && ctx.method === "GET" && deferrals && opts.approverLogin && opts.approvalSessions) {
      const code = deferralLoginMatch[1] as string;
      if (!code.startsWith(EXPANSION_DEFERRAL_PREFIX) || ctx.query.subject !== undefined) {
        ctx.status = 400;
        ctx.body = { error: "invalid_request", error_description: "no expansion request to log in for, with no Subject" };
        return;
      }
      const started = await opts.approverLogin.start(code, undefined);
      ctx.res.setHeader("set-cookie", started.cookie);
      ctx.set("cache-control", "no-store");
      ctx.set("location", started.location);
      ctx.status = 303;
      ctx.body = "";
      return;
    }
    const deferralDecideMatch = ctx.path.match(/^\/expansions\/deferrals\/([^/]+)\/decide$/);
    if (deferralDecideMatch && ctx.method === "POST" && deferrals) {
      const code = deferralDecideMatch[1] as string;
      const body = await readJsonBody(ctx.req);
      // The page's form posts form-encoded with the login's CSRF secret as a
      // field and is answered with a page; an approval service posts JSON.
      const form = (ctx.get("content-type") ?? "").startsWith("application/x-www-form-urlencoded");
      const answer = (status: number, result: Record<string, unknown>, message: string) => {
        ctx.status = status;
        ctx.set("cache-control", "no-store");
        if (form) {
          ctx.set("content-type", "text/html; charset=utf-8");
          ctx.body = deferralNoticePage(message);
        } else {
          ctx.body = result;
        }
      };
      const refuse = (status: number, error: string, description: string) =>
        answer(status, { error, error_description: description }, description);
      if (["approver", "subject", "approver_acr", "approver_auth_time", "ceiling", "authority_ceiling"].some((k) => Object.hasOwn(body, k)) ||
          (body.decision !== "approve" && body.decision !== "deny")) {
        refuse(400, "invalid_request", "decide accepts a decision, not resolving identity or a ceiling");
        return;
      }
      const resolved = approvalPrincipal(
        ctx,
        code,
        form ? (typeof body.csrf_token === "string" ? body.csrf_token : "") : ctx.get("x-csrf-token"),
      );
      if (!resolved) {
        refuse(401, "unauthorized", "authenticate as the Approver to decide this expansion request");
        return;
      }
      const { principal, interactive } = resolved;
      // From here to the store's record of the decision nothing awaits: the
      // pending check, the comparison with the rendering and the commit run as
      // one synchronous step against the synchronous store, so no other
      // decision on this deferral can come between them.
      // A denial creates nothing, so it is authorized from the stored request
      // alone: no derivation or catalog resolution can stand in its way.
      const request = deferrals.pendingRequest(code);
      if (!request) {
        refuse(400, "invalid_request", "no expansion request with this code is pending");
        return;
      }
      const subjectRefusal = deferralSubjectRefusal(request, principal.sub, principal.subject);
      if (subjectRefusal) {
        refuse(403, "approval_forbidden", subjectRefusal);
        return;
      }
      if (body.decision !== "approve") {
        if (!deferrals.denyPending(code)) {
          refuse(400, "invalid_request", "no expansion request with this code is pending");
          return;
        }
        answer(200, { deferral_code: code, state: "access_denied" }, "Denied. No successor is created, and the Mission is unchanged.");
        return;
      }
      let review: DeferralReview | undefined;
      try {
        review = deferrals.pendingReview(code);
      } catch (e) {
        if (!(e instanceof IntentError)) throw e;
        refuse(400, e.code, e.message);
        return;
      }
      if (!review) {
        refuse(400, "invalid_request", "no expansion request with this code is pending");
        return;
      }
      const writeRefusal = deferralWriteRefusal(review, principal.sub);
      if (writeRefusal) {
        refuse(403, "approval_forbidden", writeRefusal);
        return;
      }
      const principalKey = interactive
        ? opts.approvalSessions?.sessionKey(ctx.get("cookie"), code)
        : serviceRenderKey(ctx.get("x-service-token"), principal.sub, principal.subject ?? principal.sub);
      const rendered = principalKey ? currentRenderRevision<DeferralContext>(provider, code, principalKey) : undefined;
      if (!rendered || body.render_revision !== rendered.revision || rendered.clientId !== review.clientId) {
        if (form) {
          ctx.status = 303;
          ctx.set("cache-control", "no-store");
          ctx.set("location", deferralPagePath(code));
          ctx.body = "";
          return;
        }
        refuse(409, "rendering_required", "approve the latest rendering of this request made to you; it was not rendered, or was rendered again");
        return;
      }
      // @spec mission-template#instance-composition (#813, #816, D877): the
      // exposure is read again for the decision; one that cannot be read
      // approves nothing, and one that moved since the rendering is a change.
      let decidingExposure: DeferralBudgetExposure | null;
      try {
        decidingExposure = deferralBudgetExposure(review);
      } catch (e) {
        if (!(e instanceof BudgetExposureUnavailableError)) throw e;
        refuse(503, "temporarily_unavailable", `the standing-payment budget this successor continues cannot be read (${e.message}); nothing is approved`);
        return;
      }
      // @spec derivation-limits#approval-rendering (#2040 review P2): the
      // per-child disclosure read afresh, so a policy restored, withdrawn or
      // edited since the rendering asks for a fresh one.
      const decidingGrants = deferralChildGrants(review, deferralChildGrantInputs());
      const current = deferralContext(
        review,
        deciding(kernel, review, rendered.context.expires_at),
        decidingExposure,
        decidingGrants,
      );
      if (current.commitment !== rendered.commitment) {
        retireRenderRevision(provider, code, principalKey as string, rendered.revision);
        if (form) {
          ctx.status = 303;
          ctx.set("cache-control", "no-store");
          ctx.set("location", `${deferralPagePath(code)}?changed=1`);
          ctx.body = "";
          return;
        }
        ctx.status = 409;
        ctx.set("cache-control", "no-store");
        ctx.body = {
          error: "approval_context_changed",
          error_description: "the request changed since it was rendered; review it again",
          changed: changedParts<DeferralContext>(rendered.context, current.context),
        };
        return;
      }
      // A re-consent consents exactly the offer this rendering showed.
      const reconsent = body.reconsent === true || body.reconsent === "true";
      if (reconsent && !rendered.context.reconsent_offer) {
        refuse(400, "invalid_request", "the rendering offered no ceiling to re-consent");
        return;
      }
      // Governance (D37, D1494): a re-consented ceiling is authority a drawdown
      // later grants with no Approver, so the rule reads it with the successor.
      const reconsentRefusal =
        reconsent && rendered.context.reconsent_offer
          ? deferralWriteRefusal(review, principal.sub, rendered.context.reconsent_offer.authority_ceiling)
          : undefined;
      if (reconsentRefusal) {
        refuse(403, "approval_forbidden", reconsentRefusal);
        return;
      }
      // @spec derivation-limits#approval-rendering, child-delegation#subtree-rendering
      // (#1119, #2040): as at the Mission approval, an approval consents to a
      // delegable entry's policy-created children only with its per-child
      // rule disclosed, so one that cannot be (its committed policy is not
      // held at its digest, or states a malformed maximum) refuses the
      // decision, recording nothing. Only where the deployment implements
      // Derivation Limits (#2018).
      if (enabled("derivation-limits")) {
        const undisclosed = [...decidingGrants.successor, ...(reconsent ? decidingGrants.reconsent : [])].find((g) => g.undisclosed)
          ?.undisclosed;
        if (undisclosed) {
          refuse(403, "access_denied", undisclosed);
          return;
        }
      }
      // @spec commitments#disclosure, mission#approval-event (D1478): the
      // identifier is unguessable and allocated here, never derived from the
      // deferral code the client holds. The store persists it with the
      // approval, and completion and recovery read it from there.
      const approvalEventId = `apev_${randomBytes(16).toString("base64url")}`;
      try {
        const approved = deferrals.approve(code, {
          approver: { iss: opts.issuer, sub: principal.sub },
          approvalEventId,
          approvedUntil: rendered.context.expires_at,
          authentication: { surface: interactive ? "browser" : "service", acr: principal.acr, auth_time: principal.auth_time },
          ...(reconsent && rendered.context.reconsent_offer ? { ceiling: rendered.context.reconsent_offer } : {}),
        });
        if (!approved) {
          refuse(400, "invalid_request", "no expansion request with this code is pending");
          return;
        }
      } catch (e) {
        if (e instanceof ApprovalFloorRefusedError) {
          refuse(403, "access_denied", e.message);
          return;
        }
        if (!(e instanceof IntentError)) throw e;
        refuse(400, e.code, e.message);
        return;
      }
      retireRenderRevision(provider, code, principalKey as string, rendered.revision);
      answer(
        200,
        { deferral_code: code, state: "approved", approval_event_id: approvalEventId },
        "Approved. The client completes the expansion on its next poll.",
      );
      return;
    }
    // POST /templates/:id/lifecycle -- revoke. (No expire() accessor exists; expiry is
    // evaluated from expires_at at dispatch time. No conflict state exists yet either.)
    const templateLifecycleMatch = ctx.path.match(/^\/templates\/([^/]+)\/lifecycle$/);
    if (templateLifecycleMatch && ctx.method === "POST") {
      if (!requireServiceToken(ctx)) return;
      if (!opts.templateStore || !enabled("templates")) {
        ctx.status = 501;
        ctx.body = { error: "temporarily_unavailable" };
        return;
      }
      const id = templateLifecycleMatch[1] as string;
      const body = await readJsonBody(ctx.req);
      if (!opts.templateStore.get(id)) {
        ctx.status = 404;
        ctx.body = { error: "unknown_template" };
        return;
      }
      if (body.operation === "revoke") {
        opts.templateStore.revoke(id);
        ctx.status = 200;
        ctx.body = { template_id: id, state: opts.templateStore.get(id)?.state };
        return;
      }
      ctx.status = 400;
      ctx.body = { error: "unsupported_operation", error_description: "only revoke is supported; expiry is time-based via expires_at" };
      return;
    }

    // --- Ordinary (non-Mission) token issuance, DEV ONLY ---
    // @spec authority-server#mission-join (#557) — the credential a MAS Join
    // acts under: an ordinary DPoP-bound OAuth access token with a `scope`
    // and NO `mission` claim. The Join's whole premise is that this AS is
    // unchanged, so the token is deliberately plain; every Mission control
    // lives on the resource side, where the reference is joined.
    if (ctx.path === "/dev/ordinary-token" && ctx.method === "POST") {
      if (!requireServiceToken(ctx)) return;
      const dev = capabilityServed(opts, "dev-token") ? opts.devOrdinaryIssuance : undefined;
      if (!dev) {
        ctx.status = 501;
        ctx.body = { error: "temporarily_unavailable" };
        return;
      }
      const body = await readJsonBody(ctx.req);
      const str = (k: string): string | undefined =>
        typeof body[k] === "string" && (body[k] as string).length > 0 ? (body[k] as string) : undefined;
      const sub = str("sub");
      const clientId = str("client_id");
      const scope = str("scope");
      const jkt = str("jkt");
      if (!sub || !clientId || !scope || !jkt) {
        ctx.status = 400;
        ctx.body = {
          error: "invalid_request",
          error_description: "sub, client_id, scope and jkt are all required",
        };
        return;
      }
      // @spec mission#authority-proposal (#1531, D741): this route mints with
      // no Mission, so it never mints for a Mission-governed resource; the
      // refusal is the token endpoint's.
      if (opts.governedResources && isMissionGovernedResource(opts.governedResources, dev.audience)) {
        ctx.status = 400;
        ctx.body = { error: "invalid_target", error_description: governedResourceRefusal(dev.audience) };
        return;
      }
      const ttl = opts.accessTokenTTL ?? 300;
      // `typ` is RFC 9068's: the resource accepts the join audience as an
      // alias scoped to this issuer and the `at+jwt` token profile.
      const accessToken = await new SignJWT({ client_id: clientId, scope, cnf: { jkt } })
        .setProtectedHeader({ alg: dev.alg, kid: dev.kid, typ: "at+jwt" })
        .setIssuer(opts.issuer)
        .setAudience(dev.audience)
        .setSubject(sub)
        .setIssuedAt()
        .setExpirationTime(`${ttl}s`)
        .sign(dev.key);
      ctx.status = 200;
      ctx.set("content-type", "application/json");
      ctx.body = { access_token: accessToken, token_type: "DPoP", expires_in: ttl, scope };
      return;
    }

    await next();

    // --- AS metadata flags (@spec mission#as-metadata) ---
    if ((ctx.path === "/.well-known/openid-configuration" ||
        (opts.missionRecords && ctx.path === "/.well-known/oauth-authorization-server")) && ctx.status === 200) {
      const meta = ctx.body as Record<string, unknown>;
      if (!opts.missionRecords) meta.mission_bound_authorization_supported = true;
      // @spec status#as-metadata, status#status-operational — issuer ceiling
      // shared with the runtime's published, enforced per-class bounds.
      // @spec status#revocation-enforcement-classes, status#conformance
      // (#2018): the member belongs to the Revocation propagation extension
      // and is advertised only where that capability is on.
      if (enabled("revocation-propagation")) meta.mission_max_stale_seconds = MISSION_MAX_STALE_SECONDS;
      // Each capability member below is advertised only where the deployment
      // enables it (adapters/capabilities.ts); the default enables all of them.
      // Not capability members: mission_attenuation_supported and
      // service_catalog_endpoint are never advertised (#897). The token
      // endpoint takes no attenuation root request (an attenuating_agent_token
      // authorization detail), and no HTTP route serves
      // the catalog, which is in-process (kernel/catalog.ts). Each member is
      // restored only alongside its working protocol surface and an
      // integration test that exercises that surface.
      // @spec child-delegation#discovery: this AS accepts the child-creation
      // request and enforces the child-delegation controls of that profile.
      if (enabled("child-delegation")) meta.mission_child_delegation_supported = true;
      // @spec id-continuation-assertion#metadata-idp: this AS runs the RFC 8693
      // token-exchange continuation grant (ICA subject token -> continuation
      // ID-JAG), signed by the dedicated as-continuation key on the jwks_uri.
      // The continuation ID-JAG is still the id-jag token type, so the AS also
      // lists it as a requested token type it issues (ICA -02 7.1).
      if (enabled("continuation")) {
        meta.identity_continuation_supported = true;
        meta.identity_chaining_requested_token_types_supported = [ID_JAG_TOKEN_TYPE];
      }
      // @spec device-authorization#discovery (#1202): this AS accepts a Mission
      // Intent at its device authorization endpoint. Generic device-grant
      // metadata (device_authorization_endpoint) never implies it.
      if (enabled("device-authorization")) meta.mission_device_authorization_supported = true;
      // DTR -00 (Client Opt-In Signaling): an AS that publishes metadata and
      // supports deferred token responses says so. Advertised where Deferred
      // Mission Approval or a deferred expansion (#1177) is served; the AROP
      // deferral is initiated by its own grant request and never opted into
      // with `completion_mode`.
      const expansionDeferred = enabled("expansion") && opts.expansionDeferrals !== undefined;
      if (deferredCodes || expansionDeferred) meta.deferred_token_response_supported = true;
      // DTR -00 Section 12.5: the token type URIs the revocation endpoint
      // accepts, listed only where it is served. It revokes refresh tokens
      // (RFC 7009; this AS always serves the refresh grant) and, where
      // Deferred Mission Approval or a deferred expansion is served, cancels
      // a deferral, so a client can rely on that (Section 7.4). The
      // access-token type is not listed (D1478 K7).
      if (capabilityServed(opts, "token-revocation")) {
        const listed = Array.isArray(meta.revocation_endpoint_token_type_values_supported)
          ? (meta.revocation_endpoint_token_type_values_supported as unknown[])
          : [];
        meta.revocation_endpoint_token_type_values_supported = [
          ...new Set([
            ...listed,
            REFRESH_TOKEN_TOKEN_TYPE,
            ...(deferredCodes || expansionDeferred ? [DEFERRAL_CODE_TOKEN_TYPE] : []),
          ]),
        ];
      }
      // @spec status#as-metadata, discharge#discharge-receipt — the response-signing
      // algorithms of the Mission Status Response shape, wherever the signed
      // Status read is served (beside the record policy, D1463) or the
      // Lifecycle endpoint is, whose operations answer with it (or the
      // Discharge Receipt, signed the same way) even where the Status
      // capability is disabled.
      if (capabilityServed(opts, "status") || lifecycleServed) {
        meta.mission_status_signing_alg_values_supported = [STATUS_SIGNING_ALG];
      }
      // @spec status#as-metadata, status#historical-key-set (#831 B3):
      // REQUIRED while the historical key set lists a key.
      if (opts.historicalKeySet !== undefined) {
        meta.mission_historical_jwks_uri = `${opts.issuer}${HISTORICAL_JWKS_PATH}`;
      }
      // @spec status#as-metadata, status#mission-lifecycle-endpoint: the
      // Lifecycle endpoint, the methods it accepts and, for private_key_jwt,
      // the client-assertion algorithms, wherever it is served.
      // @spec authority-server#discovery (#1454): `mission_join_assertion_endpoint`,
      // "Present when the MAS mints Mission Join Assertions".
      if (opts.joinAssertionService) meta.mission_join_assertion_endpoint = `${opts.issuer}${JOIN_ASSERTION_ENDPOINT_PATH}`;
      if (opts.missionRecords) {
        meta.mission_record_endpoint = `${opts.issuer}/missions`;
        // @spec mission-base#metadata (#2095): the base and every layer and
        // profile member, each only where its rows are verified: every
        // enabled capability is one of MISSION_BASE_VERIFIED_CAPABILITIES,
        // so the authorization-code approval is the only creation path; the
        // approval page offers no Progressive ceiling; and no declared
        // authority dependency is configured. Each further capability
        // widens this one at a time. The record endpoint is
        // served on every Mission Record assembly and is advertised wherever
        // it is. And the kernel is not kept across restarts: a kept kernel
        // keeps each decision's response until its interaction's original
        // deadline, and after a restart a decision delivered again receives
        // that response with a code the restarted provider never held. That
        // is a limit of the provider's state, not of the outcome; until the
        // provider's state is durable, the base and every layer are withheld
        // there.
        const verifiedConfiguration =
          !opts.progressive &&
          opts.authorityDependencyDeclared !== true &&
          !opts.kernel.keptAcrossRestarts &&
          // @spec mission-base#lineage, mission-base#lifecycle (#2095,
          // D1409, D1411): and no registered client receives the `none` form,
          // decided from the same registrations and record policy as each
          // creation. The rows that form brings into play are not all
          // verified on this server (the ending authorization's
          // resource-owner limit is witnessed on the independent fixture
          // only), so a configuration that can create a `none` Mission
          // withholds the base.
          !renewalNoneReachable(opts.clients, opts.missionRecords) &&
          [...ALL_PROVIDER_CAPABILITIES, ...OPT_IN_PROVIDER_CAPABILITIES].every(
            (capability) => !enabled(capability) || MISSION_BASE_VERIFIED_CAPABILITIES.includes(capability),
          );
        // @spec mission-base#metadata, mission-base#requesting (#2095,
        // D1415): each member declares its own document, independently of
        // the others, and only where the configuration implements it.
        // `mission_supported` declares that a base-only Mission request is
        // accepted, so a configuration that requires a Mission Intent for
        // every Mission withholds it while still advertising the layers it
        // implements; the record endpoint above is advertised wherever any
        // of them is.
        const layers = layersOf(opts);
        if (verifiedConfiguration) {
          if (acceptsBaseOnly(layers)) meta.mission_supported = true;
          // @spec mission-base#metadata (Stage 3 W1a RC6, D1424): beside a
          // capability verified for the base alone, Token Exchange among
          // them, each layer member is withheld, and with them the Binding
          // Profile's.
          if (implementsLayers(layers) && !MISSION_BASE_ONLY_VERIFIED_CAPABILITIES.some(enabled)) {
            meta.mission_derivation_supported = true;
            // @spec intent#metadata, intent#other-paths (#2095): Mission Intent,
            // wherever no other creation path accepts a Submission envelope.
            if (!INTENT_DIRECT_SUBMISSION_CAPABILITIES.some(enabled)) meta.mission_intent_supported = true;
            // @spec approval-ceremony#metadata (#2095): the Approval Ceremony,
            // where in addition no headless approval service decides. A
            // headless service's acr and auth_time are its registration's, not
            // the Approver's achieved authentication.
            if (!opts.allowHeadlessAdjudication) meta.mission_approval_ceremony_supported = true;
            // @spec commitments#metadata (#2095): Commitments, under the same
            // creation-path condition.
            meta.mission_commitments_supported = true;
          }
        }
        // @spec binding-profile#conformance (#2095, D1415): the member
        // declares the whole document, which requires Mission Intent, the
        // Approval Ceremony and Commitments (Derivation stays optional) for
        // every Mission, together with its own issuer-wide choices. Advertised
        // exactly where the configuration requires a Mission Intent for every
        // Mission and each of those three is advertised: there the
        // authorization-code approval is the only creation path, it applies
        // the profile's choices to every Mission, and no headless service
        // decides. A profile server refuses a request without a Mission
        // Intent, so it never advertises `mission_supported`. Anywhere else
        // the server does not apply the profile to every Mission, or does not
        // verify it, so it withholds it.
        if (
          !acceptsBaseOnly(layers) &&
          meta.mission_intent_supported === true &&
          meta.mission_approval_ceremony_supported === true &&
          meta.mission_commitments_supported === true
        ) {
          meta.mission_binding_profile_supported = true;
        }
        if (capabilityServed(opts, "status")) meta.mission_status_supported = true;
      }
      if (lifecycleServed) {
        meta.mission_lifecycle_endpoint = `${opts.issuer}${LIFECYCLE_ENDPOINT_PATH}`;
        meta.mission_lifecycle_endpoint_auth_methods_supported = [...LIFECYCLE_ENDPOINT_AUTH_METHODS];
        meta.mission_lifecycle_endpoint_auth_signing_alg_values_supported = [...LIFECYCLE_CLIENT_ASSERTION_ALGS];
      }
      // @spec mission#optional-capabilities (#2018): advertised only where
      // the Introspection capability serves the route.
      if (enabled("introspection")) {
        meta.introspection_endpoint = `${opts.issuer}/introspect`;
        // @spec mission#caller-authorization-and-minimization (cleanup, issue
        // #541): advertise the introspection endpoint's actual authentication
        // method (registered-principal HTTP Basic, authenticateIntrospection
        // above), matching RFC 8414's *_endpoint_auth_methods_supported idiom.
        meta.introspection_endpoint_auth_methods_supported = ["client_secret_basic"];
      }
      // @spec txn-authorization#challenge-redemption — advertised only where the
      // endpoint is CONFIGURED. An AS without transaction authorization answers
      // 501 there, and advertising it would send clients to a dead endpoint.
      if (capabilityServed(opts, "transaction-authorization")) {
        meta.transaction_authorization_endpoint = `${opts.issuer}/transaction`;
      }
      // @spec mission#other-types, I-D.draft-zehavi-oauth-rar-metadata — the
      // metadata endpoint is the source of truth for "AS-supported types"; its
      // key set is authorization_details_types_supported (below, already
      // published by the richAuthorizationRequests feature from `types`).
      meta.authorization_details_types_metadata_endpoint = `${opts.issuer}/authorization-details-types`;
    }
  };
}

/**
 * @spec child-delegation#denial-reasons: map a symbolic child denial reason to
 * its layered OAuth error code on the child-creation exchange: `parent_mismatch`
 * rides `invalid_grant`; `parent_not_active` rides `invalid_request`, the
 * issuance profile's Token Exchange refusal of a Mission that is not `active`
 * (#1154, D369), as do `delegation_not_permitted`/`child_actor_not_allowed`/
 * `not_strict_subset`/`fanout_exceeded`; `policy_denied` rides `access_denied`.
 */
export function childErrorCode(reason: ChildDenialReason): string {
  switch (reason) {
    case "parent_mismatch":
      return "invalid_grant";
    case "policy_denied":
      return "access_denied";
    default:
      return "invalid_request";
  }
}

/**
 * @spec mission-template#dispatch-refusals — map a symbolic dispatch denial
 * reason to its layered OAuth error code: `dispatcher_not_allowed`/
 * `agent_not_selected`/`recipient_not_allowed`/`template_not_active`/
 * `review_overdue`/`dispatch_policy_changed` ride `access_denied`
 * (`agent_not_selected` and `review_overdue` are implementation-local, D205);
 * `out_of_template_ceiling`/`dispatch_prohibited_class`/`max_active_exceeded`/
 * `rate_exceeded` ride `invalid_request`.
 */
function dispatchErrorCode(reason: DispatchReason): "invalid_request" | "access_denied" {
  switch (reason) {
    case "dispatcher_not_allowed":
    case "agent_not_selected":
    case "recipient_not_allowed":
    case "template_not_active":
    case "review_overdue":
    case "dispatch_policy_changed":
      return "access_denied";
    default: // out_of_template_ceiling, dispatch_prohibited_class, max_active_exceeded, rate_exceeded
      return "invalid_request";
  }
}

/**
 * @spec mission-template#dispatch — instantiate an ordinary Mission from a
 * Mission Template and mint a DPoP-bound mission-bound access token for it,
 * in ONE /token round trip (unlike child-creation + child-redemption, which
 * are two separate grants). The dispatcher (ap-agent) is the AUTHENTICATED
 * client (private_key_jwt ran before this handler); the recipient named on
 * the template becomes the instance's client_id, but the Grant/AccessToken
 * are owned by the DISPATCHER (the entity actually redeeming here) so
 * oidc-provider's same-client invariant holds. Denials set ctx.status/body
 * DIRECTLY (status before body) so `mission_denial_reason` survives —
 * oidc-provider's err_out renderer would otherwise strip any member other
 * than error/error_description (same technique as handleChildCreationExchange).
 */
/**
 * @spec mission-template#grant-type, expansion#creation-recovery (#250): the
 * Dispatches in flight, by reservation key (authenticated Dispatcher,
 * dispatch_event_id), per kernel.
 */
const dispatchesInFlight = new WeakMap<MissionKernel, Map<string, Promise<void>>>();

/**
 * @spec mission-template#grant-type, expansion#creation-recovery (#250): one
 * Dispatch per reservation key runs at a time. A concurrent request with the
 * same key waits for the one in flight, then looks the key up again and
 * reads the delivery it recorded, so concurrent retries recover one token
 * and count it once. Instance-level serialization for the declared
 * one-process topology, as the kernel's exclusive derivations are;
 * multi-process claiming stays behind #641.
 */
async function serializeDispatch(kernel: MissionKernel, ctx: KoaContextWithOIDC, run: () => Promise<void>): Promise<void> {
  const eventId = (ctx.oidc.params as Record<string, unknown>).dispatch_event_id;
  const clientId = ctx.oidc.client?.clientId;
  if (typeof eventId !== "string" || !eventId || !clientId) return run();
  const key = `${clientId}\u0000${eventId}`;
  let inFlight = dispatchesInFlight.get(kernel);
  if (!inFlight) dispatchesInFlight.set(kernel, (inFlight = new Map()));
  for (let held = inFlight.get(key); held; held = inFlight.get(key)) {
    await held.catch(() => undefined);
  }
  const attempt = run();
  inFlight.set(key, attempt);
  try {
    await attempt;
  } finally {
    if (inFlight.get(key) === attempt) inFlight.delete(key);
  }
}

/**
 * @spec mission-template#prohibited-classes (#813, #1710): the deployment's
 * published prohibited-predicate mapping: the approval-authentication floor's
 * classification (resource-scoped runtime action classes and the resources it
 * states are cross-domain), the published external-communication actions,
 * and the resource-to-AS map, where a resource another AS serves is also
 * cross-domain (no map: none is known local).
 */
/**
 * @spec mission#approval-authentication (Governance D37, D1497, D1498): the
 * one write-separation rule ({@link violatesWriteSeparation}) over this
 * deployment's approver role and its approval-floor classification
 * ({@link isWriteBearing}): whether `approver` approving `entries` for
 * `subjects` breaks it.
 */
export function writeSeparationOf(opts: Pick<AdapterOptions, "approverRoleSubs" | "approvalFloor">) {
  return (approver: string, subjects: readonly string[], entries: readonly AuthorityEntry[]): boolean =>
    violatesWriteSeparation({
      approver,
      subjects,
      writeBearing: isWriteBearing(entries, opts.approvalFloor),
      approverHoldsRole: opts.approverRoleSubs.has(approver),
    });
}

export function prohibitedPredicateMappingOf(opts: AdapterOptions): ProhibitedPredicateMapping {
  return {
    ...publishedProhibitedPredicateMapping(
      opts.approvalFloor,
      opts.progressive?.externalCommunicationActions ?? PROGRESSIVE_PROFILE.external_communication_actions,
    ),
    // The same decision the Progressive drawdown reads (continuation-grant.ts).
    isCrossDomain: deploymentCrossDomain(opts.approvalFloor, opts.issuer, opts.resourceToAs),
  };
}

async function handleMissionDispatchGrant(
  provider: Provider,
  opts: AdapterOptions,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const { kernel } = opts;
  const store = opts.templateStore;
  if (!store) {
    ctx.status = 501;
    ctx.body = { error: "temporarily_unavailable", error_description: "template store not configured" };
    return;
  }
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  const params = ctx.oidc.params as Record<string, unknown>;

  const templateId = typeof params.template_id === "string" ? params.template_id : "";
  const missionIntentRaw = typeof params.mission_intent === "string" ? params.mission_intent : "";
  if (!templateId) {
    ctx.status = 400;
    ctx.body = { error: "invalid_request", error_description: "template_id required" };
    return;
  }
  if (!missionIntentRaw) {
    ctx.status = 400;
    ctx.body = { error: "invalid_request", error_description: "mission_intent required" };
    return;
  }
  // @spec mission-template#dispatch — dispatch_event_id is REQUIRED (it is the
  // dispatch grant's realization of the creation_request_id pattern: the
  // client-held idempotency handle). The former crypto.randomUUID() fallback
  // silently DEFEATED idempotency for a client that omitted it (every retry
  // minted a fresh event id, so a lost response duplicated the instance);
  // missing now refuses, aligning the code to the spec's REQUIRED.
  const dispatchEventId =
    typeof params.dispatch_event_id === "string" && params.dispatch_event_id
      ? params.dispatch_event_id
      : "";
  if (!dispatchEventId) {
    ctx.status = 400;
    ctx.body = { error: "invalid_request", error_description: "dispatch_event_id required" };
    return;
  }

  // Resolve the template FIRST: we need its approver (to establish the subject)
  // BEFORE dispatch, and to control the unknown-template reply
  // (dispatchFromTemplate throws a plain Error for unknown ids). The instance's
  // Agent is NOT chosen here: the kernel selects it under the Dispatch Policy
  // (@spec mission-template#the-mission-template), and this request names none.
  const template = store.get(templateId);
  if (!template) {
    ctx.status = 400;
    ctx.body = { error: "invalid_request", error_description: "unknown template" };
    return;
  }

  // @spec mission#submission-via-par — this carrier adopts the Submission
  // envelope: `mission_intent` carries {intent, evidence?}.
  // @spec mission-template#prohibited-classes, metering#bounds (#813, ruling
  // 2): under the `standing-payment-dispatch` capability, a dispatch intake
  // admits `max_budget`; the kernel refuses it on any dispatch that is not a
  // standing payment, and requires it on one that is.
  const standingPaymentOn = capabilityEnabled(opts, "standing-payment-dispatch");
  let submission: ReturnType<typeof kernel.validateSubmission>;
  try {
    submission = kernel.validateSubmission(missionIntentRaw, undefined, standingPaymentOn ? { admitMaxBudget: true } : {});
  } catch (e) {
    ctx.status = 400;
    ctx.body = {
      error: e instanceof IntentError ? e.code : "invalid_request",
      error_description: e instanceof Error ? e.message : "invalid mission_intent",
    };
    return;
  }
  const intent = submission.intent;
  // @spec mission#authority-proposal — the dispatcher's authority proposal
  // rides the standard authorization_details parameter of this grant (the
  // instance Intent carries no authority members). Optional: absent means
  // template-mode derivation under the double intersection.
  let proposedAuthority: AuthorityEntry[] | undefined;
  const proposalRaw = params.authorization_details;
  if (proposalRaw !== undefined) {
    if (typeof proposalRaw !== "string" || !proposalRaw) {
      ctx.status = 400;
      ctx.body = { error: "invalid_request", error_description: "authorization_details must be a JSON array" };
      return;
    }
    try {
      const proposal = kernel.validateProposal(proposalRaw, intent.target_resources);
      proposedAuthority = proposal.length ? proposal : undefined;
    } catch (e) {
      if (e instanceof IntentError) {
        ctx.status = 400;
        ctx.body = { error: e.code, error_description: e.message };
        return;
      }
      throw e;
    }
  }

  // @spec expansion#creation-revalidation, mission-template#dispatch —
  // possession verification precedes the Dispatch idempotency lookup, and the
  // verified DPoP key is the fingerprint's `cnf` and the issued token's binding.
  const proofJws = ctx.get("DPoP");
  // D1419 (5), D1478: a missing required proof is a failed proof.
  if (!proofJws) {
    refuseTokenEndpointProof(ctx, { description: "DPoP proof JWT required" });
    return;
  }
  // @spec RFC 9449 Section 4.3 (#1173): a complete, fresh proof, through the
  // shared token-endpoint verifier (iat window and jti replay included).
  const verified = await verifyTokenEndpointDpop(opts, proofJws);
  if (!verified.ok) {
    refuseTokenEndpointProof(ctx, verified);
    return;
  }
  const { jkt } = verified.proof;

  // Core-consistency: the Dispatcher does NOT name the Subject; the Issuer
  // establishes it from the template. @spec mission-template#the-mission-template
  // (D1497, D1498): with one listed Subject, that Subject, as one listed Agent
  // is selected; with several, none (no Subject-selection policy), and a new
  // Dispatch is refused recipient_not_allowed. Approve-for and D37 are checked
  // against the established Subject at dispatch.
  // Scope-token grammar from RFC 6749 Section 3.3. Empty means omitted.
  const establishedSubject = templateSubject(template);
  const requestedScope = params.scope;
  if (requestedScope && (typeof requestedScope !== "string" || !/^[\x21\x23-\x5b\x5d-\x7e]+(?: [\x21\x23-\x5b\x5d-\x7e]+)*$/.test(requestedScope))) {
    throw new errors.InvalidScope("invalid Dispatch scope", String(requestedScope));
  }
  const dispatchInput: DispatchInput = {
    ...(typeof requestedScope === "string" && requestedScope ? { requestedScope } : {}),
    templateId,
    dispatchEventId,
    dispatcher: client.clientId,
    ...(opts.creationIdempotency ? { idempotency: opts.creationIdempotency } : {}),
    presenterJkt: jkt,
    ...(submission.evidence ? { presentedEvidence: submission.evidence } : {}),
    ...(opts.dispatchPolicies ? { dispatchPolicies: opts.dispatchPolicies } : {}),
    intent,
    ...(proposedAuthority ? { proposedAuthority } : {}),
    ...(establishedSubject ? { subject: establishedSubject } : {}),
    policyVersion: DERIVATION_POLICY.policy_version,
    dispatchProhibitedActions: DISPATCH_PROHIBITED_ACTIONS,
    prohibitedMapping: prohibitedPredicateMappingOf(opts),
    approverRoleSubs: opts.approverRoleSubs,
    approvalFloor: opts.approvalFloor,
    approverApprovesFor: opts.approverApprovesFor,
    knownSubjects: opts.knownSubjects,
    ...(standingPaymentOn
      ? { standingPayment: { mapping: prohibitedPredicateMappingOf(opts), approvalFloor: opts.approvalFloor } }
      : {}),
  };
  /** A refused Dispatch: the response, or false when `e` is not a Dispatch outcome. */
  const dispatchFailure = (e: unknown): boolean => {
    if (e instanceof DispatchMismatchError) {
      // @spec mission-template#dispatch — the expansion profile's durable
      // reservation: a different fingerprint is invalid_request, with no
      // mission_denial_reason (the profile's closed set has no member for it).
      ctx.status = 400;
      ctx.body = { error: "invalid_request", error_description: e.message };
      ctx.set("cache-control", "no-store");
      return true;
    }
    if (e instanceof DispatchError) {
      const code = dispatchErrorCode(e.reason);
      ctx.status = code === "access_denied" ? 403 : 400;
      // Set status/body DIRECTLY (status before body) so mission_denial_reason
      // survives oidc-provider's err_out renderer (same pattern as child creation).
      ctx.body = { error: code, mission_denial_reason: e.reason };
      ctx.set("cache-control", "no-store");
      return true;
    }
    return false;
  };

  // @spec expansion#creation-revalidation, mission#intent-submission-evidence —
  // the completed-operation recovery lookup runs after possession verification
  // and BEFORE evidence re-verification and the gates.
  let record: MissionRecord | undefined;
  let recovery: { delivery?: Record<string, unknown> } | undefined;
  try {
    const found = findDispatch(kernel, store, dispatchInput);
    record = found?.mission;
    recovery = found?.recovered;
  } catch (e) {
    if (dispatchFailure(e)) return;
    ctx.status = 400;
    ctx.body = { error: "invalid_request", error_description: e instanceof Error ? e.message : "dispatch failed" };
    return;
  }
  if (!record) {
    // @spec mission#intent-submission-evidence — STAGE-2 verification (required
    // types resolved BEFORE derivation; the presenter is the AUTHENTICATED
    // dispatcher, with the DPoP key this exchange established, #1988). It runs
    // AFTER the completed-operation recovery lookup above:
    // an artifact that expired after the first Dispatch completed MUST NOT
    // break recovery; a new Dispatch still verifies.
    let submissionEvidence: Awaited<ReturnType<typeof kernel.verifySubmissionEvidence>>;
    try {
      submissionEvidence = await kernel.verifySubmissionEvidence({
        intent,
        ...(submission.evidence ? { evidence: submission.evidence } : {}),
        presenter: { clientId: client.clientId, cnf: { jkt } },
        required: requiredEvidenceTypesFor(opts, client),
        requestContext: { carrier: "mission-dispatch" },
      });
    } catch (e) {
      if (e instanceof IntentError) {
        ctx.status = 400;
        ctx.body = { error: e.code, error_description: e.message };
        return;
      }
      throw e;
    }

    try {
      ({ mission: record } = dispatchFromTemplate(kernel, store, {
        ...dispatchInput,
        ...(submissionEvidence?.length ? { submissionEvidence } : {}),
      }));
    } catch (e) {
      if (e instanceof IntentError) throw intentErrorToOidc(e);
      if (dispatchFailure(e)) return;
      ctx.status = 400;
      ctx.body = { error: "invalid_request", error_description: e instanceof Error ? e.message : "dispatch failed" };
      return;
    }
  }

  // ---- mint mission-bound access token: INLINE COPY of handleChildJwtBearerGrant
  // (~806-879). DPoP-bind to the proof verified above. The Grant and the
  // AccessToken are owned by `client` (the DISPATCHER, the authenticated entity
  // here) rather than by `record.client_id` (the recipient, who is not present
  // in this exchange) — the one substitution the child-bearer code does not need,
  // because there record.client_id IS the authenticated client.
  // Containment: every copy of the instance's authority into rar/authorization_
  // details projects the EFFECTIVE set (approved minus containment overlay).
  const effective = kernel.issuableAuthoritySet(record);
  const resource = effective[0]?.resource ?? opts.issuer;
  // @spec mission-template#grant-type, expansion#creation-recovery: a repeated
  // dispatch_event_id is gated to the previously committed instance rather
  // than derived again: the retry recovers the token the Dispatch delivered,
  // counting nothing. A retry that cannot recover it falls through to the
  // gated mint below: an inactive instance is refused by its own gate, and an
  // expired or narrowed delivery is re-minted as a delivery event, never as a
  // second Dispatch.
  // @spec mission-template#dispatcher-as-agent (#2095, owner ruling D1379
  // (1)): a Dispatcher that is the instance's selected Agent is the
  // instance's client, so its Dispatch starts the instance's grant lineage.
  const selfDispatch = record.client_id === client.clientId;
  const lineage = selfDispatch ? record.grant_id : undefined;
  // @spec mission-base#gating (#2095, D1383 P0): an instance whose grant
  // lineage was revoked or lost delivers nothing further under it.
  if (lineage && (await grantEndedUnderActiveMission(opts, provider, record, lineage))) {
    ctx.status = 400;
    ctx.body = { error: "invalid_grant", error_description: "the instance's grant is no longer valid" };
    ctx.set("cache-control", "no-store");
    return;
  }
  if (recovery) {
    const replayed = await replayDispatchDelivery(
      ctx,
      kernel,
      record,
      recovery.delivery,
      audienceCarriedEntries(record, [resource], effective),
      // @spec mission-template#dispatch (#2095): a recovered delivery to a
      // Dispatcher that is the selected Agent carries a fresh refresh token
      // of the lineage; none is stored with the delivery.
      lineage
        ? (scope) =>
            mintLineageRefreshToken(opts, provider, ctx, {
              record,
              grantId: lineage,
              jkt,
              gty: MISSION_DISPATCH_GRANT_TYPE,
              ...(scope ? { scope } : {}),
            })
        : undefined,
    );
    if (replayed) return;
    // @spec mission-base#lineage (#2095, D1411): an instance that does not
    // renew by refresh tokens renews by nothing. A retry whose recorded
    // delivery no longer replays issues no fresh token, to the Agent or to a
    // Dispatcher: refused as a delivery that is no longer valid.
    if (recovery.delivery !== undefined && kernel.renewalOf(record.id)?.form !== "refresh") {
      ctx.status = 400;
      ctx.body = { error: "invalid_grant", error_description: "the instance renews by nothing: its delivered token no longer replays" };
      ctx.set("cache-control", "no-store");
      return;
    }
  }
  // @spec mission-base#lineage (#2095, D1411): an instance that does not
  // renew by refresh tokens has one first delivery to whoever dispatched it,
  // claimed in the kernel atomically and fenced at its count: a duplicate
  // Dispatch that completed creation recovery before the first one recorded
  // its delivery mints nothing. A Dispatcher that is the selected Agent
  // receives the instance's first response; any other Dispatcher receives a
  // delivery of its own, apart from the Agent's first response at handoff.
  const deliveryChannel: FirstDeliveryChannel = selfDispatch ? "client" : "dispatcher";
  let firstClaim: string | undefined;
  if (kernel.renewalOf(record.id)?.form !== "refresh") {
    const first = kernel.claimFirstDelivery(record.id, deliveryChannel);
    if (first.kind !== "claimed") {
      ctx.status = 400;
      ctx.body = { error: "invalid_grant", error_description: firstResponseRefusal("the instance", first) };
      ctx.set("cache-control", "no-store");
      return;
    }
    firstClaim = first.claim;
  }
  let minted = false;
  try {
    let grantId: string;
    if (selfDispatch) {
      if (record.grant_id) {
        grantId = record.grant_id;
      } else {
        const grant = new provider.Grant({
          accountId: record.subject.sub,
          clientId: client.clientId,
          exp: missionGrantExp(record.expires_at),
        } as never);
        for (const entry of effective) {
          (grant as unknown as { addRar: (d: unknown) => void }).addRar(entry);
        }
        grantId = kernel.bindFirstGrant(record.id, await grant.save());
      }
    } else {
      // @spec mission-template#grant-type (#2095, owner ruling D1379 (1)): a
      // Dispatcher that is not the selected Agent receives the instance's token
      // under a grant of its own, recorded as the Dispatch's delivery grant and
      // counted as the Dispatch. The instance's grant lineage, whose client is
      // the Agent, starts at the Agent's redemption, so the Dispatch binds no
      // grant to the instance. A re-mint reuses the delivery grant while it
      // exists, never the instance's lineage grant.
      const stored = recovery?.delivery?.grant_id;
      const indexed = typeof stored === "string" ? kernel.missionBoundGrants.resolve(stored) : undefined;
      if (
        typeof stored === "string" &&
        indexed?.missionId === record.id &&
        indexed.kind === "dispatch-delivery" &&
        (await provider.Grant.find(stored))
      ) {
        grantId = stored;
      } else {
        const grant = new provider.Grant({
          accountId: record.subject.sub,
          clientId: client.clientId,
          exp: missionGrantExp(record.expires_at),
        } as never);
        for (const entry of effective) {
          (grant as unknown as { addRar: (d: unknown) => void }).addRar(entry);
        }
        grantId = await grant.save();
        kernel.missionBoundGrants.record({ grantId, missionId: record.id, kind: "dispatch-delivery" });
      }
    }

    // Resource + TTL — mirror mintDeferredToken; clamp the TTL to the instance's
    // expires_at so the mission-bound token never outlives the dispatched instance.
    const info = resourceServerInfoFor(resource, opts.accessTokenTTL ?? 300);
    info.accessTokenTTL = Math.min(
      info.accessTokenTTL,
      Math.max(1, Math.floor((Date.parse(record.expires_at) - Date.now()) / 1000)),
    );

    // Mint — mirror mintDeferredToken. save() fires extraTokenClaims, which gates
    // the derivation and attaches the mission `mission` claim exactly once.
    // @spec mission#token-response (#1503 finding 7, D733 ruling 1): only the
    // entries approved for the token's audience.
    const carried = audienceCarriedEntries(record, [resource], effective);
    const at = new provider.AccessToken({
      accountId: record.subject.sub,
      client,
      grantId,
      gty: MISSION_DISPATCH_GRANT_TYPE,
      rar: carried,
      scope: SCOPE_DECIDED_AT_SAVE,
    });
    at.resourceServer = newResourceServer(provider, resource, info);
    at.jkt = jkt; // sender-constrain to the dispatcher's DPoP key (tokenType -> DPoP)
    if (firstClaim) markFirstDeliveryFence(at, { missionId: record.id, channel: deliveryChannel, claim: firstClaim });
    ctx.oidc.entity("AccessToken", at);
    const jwt = await at.save();
    // @spec mission-template#grant-type: recorded under the reservation key, so
    // a lost-response retry recovers this token rather than deriving again.
    recordDispatchDelivery(kernel, dispatchInput, {
      access_token: jwt,
      exp: decodeJwt(jwt).exp,
      authorization_details: carried,
      ...(selfDispatch ? {} : { grant_id: grantId }),
    });
    // @spec mission-template#dispatcher-as-agent, mission-base#token-response
    // (#2095, owner ruling D1379 (1)): the first refresh token of the
    // instance's grant lineage, only when the Dispatcher is the selected Agent.
    const refreshToken = selfDispatch
      ? await mintLineageRefreshToken(opts, provider, ctx, {
          record,
          grantId,
          jkt,
          gty: MISSION_DISPATCH_GRANT_TYPE,
          ...(at.scope ? { scope: at.scope } : {}),
        })
      : undefined;

    ctx.status = 200;
    ctx.body = {
      access_token: jwt,
      token_type: "DPoP",
      expires_in: at.expiration,
      ...(refreshToken ? { refresh_token: refreshToken } : {}),
      // @spec mission#scope-projection — the projected value save() decided.
      ...(at.scope ? { scope: at.scope } : {}),
      mission_id: record.id,
      // @spec mission#grant-binding — the dispatched instance's COMMITTED
      // effective expiry, verbatim from the record, never recomputed here.
      mission_expires_at: record.expires_at,
      authorization_details: carried,
      ...firstIssuanceConfirmations(record),
    };
    ctx.set("cache-control", "no-store");
    minted = true;
  } finally {
    if (firstClaim) {
      const delivered = ctx.body as Record<string, unknown>;
      if (minted) {
        kernel.recordFirstDelivery(record.id, deliveryChannel, firstClaim, {
          response: delivered,
          jkt,
          exp: decodeJwt(delivered.access_token as string).exp as number,
        });
      } else {
        kernel.releaseFirstDelivery(record.id, deliveryChannel, firstClaim);
      }
    }
  }
}

/**
 * @spec mission-template#grant-type, expansion#creation-recovery: answer a
 * Dispatch retry with the access token the Dispatch already delivered. True
 * when it answered; false when the retry must mint instead: no delivery is
 * recorded, the token has expired, the instance is no longer active, or the
 * token carries other authority than the instance's token would carry now.
 * `lineageRefreshToken`, given only when the Dispatcher is the selected
 * Agent, mints the fresh refresh token the answer carries (#2095), where the
 * instance renews by refresh tokens (D1411).
 */
async function replayDispatchDelivery(
  ctx: KoaContextWithOIDC,
  kernel: MissionKernel,
  record: MissionRecord,
  stored: Record<string, unknown> | undefined,
  carriedNow: unknown[],
  lineageRefreshToken?: (scope: string | undefined) => Promise<string | undefined>,
): Promise<boolean> {
  const token = stored?.access_token;
  const exp = stored?.exp;
  if (typeof token !== "string" || typeof exp !== "number") return false;
  const nowS = Math.floor(kernel.nowDate().getTime() / 1000);
  if (exp <= nowS) return false;
  if (kernel.applyExpiry(record).state !== "active") return false;
  if (JSON.stringify(stored?.authorization_details) !== JSON.stringify(carriedNow)) return false;
  const scope = decodeJwt(token).scope;
  const refreshToken = lineageRefreshToken ? await lineageRefreshToken(typeof scope === "string" ? scope : undefined) : undefined;
  ctx.status = 200;
  ctx.body = {
    access_token: token,
    token_type: "DPoP",
    expires_in: exp - nowS,
    ...(refreshToken ? { refresh_token: refreshToken } : {}),
    // @spec mission#scope-projection: the stored token's own projected scope.
    ...(typeof scope === "string" ? { scope } : {}),
    mission_id: record.id,
    // @spec mission#grant-binding: the committed effective expiry, verbatim.
    mission_expires_at: record.expires_at,
    authorization_details: carriedNow,
    // The first delivery's confirmations, as that response carried them.
    ...firstIssuanceConfirmations(record),
  };
  ctx.set("cache-control", "no-store");
  return true;
}

/**
 * @spec mission#approval-authentication — does the Approver's ACHIEVED
 * authentication context satisfy the client's requested `acr_values`/
 * `max_age`? Approver-scoped, never Subject-scoped: this checks only the
 * principal acting as Approver for THIS approval event, never the Mission
 * Subject, who MAY be a different principal. Absence of either request
 * parameter trivially satisfies that parameter. The issuer's published
 * approval-authentication floor is enforced separately, in `decide()`, on the
 * complete derived authority (@spec mission#approval-authentication, #826,
 * D425; `config/approval-floor.json`); this check never relaxes it.
 */
function approverAuthenticationSatisfies(
  requested: { acrValues?: string; maxAge?: string; forceFreshLogin?: boolean },
  achieved: { acr?: string; authTime?: number },
  nowEpochSeconds: number,
): boolean {
  const acrValues = requested.acrValues?.split(" ").filter(Boolean);
  if (acrValues && acrValues.length > 0) {
    if (!achieved.acr || !acrValues.includes(achieved.acr)) return false;
  }
  // `forceFreshLogin` recovers `max_age=0` after oidc-provider's own
  // check_max_age middleware clears `params.max_age` and translates it to
  // `prompt=login` (its literal max_age=0-to-prompt=login rule) before this
  // handler ever sees it: both signals demand the freshest possible
  // authentication, so both are treated as an effective max_age of 0.
  const maxAge = requested.forceFreshLogin
    ? 0
    : requested.maxAge !== undefined
      ? Number(requested.maxAge)
      : undefined;
  if (maxAge !== undefined) {
    if (!Number.isFinite(maxAge) || achieved.authTime === undefined) return false;
    if (nowEpochSeconds - achieved.authTime > maxAge) return false;
  }
  return true;
}

/**
 * @spec mission#approval-event (step 7) (#916) — the provider grant identity
 * of the approval decided on interaction `uid`: one grant per interaction, so
 * a repeated or concurrent decision names the same grant (oidc-provider keeps
 * a supplied `jti`, and its adapter's upsert overwrites the same id).
 */
function approvalGrantId(uid: string): string {
  return createHash("sha256").update(`mission-approval-grant:${uid}`).digest("base64url");
}

/**
 * @spec mission#approval-commit (#1721, D845): how a direct approval decision
 * completes the authorization request on an intake or commit refusal. A
 * requested ceiling that passed while the approval was pending, whether the
 * decision's re-validation or the commit's own atomic check finds it, is
 * `access_denied`, with no Mission and no code; every other refusal keeps
 * its mapped code.
 */
function decisionRefusal(e: IntentError): { error: string; error_description: string } {
  return { error: e instanceof ExpiryPassedError ? "access_denied" : e.code, error_description: e.message };
}

/**
 * @spec request-provenance#replay (#939 slice 2a-2, D1119 Q1): the accepted
 * submission an interaction is a later step of: the pushed authorization
 * request it began from (oidc-provider keeps its `jti` as `parJti`). A
 * device interaction names none, so a type that relies on an acceptance
 * record is verified there, and refuses.
 */
export function acceptedPushedSubmission(details: {
  parJti?: unknown;
  deviceCode?: unknown;
}): { accepted?: { ref: string } } {
  return details.deviceCode === undefined && typeof details.parJti === "string"
    ? { accepted: { ref: `par:${details.parJti}` } }
    : {};
}

/**
 * @spec device-authorization#outcomes: the `denied` outcome. The next poll
 * receives `access_denied`, or `invalid_scope` where the OAuth binding
 * assigns it (an `openid` request whose Approver is not the Subject). The
 * session is claimed for the write, so it never races a committing approval;
 * `claimed` says the caller already holds that claim. The claim is released
 * either way.
 */
async function endDeviceSessionRefused(
  provider: Provider,
  ctx: KoaCtx,
  details: Awaited<ReturnType<Provider["interactionDetails"]>>,
  jti: string,
  result: Record<string, unknown>,
  claimed: boolean,
): Promise<void> {
  const notPending = () => {
    ctx.status = 400;
    ctx.body = { error: "invalid_request", error_description: "the device authorization session is no longer pending" };
  };
  if (!claimed && !claimDeviceDecision(jti)) {
    notPending();
    return;
  }
  try {
    const current = await loadDeviceSession(provider, jti);
    if (!devicePending(current)) {
      notPending();
      return;
    }
    current.error = result.error === "invalid_scope" ? "invalid_scope" : "access_denied";
    current.errorDescription = typeof result.error_description === "string" ? result.error_description : undefined;
    await current.save();
    await details.destroy();
    ctx.status = 200;
    ctx.set("content-type", "text/html; charset=utf-8");
    ctx.body = deviceDecisionPage("denied");
  } finally {
    releaseDeviceDecision(jti);
  }
}

/**
 * @spec mission#approval-authentication (#826): completes the authorization
 * request with `result`. An `isolated` completion, a refusal or a denial as
 * much as a success, is marked for the isolated-resume middleware and detached
 * from the session this user agent held when the interaction began, so its
 * resume neither reads nor refreshes that session. The detachment is needed
 * because oidc-provider's resume compares the interaction's session with its
 * own before it handles an error result, and this resume runs without the
 * user agent's session.
 *
 * @spec mission-base#approval (#2095): a completion `decide()` makes carries
 * the `decision` it completes, so the resume records the authorization
 * response for a repeat of that decision (decision-outcome.ts).
 */
async function completeAuthorization(
  provider: Provider,
  ctx: KoaCtx,
  details: Awaited<ReturnType<Provider["interactionDetails"]>>,
  isolated: boolean,
  result: Record<string, unknown>,
  decision?: DecisionRecord,
): Promise<void> {
  if (isolated && details.session?.uid) {
    delete (details.session as { uid?: string }).uid;
    await details.save(Math.max(1, (details.exp ?? 0) - Math.floor(Date.now() / 1000)));
  }
  const decided = decision ? { ...result, [DECISION_RESULT]: decision } : result;
  await provider.interactionFinished(ctx.req, ctx.res, isolated ? { ...decided, [HEADLESS_APPROVAL_RESULT]: true } : decided);
}

async function decide(
  provider: Provider,
  opts: AdapterOptions,
  ctx: KoaCtx,
  body: Record<string, unknown>,
  principal: ApprovalPrincipal,
  /** The Approver authenticated in this user agent (a trusted browser
   *  session), not through a headless approval service. */
  interactive: boolean,
  /** @spec mission#approval-context-changes (#1446): the principal key its rendering was bound to. */
  principalKey: string | undefined,
  /** @spec mission-base#approval (#2095): the headless approval service that authenticated this decision. */
  service?: string,
) {
  const details = await provider.interactionDetails(ctx.req, ctx.res);
  if (details.uid !== ctx.path.split("/")[2]) {
    ctx.status = 400;
    ctx.body = { error: "invalid_request" };
    return;
  }
  const params = details.params as Record<string, unknown>;
  // @spec deferred-approval#front-channel: a request that opted in to
  // deferral completes into the deferred state, never through a decision on
  // its front-channel interaction, so every code it yields is a
  // pending-request code the token endpoint holds to the substrate's rules.
  if (
    capabilityEnabled(opts, "deferred-approval") &&
    opts.missionApprovalDeferrals &&
    (details as { deviceCode?: string }).deviceCode === undefined &&
    requestsDeferral(params.completion_mode)
  ) {
    ctx.status = 400;
    ctx.body = { error: "invalid_request", error_description: "a deferred Mission approval is not decided on this interaction" };
    return;
  }
  // @spec device-authorization#approval (#1202): an interaction a verified
  // `user_code` started is a `direct` approval event on the verification user
  // agent. It decides only for an Approver authenticated there, only while
  // the session is pending, and approves only with both confirmations of the
  // displayed `user_code`. Its outcome lands on the device code, never on a
  // redirect: approval makes the `device_code` redeemable, and a decline or a
  // refusal that creates no Mission ends the session `denied`.
  const deviceJti = (details as { deviceCode?: string }).deviceCode;
  let deviceClaimed = false;
  const devicePendingRefusal = () => {
    ctx.status = 400;
    ctx.body = { error: "invalid_request", error_description: "the device authorization session is no longer pending" };
  };
  if (deviceJti) {
    if (!interactive) {
      ctx.status = 401;
      ctx.body = { error: "unauthorized", error_description: "a device approval is made on the verification user agent" };
      return;
    }
    if (!devicePending(await loadDeviceSession(provider, deviceJti))) {
      devicePendingRefusal();
      return;
    }
    if (body.decision === "approve" && (body.confirm_user_code !== true || body.confirm_started !== true)) {
      ctx.status = 400;
      ctx.body = {
        error: "invalid_request",
        error_description: "confirm that the code matches the requesting client's and that you started this request",
      };
      return;
    }
  }
  // @spec device-authorization#outcomes: the `denied` outcome. The next poll
  // receives `access_denied`, or `invalid_scope` where the OAuth binding
  // assigns it (an `openid` request whose Approver is not the Subject). The
  // session is claimed for the write, so it never races a committing approval.
  const finishDevice = async (jti: string, result: Record<string, unknown>) => {
    try {
      await endDeviceSessionRefused(provider, ctx, details, jti, result, deviceClaimed);
    } finally {
      deviceClaimed = false;
    }
  };
  // @spec mission#approval-authentication (#826): a browser approval in a
  // user agent whose provider session belongs to another account completes
  // isolated, as a headless approval does. Otherwise its resume meets
  // oidc-provider's account switch (the logout confirmation): that session
  // is saved with logout state and its cookie sent again, and no code is
  // issued, so the held decision never commits. The Approver's own session, or none,
  // keeps the ordinary browser completion.
  const sessionAccount = details.session?.accountId;
  const isolated = !interactive || (sessionAccount !== undefined && sessionAccount !== principal.sub);
  // Every isolated completion, a refusal or a denial as much as a success, is
  // marked for the isolated-resume middleware and detached from the session
  // this user agent held when the interaction began, so its resume neither
  // reads nor refreshes that session. The detachment is needed because
  // oidc-provider's resume compares the interaction's session with its own
  // before it handles an error result, and this resume runs without the user
  // agent's session.
  // @spec mission-base#approval (#2095): the decision this request makes,
  // the Approver and Subject it is made by, and the channel the Approver
  // authenticated on, as the resume records them.
  const decisionRecord: DecisionRecord = {
    decision: body.decision === "approve" ? "approve" : "deny",
    approver: { iss: opts.issuer, sub: principal.sub },
    subject: { iss: opts.issuer, sub: principal.subject ?? principal.sub },
    channel: interactive ? "interactive" : "service",
  };
  // @spec mission-base#approval, commitments#approval-event (#2095): the
  // first decision on an interaction is final (decisionStanding). It is
  // checked on the interaction as this decision read it, and read again
  // before this decision's first write: before its reservation, and in the
  // interaction's section (withinInteractionSection) that writes the
  // interaction result. A contrary or mismatched decision is refused as an
  // unknown interaction is: the route's recovery answers it 400
  // `invalid_request`, as after the resume, a resume landing meanwhile
  // included. A repeat of a decision completed as a refusal decides nothing
  // again and writes nothing: it receives the redirect to the resume the
  // first received. A held approval's retry proceeds. The device path keeps
  // its own pending-session check.
  const standing = (interaction: { result?: unknown } | undefined) =>
    deviceJti ? "open" : decisionStanding(interaction, decisionRecord);
  const unknownInteraction = () => new errors.SessionNotFound("interaction session not found");
  /** The redirect to the resume, as oidc-provider's interactionFinished answers it. */
  const answerAsFirst = (interaction: { returnTo: string }) => {
    ctx.res.statusCode = 303;
    ctx.res.setHeader("Location", interaction.returnTo);
    ctx.res.setHeader("Content-Length", "0");
    ctx.res.end();
  };
  const asRead = standing(details);
  if (asRead === "refused") throw unknownInteraction();
  if (asRead === "answered") {
    answerAsFirst(details);
    return;
  }
  /**
   * Complete the interaction with `result`, in its section, on the
   * interaction as stored now: `derivedDetails` (an Intent-only approval's
   * marked authorization_details) are saved onto it there, never onto the
   * interaction as this decision first read it.
   */
  const finish = async (result: Record<string, unknown>, derivedDetails?: string) => {
    if (deviceJti) {
      await finishDevice(deviceJti, result);
      return;
    }
    await withinInteractionSection(provider, details.uid, async () => {
      const current = await provider.Interaction.find(details.uid);
      if (!current) throw unknownInteraction();
      const now = standing(current);
      if (now === "refused") throw unknownInteraction();
      if (now === "answered") {
        answerAsFirst(current);
        return;
      }
      if (derivedDetails !== undefined) {
        current.params.authorization_details = derivedDetails;
        current.params[DERIVED_AUTHORIZATION_DETAILS_MARKER] = true;
        await current.save(Math.max(1, (current.exp ?? 0) - Math.floor(Date.now() / 1000)));
      }
      await completeAuthorization(provider, ctx, current, isolated, result, decisionRecord);
    });
  };
  // @spec mission#grant-binding-resolution (#1259): no Mission approval is
  // pending on an interaction for a request carrying no `mission_intent`, so a
  // decision on it finishes refused, as its render does.
  // @spec mission-base#requesting (#2095, D1415): nor `mission_expires_in`,
  // where the configuration accepts a base-only Mission request.
  if (!missionRequested(layersOf(opts), params)) {
    await finish(ORDINARY_REQUEST_REFUSAL);
    return;
  }
  // @spec mission#submission-via-par — re-parse the pushed Submission envelope;
  // approval and intent_hash cover exactly the semantic `intent`.
  // @spec mission#approval-event (step 4), mission#error-mapping (#1610): a
  // requested ceiling that passed while the approval pends completes the
  // request with its refusal, as the commit's own expiry check does when it
  // passes during the commit, before anything is written and never a 500.
  // Both complete `access_denied` (@spec mission#approval-commit, #1721).
  let submission: MissionRequestContent;
  try {
    submission = readMissionRequest(opts.kernel, layersOf(opts), params);
  } catch (e) {
    if (e instanceof IntentError) {
      await finish(decisionRefusal(e));
      return;
    }
    throw e;
  }
  const intent = submission.intent;
  // @spec mission#intent-submission-evidence — STAGE-2 verification re-runs at
  // the DECISION over the interaction's immutable pushed parameters (the same
  // TOCTOU rule as the proposal/derivation re-computation below): the facts
  // recorded on the Mission are the ones verified in the approved context, and
  // evidence that expired between rendering and decision refuses here.
  let submissionEvidence: Awaited<ReturnType<typeof opts.kernel.verifySubmissionEvidence>>;
  try {
    // @spec mission-base#requesting (#2095, D1415): a base-only request has no
    // Submission envelope, so no evidence; its intake refused a client that
    // requires evidence.
    submissionEvidence = intent === undefined ? [] : await opts.kernel.verifySubmissionEvidence({
      intent,
      ...(submission.evidence ? { evidence: submission.evidence } : {}),
      presenter: { clientId: String(params.client_id ?? "") },
      required: requiredEvidenceTypesFor(
        opts,
        opts.clients.find((c) => c.client_id === params.client_id),
      ),
      requestContext: { carrier: deviceJti ? "device-authorization" : "par" },
      // @spec request-provenance#replay (#939 slice 2a-2): a later step of
      // the pushed submission this interaction began from.
      ...acceptedPushedSubmission(details),
    });
  } catch (e) {
    if (e instanceof IntentError) {
      ctx.status = 400;
      ctx.body = { error: e.code, error_description: e.message };
      return;
    }
    throw e;
  }
  // @spec mission#authority-proposal, mission#integrity-anchors (TOCTOU) — the
  // task and the proposal are re-read from the interaction's pushed parameters
  // (immutable for the life of the interaction uid) and the Authority Set is
  // re-derived HERE, at the decision: kernel.approve() then computes all three
  // commitments (intent_hash, proposal_hash, authority_hash) together over
  // exactly this context, so a change to any of task, proposal, or derived set
  // between rendering and decision is a NEW interaction context and recomputes
  // every anchor.
  // A proposed contract no longer current since the push (#1610) refuses the
  // same way, as a derivation refusal does.
  const proposalRaw = clientProposalParam(params);
  let proposedAuthority: AuthorityEntry[] | undefined;
  try {
    proposedAuthority =
      proposalRaw !== undefined
        ? opts.kernel.validateProposal(proposalRaw, intent?.target_resources)
        : undefined;
  } catch (e) {
    if (e instanceof IntentError) {
      await finish(decisionRefusal(e));
      return;
    }
    throw e;
  }
  // @spec mission#approval-event (step 2), mission#approval-authentication
  // (#826): the Subject is the one the authenticated approval surface
  // selected, or the Approver for a self-approval; never `login_hint`, which
  // concerns the Approver. An approval for another principal still needs the
  // Approver's local approve-for authorization.
  // @spec approval-ceremony#principals, approval-ceremony#errors (#2095): a
  // decision by an Approver not authorized for the Subject is refused. The
  // refusal completes the authorization request `access_denied`, as a
  // decline does, and creates no Mission, code or grant.
  const approver = principal.sub;
  const subject = principal.subject ?? approver;
  if (!opts.knownSubjects.has(subject) || (subject !== approver && !opts.approverApprovesFor.get(approver)?.has(subject))) {
    await finish({
      error: "access_denied",
      error_description: "the Approver is not authorized to approve for the selected Subject",
    });
    return;
  }

  if (body.decision !== "approve") {
    await finish({
      error: "access_denied",
      error_description: "approver denied the mission",
    });
    return;
  }

  // @spec mission#approval-authentication (#826): `openid` asks for an ID
  // Token about the End-User this interaction authenticates, the Approver.
  // Refused `invalid_scope` before anything is created when the Approver is
  // not the Subject (issuer-qualified principals compared), and when no
  // End-User authentication stays in this user agent: a headless approval
  // service's credential is not an interactive login, and an isolated
  // browser approval keeps no session for the Approver here.
  const requestedScope = splitScope(params.scope);
  if (requestedScope.oidc.includes("openid")) {
    const approverPrincipal = { iss: opts.issuer, sub: approver };
    const subjectPrincipal = { iss: opts.issuer, sub: subject };
    const samePrincipal =
      approverPrincipal.iss === subjectPrincipal.iss && approverPrincipal.sub === subjectPrincipal.sub;
    if (!samePrincipal || isolated) {
      await finish({
        error: "invalid_scope",
        error_description: !samePrincipal
          ? "openid is unavailable when the Approver is not the Mission's Subject"
          : !interactive
            ? "openid requires an End-User authenticated in this user agent; a headless approval is not one"
            : "openid requires an End-User whose session this user agent keeps; it holds another account's session",
      });
      return;
    }
  }

  // @spec mission#approval-authentication — the client's requested
  // `acr_values`/`max_age` (standard OIDC authorization-request params;
  // oidc-provider parses them unconditionally, no extraParams registration
  // needed) describe the Approver's authentication, never the Subject's. This
  // resolution surface supplies the achieved context from its independent
  // login or scoped service-principal registration, never from decide input.
  const achievedAcr = principal.acr;
  const achievedAuthTime = principal.auth_time;
  const requestedPrompts = typeof params.prompt === "string" ? params.prompt.split(" ") : [];
  // Run at the decision and again at a held decision's commit (#1863, D1001),
  // on the AS's clock at each instant.
  const clientAuthenticationSatisfied = (): boolean =>
    approverAuthenticationSatisfies(
      {
        ...(typeof params.acr_values === "string" ? { acrValues: params.acr_values } : {}),
        ...(typeof params.max_age === "string" ? { maxAge: params.max_age } : {}),
        // oidc-provider's check_max_age middleware already translated a
        // literal max_age=0 to prompt=login and cleared params.max_age.
        ...(params.max_age === undefined && requestedPrompts.includes("login")
          ? { forceFreshLogin: true }
          : {}),
      },
      { ...(achievedAcr ? { acr: achievedAcr } : {}), ...(achievedAuthTime !== undefined ? { authTime: achievedAuthTime } : {}) },
      Math.floor(opts.kernel.nowDate().getTime() / 1000),
    );
  if (!clientAuthenticationSatisfied()) {
    await finish({
      error: "access_denied",
      error_description: "approver authentication did not satisfy the requested acr_values/max_age",
    });
    return;
  }

  // @spec mission#error-mapping — a derivation refusal at the approval
  // decision is an authorization-decision outcome ({{error-mapping}}'s row for
  // this surface), completed through the pending front-channel authorization
  // request exactly like the "approver declined" branch above:
  // `invalid_authorization_details` when the client submitted a proposal that
  // yields nothing, `access_denied` when configured-mapping mode (no
  // proposal) yields nothing.
  const scopeKey = requestedScopeKey(opts.scopeProjection, params, intent);
  // @spec mission#approval-event (step 7), mission#approval-context-changes
  // (#1446, D583): a retry of a decision already committed on this interaction
  // recovers it (commitApproval below) over the committed set, never over one
  // re-derived from inputs that may have changed since the commit.
  const approvalEventId = `apev_${details.uid}`;
  const committedEarlier = opts.kernel.findByApprovalEvent(approvalEventId);
  let authority: ReturnType<typeof opts.kernel.derive>;
  if (committedEarlier) {
    authority = opts.kernel.effectiveAuthoritySet(committedEarlier);
  } else {
    try {
      // @spec capability-binding#capability-approval (#1447, D584): the bound
      // candidate, as the rendering bound it; a changed binding is a changed
      // derived set, and the scope check below projects this candidate.
      authority = opts.kernel.resolveFreshCapabilities(opts.kernel.derive(intent, proposedAuthority, scopeKey));
    } catch (e) {
      if (e instanceof IntentError) {
        await finish(decisionRefusal(e));
        return;
      }
      throw e;
    }
  }
  // Governance (D37): write-bearing missions require subject != approver
  // with the approver role; read-only may self-approve.
  // @spec approval-ceremony#principals, approval-ceremony#errors (#2095): an
  // Approver this policy does not authorize is refused `access_denied`
  // through the authorization response, and nothing is created.
  // An entry naming no action, its `actions` absent (which RFC 9396 permits)
  // or empty, may write (Stage 3 W1a review, D1435).
  if (writeSeparationOf(opts)(approver, [subject], authority)) {
    await finish({ error: "access_denied", error_description: "write-bearing missions require a distinct approver" });
    return;
  }

  // @spec progressive#progressive-authorization: the authority ceiling and
  // drawdown policy the Approver consented on this approval surface, read only
  // where the deployment selects Progressive authorization. Its entries and
  // its drawdown policy are validated here, before any write: a malformed
  // ceiling, or a drawdown policy this issuer does not hold at that version,
  // refuses `invalid_request`.
  const ceiling = opts.progressive ? ceilingConsentOf(body) : undefined;
  let ceilingEntries: AuthorityEntry[] = [];
  if (ceiling) {
    try {
      ceilingEntries = consentedCeilingEntries(ceiling);
      opts.kernel.assertDrawdownPolicyHeld(ceiling);
    } catch (e) {
      if (e instanceof IntentError) {
        await finish(decisionRefusal(e));
        return;
      }
      throw e;
    }
  }
  // Governance (D37, D1494): a drawdown later grants the consented ceiling's
  // authority with no Approver, so the rule reads the ceiling with the derived
  // set, as the direct approval rule does. Checked before the offer is
  // matched, so this refusal is the same whichever rendering offered it.
  if (ceiling && writeSeparationOf(opts)(approver, [subject], [...authority, ...ceilingEntries])) {
    await finish({ error: "access_denied", error_description: "write-bearing missions require a distinct approver" });
    return;
  }
  // @spec progressive#progressive-authorization (#1017): the consent disclosure
  // renders the ceiling, so the decision consents only exactly the ceiling and
  // drawdown policy this interaction's approval page rendered, as retained at
  // that rendering. With no rendering there is nothing to consent.
  if (ceiling) {
    const offered = !deviceJti ? renderedOffer(provider, details.uid) : undefined;
    if (!consentsOffer(ceiling, offered)) {
      await finish({
        error: "invalid_request",
        error_description: "the decision consents a ceiling the approval page did not render",
      });
      return;
    }
  }

  // @spec mission#approval-authentication (#826, D425): the published
  // approval-authentication floor over the complete derived Authority Set,
  // after derivation and before any Mission, Grant or code exists. Both it and
  // the client's requested strength (checked above) must hold: an absent or
  // weaker request never relaxes the floor. The achieved context is the
  // approval surface's, never the request's.
  // @spec progressive#progressive-authorization (#1255): a consented ceiling
  // is classified with the derived set. A drawdown later grants its authority
  // under this consent's `consent_principal` and `approved_at`, with no
  // Approver authenticating, so the consent itself meets the floor for
  // everything the ceiling admits.
  const floor = evaluateApprovalFloor(
    opts.approvalFloor,
    [...authority, ...ceilingEntries],
    { acr: principal.acr, auth_time: principal.auth_time },
    { interactive, nowSeconds: Math.floor(opts.kernel.nowDate().getTime() / 1000) },
  );
  if (floor.outcome === "refused") {
    await finish({ error: "access_denied", error_description: floor.reason });
    return;
  }

  // @spec derivation-limits#approval-rendering, child-delegation#subtree-rendering
  // (#1119): an approval consents to each delegable entry's policy-created
  // children only with that entry's per-child rule and maximum disclosed. While
  // one cannot be disclosed (its committed policy is not held at its digest, or
  // states a malformed maximum), the approval is refused, before anything is
  // written, so restoring the policy later enables no child grant the Approver
  // never saw; a fresh approval discloses it. A retry of a committed decision
  // recovers it instead.
  // Only where the deployment implements Derivation Limits, which owns the
  // per-child figure (#2018). @spec derivation-limits#approval-rendering
  // (#2040): a consented ceiling's delegable entries the same way.
  if (capabilityEnabled(opts, "derivation-limits") && !opts.kernel.findByApprovalEvent(`apev_${details.uid}`)) {
    const undisclosed = undisclosedChildGrant([...authority, ...ceilingEntries], (ref) =>
      verifiedActivationPolicy(opts.issuer, opts.kernel.activationPolicies(), ref),
    );
    if (undisclosed) {
      await finish({ error: "access_denied", error_description: undisclosed });
      return;
    }
  }

  // @spec mission#scope-projection, mission#error-mapping — the requested
  // `scope` check at the authorization decision, before any Mission exists:
  // under a trusted mapping, a requested resource value the derived authority
  // cannot make a safe projection of refuses `invalid_scope` through the
  // pending authorization request. An unknown mapping or a target with no
  // safe projection is left to the token endpoint, which refuses it
  // `invalid_target` (the mapping error takes precedence).
  const audience = typeof params.resource === "string" ? params.resource : authority[0]?.resource;
  if (requestedScope.resource.length && audience) {
    const outcome = projectScope({
      mapping: opts.scopeProjection,
      audiences: [audience],
      entries: authority,
      projectionDeclared: (type) => opts.kernel.projectionDeclared(type),
      requested: { values: requestedScope.resource, explicit: true },
    });
    if (outcome.outcome === "refuse" && outcome.error === "invalid_scope") {
      await finish({
        error: "invalid_scope",
        error_description: outcome.reason,
      });
      return;
    }
  }

  // @spec mission#approval-event (step 3), mission#error-mapping — the five
  // authority-source gates run inside `approve()`, before any anchor is
  // computed and before the record is created. Every refusal is an
  // authorization-decision outcome, so it completes through the pending
  // front-channel authorization request as `access_denied`, exactly like the
  // "approver declined" and derivation-refusal branches above.
  // @spec mission#approval-event (step 4) — the creation commit re-checks the
  // effective expiry atomically. Submission acceptance did not freeze time, so a
  // requested ceiling that passes while the approval is pending refuses HERE and
  // creates no Mission. Mapped like the derivation refusal above: the
  // interaction finishes with the error, never a 500. On the browser path the
  // commit runs when the authorization code is saved (#1863), and refuses the
  // same way, as an `access_denied` authorization response.
  //
  // @spec mission#approval-event (step 7) (#916, #1863): the order of
  // writes. The approval is prepared first, so every refusal (above, and in
  // `prepareApproval`) happens before anything is written; a consented
  // ceiling's entries, its drawdown policy and their floor are checked above.
  // The commit revalidates the prepared authority source and mints the
  // drawdown policy reference again at its creation instant, so a source or
  // policy change after these checks refuses after the grant save. The
  // provider grant is saved next, under an identity derived from this
  // interaction. On the browser path that grant is first classified as a held
  // approval grant (Mission-bound for good, so it never passes as an ordinary
  // grant), and the decision is HELD rather than committed: the record commits
  // already bound to the grant when the resume request saves the grant's
  // authorization code, in one synchronous turn with the final checks
  // (approval-hold.ts). A failure before then leaves no Mission and no
  // redeemable code; a failure in this request leaves a classified, inert
  // grant that a retry overwrites. On the device path the record commits
  // here, bound to the grant, and the device code is activated after it
  // (#1202). A repeated or concurrent decision on this interaction names the
  // same grant and the same approval event, so it replaces the hold or
  // recovers the one binding instead of creating another.
  // @spec mission#approval-context-changes (#1446, D583): an approval rests on
  // the rendering its Approver was shown. The decision names that rendering's
  // revision, the latest made to this principal for this client; the context
  // is then re-established and compared with the one rendered. A change to the
  // task, the proposal, the derived set, the authority source, the effective
  // `expires_at`, or a policy input (even one that leaves every anchor equal)
  // creates nothing and asks for a fresh decision on the page rendered again.
  // The rendered expiry is the one committed while the current inputs admit
  // it, so a lifetime measured from the decision never moves it later. A
  // refusal above, for a context that no longer admits approval, takes
  // precedence.
  const formPost = (ctx.get("content-type") ?? "").includes("application/x-www-form-urlencoded");
  const askToReview = (error: "rendering_required" | "approval_context_changed", description: string, changed?: string[]) => {
    ctx.set("cache-control", "no-store");
    if (formPost) {
      ctx.status = 303;
      ctx.set("location", `/interaction/${encodeURIComponent(details.uid)}${error === "approval_context_changed" ? "?changed=1" : ""}`);
      ctx.body = "";
      return;
    }
    ctx.status = 409;
    ctx.body = { error, error_description: description, ...(changed ? { changed } : {}) };
  };
  const currentContext = (derived: readonly AuthorityEntry[], held: RenderRevision) =>
    approvalContext({
      kernel: opts.kernel,
      issuer: opts.issuer,
      ...(intent !== undefined ? { intent } : {}),
      proposal: proposedAuthority,
      authority: derived,
      clientId: String(params.client_id),
      subject,
      scopeProjection: opts.scopeProjection,
      expiresAt: decisionExpiry(opts.kernel, intent?.expires_at, held.context.expires_at, lifetimeCeiling(params)),
      ...(submissionEvidence ? { submissionEvidence } : {}),
    });
  let rendered: RenderRevision | undefined;
  if (!committedEarlier) {
    rendered = principalKey ? currentRenderRevision(provider, details.uid, principalKey) : undefined;
    if (
      !rendered ||
      typeof body.render_revision !== "string" ||
      body.render_revision !== rendered.revision ||
      rendered.clientId !== String(params.client_id)
    ) {
      askToReview("rendering_required", "approve the latest rendering of this request made to you; it was not rendered, or was rendered again");
      return;
    }
    let current: ReturnType<typeof approvalContext>;
    try {
      current = currentContext(authority, rendered);
    } catch (e) {
      if (e instanceof IntentError) {
        await finish(decisionRefusal(e));
        return;
      }
      throw e;
    }
    if (current.commitment !== rendered.commitment) {
      retireRenderRevision(provider, details.uid, principalKey as string, rendered.revision);
      askToReview(
        "approval_context_changed",
        "the request changed since it was rendered; review it again",
        changedParts(rendered.context, current.context),
      );
      return;
    }
  }
  // @spec mission-base#lineage, mission-base#lifecycle (#2095, D1409,
  // D1411): a client that can be given no renewal form gets no Mission. The
  // commit decides the form again, from the same registrations and policy
  // (kernel.approve), and records it with the Mission; it is never read from
  // a registration again.
  if (!opts.kernel.renewalFor(String(params.client_id)) && !committedEarlier) {
    await finish({
      error: "unauthorized_client",
      error_description: "this client receives no refresh token and cannot end a Mission at the Mission Record endpoint",
    });
    return;
  }
  const grantId = approvalGrantId(details.uid);
  const approveInput: ApproveInput = {
    // @spec intent#record (#2095, D1415): the submitted Intent only; a
    // base-only request supplies none, and nothing builds one for it.
    ...(intent !== undefined ? { intent } : {}),
    ...(proposedAuthority ? { proposedAuthority } : {}),
    ...(scopeKey ? { requestedScope: scopeKey } : {}),
    ...(ceiling ? { ceiling } : {}),
    // @spec mission#intent-submission-evidence — the verified facts land on
    // the Mission Record (outside all anchors), request-derived, never
    // fabricated downstream.
    ...(submissionEvidence?.length ? { submissionEvidence } : {}),
    subject: { iss: opts.issuer, sub: subject },
    approver: { iss: opts.issuer, sub: approver },
    // @spec approval-governance#assertion-authority (#1470): the approval
    // surface's verified authentication, read where direct approvals are
    // recorded; never the request's acr_values or max_age.
    authentication: { acr: principal.acr, auth_time: principal.auth_time, interactive },
    // @spec mission-base#approval (#2095): what decided a headless approval,
    // kept with the Mission; the record names only the Approver and Subject.
    ...(interactive || service === undefined ? {} : { decisionService: service }),
    clientId: String(params.client_id),
    approvalEventId,
    ...lifetimeCeiling(params),
    ...(rendered ? { renderedExpiresAt: rendered.context.expires_at } : {}),
  };

  // @spec mission#approval-context-changes (#1446, D583): whether the context
  // or the prepared candidate changed since `held` was rendered: the changed
  // parts, or undefined. Synchronous, so a caller can commit with nothing
  // awaited after it. Throws what source resolution throws (an IntentError).
  const contextChange = (held: RenderRevision, preparedSet: readonly AuthorityEntry[]): string[] | undefined => {
    const now = currentContext(opts.kernel.resolveFreshCapabilities(opts.kernel.derive(intent, proposedAuthority, scopeKey)), held);
    const again = opts.kernel.prepareApproval(approveInput);
    if (now.commitment !== held.commitment) return changedParts(held.context, now.context);
    if (candidateHash(opts.issuer, again.authoritySet) !== candidateHash(opts.issuer, preparedSet)) return ["authority_hash"];
    return undefined;
  };
  // @spec mission#approval-event (step 7) (#1863, D1001): the final checks a
  // held decision runs again at its commit, when its authorization code is
  // saved, with nothing awaited before the commit: the context its rendering
  // showed (#1446), the client's requested `acr_values`/`max_age` (max_age=0
  // included, through its prompt=login translation), and the
  // approval-authentication floor at that instant (#826). The Approver's own
  // checks and, where direct approvals are recorded, the rule and its floor run
  // inside `kernel.approve`. Any refusal is an IntentError, which completes
  // `access_denied`.
  const finalChecks = (held: RenderRevision, preparedSet: readonly AuthorityEntry[]) => (): void => {
    if (contextChange(held, preparedSet)) {
      throw new IntentError("access_denied", "the request changed after it was approved; no Mission was created");
    }
    if (!clientAuthenticationSatisfied()) {
      throw new IntentError(
        "access_denied",
        "approver authentication no longer satisfies the requested acr_values/max_age; no Mission was created",
      );
    }
    const atCommit = evaluateApprovalFloor(
      opts.approvalFloor,
      [...authority, ...ceilingEntries],
      { acr: principal.acr, auth_time: principal.auth_time },
      { interactive, nowSeconds: Math.floor(opts.kernel.nowDate().getTime() / 1000) },
    );
    if (atCommit.outcome === "refused") throw new IntentError("access_denied", atCommit.reason);
  };
  const holds = approvalHoldsOf(provider);
  // @spec device-authorization#session-binding (#1202): whether the device
  // path's client is public, read from the AS-held registration before the
  // approval's writes, so the check in `commitApproval` awaits nothing. A
  // client the AS cannot find counts as public.
  const devicePublicClient = deviceJti
    ? !deviceClientView({
        clientId: String(params.client_id),
        clientAuthMethod: (await provider.Client.find(String(params.client_id)))?.clientAuthMethod,
      }).authenticated
    : false;

  // The approval's writes, shared by the browser and device paths: the retry
  // check, the prepared approval, the reservation and the provider grant, in
  // the order above; then `commit` (the device path) commits the record bound
  // to the grant, and `hold` (the browser path) holds the decision for its
  // authorization code's save (#1863). It returns undefined when it has
  // already answered the request (a refusal or an `approval_forbidden`),
  // having written nothing a retry cannot overwrite. It runs alone on its
  // approval event, cleanup included (serializeApprovalEvent), as the code
  // save's commit does, and reads the event afresh once its turn comes: a
  // decision that waited recovers a commit made meanwhile, and never writes
  // over or destroys that commit's grant.
  const commitApproval = (mode: "commit" | "hold"): Promise<
    { record: MissionRecord | undefined; effective: ReturnType<typeof opts.kernel.effectiveAuthoritySet> } | undefined
  > => serializeApprovalEvent(provider, approvalEventId, async () => {
    if (!deviceJti) {
      const fresh = await withinInteractionSection(provider, details.uid, () => provider.Interaction.find(details.uid));
      const now = standing(fresh);
      if (now === "refused") throw unknownInteraction();
      if (now === "answered" && fresh) {
        answerAsFirst(fresh);
        return undefined;
      }
    }
    const existing = opts.kernel.findByApprovalEvent(approvalEventId);
    // A retry recovers the committed approval only when it is the same decision:
    // the same Approver, Subject and client as the committed record. Anything
    // else is refused before the grant is touched, so a retry can neither
    // rewrite the committed approval's grant nor complete its code under
    // another login.
    if (
      existing &&
      (existing.approval_basis.consent_principal?.sub !== approver ||
        existing.subject.sub !== subject ||
        existing.client_id !== String(params.client_id))
    ) {
      ctx.status = 403;
      ctx.body = {
        error: "approval_forbidden",
        error_description: "this interaction's approval is already committed for another Approver, Subject or client",
      };
      return undefined;
    }
    let prepared: PreparedApproval | undefined;
    if (!existing) {
      try {
        prepared = opts.kernel.prepareApproval(approveInput);
      } catch (e) {
        if (e instanceof IntentError) {
          await finish(decisionRefusal(e));
          return undefined;
        }
        throw e;
      }
      // @spec device-authorization#session-binding (#1202): a public client's
      // `client_id` cannot establish a `service_owned` authority source for
      // that client. The decision creates no Mission, and the session ends
      // `denied`, so its next poll receives `access_denied`.
      if (devicePublicClient && prepared.resolvedSource.provenance.type === "service_owned") {
        await finish(
          decisionRefusal(
            new IntentError(
              "access_denied",
              "a public client's client_id cannot establish a service_owned authority source; no Mission was created",
            ),
          ),
        );
        return undefined;
      }
    }
    // The interaction's approval is reserved for this decision before the
    // asynchronous grant save, with no await since the checks above: the first
    // decision to reserve names the Approver, Subject, client and grant, and a
    // concurrent decision that differs is refused here, so the committed Mission
    // and its provider grant always agree on who approved.
    if (
      !opts.kernel.reserveApproval({
        approvalEventId,
        approver: approveInput.approver,
        subject: approveInput.subject,
        clientId: approveInput.clientId,
        grantId,
      })
    ) {
      ctx.status = 403;
      ctx.body = {
        error: "approval_forbidden",
        error_description: "this interaction's approval is reserved for another Approver, Subject or client",
      };
      return undefined;
    }

    // @spec mission#approval-event (step 7), mission#grant-binding-resolution
    // (#1863, D1001): a held decision's grant is classified as Mission-bound
    // before it is first saved, so it is never reusable as an ordinary grant,
    // whatever becomes of the decision.
    if (mode === "hold" && !existing) {
      opts.kernel.missionBoundGrants.recordHeldApproval({ grantId, approvalEventId });
    }
    // @spec mission#mission-bound-tokens (#2095): the grant lives as long as
    // the Mission (missionGrantExp). A retry's Mission is committed; a
    // new decision's commits at the latest when this interaction ends (a
    // hold lasts no longer), so the expiry resolved as of then is no earlier
    // than the one the commit establishes.
    const grantExpiresAt =
      existing?.expires_at ??
      opts.kernel.resolveEffectiveExpiry({
        ...(approveInput.intent !== undefined ? { requested: approveInput.intent.expires_at } : {}),
        createdAt: new Date((details.exp ?? Math.floor(Date.now() / 1000) + INTERACTION_TTL_S) * 1000).toISOString(),
        // @spec mission-base#record (#2095, D1415): a base-only request's
        // lifetime, measured from the interaction's end, bounds it instead.
        ...(approveInput.renderedExpiresAt || approveInput.intent === undefined
          ? {
              ceilings: {
                ...(approveInput.renderedExpiresAt ? { rendered: approveInput.renderedExpiresAt } : {}),
                ...(approveInput.intent === undefined && approveInput.requestedLifetimeS !== undefined
                  ? { requestedLifetimeS: approveInput.requestedLifetimeS }
                  : {}),
              },
            }
          : {}),
      });
    // @spec mission#approval-authentication (#826): the provider account is the
    // authenticated Approver; the Mission records the Subject, and every
    // Mission-bound token projects it (the JWT customizer).
    const grant = new provider.Grant({
      jti: grantId,
      accountId: approver,
      clientId: String(params.client_id),
      exp: missionGrantExp(grantExpiresAt),
    } as never);
    // @spec mission#scope-projection — the grant holds exactly what the
    // request named: its OIDC values (openid enables an id_token), and any
    // resource values the check above let through, so the authorization code
    // carries them to the token request. Authority itself is the grant's rar;
    // no resource scope stands in for it.
    if (requestedScope.oidc.length) grant.addOIDCScope(requestedScope.oidc.join(" "));
    if (requestedScope.resource.length && audience) {
      grant.addResourceScope(audience, requestedScope.resource.join(" "));
    }
    // Containment: the grant's rar copies the ISSUABLE set (the effective set
    // issuance may carry; #1377, D1025): on a retry, the committed record's; otherwise the prepared set, which is exactly what the
    // commit records (a freshly approved Mission has no containment).
    const grantAuthority = existing
      ? opts.kernel.issuableAuthoritySet(existing)
      : (prepared as PreparedApproval).authoritySet;
    for (const entry of grantAuthority) {
      (grant as unknown as { addRar: (d: unknown) => void }).addRar(entry);
    }
    await grant.save();
    let record: MissionRecord;
    if (existing) {
      // Idempotent for the grant it already holds; refuses any other.
      opts.kernel.bindGrant(existing.id, grantId);
      record = existing;
    } else {
      // @spec mission#approval-context-changes (#1446, D583): the context and
      // the prepared candidate are checked again here, after the last
      // asynchronous step and with none between this check and the commit (or
      // the hold, whose commit checks them again in the same way), so a change
      // while the grant saved (or the device session loaded) cannot commit an
      // unseen context: the policy, source and bound entries the commit reads
      // are the ones checked. A changed context leaves no grant and no hold.
      const held = rendered as RenderRevision;
      const preparedSet = (prepared as PreparedApproval).authoritySet;
      let changed: string[] | undefined;
      try {
        changed = contextChange(held, preparedSet);
      } catch (e) {
        if (e instanceof IntentError) {
          await finish(decisionRefusal(e));
          return undefined;
        }
        throw e;
      }
      if (changed) {
        holds.drop(grantId);
        await grant.destroy();
        retireRenderRevision(provider, details.uid, principalKey as string, held.revision);
        askToReview("approval_context_changed", "the request changed while the decision was committed; review it again", changed);
        return undefined;
      }
      if (mode === "hold") {
        // @spec mission#approval-event (step 7) (#1863, D1001): held, keyed by
        // the grant, until its authorization code is saved, and no longer
        // than the interaction the code completes. A retried decision
        // replaces the hold.
        holds.hold({
          grantId,
          approvalEventId,
          input: { ...approveInput, grantId },
          prepared: prepared as PreparedApproval,
          expiresAt: (details.exp ?? Math.floor(Date.now() / 1000)) * 1000,
          finalChecks: finalChecks(held, preparedSet),
        });
        return { record: undefined, effective: preparedSet };
      }
      try {
        record = opts.kernel.approve({ ...approveInput, grantId }, prepared);
      } catch (e) {
        if (e instanceof IntentError) {
          await finish(decisionRefusal(e));
          return undefined;
        }
        throw e;
      }
    }
    return { record, effective: opts.kernel.effectiveAuthoritySet(record) };
  });

  // @spec device-authorization#approval, device-authorization#issuance
  // (#1202): the device commit. The pending re-check, the commit above and
  // the activation that makes the `device_code` redeemable all run in this
  // request, with the decision, never at a later visit to the provider's
  // device resume. The device code carries the Mission grant, the root of its
  // lineage, and what the code redeems (the requested scope and the
  // resource); approval does not extend its lifetime (save() keeps `exp`).
  //
  // Recovery from a failure during the commit or the activation write: the
  // session stays pending and its claim is released, so the Approver can
  // retry the same decision. The retry commits nothing new: it finds the
  // record this interaction's approval event created and rebinds the same
  // interaction-derived grant (#916), so neither the Mission nor its grant is
  // duplicated. A retried record no longer `active` is never activated: the
  // session ends `denied`. A failed decision that is never retried leaves the
  // Mission to the unredeemed-session rule (it runs to its `expires_at`).
  const commitDeviceApproval = async (jti: string): Promise<void> => {
    const device = await loadDeviceSession(provider, jti);
    if (!devicePending(device)) {
      devicePendingRefusal();
      return;
    }
    const committed = await commitApproval("commit");
    if (!committed) return;
    // The commit mode always returns the record.
    if ((committed.record as MissionRecord).state !== "active") {
      await finish({ error: "access_denied", error_description: "the Mission this decision committed is no longer active" });
      return;
    }
    device.accountId = approver;
    device.grantId = grantId;
    device.acr = principal.acr;
    device.authTime = principal.auth_time;
    const granted = [...requestedScope.oidc, ...requestedScope.resource];
    if (granted.length) device.scope = granted.join(" ");
    if (audience) device.resource = audience;
    await device.save();
    await details.destroy();
    ctx.status = 200;
    ctx.set("content-type", "text/html; charset=utf-8");
    ctx.body = deviceDecisionPage("approved");
  };

  // @spec device-authorization#approval (#1202): the session's claim is taken
  // before the pending re-check and held through the activation, so no other
  // decision over the session writes in between; it is released on every
  // exit, an error included.
  if (deviceJti) {
    if (!claimDeviceDecision(deviceJti)) {
      devicePendingRefusal();
      return;
    }
    deviceClaimed = true;
    try {
      await commitDeviceApproval(deviceJti);
    } finally {
      releaseDeviceDecision(deviceJti);
      deviceClaimed = false;
    }
    return;
  }

  // @spec mission#approval-event (step 7) (#1863, D1001): the browser path
  // holds the decision; its Mission commits with its authorization code.
  const committed = await commitApproval("hold");
  if (!committed) return;
  const { effective } = committed;

  // @spec mission#scope-projection — an Intent-only request (configured
  // mapping: no `authorization_details`, and no resource `scope` either,
  // since a Mission client does not request one for this authority) must
  // still complete. oidc-provider's authorization endpoint finishes a
  // request only when a scope was granted or `authorization_details` was
  // requested (lib/actions/authorization/interactions.js 9.10.0 L63-72), so
  // the pending request records the issuer-derived authority as its
  // `authorization_details`: the authority this request obtains is carried
  // through RAR, never through a synthetic scope. The grant's rar, not this
  // parameter, is what every token carries.
  // The value is marked (DERIVED_AUTHORIZATION_DETAILS_MARKER) so every
  // reader of the stored parameters as a client proposal (the approval render
  // and a repeated decision on this interaction) treats it as absent, and the
  // anchors never commit a proposal the client did not send.
  // @spec mission-base#approval (#2095): saved in the interaction's section,
  // onto the interaction as stored then (`finish`).
  const derivedDetails =
    typeof params.authorization_details !== "string" || params[DERIVED_AUTHORIZATION_DETAILS_MARKER] === true
      ? JSON.stringify(withoutCapabilitySources(effective))
      : undefined;

  // @spec mission#approval-authentication (#826): the login is the
  // Approver's own, with its achieved `acr` and authentication time, never a
  // time manufactured from the approval click and never an authentication of
  // a different Subject. oidc-provider finishes an interaction only through
  // a login, which on an isolated approval is the code's account and nothing
  // more: the resume leaves this user agent the session it held, and no
  // other (`finish` and the isolated-resume middleware).
  await finish(
    {
      login: { accountId: approver, acr: principal.acr, ts: principal.auth_time, remember: interactive },
      consent: { grantId },
    },
    derivedDetails,
  );
}

/**
 * D284, #1328: this deployment's fixed approval wording for a per-action
 * limit. `max_amount` is the one per-action spending limit this AS supports,
 * and no aggregate cap exists, so an Approver consenting to it is told that
 * it applies to each action and that nothing caps the Mission's total.
 */
const PER_ACTION_LIMIT_NOTICE =
  "These limits apply to each action. This approval does not impose a total spending cap across the Mission.";

function carriesPerActionLimit(authority: readonly AuthorityEntry[]): boolean {
  return authority.some((entry) => entry.constraints?.max_amount !== undefined);
}

/**
 * @spec derivation-limits#approval-rendering, child-delegation#subtree-rendering,
 * progressive#derivation-limits (#1119) — the derivation disclosures an
 * approval renders, as plain lines.
 */
interface ApprovalDerivationRendering {
  /** The Mission's established limit (not only the requested one). */
  established: string[];
  /** One block per entry whose policy-created children this approval consents to. */
  children: Array<{ label: string; lines: string[] }>;
  /**
   * @spec derivation-limits#approval-rendering (#2040): one block per entry
   * of the offered ceiling whose policy-created children a ceiling consent
   * admits under the successors its drawdown policy creates.
   */
  ceilingChildren?: Array<{ label: string; lines: string[] }>;
  /** The inheritance a ceiling consent discloses, where the deployment offers one. */
  progressive?: string;
}

export function approvalDerivationRendering(input: {
  /**
   * #2018: whether the deployment implements Derivation Limits. False: no
   * derivation-limit line is rendered (the established limit, the per-child
   * rule and maximum, and the progressive inheritance line); a delegable
   * entry's Child Delegation lines remain.
   */
  derivationLimits?: boolean;
  limit: number | null;
  deploymentCeiling: number | null;
  authority: readonly AuthorityEntry[];
  held: Parameters<typeof committedPerChildMaximum>[1];
  progressive: boolean;
  /**
   * @spec derivation-limits#approval-rendering, progressive#progressive-authorization
   * (#2040): the authority ceiling this rendering offers, whose delegable
   * entries' per-child rule a ceiling consent retains (kernel.approve).
   */
  ceiling?: readonly AuthorityEntry[];
}): ApprovalDerivationRendering {
  // @spec derivation-limits#approval-rendering (#2026, #2040): the figure an
  // entry with no child_creation_policy shows is the deployment's ceiling,
  // the read the approval retains (kernel.establishedChildMaxima).
  const shown = (entries: readonly AuthorityEntry[]) =>
    childGrantDisclosures(entries, {
      ...(input.derivationLimits === false ? { derivationLimits: false } : {}),
      figures: renderedChildMaxima(entries, input.deploymentCeiling),
      held: input.held,
    }).map(({ label, lines }) => ({ label, lines }));
  const children = shown(input.authority);
  const ceilingChildren = input.ceiling ? shown(input.ceiling) : [];
  const ceiling = ceilingChildren.length ? { ceilingChildren } : {};
  if (input.derivationLimits === false) return { established: [], children, ...ceiling };
  return {
    established: establishedLimitLines(input.limit),
    children,
    ...ceiling,
    ...(input.progressive ? { progressive: progressiveInheritanceLine(input.limit) } : {}),
  };
}

/** The first delegable entry whose per-child figure cannot be disclosed, with the reason, or undefined. */
function undisclosedChildGrant(
  authority: readonly AuthorityEntry[],
  held: Parameters<typeof committedPerChildMaximum>[1],
): string | undefined {
  return childGrantDisclosures(authority, { figures: [], held }).find((d) => d.undisclosed)?.undisclosed;
}

/**
 * @spec progressive#progressive-authorization (#1017): the ceiling offer each
 * approval page rendered, by interaction, until the interaction expires. A
 * later rendering of the same interaction replaces it; one that offers none
 * withdraws it.
 */
const renderedCeilingOffers = new WeakMap<Provider, Map<string, { offer: CeilingConsent; expiresAt: number }>>();

function retainRenderedOffer(provider: Provider, uid: string, offer: CeilingConsent | undefined, exp: number | undefined): void {
  let byUid = renderedCeilingOffers.get(provider);
  if (!byUid) {
    byUid = new Map();
    renderedCeilingOffers.set(provider, byUid);
  }
  const now = Date.now();
  for (const [key, held] of byUid) if (held.expiresAt <= now) byUid.delete(key);
  if (!offer) {
    byUid.delete(uid);
    return;
  }
  byUid.set(uid, { offer, expiresAt: typeof exp === "number" ? exp * 1000 : now + 3_600_000 });
}

function renderedOffer(provider: Provider, uid: string): CeilingConsent | undefined {
  const held = renderedCeilingOffers.get(provider)?.get(uid);
  return held && held.expiresAt > Date.now() ? held.offer : undefined;
}

function renderLines(lines: readonly string[], cls: string): string {
  return `<ul class="${cls}">${lines.map((line) => `<li>${escapeHtml(line)}</li>`).join("")}</ul>`;
}

/**
 * @spec mission#approval-event (step 5, #1503): the OAuth client that receives
 * the authority, identified from this AS's registration of it: the registered
 * `client_id` and display name. Registration here is the deployment's static
 * client configuration (no dynamic registration), so the registered name is
 * the AS's, never text the client supplies. Every value is inert text.
 */
function renderRegisteredClient(client: { clientId: string; clientName?: string | undefined }): string {
  const name = client.clientName
    ? `<p>Registered name: <span class="client-name">${escapeHtml(client.clientName)}</span></p>`
    : "";
  return `<section class="receiving-client"><h2>Client receiving this authority (from this authorization server's registration)</h2>
<p>Client ID: <code class="client-id">${escapeHtml(client.clientId)}</code></p>${name}</section>
`;
}

/**
 * @spec mission#rendering-safeguards (#1532): client-supplied text is
 * attributed to the client, named by the `client_id` this AS resolved the
 * request to from its registration, never by text the client supplies.
 */
function renderSuppliedBy(clientId: string): string {
  return `<p class="supplied-by">Supplied by the client <code class="supplied-by-client">${escapeHtml(clientId)}</code>, as this authorization server identifies it; it grants no authority.</p>`;
}

/**
 * @spec mission-intent#approval: the Unicode bidirectional embedding,
 * override and isolate controls, U+202A to U+202E and U+2066 to U+2069.
 */
const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/g;

/**
 * @spec mission-intent#approval: one client-supplied string as inert text.
 * It is escaped, so it is never interpreted as markup, and each
 * bidirectional control in it is shown as its code point instead of applied.
 * Confusable characters are shown as they are.
 */
function inertClientText(s: string): string {
  return escapeHtml(s).replace(
    BIDI_CONTROLS,
    (c) => `<span class="bidi-control">[U+${(c.codePointAt(0) as number).toString(16).toUpperCase()}]</span>`,
  );
}

/** @spec mission-intent#approval: `goal_lang` as the `lang` of the client's prose. */
function langAttribute(tag: string | undefined): string {
  return tag === undefined ? "" : ` lang="${escapeHtml(tag).replace(/"/g, "&quot;")}"`;
}

/**
 * @spec mission-intent#approval, mission-intent#ceiling: the Intent's
 * `target_resources`, presented with the authority as the limit on the
 * resources it can name. Each value is inert text.
 */
function renderTargetResources(targets: readonly string[]): string {
  return `<section class="intent-target-resources"><h3>Target resources (the Intent's limit on the resources this authority can name)</h3>
<ul>${targets.map((r) => `<li><code>${inertClientText(r)}</code></li>`).join("")}</ul></section>
`;
}

/**
 * @spec mission-intent#approval: the Intent's `goal` and `task_bounds` as
 * text the client supplied, in their own element apart from the authority and
 * attributed to the client. Each string is inert, isolated by `dir="auto"`,
 * and carries `goal_lang` as its language. `task_bounds` is labelled as the
 * client's description, which no party enforces. The members the page
 * presents elsewhere are left out of the listing of the others.
 */
function renderIntentClientText(intent: MissionIntent, clientId: string): string {
  const { goal, goal_lang, task_bounds, target_resources: _targets, ...others } = intent;
  const lang = langAttribute(goal_lang);
  const bounds = task_bounds?.length
    ? `<h3>Task bounds (the client's description of limits on the task; no party enforces them)</h3>
<ul class="intent-task-bounds"${lang}>${task_bounds.map((b) => `<li dir="auto">${inertClientText(b)}</li>`).join("")}</ul>
`
    : "";
  const rest = Object.keys(others).length
    ? `<h3>Other Intent members (as submitted)</h3><pre class="intent-other-members">${inertClientText(JSON.stringify(others, null, 2))}</pre>
`
    : "";
  return `<section class="intent-client-text"><h2>Intent (task context, untrusted)</h2>${renderSuppliedBy(clientId)}<h3>Goal (the client's description of the task)</h3>
<p class="intent-goal"${lang} dir="auto">${inertClientText(goal)}</p>
${bounds}${rest}</section>
`;
}

/**
 * @spec approval-ceremony#presentation (#2095): the client's requested
 * ceiling on the Mission's expiry, each part shown only when it is later than
 * the Approved expiry. `deadline` is the Intent's `expires_at`; `lifetimeS`
 * is the `mission_expires_in` lifetime, measured from the rendering instant.
 */
interface RequestedExpiry {
  deadline?: string;
  lifetimeS?: number;
}

/**
 * @spec approval-ceremony#presentation (#2095): the requested parts of the
 * expiry that are later than `approved`, the effective expiry resolved at
 * `renderedAt` from the same request. A part equal to or earlier than
 * `approved` is left out.
 */
function laterRequestedExpiry(
  approved: string,
  renderedAt: Date,
  requested: { deadline?: string | undefined; lifetimeS?: number | undefined },
): RequestedExpiry {
  const approvedMs = Date.parse(approved);
  const lifetimeS = requested.lifetimeS;
  return {
    ...(requested.deadline !== undefined && Date.parse(requested.deadline) > approvedMs ? { deadline: requested.deadline } : {}),
    ...(lifetimeS !== undefined && renderedAt.getTime() + lifetimeS * 1000 > approvedMs ? { lifetimeS } : {}),
  };
}

/** An entry with the members the authorization server attaches from configuration set aside. */
function withoutAttachedMembers(entry: AuthorityEntry): AuthorityEntry {
  const { resource_contract: _contract, capability_sources: _sources, ...rest } = entry;
  return rest as AuthorityEntry;
}

/**
 * @spec approval-ceremony#presentation (#2095): whether the derived authority
 * narrows what the client requested. Each requested action is compared on its
 * own, so an entry derived across several ceiling entries is compared per
 * fragment: the request is narrowed when one of its actions, with its
 * resource, constraints and delegation, is not within a derived entry. An
 * entry of a deployment-defined type is compared by equality. A
 * `resource_contract` assembled from configuration, a capability binding and
 * a `delegation` grant inherited from the ceiling narrow nothing.
 */
function requestNarrowed(
  issuer: string,
  requested: readonly AuthorityEntry[],
  derived: readonly AuthorityEntry[],
): boolean {
  const builtIn = derived.filter((d) => d.type === "mission_resource_access").map(withoutAttachedMembers);
  return requested.some((entry) => {
    if (entry.type !== "mission_resource_access" || !namesActions(entry)) {
      const same = candidateHash(issuer, [entry]);
      return !derived.some((d) => candidateHash(issuer, [d]) === same);
    }
    const asked = withoutAttachedMembers(entry);
    return asked.actions.some(
      (action) => !builtIn.some((d) => isSubsetEntry({ ...asked, actions: [action] }, d)),
    );
  });
}

/**
 * @spec approval-ceremony#presentation (#2095): the statement that this
 * authorization server narrowed the client's request, shown after the
 * derived authority.
 */
const NARROWING_NOTICE =
  "This authorization server narrowed the client's request. Approval grants the derived authority above, not the authority the client requested.";

/**
 * @spec approval-ceremony#presentation (#2095): the `scope` values a request
 * with no authority proposal names, as the client's request, attributed to
 * the client. Each value is inert text.
 */
function renderRequestedScope(values: readonly string[], clientId: string): string {
  return `<h2>Requested scope (submitted, untrusted)</h2>${renderSuppliedBy(clientId)}<ul class="requested-scope">${values
    .map((v) => `<li><code>${inertClientText(v)}</code></li>`)
    .join("")}</ul>`;
}

/**
 * @spec approval-ceremony#presentation (#2095): the Mission's expiry, labelled
 * Approved expiry, and the client's requested ceiling where it is later:
 * Requested deadline and Requested lifetime. The requested values are the
 * client's request, attributed to it, and never presented as the enforced
 * bound.
 */
function renderExpiry(expiresAt: string, requested: RequestedExpiry, clientId: string): string {
  const approved = `<h2>Mission expiry (when the approved authority ends)</h2><p>Approved expiry: <time class="mission-expires-at" datetime="${escapeHtml(expiresAt)}">${escapeHtml(expiresAt)}</time></p>\n`;
  if (requested.deadline === undefined && requested.lifetimeS === undefined) return approved;
  const deadline =
    requested.deadline !== undefined
      ? `<p>Requested deadline: <time class="requested-deadline" datetime="${escapeHtml(requested.deadline)}">${escapeHtml(requested.deadline)}</time></p>\n`
      : "";
  const lifetime =
    requested.lifetimeS !== undefined
      ? `<p>Requested lifetime: <data class="requested-lifetime" value="${requested.lifetimeS}">${requested.lifetimeS} seconds</data></p>\n`
      : "";
  return `${approved}<div class="requested-expiry"><p class="requested-by">Requested by the client <code class="requested-by-client">${escapeHtml(clientId)}</code>, as this authorization server identifies it. No party enforces this request; the Approved expiry is the bound this authorization server enforces.</p>
${deadline}${lifetime}</div>
`;
}

/**
 * @spec mission#approval-preparation (#1802): the description a refusal of the
 * approval page carries to a principal who has not passed steps 1 to 3 for the
 * request: nothing from the request. The error code still names the class.
 */
const REFUSAL_WITHHELD = "this request cannot be approved; its details are shown only to an Approver who may approve it";

/**
 * @spec mission#approval-preparation (#1802): the Mission approval page's
 * answer when it renders nothing: the refusal and, where the deployment logs
 * its Approvers in, the login link. It carries nothing from the request.
 */
function approvalNoticePage(error: string, message: string, loginHref?: string): string {
  return `<!doctype html><title>Mission approval</title>
<p class="approval-notice" data-error="${escapeHtml(error)}">${escapeHtml(message)}</p>${loginHref ? `\n<p><a class="approver-login" href="${escapeHtml(loginHref)}">Sign in as the Approver</a></p>` : ""}`;
}

function renderApprovalPage(
  uid: string,
  /** @spec mission-base#approval (#2095, D1415): absent for a base-only request, whose page shows no Intent. */
  intent: MissionIntent | undefined,
  authority: readonly AuthorityEntry[],
  /** @spec mission#approval-event (step 5): the receiving client, from the AS's registration. */
  client: { clientId: string; clientName?: string | undefined },
  proposal?: unknown,
  provenance?: unknown[],
  authoritySource?: AuthoritySource,
  /** @spec device-authorization#approval: the verification user agent's additions. */
  device?: { userCode: string; client: DeviceClientView; subject: string },
  derivation?: ApprovalDerivationRendering,
  /** @spec progressive#progressive-authorization: the ceiling the approval surface offers. */
  ceiling?: CeilingConsent,
  /**
   * @spec mission#approval-context-changes (#1446): this rendering's revision,
   * whether the request changed since the last, and the effective `expires_at`
   * an approval on it commits. `subject` is the Subject step 2 established,
   * given when it is not the Approver (#1802).
   * @spec approval-ceremony#presentation (#2095): `requestedExpiry` is the
   * client's requested ceiling where it is later than `expiresAt`;
   * `requestedScope` is the `scope` values a request with no proposal names;
   * `narrowed` says the derived authority narrows the client's request.
   */
  render: {
    revision?: string;
    changed?: boolean;
    expiresAt?: string;
    bindings?: string;
    subject?: string;
    requestedExpiry?: RequestedExpiry;
    requestedScope?: readonly string[];
    narrowed?: boolean;
  } = {},
): string {
  // @spec mission#approval-event — the rendering distinguishes the submitted
  // proposal (untrusted client input) from the derived Authority Set (what
  // approval grants); the proposal section appears only when one was submitted.
  // @spec approval-ceremony#presentation (#2095): with no proposal, the
  // `scope` values the client requested, attributed to the client.
  const proposalSection = proposal
    ? `<h2>Proposed authority (submitted, untrusted)</h2>${renderSuppliedBy(client.clientId)}<pre>${escapeHtml(JSON.stringify(proposal, null, 2))}</pre>`
    : render.requestedScope?.length
      ? renderRequestedScope(render.requestedScope, client.clientId)
      : "";
  // @spec approval-ceremony#presentation (#2095): the statement that this
  // authorization server narrowed the client's request.
  const narrowingNotice = render.narrowed ? `<p class="narrowing-notice">${escapeHtml(NARROWING_NOTICE)}</p>\n` : "";
  // @spec mission#intent-submission-evidence — MATERIAL verified provenance is
  // rendered to the Approver as normalized FACTS (never raw artifacts); the
  // section appears only when evidence verified.
  const provenanceSection = provenance?.length
    ? `<h2>Verified intent provenance</h2><pre>${escapeHtml(JSON.stringify(provenance, null, 2))}</pre>`
    : "";
  // @spec mission#approval-event (step 5), mission#authority-sources — the
  // rendering identifies WHOSE authority the approval draws on, and for
  // `organizational` the governed policy it draws on. The policy `digest` is
  // record detail, not consent context, so the page names `id` and `version`.
  const sourceSection = authoritySource
    ? `<h2>Authority source (whose authority this draws on)</h2><pre>${escapeHtml(
        JSON.stringify(
          authoritySource.policy
            ? {
                type: authoritySource.type,
                policy: {
                  id: authoritySource.policy.id,
                  version: authoritySource.policy.version,
                },
              }
            : { type: authoritySource.type },
          null,
          2,
        ),
      )}</pre>`
    : "";
  // @spec device-authorization#approval (#1202): on the verification user
  // agent the page also names the requesting client from registration data
  // (and whether the AS authenticated it), the Subject the authority is
  // granted for, and the `user_code`, with both confirmations the decision
  // requires. Every value is inert text.
  const deviceSection = device
    ? `${renderDeviceClient(device.client)}
<h2>Subject (the authority is granted for)</h2><p class="subject"><code>${escapeHtml(device.subject)}</code></p>
<h2>Device code</h2><p>Code: <code class="user-code">${escapeHtml(device.userCode)}</code></p>
`
    : "";
  // @spec mission#approval-event (step 5, #1503): every other approval page
  // names the receiving client from the AS's registration; the device page's
  // own client section above names it from that same registration.
  // @spec mission#approval-preparation (step 5, #1802): when the Approver is
  // not the Subject, the page names the Subject the authority is granted for:
  // the one the authenticated approval surface selected (step 2), never text
  // the client supplied. The device page names it in its own section above.
  const subjectSection =
    !device && render.subject !== undefined
      ? `<h2>Subject (the authority is granted for)</h2><p class="subject"><code>${escapeHtml(render.subject)}</code></p>\n`
      : "";
  const clientSection = device ? "" : `${renderRegisteredClient(client)}${subjectSection}`;
  const deviceConfirmations = device
    ? `<label><input type="checkbox" name="confirm_user_code" value="true" required> This code matches the code the requesting client displays.</label>
<label><input type="checkbox" name="confirm_started" value="true" required> I started this request.</label>
`
    : "";
  // D284, #1328: shown under the derived authority whenever an entry the
  // approval grants carries a per-action limit, and never otherwise.
  const limitNotice = carriesPerActionLimit(authority)
    ? `<p class="per-action-limits">${escapeHtml(PER_ACTION_LIMIT_NOTICE)}</p>
`
    : "";
  // @spec derivation-limits#approval-rendering, child-delegation#subtree-rendering,
  // progressive#derivation-limits (#1119): rendered beside the derived set.
  const derivationSection = derivation
    ? `${derivation.established.length ? `<h2>Derivation limit</h2>${renderLines(derivation.established, "derivation-limit")}` : ""}
${
  derivation.children.length
    ? `<h2>Child Missions created by policy under this approval (no approval of their own)</h2>
${derivation.children
  .map((c) => `<h3>${escapeHtml(c.label)}</h3>${renderLines(c.lines, "child-subtree")}`)
  .join("\n")}
`
    : ""
}`
    : "";
  // @spec progressive#progressive-authorization (#1017): the offered ceiling
  // itself and the fact that in-ceiling expansion is policy-adjudicated; with
  // no offer, only the derivation inheritance a ceiling consent would carry.
  const inheritance = derivation?.progressive
    ? `<p class="progressive-inheritance">${escapeHtml(derivation.progressive)}</p>\n`
    : "";
  // @spec derivation-limits#approval-rendering (#2040): the per-child rule a
  // ceiling consent retains for each delegable ceiling entry, which the
  // children of the successors its drawdown policy creates are bounded by.
  const ceilingChildren = derivation?.ceilingChildren?.length
    ? `<h3>Child Missions created by policy under the successors this ceiling admits (no approval of their own)</h3>
${derivation.ceilingChildren
  .map((c) => `<h4>${escapeHtml(c.label)}</h4>${renderLines(c.lines, "ceiling-child-subtree")}`)
  .join("\n")}
`
    : "";
  const ceilingSection = ceiling
    ? `<h2>Authority ceiling</h2><pre class="authority-ceiling">${escapeHtml(JSON.stringify(ceiling.authority_ceiling, null, 2))}</pre>
<p class="ceiling-adjudication">${escapeHtml(ceilingAdjudicationLine(ceiling))}</p>
${ceilingChildren}${inheritance}`
    : inheritance
      ? `<h2>Authority ceiling</h2>${inheritance}`
      : "";
  return `<!doctype html><title>Mission approval</title>
<h1>Approve mission?</h1>
${deviceSection}${clientSection}${sourceSection}
${proposalSection}
${provenanceSection}
${intent !== undefined ? renderIntentClientText(intent, client.clientId) : ""}<h2>Derived authority (what approval grants)</h2><pre>${escapeHtml(JSON.stringify(authority, null, 2))}</pre>
${intent !== undefined ? renderTargetResources(intent.target_resources) : ""}${narrowingNotice}${render.bindings ? `${render.bindings}\n` : ""}${render.expiresAt ? renderExpiry(render.expiresAt, render.requestedExpiry ?? {}, client.clientId) : ""}${render.changed ? "<p><strong>The request changed since you last reviewed it. Review it again before deciding.</strong></p>\n" : ""}${limitNotice}${derivationSection}${ceilingSection}<form method="post" action="/interaction/${uid}/decide" enctype="application/json">
${render.revision ? `<input type="hidden" name="render_revision" value="${escapeHtml(render.revision)}">\n` : ""}${deviceConfirmations}<button name="decision" value="approve">Approve</button>
<button name="decision" value="deny">Deny</button></form>`;
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function str(v: string | string[] | undefined): string | undefined {
  return typeof v === "string" ? v : undefined;
}

/** @spec status#mission-status-response — the signed Status envelope's media type. */
export const MISSION_STATUS_RESPONSE_MEDIA_TYPE = "application/mission-status-response+jwt";

/**
 * @spec discharge#discharge-operation ("observed_at") — the caller's asserted
 * observation time is validated for syntax and REASONABLE CLOCK BOUNDS only,
 * never as trusted ordering or freshness. One day either side of the AS's own
 * clock; the AS records its own commit time as `received_at` regardless.
 */
const OBSERVED_AT_SKEW_MS = 24 * 60 * 60 * 1000;

/**
 * A prefixed digest of the family's only defined algorithm: exactly 32 bytes,
 * base64url without padding (43 characters). Anything looser admits values no
 * digest computation can ever match.
 */
const FAMILY_DIGEST_RE = /^sha-256:[A-Za-z0-9_-]{43}$/;
function isFamilyDigest(value: unknown): value is string {
  return typeof value === "string" && FAMILY_DIGEST_RE.test(value);
}

/**
 * Strict RFC 3339 date-time shape, gated BEFORE `Date.parse`: the platform
 * parser accepts many non-RFC3339 forms (bare dates, RFC 2822 strings) that
 * the wire contract does not.
 */
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$/;

/**
 * @spec discharge#discharge-operation, discharge#discharge-anti-oracle,
 * discharge#discharge-result, discharge#discharge-carryover,
 * discharge#discharge-receipt — the `discharge` operation on the Mission Lifecycle
 * endpoint. Request-shape failures are `invalid_request` (including a request
 * naming its target in both forms, or neither); the selector, membership, and
 * target-authorization refusals are ONE `not_found`; a divergent
 * re-assertion of the same event tuple is `conflict`; success is the endpoint's
 * signed Mission Status Response envelope carrying `discharge_result` as a
 * sibling of `mission`. A discharge FORWARDED after carryover
 * (@spec discharge#discharge-carryover) answers with the replacement's envelope
 * (`forwarded_from` in the result) when the caller's Mission Status read covers
 * the replacement, and with a signed Discharge Receipt
 * (@spec discharge#discharge-receipt) otherwise.
 */
/**
 * @spec control-plane#serialization, control-plane#fresh-observation — finalize
 * a COMMITTED lifecycle response from its retained immutable material.
 *
 * This is the recovery half of the signing boundary: the operation committed,
 * the response bytes are not retained (lost in a crash, or not yet written by
 * an original exchange still signing them), and the exact response is
 * reproduced rather than the operation re-executed. A JSON outcome
 * re-serializes to the same bytes. A signed envelope is signed again over the
 * RECORDED observation, so its `iat` and `exp` are the original observation
 * point's and nothing is re-dated. Only a committed row re-signs: a response
 * whose bytes ARE retained replays those exact bytes and never reaches here,
 * and the first bytes retained for a claim are the ones every exchange
 * delivers ({@link LifecycleResponseStore.record}).
 */
/**
 * @spec status#idempotency (D1466): the disclosure a retained response makes,
 * read from the response itself, for a row that recorded none (retained
 * before the record existed, or unclaimed). A JSON response or a Discharge
 * Receipt discloses nothing beyond the operation's authorization. A signed
 * Mission Status Response discloses the Status read of the Mission it
 * describes when it reports a forwarded discharge, and the provenance
 * privilege for it when it carries `authority_hash`. Undefined when the
 * response cannot be read, so the replay is refused.
 */
function retainedDisclosure(stored: RetainedLifecycleResponse): LifecycleDisclosure | undefined {
  if (stored.contentType !== MISSION_STATUS_RESPONSE_MEDIA_TYPE) return NO_LIFECYCLE_DISCLOSURE;
  let payload: Record<string, unknown> | undefined;
  try {
    payload =
      stored.state === "final"
        ? (decodeJwt(stored.body ?? "") as Record<string, unknown>)
        : stored.material?.kind === "status-observation"
          ? ((stored.material.observation as { payload?: Record<string, unknown> }).payload ?? undefined)
          : undefined;
  } catch {
    return undefined;
  }
  const mission = payload?.mission as Record<string, unknown> | undefined;
  const id = mission?.id;
  if (typeof id !== "string") return undefined;
  const forwarded = (payload?.discharge_result as { forwarded_from?: unknown } | undefined)?.forwarded_from !== undefined;
  return {
    statusRead: forwarded ? [id] : [],
    provenance: mission?.authority_hash !== undefined ? [id] : [],
  };
}

async function finalizeRetainedResponse(
  kernel: MissionKernel,
  stored: RetainedLifecycleResponse,
): Promise<string | undefined> {
  const material = stored.material;
  if (!material) return undefined;
  if (material.kind === "json") return JSON.stringify(material.body);
  if (material.kind === "discharge-receipt") {
    return kernel.signDischargeReceipt(material.receipt as unknown as DischargeReceiptObservation);
  }
  return kernel.signObservation(material.observation as unknown as StatusObservation);
}

async function handleDischarge(input: {
  kernel: MissionKernel;
  principal: ServiceTokenPrincipal;
  /** The authenticated caller, recorded with the latch (D1480 KF3). */
  actingParty: TransitionActingParty;
  missionId: string;
  /** The request's members, validated by {@link parseDischargeMembers}, with the authenticated authority. */
  request: DischargeRequest;
  nonce?: string;
  /**
   * @spec status#mission-status-authentication — the Mission Status operation's
   * own authorization check, deciding a forwarded discharge's response shape.
   */
  mayReadStatus: (principal: ServiceTokenPrincipal) => boolean;
  /** Whether the principal's Status read covers that Mission. */
  readCovers: (principal: ServiceTokenPrincipal, missionId: string) => boolean;
  /**
   * @spec status#mission-status-response (#1682, D795, D1463): whether a
   * Status envelope describing that Mission carries `authority_hash` and the
   * other members the `provenance` privilege discloses: the deployment's
   * disclosure policy, the Status read grant and its coverage beside the
   * privilege.
   */
  provenanceDisclosed: (missionId: string) => boolean;
  /**
   * @spec control-plane#serialization — invoked INSIDE the latch transaction
   * with the material the response will be signed from (a Status observation
   * or a Discharge Receipt), so the committed outcome and its replayable
   * material are durable before anything is signed.
   */
  claimResponse?: (
    material: LifecycleResponseMaterial,
    contentType: string,
    validUntilMs: number,
    /** What the response discloses beyond the discharge's own authorization (D1466). */
    disclosure: LifecycleDisclosure,
  ) => void;
  sendSigned: (contentType: string, jws: string) => void;
  sendJson: (status: number, json: Record<string, unknown>) => void;
  sendNotFound: () => void;
  sendInvalidRequest: (description: string, echoNonce?: boolean) => void;
}): Promise<void> {
  const { kernel, principal, missionId, nonce } = input;
  // @spec discharge#discharge-operation — `nonce` is REQUIRED, and a request whose
  // nonce is absent or malformed is refused with NO nonce echoed.
  if (nonce === undefined) {
    input.sendInvalidRequest("discharge requires a well-formed nonce", false);
    return;
  }
  // @spec discharge#discharge-authority, status#lifecycle-processing (#1535):
  // the Lifecycle engine validated the members, checked the DISTINCT grant and
  // authorized the target (kernel.authorizeDischarge) before deduplication;
  // kernel.discharge repeats the target checks inside its transaction.
  const { request } = input;
  // @spec discharge#discharge-operation ("observed_at"), status#idempotency:
  // the reasonable clock bounds depend on elapsed time, so they are checked
  // only here, for a request that passed authorization and deduplication and
  // is processed fresh: an authorized retransmit replays its original
  // response however far its `observed_at` has since aged.
  if (
    request.observed_at !== undefined &&
    Math.abs(Date.parse(request.observed_at) - kernel.nowDate().getTime()) > OBSERVED_AT_SKEW_MS
  ) {
    input.sendInvalidRequest("observed_at must lie within reasonable clock bounds");
    return;
  }
  // @spec control-plane#serialization — the expiry clock OUTSIDE the operation's
  // transaction (#844), as the lifecycle and `contain` handlers keep it: a
  // refused discharge (any not-found class, or a conflict) must never roll back
  // the `expired` transition discovering it committed. Guarded on existence so
  // an unknown Mission still reaches the kernel's DischargeNotFoundError and the
  // one indistinguishable not-found body; it sits outside the `try` so a storage
  // failure here is never disguised as not-found. `kernel.discharge` keeps its
  // own expiry clock for other callers. The walk follows committed
  // `termination.carried_to` correlations too, so a replacement a forwarded
  // discharge may reach keeps the expiry it discovers when the forwarded
  // request is refused. (The walk only materializes expiry; forwarding
  // resolves through Carryover Evidence.)
  const walked = new Set<string>();
  for (let cur = kernel.get(missionId); cur && !walked.has(cur.id); ) {
    walked.add(cur.id);
    kernel.materializeExpiry(cur.id);
    const carriedTo = cur.termination?.carried_to;
    cur = carriedTo ? kernel.get(carriedTo) : undefined;
  }
  try {
    // @spec control-plane#serialization, control-plane#fresh-observation — the
    // latch, the observation it is reported at and the nonce claim commit as
    // one unit; the signature is the only work left outside, and it adds no
    // recency of its own.
    const signable = withTransaction(kernel.db, () => {
      const { record: described, result } = kernel.discharge(missionId, request, { actingParty: input.actingParty });
      // @spec discharge#discharge-carryover ("Response") — a forwarded discharge
      // answers a caller NOT authorized for the Mission Status operation on the
      // replacement (the read grant, then the Missions it covers, D1460) with a
      // Discharge Receipt naming only what it targeted.
      if (result.forwarded_from && !(input.mayReadStatus(principal) && input.readCovers(principal, described.id))) {
        const receipt = kernel.dischargeReceiptObservation({
          requester: principal.principal_id,
          nonce,
          targetedMissionId: missionId,
          result,
        });
        input.claimResponse?.(
          { kind: "discharge-receipt", receipt: receipt as unknown as Record<string, unknown> },
          DISCHARGE_RECEIPT_MEDIA_TYPE,
          receipt.exp * 1000,
          NO_LIFECYCLE_DISCLOSURE,
        );
        return { kind: "receipt" as const, receipt };
      }
      // Otherwise the signed Status envelope of the record the result DESCRIBES:
      // the targeted Mission, or the replacement a forwarded discharge changed
      // (its `discharge_result` then carries `forwarded_from`).
      // `sub` is the acting party (status#lifecycle-authorization), for the
      // targeted Mission and a forwarded replacement alike: the envelope is
      // the Status Response, never signed for the Mission's own client.
      const disclosesProvenance = input.provenanceDisclosed(described.id);
      const captured = kernel.observeInCallerTx(described.id, {
        requester: principal.principal_id,
        actingParty: principal.principal_id,
        nonce,
        dischargeResult: result,
        ...(disclosesProvenance ? { discloseProvenance: true } : {}),
      });
      input.claimResponse?.(
        {
          kind: "status-observation",
          observation: captured as unknown as Record<string, unknown>,
        },
        MISSION_STATUS_RESPONSE_MEDIA_TYPE,
        captured.exp * 1000,
        // A forwarded discharge's envelope reports the replacement under the
        // Status read grant; the targeted Mission's is the discharge's own.
        {
          statusRead: result.forwarded_from ? [described.id] : [],
          provenance: disclosesProvenance ? [described.id] : [],
        },
      );
      return { kind: "status" as const, observation: captured };
    });
    // @spec discharge#discharge-result — the endpoint's existing signed envelope,
    // state-only (the request carries no `audience`), echoing this request's own
    // nonce, or the receipt: the durable acknowledgement an at-least-once
    // sender stops retrying against.
    if (signable.kind === "receipt") {
      input.sendSigned(DISCHARGE_RECEIPT_MEDIA_TYPE, await kernel.signDischargeReceipt(signable.receipt));
    } else {
      input.sendSigned(MISSION_STATUS_RESPONSE_MEDIA_TYPE, await kernel.signObservation(signable.observation));
    }
  } catch (e) {
    if (e instanceof DischargeNotFoundError) {
      // Every refusal class, indistinguishable on the wire; the reason is
      // recorded issuer-side only (e.reason).
      input.sendNotFound();
      return;
    }
    if (e instanceof DischargeConflictError) {
      input.sendJson(409, { error: "conflict", error_description: e.message, nonce });
      return;
    }
    throw e;
  }
}

/**
 * @spec discharge#discharge-operation, status#lifecycle-processing (#1535): the
 * discharge's own request members, validated as request syntax before the
 * Lifecycle engine authorizes or deduplicates the request. Nothing here reads
 * the Mission or the clock: `observed_at`'s clock bounds depend on elapsed
 * time, not on the request alone, so handleDischarge checks them for a
 * request processed fresh. The value lacks only the authenticated authority.
 */
function parseDischargeMembers(
  body: Record<string, unknown>,
):
  | { ok: true; value: DischargeTargetForm & Omit<DischargeRequest, "authority" | keyof DischargeTargetForm> }
  | { ok: false; description: string } {
  const entryDigestValue = body.entry_digest;
  const conditionDigestValue = body.condition_digest;
  const selectorValue = body.condition_selector;
  const eventType = body.event_type;
  const eventId = body.event_id;
  // @spec discharge#discharge-operation: the target is named in EXACTLY ONE of
  // two forms: a condition selector, or the digest pair. Both, or neither, is
  // refused `invalid_request`.
  const hasSelector = selectorValue !== undefined;
  const hasDigests = entryDigestValue !== undefined || conditionDigestValue !== undefined;
  if (hasSelector === hasDigests) {
    return {
      ok: false,
      description: "discharge names its target by condition_selector or by entry_digest and condition_digest, exactly one",
    };
  }
  let target: DischargeTargetForm;
  if (hasSelector) {
    if (typeof selectorValue !== "string" || !CONDITION_SELECTOR_RE.test(selectorValue)) {
      return { ok: false, description: "condition_selector must be 1*128 ALPHA / DIGIT / '-' / '_'" };
    }
    target = { condition_selector: selectorValue };
  } else {
    if (!isFamilyDigest(entryDigestValue)) {
      return { ok: false, description: "entry_digest must be a sha-256: prefixed digest" };
    }
    if (!isFamilyDigest(conditionDigestValue)) {
      return { ok: false, description: "condition_digest must be a sha-256: prefixed digest" };
    }
    target = { entry_digest: entryDigestValue, condition_digest: conditionDigestValue };
  }
  if (typeof eventType !== "string" || eventType.length === 0) {
    return { ok: false, description: "event_type must be a non-empty string" };
  }
  if (typeof eventId !== "string" || !DISCHARGE_EVENT_ID_RE.test(eventId)) {
    return { ok: false, description: "event_id must be 1*128 ALPHA / DIGIT / '-' / '_' / ':' / '.'" };
  }
  // `reason` belongs to the state-changing operations; discharge records its own
  // request members in audit, so carrying it is an invalid member combination.
  if (body.reason !== undefined) {
    return { ok: false, description: "reason is not used by discharge" };
  }
  const evidenceRef = body.evidence_ref;
  if (evidenceRef !== undefined) {
    if (typeof evidenceRef !== "string" || evidenceRef.length > EVIDENCE_REF_MAX_CHARS) {
      return {
        ok: false,
        description: `evidence_ref must be a URI of at most ${EVIDENCE_REF_MAX_CHARS} characters`,
      };
    }
    try {
      new URL(evidenceRef);
    } catch {
      return { ok: false, description: "evidence_ref must be a URI" };
    }
  }
  const evidenceDigest = body.evidence_digest;
  if (evidenceDigest !== undefined && !isFamilyDigest(evidenceDigest)) {
    return { ok: false, description: "evidence_digest must be a sha-256: prefixed digest" };
  }
  const observedAt = body.observed_at;
  if (
    observedAt !== undefined &&
    (typeof observedAt !== "string" || !RFC3339_RE.test(observedAt) || Number.isNaN(Date.parse(observedAt)))
  ) {
    return { ok: false, description: "observed_at must be an RFC 3339 date-time" };
  }
  return {
    ok: true,
    value: {
      ...target,
      event_type: eventType,
      event_id: eventId,
      ...(typeof evidenceRef === "string" ? { evidence_ref: evidenceRef } : {}),
      ...(typeof evidenceDigest === "string" ? { evidence_digest: evidenceDigest } : {}),
      ...(typeof observedAt === "string" ? { observed_at: observedAt } : {}),
    },
  };
}

/**
 * @spec status#idempotency — client authentication parameters a retry
 * regenerates (a fresh `client_assertion`, for one), so the retransmission
 * comparison excludes them. HTTP headers never enter it.
 */
const CLIENT_AUTHENTICATION_MEMBERS: ReadonlySet<string> = new Set([
  "client_assertion",
  "client_assertion_type",
  "client_id",
  "client_secret",
]);

/** Object keys sorted at every depth, so equal members serialize equally. */
function canonicalMember(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalMember);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value as Record<string, unknown>)
        .sort()
        .map((k) => [k, canonicalMember((value as Record<string, unknown>)[k])]),
    );
  }
  return value;
}

/**
 * @spec status#idempotency — the digest a retransmission is compared on: the
 * operation's request members, present or absent alike, in a canonical
 * serialization, excluding client authentication parameters. A retry that
 * regenerates its client assertion or reorders its members is the same
 * request; one whose operation members differ is not.
 */
function requestMembersDigest(body: Record<string, unknown>): string {
  const members = Object.keys(body)
    .filter((k) => !CLIENT_AUTHENTICATION_MEMBERS.has(k))
    .sort()
    .map((k) => [k, canonicalMember(body[k])]);
  return `${DIGEST_PREFIX}${createHash("sha256").update(JSON.stringify(members)).digest("base64url")}`;
}

/**
 * @spec status#idempotency — read the body ONCE, returning both the parsed
 * members and the digest of its operation members ({@link requestMembersDigest}).
 */
async function readBodyWithDigest(
  req: IncomingMessage,
): Promise<{ body: Record<string, unknown>; digest: string }> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  const text = Buffer.concat(chunks).toString("utf8");
  if (!text) return { body: {}, digest: requestMembersDigest({}) };
  let body: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(text);
    // A valid-JSON body that is not an object (`null`, an array, a number, a
    // string) must land as an EMPTY member set — request-shape validation
    // then refuses it as `invalid_request` — never reach member access and
    // turn into a 500.
    body =
      parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {};
  } catch {
    body = Object.fromEntries(new URLSearchParams(text));
  }
  return { body, digest: requestMembersDigest(body) };
}

/**
 * A request member that carries a JSON value: on the form-encoded Lifecycle
 * endpoint it arrives as a JSON string, on the dev route's JSON body as the
 * value itself. An unparseable string is undefined, which the caller refuses.
 */
function jsonMember(value: unknown): unknown {
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return undefined;
  }
}

/** Read a raw text body (e.g. a compact JWS protected-event report). */
async function readTextBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  const text = Buffer.concat(chunks).toString("utf8");
  if (!text) return {};
  try {
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    return Object.fromEntries(new URLSearchParams(text));
  }
}

/**
 * @spec mission-base#lifecycle (D1480 KF1): what the AS can establish about
 * the source of a lineage revocation, from the route that ended it. At the
 * RFC 7009 revocation endpoint, the client's report: an authenticated client
 * by its identifier, and a public client (`none`) as the token's holder,
 * named by its client identifier with no authentication claimed. At the
 * token endpoint, the AS's own detection of credential reuse. Any other
 * route stages no source.
 */
export function lineageRevocationSource(ctx: unknown): LineageRevocationSource | undefined {
  const oidc = (ctx as { oidc?: { route?: string; client?: { clientId?: unknown; clientAuthMethod?: unknown } } }).oidc;
  if (oidc?.route === "token") return { cause: "reuse", operation: "revoke" };
  if (oidc?.route !== "revocation") return undefined;
  const clientId = oidc.client?.clientId;
  if (typeof clientId !== "string" || !clientId) return undefined;
  return {
    cause: "request",
    operation: "token-revocation",
    actingParty: requestingClient({ clientId, clientAuthMethod: oidc.client?.clientAuthMethod }),
  };
}

/**
 * @spec mission-base#lifecycle (D1480 KF1, KF3): the party a client's request
 * names, as far as the AS can establish it: a client that authenticated by its
 * identifier, and a public client (`none`, or no method) as the holder of the
 * credential it presented, named by its client identifier with no
 * authentication claimed. One rule for every attributed operation a client's
 * request at the token or revocation endpoint commits.
 */
export function requestingClient(client: { clientId: string; clientAuthMethod?: unknown }): TransitionActingParty {
  const unauthenticated = client.clientAuthMethod === undefined || client.clientAuthMethod === "none";
  return { id: client.clientId, kind: unauthenticated ? "token-holder" : "client" };
}
