/**
 * @spec mission-template#dispatch-handoff (#1158; D357, D358, D361)
 *
 * The Dispatch Handoff conveys a dispatched instance to its selected Agent.
 * The Dispatcher holds the instance's access token, sender-constrained to its
 * own key; the instance's approved agent is the selected Agent (the Mission
 * Record's `client_id`). The Dispatcher exchanges the token (RFC 8693, the
 * mission-dispatch-handoff token type, a DPoP proof of the token's own key) for a
 * short-lived, single-use grant naming the Agent as its only redeemer; the
 * Agent redeems it under RFC 7523, authenticating as itself with its own key,
 * for a token of its own. The grant is validated apart from the child grant:
 * its own `typ`, its own single-use store.
 */

import { randomBytes } from "node:crypto";
import { createLocalJWKSet, type CryptoKey, decodeJwt, type JSONWebKeySet, jwtVerify, SignJWT } from "jose";
import { errors, type KoaContextWithOIDC } from "oidc-provider";
import type Provider from "oidc-provider";
import { carriedUnder, isSubsetSetUnderIgnoringCapabilitySources } from "@mission/core";
import { withTransaction } from "@mission/store";
import {
  delegationLimitViolation,
  malformedMatcherInRequest,
  refusedMemberInRequest,
} from "../kernel/authorization-details-metadata.js";
import { issuedWhole, projectThroughEffectiveUnder, SourceUnavailableError } from "../kernel/derive.js";
import { roundedIntegersByEntry } from "../kernel/intent.js";
import type { AuthorityEntry, MissionRecord } from "../kernel/types.js";
import { FirstDeliveryClaimLostError, GateError, MissionStateUnavailableError } from "../kernel/kernel.js";
import { CHILD_JWT_BEARER_GRANT_TYPE } from "./child-grant.js";
import { refuseTokenEndpointProof } from "./dpop-replay.js";
import {
  authoritySource,
  presentedTokenAuthority,
  subjectTokenRefusal,
  txError,
  verifySubjectPossession,
  verifyTokenEndpointDpop,
} from "./continuation-grant.js";
import { exchangeGateRefusal, knownDependencyFailure, readableLifecycle, underOneSecondLeft } from "./delegation-exchange.js";
import {
  audienceCarriedEntries,
  firstIssuanceConfirmations,
  gateErrorToMissionError,
  lifecycleMissionError,
  MissionExchangeError,
  MissionGrantError,
  missionGrantExp,
  mintLineageRefreshToken,
  newResourceServer,
  firstResponseRefusal,
  replayFirstDelivery,
  noteReservedDerivation,
  resourceServerInfoFor,
  SCOPE_DECIDED_AT_SAVE,
  sourceUnavailableError,
  unreadableLifecycle,
  type AdapterOptions,
} from "./provider.js";

/** @spec mission-template#dispatch-handoff: the handoff grant's JWS `typ` (media type application/mission-dispatch-handoff+jwt). */
export const DISPATCH_HANDOFF_TYP = "mission-dispatch-handoff+jwt";

/** The handoff grant is short-lived, and never outlasts the instance. */
export const MAX_DISPATCH_HANDOFF_LIFETIME_S = 300;

/**
 * @spec mission-template#handoff-request, mission-base#exchange-types (#2095,
 * D1386): the handoff grant's token type. As `requested_token_type` it selects
 * the handoff; it is the response's `issued_token_type`. The grant is redeemed
 * with the JWT bearer grant, never presented as a `subject_token`.
 */
export const DISPATCH_HANDOFF_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:mission-dispatch-handoff";

/**
 * The parameters that select or shape another exchange: combined with the
 * handoff token type they are refused (`invalid_request`), never routed to that
 * exchange. `request_refresh_token` asks for a refresh token, which no Token
 * Exchange issues (@spec mission-base#exchange, #2095); the rest are Child
 * Mission creation's (`actor_token` included: the handoff has no actor).
 */
export const DISPATCH_HANDOFF_CONFLICTS = [
  "request_refresh_token",
  "mission_intent",
  "child_actor",
  "parent",
  "creation_request_id",
  "carryover_replacement",
  "actor_token",
] as const;

/** The AS signing material for the handoff grant (its token key, as for the child grant). */
export interface DispatchHandoffSigner {
  key: CryptoKey;
  kid: string;
  alg: string;
}

/**
 * @spec mission-template#dispatch-handoff single use, #831 — the grant's `jti`
 * names the AS process that issued it: `dho_<boot id>.<random>`. The record
 * of a consumed grant is in memory and does not survive a restart, so the
 * redemption accepts only a grant this process issued
 * ({@link issuedByThisProcess}). A boot identity, not a clock: a restart
 * within the second a grant was issued is still a different process. The
 * `jti` stays opaque to every other party, and base64url never contains `.`.
 */
function handoffJti(bootId: string | undefined): string {
  const random = randomBytes(16).toString("base64url");
  return bootId === undefined ? `dho_${random}` : `dho_${bootId}.${random}`;
}

/** Whether `jti` names a handoff grant issued by the process whose boot identity is `bootId`. */
export function issuedByThisProcess(jti: string, bootId: string): boolean {
  return jti.startsWith(`dho_${bootId}.`);
}

/**
 * @spec commitments#disclosure (#2095): the presented token's `mission` claim
 * as the handoff grant relays it, without `authority_hash` and without the
 * `parent` member's `authority_hash`. Every other member is relayed unchanged.
 */
function relayedMissionClaim(claim: unknown): unknown {
  if (typeof claim !== "object" || claim === null || Array.isArray(claim)) return claim;
  const { authority_hash: _unrelayed, ...mission } = claim as Record<string, unknown>;
  const parent = mission.parent;
  if (typeof parent !== "object" || parent === null || Array.isArray(parent)) return mission;
  const { authority_hash: _unrelayedParent, ...lineage } = parent as Record<string, unknown>;
  return { ...mission, parent: lineage };
}

/**
 * Mint the handoff grant: `aud` identifies the redeeming AS's token endpoint,
 * `client_id` the selected Agent (the Mission Record's `client_id`) as the
 * only redeemer. Signing only: the exchange counts its derivation once the
 * grant is signed ({@link handleDispatchHandoffExchange}).
 */
export async function mintDispatchHandoffGrant(
  signer: DispatchHandoffSigner,
  input: {
    issuer: string;
    instance: MissionRecord;
    missionClaim: unknown;
    authority: AuthorityEntry[];
    now: Date;
    /** The presented subject token's `exp`, in epoch seconds. */
    subjectExp: number;
    /** This process's boot identity ({@link AdapterOptions.processBootId}). */
    bootId?: string;
  },
): Promise<{ grant: string; jti: string; expiresIn: number }> {
  const nowS = Math.floor(input.now.getTime() / 1000);
  // @spec mission-template#handoff-grant, mission-base#another-client (#2095,
  // D1386): never outlasts the subject token or the instance.
  const exp = Math.min(
    nowS + MAX_DISPATCH_HANDOFF_LIFETIME_S,
    Math.floor(Date.parse(input.instance.expires_at) / 1000),
    input.subjectExp,
  );
  const jti = handoffJti(input.bootId);
  const grant = await new SignJWT({
    mission: relayedMissionClaim(input.missionClaim),
    authorization_details: input.authority,
    client_id: input.instance.client_id,
  })
    .setProtectedHeader({ alg: signer.alg, kid: signer.kid, typ: DISPATCH_HANDOFF_TYP })
    .setIssuer(input.issuer)
    .setAudience(`${input.issuer}/token`)
    .setSubject(input.instance.subject.sub)
    .setIssuedAt(nowS)
    .setExpirationTime(exp)
    .setJti(jti)
    .sign(signer.key);
  return { grant, jti, expiresIn: exp - nowS };
}

/** The claims of a verified handoff grant. */
export interface DispatchHandoffClaims {
  clientId: string;
  missionId: string;
  missionIssuer: unknown;
  authority: AuthorityEntry[];
  jti: string;
  expMs: number;
}

/**
 * @spec mission-template#dispatch-handoff redemption step 1: verify the
 * grant's signature, `typ` and `exp`, and that its `aud` identifies this AS's
 * token endpoint. `undefined` for any grant that fails, a child grant
 * included: the handoff grant is validated apart from it.
 */
export async function verifyDispatchHandoffGrant(
  grant: string,
  jwks: JSONWebKeySet,
  issuer: string,
): Promise<DispatchHandoffClaims | undefined> {
  let payload: Record<string, unknown>;
  try {
    const verified = await jwtVerify(grant, createLocalJWKSet(jwks), {
      issuer,
      audience: `${issuer}/token`,
      typ: DISPATCH_HANDOFF_TYP,
    });
    payload = verified.payload as Record<string, unknown>;
  } catch {
    return undefined;
  }
  const mission = payload.mission as { id?: unknown; issuer?: unknown } | undefined;
  const authority = payload.authorization_details;
  if (
    typeof payload.client_id !== "string" ||
    typeof mission?.id !== "string" ||
    typeof payload.jti !== "string" ||
    typeof payload.exp !== "number" ||
    !Array.isArray(authority) ||
    authority.length === 0
  ) {
    return undefined;
  }
  return {
    clientId: payload.client_id,
    missionId: mission.id,
    missionIssuer: mission.issuer,
    authority: authority as AuthorityEntry[],
    jti: payload.jti,
    expMs: payload.exp * 1000,
  };
}

/**
 * @spec mission-template#dispatch-handoff: the exchange. The router has
 * already selected it by `requested_token_type` (the handoff token type, an
 * access-token subject, no conflicting selector). Steps follow the Template
 * profile; the response is
 * the handoff grant. A successful exchange is one derivation from the
 * instance, counted once, separately from the redemption (#1648, D764).
 */
export async function handleDispatchHandoffExchange(opts: AdapterOptions, ctx: KoaContextWithOIDC): Promise<void> {
  const { kernel } = opts;
  const params = ctx.oidc.params as Record<string, unknown>;
  // The grant carries authority, not scope: a requested `scope` is refused,
  // as on the child-creation exchange that also issues a grant.
  if (params.scope !== undefined) {
    throw new errors.InvalidScope("scope is not supported on this exchange", String(params.scope));
  }
  // 1. The subject token, and possession of the key it is bound to. @spec
  //    mission-template#handoff-request (#2095, D1383 A): a failure of step 1
  //    or 2, or a Mission without the `template` member, is an unacceptable
  //    input at a Token Exchange: invalid_request, with neither Mission member.
  //    The token's own expiry waits for the gate (@spec mission-base#exchange).
  const resolved = await verifySubjectPossession(opts, ctx, { subjectError: "invalid_request", deferExpiry: true });
  if (!resolved) return;
  // 2. The authenticated client is the client the token was issued to, the
  //    Dispatcher: the check that replaces the base's Mission's-client check
  //    (@spec mission-base#another-client).
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  if (resolved.claims.client_id !== client.clientId) {
    txError(ctx, 400, "invalid_request", "subject_token was not issued to the authenticated client");
    return;
  }
  // 3. A dispatched instance, active.
  const record = resolved.record;
  if (!record.template) {
    txError(ctx, 400, "invalid_request", "subject_token's Mission is not a dispatched instance");
    return;
  }
  // @spec mission#issuance-gating (D369): an instance that is not active makes
  // its token unacceptable for this exchange, so the refusal is
  // invalid_request (RFC 8693 Section 2.2.2), carrying the mission_error value
  // for the instance's state. The grant's JWT-bearer redemption keeps
  // invalid_grant. @spec mission-base#gating (#2095, D1378 ruling 5): a stored
  // lifecycle the AS cannot read establishes no state, so it is refused 503
  // with neither Mission member, never as an ending.
  const active = readableLifecycle(kernel, record);
  if (active.state !== "active") {
    throw new MissionExchangeError(`dispatched instance is ${active.state}`, lifecycleMissionError(active));
  }
  // 4. The subject token itself, after the gate (@spec mission-base#exchange
  // step 5, #2095, D1383 P0 and A): a token of a revoked or lost grant, or one
  // that has expired, hands off nothing, refused invalid_request with neither
  // Mission member. No await follows before the grant is signed.
  const unstanding = await subjectTokenRefusal(opts, ctx.oidc.provider, resolved);
  if (unstanding) {
    txError(ctx, 400, "invalid_request", unstanding);
    return;
  }
  const subjectExp = resolved.claims.exp;
  if (typeof subjectExp !== "number") {
    txError(ctx, 400, "invalid_request", "subject_token carries no expiry to bound the handoff grant");
    return;
  }
  if (underOneSecondLeft(subjectExp * 1000)) {
    txError(ctx, 400, "invalid_request", "subject_token has expired");
    return;
  }
  const presented = presentedTokenAuthority(resolved.claims);
  if (!presented) {
    txError(ctx, 400, "invalid_request", "subject_token carries no readable authorization_details");
    return;
  }

  // 6. The handed-off authority: within the presented token's and the current
  //    effective set, the request (if any) a subset of both.
  let requested: AuthorityEntry[] | undefined;
  const requestedRaw = params.authorization_details;
  if (requestedRaw !== undefined) {
    let parsed: unknown = requestedRaw;
    // @spec resource-access#entry-validation, child-delegation#fanout (#2096,
    // D1404): per requested entry, the numbers the client wrote as fractions
    // that binary64 read as integers; text the strict reader cannot read is
    // refused as text that does not parse.
    let rounded: ReadonlySet<string>[] = [];
    if (typeof requestedRaw === "string") {
      try {
        parsed = JSON.parse(requestedRaw);
      } catch {
        throw new errors.InvalidRequest("authorization_details must be a JSON array");
      }
      const strict = roundedIntegersByEntry(requestedRaw);
      if (!strict) throw new errors.InvalidRequest("authorization_details must be a JSON array");
      rounded = strict;
    }
    if (!Array.isArray(parsed)) throw new errors.InvalidRequest("authorization_details must be a JSON array");
    // @spec resource-access#entry-validation (#1278, D457): the projection
    // below rebuilds each entry and would drop `locations` silently, so an
    // entry of this type carrying it is refused before any grant is minted.
    const refusedMember = refusedMemberInRequest(parsed);
    if (refusedMember) {
      txError(ctx, 400, "invalid_authorization_details", refusedMember);
      return;
    }
    // @spec resource-access#matching-allowed-delegates (#1373): the projection
    // rebuilds each delegate matcher from `sub` and `sub_profile`, so a
    // requested matcher carrying another member is refused, never projected
    // without it.
    const malformedMatcher = malformedMatcherInRequest(parsed);
    if (malformedMatcher) {
      txError(ctx, 400, "invalid_authorization_details", malformedMatcher);
      return;
    }
    // @spec resource-access#entry-validation, child-delegation#fanout (#2096,
    // D1404): a requested delegation limit is read as at creation, from the
    // client's text.
    for (const [i, entry] of parsed.entries()) {
      const refused = delegationLimitViolation(entry, rounded[i]);
      if (refused) {
        txError(ctx, 400, "invalid_authorization_details", refused);
        return;
      }
    }
    requested = parsed as AuthorityEntry[];
  }
  let effective: AuthorityEntry[];
  try {
    effective = authoritySource(opts).effectiveAuthoritySet(active);
  } catch (e) {
    if (e instanceof SourceUnavailableError) {
      txError(ctx, 503, "temporarily_unavailable", e.message);
      return;
    }
    throw e;
  }
  // @spec resource-access#qualified-narrowing (#1377, D1025): only the
  // effective entries issuance may carry, whatever source supplied them; a
  // modified entry is carried only where the declared `narrowing` permits it,
  // and an unchanged one as it stands.
  const narrowing = opts.kernel.narrowingDeclaration();
  effective = carriedUnder(narrowing, effective, active.authority_set);
  let authority: AuthorityEntry[];
  if (requested === undefined) {
    authority = projectThroughEffectiveUnder(narrowing, presented, effective);
  } else {
    if (!isSubsetSetUnderIgnoringCapabilitySources(narrowing, requested, presented)) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details exceed the presented token's authority");
      return;
    }
    if (!isSubsetSetUnderIgnoringCapabilitySources(narrowing, requested, effective)) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details exceed the Mission authority");
      return;
    }
    authority = projectThroughEffectiveUnder(narrowing, requested, effective);
    // @spec mission#subset, mission#error-mapping (#1513; #1508, D625): every
    // requested entry is issued whole, or the request is refused.
    if (!issuedWhole(requested, effective)) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details cannot be issued whole");
      return;
    }
  }
  if (authority.length === 0) {
    txError(ctx, 400, "invalid_authorization_details", "handed-off authorization_details must be non-empty");
    return;
  }

  // 5. The recipient is the instance's recorded client_id (its selected
  //    Agent), never a request parameter.
  if (!opts.childGrantKey || !opts.childGrantKid || !opts.childGrantAlg) {
    ctx.status = 501;
    ctx.body = { error: "dispatch_handoff_unsupported" };
    return;
  }
  const { grant, jti, expiresIn } = await mintDispatchHandoffGrant(
    { key: opts.childGrantKey, kid: opts.childGrantKid, alg: opts.childGrantAlg },
    {
      issuer: opts.issuer,
      instance: active,
      missionClaim: resolved.claims.mission,
      authority,
      now: kernel.nowDate(),
      subjectExp,
      ...(opts.processBootId !== undefined ? { bootId: opts.processBootId } : {}),
    },
  );
  // @spec derivation-limits#refresh-and-exchange, mission#issuance-gating
  // (#1648, D764): the successful exchange is one derivation from the instance,
  // counted once against it, apart from the redemption's own. It is counted
  // only after the grant is signed, under the grant's own jti, so an exchange
  // refused before admission counts nothing; at the limit the signed grant is
  // discarded and the refusal is invalid_grant with derivations_exhausted, while
  // a lifecycle refusal stays invalid_request (D369). The fresh reservation is
  // settled with the response (#935, D942): released when the exchange
  // answers 200, settled as not accepted when the request fails in process
  // before the grant is delivered (a request-path drain that throws, for
  // one). A release-fence refusal after a 200 keeps the count: its Mission
  // has ended, and the fence refunds nothing (D771, D772).
  try {
    const admitted = kernel.reserveDerivation(active.id, { operationId: `dispatch-handoff-exchange:${jti}`, artifactId: jti });
    const reservationId = admitted.reservation.reservation.reservationId;
    if (admitted.reservation.kind === "reserved") noteReservedDerivation(kernel, ctx, { reservationId, artifactId: jti });
    else kernel.releaseDerivation(reservationId, { artifactId: jti });
  } catch (e) {
    // @spec mission-base#gating, runtime#input-authority-dependency (#2095,
    // D1378 ruling 5): the exchange's gate refusal, a dependency classified
    // by its kind.
    throw exchangeGateRefusal(opts, e, active.id);
  }
  ctx.status = 200;
  ctx.set("cache-control", "no-store");
  ctx.body = {
    access_token: grant,
    issued_token_type: DISPATCH_HANDOFF_TOKEN_TYPE,
    token_type: "N_A",
    expires_in: expiresIn,
  };
}

/** The `mission_refusal` values of a continuing refusal, which leaves the grant usable. */
const CONTINUING_REFUSALS: ReadonlySet<string> = new Set(["suspended", "ancestor_suspended", "derivations_exhausted"]);

function refuse(ctx: KoaContextWithOIDC, error: string, description: string): void {
  ctx.status = 400;
  ctx.body = { error, error_description: description };
  ctx.set("cache-control", "no-store");
}

/**
 * @spec mission-template#dispatch-handoff: redemption. Client authentication
 * (private_key_jwt) has run, so `ctx.oidc.client` is the authenticated client.
 * Steps follow the Template profile's redemption rules. The access token is
 * issued to the Agent under a provider Grant of its own, recorded in the
 * Mission-bound grant index (kind `dispatch-handoff`). The redemption is one
 * counted derivation (`reserveDerivation` here, keyed by the grant); the
 * save-time hook then resolves the grant through the index and re-gates with
 * `gateActive` only, so nothing is counted twice.
 *
 * @spec mission-template#dispatch-handoff, mission-base#token-response
 * (#2095, owner ruling D1379 (1), (2)): the redemption starts the instance's
 * grant lineage, whose client is the Agent: the first redemption binds the
 * instance's own Grant, over its issuable set, and every redemption returns
 * a refresh token of that lineage, bound to the Agent's key. The handed-off
 * authority bounds the access token; a refresh is bounded by the instance's
 * Approved Authority.
 */
export async function handleDispatchHandoffRedemption(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  assertion: string,
): Promise<void> {
  const { kernel } = opts;
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;

  // 1. The grant itself: signature, typ, exp, and aud = this token endpoint.
  // @spec #831 (role binding): the grant is signed by the AS token key and verifies under it alone.
  const grant = await verifyDispatchHandoffGrant(assertion, opts.accessTokenJwks as JSONWebKeySet, opts.issuer);
  if (!grant) {
    refuse(ctx, "invalid_grant", "invalid dispatch handoff grant");
    return;
  }
  // @spec mission-template#dispatch-handoff single use, #831: the record of a
  // consumed grant is in memory and does not survive a restart, so a grant
  // another process issued is refused, whenever that process ran. With a key
  // ring its signature would otherwise verify again after the restart.
  if (opts.processBootId !== undefined && !issuedByThisProcess(grant.jti, opts.processBootId)) {
    refuse(
      ctx,
      "invalid_grant",
      "dispatch handoff grant was issued by an earlier process; single-use state is not retained across restarts",
    );
    return;
  }

  // 2. One client: the grant's redeemer, the authenticated client, and the
  //    instance's recorded client_id (its selected Agent).
  if (grant.clientId !== client.clientId) {
    refuse(ctx, "invalid_grant", "dispatch handoff grant redeemer does not match the authenticated client");
    return;
  }
  //    The grant is AS-signed and minted only for a dispatched instance's
  //    recorded client_id, so the record comparison below is defence in depth
  //    against a grant this AS did not mint that way.
  const record = kernel.get(grant.missionId);
  if (!record || record.issuer !== grant.missionIssuer || record.client_id !== grant.clientId || !record.template) {
    refuse(ctx, "invalid_grant", "dispatch handoff grant does not match a dispatched instance's selected Agent");
    return;
  }

  // The Agent's own key: its DPoP proof binds the token it receives. Every
  // proof failure is invalid_dpop_proof (@spec RFC 9449 Section 4.3, #1163
  // review), a stale or incomplete proof included.
  const proofJws = ctx.get("DPoP");
  if (!proofJws) {
    // D1419 (5): a missing required proof is a failed proof, as the
    // exchange leg answers it.
    refuseTokenEndpointProof(ctx, { description: "DPoP proof JWT required" });
    return;
  }
  const verified = await verifyTokenEndpointDpop(opts, proofJws);
  if (!verified.ok) {
    refuseTokenEndpointProof(ctx, verified);
    return;
  }
  const { jkt } = verified.proof;

  // @spec mission-template#handoff-redemption, mission-base#gating (#2095,
  // D1417 call 8): the instance's state, once the grant and its presenter are
  // validated and before the grant is taken. An ended Mission is refused
  // invalid_grant with its mission_error, whether or not the grant was
  // consumed. A continuing refusal (a suspended instance or ancestor) tells
  // the presenter the grant stays usable, so it is given only for a grant no
  // redemption holds; a consumed grant is refused as already redeemed, and
  // one another redemption holds unconfirmed as in progress (that redemption
  // can still confirm it), each with no Mission diagnostic. The atomic
  // single-use reservation below, the counted gate and the release-time check
  // are unchanged.
  try {
    kernel.gateActive(record.id);
  } catch (e) {
    const refusal = gateRefusal(opts, e, record.id);
    const held =
      refusal instanceof MissionGrantError &&
      refusal.missionError !== undefined &&
      CONTINUING_REFUSALS.has(refusal.missionError)
        ? kernel.dispatchHandoffs.held(grant.jti)
        : undefined;
    if (held === "consumed") {
      refuse(ctx, "invalid_grant", "dispatch handoff grant was already redeemed");
      return;
    }
    if (held === "in-progress") {
      refuse(ctx, "invalid_grant", "another redemption of this dispatch handoff grant is in progress; the grant redeems only if that redemption issues nothing");
      return;
    }
    throw refusal;
  }

  // 5 (resolved first). The grant's authority narrowed by the current
  //    effective set, resolved through the authority source BEFORE the grant
  //    is taken (#1163 review): a transient outage refuses 503 and leaves the
  //    grant redeemable.
  let effective: AuthorityEntry[];
  try {
    effective = authoritySource(opts).effectiveAuthoritySet(record);
  } catch (e) {
    if (e instanceof SourceUnavailableError) {
      txError(ctx, 503, "temporarily_unavailable", e.message);
      return;
    }
    throw e;
  }
  // @spec resource-access#qualified-narrowing (#1377, D1025): as at the mint.
  const narrowing = opts.kernel.narrowingDeclaration();
  const authority = projectThroughEffectiveUnder(
    narrowing,
    grant.authority,
    carriedUnder(narrowing, effective, record.authority_set),
  );
  if (authority.length === 0) {
    refuse(ctx, "invalid_grant", "the handed-off authority is no longer within the instance's effective authority");
    return;
  }
  // @spec mission-template#dispatch-handoff, mission#token-response (#2095,
  // D1378 ruling 1): the Mission Issuer assigns the token's audience from the
  // handed-off authority, the first handed-off entry's resource, as the child
  // redemption does, and the token carries only the entries approved for it.
  const audience = (authority[0] as AuthorityEntry).resource;
  const carried = audienceCarriedEntries(record, [audience], authority);

  // 4. Single use: the jti is taken atomically, then confirmed once the token
  //    exists; a redemption that issues no token releases it, so the grant
  //    stays redeemable within its lifetime.
  const taken = kernel.dispatchHandoffs.reserve({ jti: grant.jti, missionId: record.id, expMs: grant.expMs });
  if (taken === "consumed") {
    refuse(ctx, "invalid_grant", "dispatch handoff grant was already redeemed");
    return;
  }
  // @spec mission-template#handoff-redemption step 4, RFC 7523 Section 3.1
  // (#2095, D1415): a presentation while another redemption holds the jti is
  // a further presentation of the grant, refused invalid_grant. That
  // redemption releases the jti if it issues nothing, so the grant can then
  // redeem.
  if (taken === "in-progress") {
    refuse(ctx, "invalid_grant", "another redemption of this dispatch handoff grant is in progress; the grant redeems only if that redemption issues nothing");
    return;
  }
  // @spec mission-base#lineage (#2095, D1411): an instance that does not
  // renew by refresh tokens renews by nothing. Its client's first response is
  // claimed in the kernel, atomically, so of handoff grants redeemed at once
  // exactly one mints it; a self-dispatched instance's Dispatch claimed it
  // already. Any other grant replays the delivered response while it is
  // valid, under the key it is bound to, and only where it expires no later
  // than that grant (D1415), or is refused as a grant that can no longer be
  // redeemed.
  let firstClaim: string | undefined;
  if (kernel.renewalOf(record.id)?.form !== "refresh") {
    const first = kernel.claimFirstDelivery(record.id, "client");
    if (first.kind === "claimed") {
      firstClaim = first.claim;
    } else {
      let replayed: boolean;
      try {
        replayed = await replayFirstDelivery(
          opts,
          provider,
          ctx,
          record.id,
          first,
          { jkt, audience, bounds: [carried], exp: grant.expMs / 1000 },
          (e) => gateRefusal(opts, e, record.id),
        );
      } catch (e) {
        kernel.dispatchHandoffs.release(grant.jti);
        throw e;
      }
      if (replayed) {
        kernel.dispatchHandoffs.confirm(grant.jti);
        return;
      }
      kernel.dispatchHandoffs.release(grant.jti);
      refuse(ctx, "invalid_grant", firstResponseRefusal("the instance", first));
      return;
    }
  }

  // 3 and 5. The Agent's token, under a provider Grant owned by the Agent and
  //    recorded as Mission-bound. The redemption is one counted derivation,
  //    reserved against the grant's own jti as its operation identity
  //    (@spec control-plane#serialization): its gate refuses an instance that
  //    is not active (the grant is then released), and a retry after a failed
  //    attempt replays that reservation and never counts twice.
  let oidcGrant: { destroy: () => Promise<void> } | undefined;
  let derivationReservation: string | undefined;
  let freshReservation = false;
  let jwt: string;
  let at: InstanceType<Provider["AccessToken"]>;
  let refreshToken: string | undefined;
  try {
    const agentGrant = new provider.Grant({
      accountId: record.subject.sub,
      clientId: record.client_id,
      exp: missionGrantExp(record.expires_at),
    } as never);
    for (const entry of authority) {
      (agentGrant as unknown as { addRar: (d: unknown) => void }).addRar(entry);
    }
    const grantId = await agentGrant.save();
    oidcGrant = agentGrant as unknown as { destroy: () => Promise<void> };
    kernel.missionBoundGrants.record({ grantId, missionId: record.id, kind: "dispatch-handoff" });
    // @spec mission-base#lineage (#2095, D1411): the count of a first
    // response under a `none` instance commits only with its claim's fence.
    const claimHeld = firstClaim;
    const reserve = () => kernel.reserveDerivation(record.id, { operationId: `dispatch-handoff:${grant.jti}` });
    const admitted = claimHeld
      ? withTransaction(kernel.db, () => {
          kernel.fenceFirstDelivery(record.id, "client", claimHeld);
          return reserve();
        })
      : reserve();
    derivationReservation = admitted.reservation.reservation.reservationId;
    freshReservation = admitted.reservation.kind === "reserved";

    const info = resourceServerInfoFor(audience, opts.accessTokenTTL ?? 300);
    // @spec mission-base#another-client (#2095, D1411): under the `none`
    // form the Agent's token also expires no later than the handoff grant it
    // redeems.
    info.accessTokenTTL = Math.min(
      info.accessTokenTTL,
      Math.max(1, Math.floor((Date.parse(record.expires_at) - Date.now()) / 1000)),
      ...(firstClaim ? [Math.max(1, Math.floor((grant.expMs - Date.now()) / 1000))] : []),
    );
    at = new provider.AccessToken({
      accountId: record.subject.sub,
      client,
      grantId,
      gty: CHILD_JWT_BEARER_GRANT_TYPE,
      rar: carried,
      scope: SCOPE_DECIDED_AT_SAVE,
    });
    at.resourceServer = newResourceServer(provider, audience, info);
    at.jkt = jkt; // sender-constrained to the Agent's own key
    ctx.oidc.entity("AccessToken", at);
    jwt = await at.save();

    // The instance's grant lineage, after the gated and counted access token
    // is saved, so a refused redemption binds nothing. A first redemption
    // binds the instance's own Grant, owned by the Agent (the instance's
    // client) and holding its issuable set; a concurrent first redemption
    // that loses the binding uses the winner's Grant and drops its own.
    let lineageGrantId = kernel.get(record.id)?.grant_id ?? undefined;
    if (!lineageGrantId) {
      const lineage = new provider.Grant({
        accountId: record.subject.sub,
        clientId: record.client_id,
        exp: missionGrantExp(record.expires_at),
      } as never);
      for (const entry of kernel.issuableAuthoritySet(record)) {
        (lineage as unknown as { addRar: (d: unknown) => void }).addRar(entry);
      }
      const saved = await lineage.save();
      lineageGrantId = kernel.bindFirstGrant(record.id, saved);
      if (lineageGrantId !== saved) await (lineage as unknown as { destroy: () => Promise<void> }).destroy();
    }
    refreshToken = await mintLineageRefreshToken(opts, provider, ctx, {
      record,
      grantId: lineageGrantId,
      jkt,
      gty: CHILD_JWT_BEARER_GRANT_TYPE,
      ...(at.scope ? { scope: at.scope } : {}),
    });
  } catch (e) {
    // No token was issued: release the grant and drop the Agent's provider
    // Grant. A derivation already reserved stays pending under the grant's
    // operation identity, so the retry mints against it. A lineage Grant this
    // attempt bound stays bound, so the retry reuses it.
    if (firstClaim) kernel.releaseFirstDelivery(record.id, "client", firstClaim);
    kernel.dispatchHandoffs.release(grant.jti);
    await oidcGrant?.destroy();
    if (e instanceof SourceUnavailableError) {
      txError(ctx, 503, "temporarily_unavailable", e.message);
      return;
    }
    if (e instanceof FirstDeliveryClaimLostError) {
      refuse(ctx, "invalid_grant", "the instance renews by nothing: another presentation holds its first token response");
      return;
    }
    throw gateRefusal(opts, e, record.id);
  }
  // @spec mission-base#lineage (#2095, D1411): a failure from here until the
  // first response is recorded releases its claim at once.
  try {
  // @spec derivation-limits#counted-operations (#935, D942): a fresh
  // reservation is settled with the response, released on a 200 and settled
  // as not accepted when the request fails in process before the token is
  // delivered; the grant stays consumed either way. A held reservation that
  // this retry replayed is released here: an earlier attempt counted it.
  if (freshReservation) {
    noteReservedDerivation(kernel, ctx, { reservationId: derivationReservation as string, artifactId: at.jti });
  } else {
    kernel.releaseDerivation(derivationReservation as string, { artifactId: at.jti });
  }
  kernel.dispatchHandoffs.confirm(grant.jti);

  const body = {
    access_token: jwt,
    token_type: "DPoP",
    expires_in: at.expiration,
    ...(refreshToken ? { refresh_token: refreshToken } : {}),
    ...(at.scope ? { scope: at.scope } : {}),
    authorization_details: carried,
    // @spec mission-base#token-response: the committed record values.
    mission_id: record.id,
    mission_expires_at: record.expires_at,
    // @spec mission-template#dispatch-handoff (#2095, D1383 D): every
    // redemption confirms the instance's Intent and Subject, which the Agent
    // verifies against what the Dispatcher provided.
    ...firstIssuanceConfirmations(record),
  };
  if (firstClaim) {
    kernel.recordFirstDelivery(record.id, "client", firstClaim, { response: body, jkt, exp: decodeJwt(jwt).exp as number });
  }
  ctx.status = 200;
  ctx.body = body;
  ctx.set("cache-control", "no-store");
  } catch (e) {
    if (firstClaim) kernel.releaseFirstDelivery(record.id, "client", firstClaim);
    throw e;
  }
}

/**
 * The redemption's refusal of a kernel {@link GateError}: `invalid_grant`,
 * with `mission_error` where a value applies. @spec mission-base#gating,
 * runtime#input-authority-dependency (#2095, D1378 ruling 5): state the AS
 * cannot establish (an unreadable stored lifecycle, a state read that cannot
 * complete, a dependency it cannot establish) is 503 with neither Mission
 * member, and a dependency known to have failed `invalid_grant` with neither.
 */
function gateRefusal(opts: AdapterOptions, e: unknown, missionId: string): unknown {
  if (e instanceof MissionStateUnavailableError) return sourceUnavailableError(e.message);
  if (!(e instanceof GateError)) return e;
  const observed = opts.kernel.observedRecord(missionId);
  if (unreadableLifecycle(observed)) return sourceUnavailableError("the Mission's stored lifecycle could not be read");
  if (e.reason === "authority_dependency") {
    return knownDependencyFailure(e) ? new MissionGrantError(e.message) : sourceUnavailableError(e.message);
  }
  return new MissionGrantError(e.message, gateErrorToMissionError(e.reason, observed));
}
