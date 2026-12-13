/**
 * @spec draft-mcguinness-oauth-id-continuation-assertion-02 (RFC 8693 token
 * exchange -> continuation ID-JAG)
 *
 * The token-exchange grant at /token: a client presents an Identity Continuation
 * Assertion (ICA) as the RFC 8693 `subject_token` and receives a Mission-rooted
 * continuation ID-JAG as the issued token. This is the end-to-end intra-domain
 * continuation hop. It layers the current-actor check over the ICA validator:
 * the ICA `act` MUST equal the authenticated client's canonical actor identity,
 * and the DPoP proof key MUST be the ICA's confirmed key, before a continuation
 * is minted. The request carries no `actor_token` (ICA -02 5.5.1).
 *
 * The ID-JAG is minted through `issueCrossDomainGrant` (the single PR-B emitter),
 * which signs with a direct `SignJWT` and runs `gateDerivation` EXACTLY ONCE — it
 * is never routed through `provider.AccessToken`, so the Mission gate is not
 * double-run.
 */

import { createHash } from "node:crypto";
import { handleCrossOrgChainExchange } from "./cross-org-grant.js";
import { type ActObject, extendChainCollapsing, flattenActChain } from "@mission/actor-chain";
import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  errors as joseErrors,
  type JWK,
  jwtVerify,
} from "jose";
import { errors, type KoaContextWithOIDC } from "oidc-provider";
import type Provider from "oidc-provider";
import {
  checkContinuationFreshness,
  ContinuationAssertionError,
  IDENTITY_CONTINUATION_TOKEN_TYPE,
  issuerAttestsFor,
  type ValidatedContinuation,
  validateContinuationAssertion,
} from "../kernel/continuation-assertion.js";
import { DEFAULT_CONTINUATION_HOP_LIMIT, newContinuationHandle } from "../kernel/continuation-store.js";
import { audienceProjection, audienceReferences } from "../kernel/approved-audience.js";
import {
  ID_JAG_TOKEN_TYPE,
  AuthorityNarrowedToEmptyError,
  conveyedCopy,
  DestinationClientUnresolvedError,
  issueCrossDomainGrant,
  RequestedAuthorityExceededError,
  resolveDestinationClientId,
} from "../kernel/cross-domain.js";
import type { DelegateCandidate } from "../kernel/delegate-matcher.js";
import {
  malformedMatcherInRequest,
  refusedMemberInRequest,
  SUPPORTED_AUTHORIZATION_DETAILS_TYPES,
  validateMissionResourceAccessSchema,
} from "../kernel/authorization-details-metadata.js";
import {
  type EffectiveAuthoritySource,
  projectRarThroughMission,
  issuedWhole,
  projectThroughEffective,
  projectThroughEffectiveUnder,
  SourceUnavailableError,
} from "../kernel/derive.js";
import {
  DPOP_PROOF_REPLAY_WINDOW_S,
  entryOverlapsResource,
  isSubsetSetIgnoringCapabilitySources,
  isSubsetEntry,
  isSubsetSetUnderIgnoringCapabilitySources,
  narrowingPermits,
  carriedUnder,
  projectScope,
  splitScope,
} from "@mission/core";
import { UniqueViolationError } from "@mission/store";
import { dpopProofIatAcceptableAt, refuseTokenEndpointProof, type TokenEndpointProofFailure } from "./dpop-replay.js";
import {
  type CreationOperation,
  type CreationReservation,
  creationFingerprint,
  isValidCreationRequestId,
  normalizedScope,
} from "../kernel/creation-idempotency.js";
import {
  DEFERRAL_EXPIRES_IN,
  DEFERRAL_INTERVAL,
  DEFERRED_GRANT_TYPE,
  EXPANSION_DEFERRAL_PREFIX,
  ExpansionDeferralError,
  type ExpansionDeferralStore,
} from "../kernel/deferred.js";
import { requestsDeferral } from "./deferred-mission-approval.js";
import { reconciliationStatusFor, successorAuthority } from "../kernel/expansion.js";
import { CarryoverRetrievalError } from "../kernel/carryover.js";
import {
  ChildDelegationError,
  createChildMission,
  presentedTokenChildRefusal,
  presentedTokenFanoutRefusal,
} from "../kernel/child-delegation.js";
import { creationAcceptanceRef, IntentError, SubmissionAdmission } from "../kernel/intent.js";
import { GateError } from "../kernel/kernel.js";
import {
  assertSuccessorMaxBudget,
  deploymentCrossDomain,
  StandingPaymentLineageError,
  standingPaymentRootOf,
} from "../kernel/standing-payment.js";
import {
  drawdownRequested,
  adjudicateDrawdown,
  createCeilingDrawdownInCallerTx,
  DrawdownRefusal,
  type EncounterFacts,
  encounterFacts,
  encounterHint,
  refusesEncounter,
} from "../kernel/progressive.js";
import {
  type AuthorityEntry,
  type IntentSubmissionEvidenceFact,
  type MissionIntent,
  type MissionIntentSubmission,
  type MissionRecord,
  type MissionState,
  TERMINAL_STATES,
} from "../kernel/types.js";
import { mintChildGrant } from "./child-grant.js";
import {
  DISPATCH_HANDOFF_CONFLICTS,
  DISPATCH_HANDOFF_PARAM,
  handleDispatchHandoffExchange,
} from "./dispatch-handoff.js";
import { DELEGATION_HANDLE_CONFLICTS, handleDelegationHandleExchange } from "./delegation-handle.js";
import { EXPANSION_SELECTORS, handleDelegatedExchange, handleDesignationExchange } from "./delegation-exchange.js";
import { handleNarrowingExchange } from "./narrowing-exchange.js";
import {
  childErrorCode,
  firstIssuanceConfirmations,
  gateErrorToMissionError,
  refusalMembers,
  intentErrorToOidc,
  InvalidAuthorizationDetails,
  lifecycleMissionError,
  MissionGrantError,
  audienceCarriedEntries,
  newResourceServer,
  SCOPE_DECIDED_AT_SAVE,
  requiredEvidenceTypesFor,
  resourceServerInfoFor,
} from "./provider.js";
import type { AdapterOptions } from "./provider.js";
import { capabilityEnabled, type ProviderCapability } from "./capabilities.js";

/** @spec RFC 8693 §2.1 — the token-exchange grant type. */
export const TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";

/** @spec RFC 8693 §3 — the access-token token type (the async-delegation subject_token). */
export const ACCESS_TOKEN_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
/** @spec cross-org-delegation#projection-exchange: the Chain Presentation subject_token_type. */
const CHAIN_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:mission-delegation-chain";

/** @spec RFC 8693 §3 — the JWT token type. The `requested_token_type` that selects
 *  the CHILD-CREATION exchange (a child-bound RFC 7523 JWT authorization grant is
 *  issued); it also matches the response `issued_token_type`. */
export const JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt";

/** @spec RFC 8693 §3 — the refresh-token token type. NEVER acceptable as
 *  `subject_token` for expansion/child-creation (#448: a reusable bearer refresh
 *  credential MUST NOT be the possession carrier). */
export const REFRESH_TOKEN_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";

/**
 * The (iss, jti) replay cache shape (from `newReplayCache()`). `seen` is the
 * early CHECK; `recordOnce` is the atomic first-writer reservation, taken once
 * validation and the Mission gate succeed and before the grant is signed
 * (@spec issuance-grant#effective-set-projection, #617 review 1;
 * @spec id-continuation-assertion, ICA -02 5.5.7).
 */
export type ContinuationReplay = {
  seen: (iss: string, jti: string) => boolean;
  record: (iss: string, jti: string) => void;
  recordOnce: (iss: string, jti: string) => boolean;
};

/**
 * Deterministic, audience-local subject resolver: for a fixed (audience, global
 * subject) it MUST return the same value across hops and across AS restarts, so
 * the target RAS sees a stable `sub`. NOT random, NOT stored.
 */
export type SubjectResolver = (audience: string, subject: { iss: string; sub: string }) => string;

/**
 * Default deterministic audience-local subject: a stable digest over the AS
 * issuer (the constant local salt), the target audience, and the global subject.
 * Same (audience, subject) -> same value on every hop and every restart; never
 * the global subject; never stored.
 */
export function defaultSubjectResolver(issuer: string): SubjectResolver {
  return (audience, subject) =>
    `acct_${createHash("sha256").update(`${issuer}\n${audience}\n${subject.sub}`).digest("base64url")}`;
}

/** Set the RFC 6749 error body directly (status BEFORE body; no-store). Used for
 *  error codes oidc-provider does not model (`invalid_continuation`,
 *  `invalid_target`, `invalid_dpop_proof`) and for the `invalid_grant` returns
 *  whose distinct `error_description` the invalid_grant renderer would
 *  otherwise overwrite. */
export function txError(ctx: KoaContextWithOIDC, status: number, error: string, description: string): void {
  ctx.status = status;
  ctx.body = { error, error_description: description };
  ctx.set("cache-control", "no-store");
}

/** A continuation refusal raised from inside issuance (beforeSign), carrying its wire code. */
class ContinuationRefusal extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

/**
 * @spec id-continuation-assertion — refuse a Mission gate failure at the ICA
 * continuation exchange with the ICA -02 5.5.6 codes (owner ruling 2026-10-01;
 * core scoping in #921). A terminal Mission ended the chain:
 * `invalid_continuation`. A suspended one, or one under a non-active ancestor,
 * may still continue later: `unauthorized_client`, never `invalid_continuation`.
 * Contained or exhausted authority leaves the audience unpermitted:
 * `invalid_target`. The derivation cap is a limit: `invalid_grant`.
 * @spec continuation#transport-ica, mission-base#gating (#2095): the code
 * replaces only the error code; the members are the base's. `observed` is the
 * Mission's own OBSERVED record, read after a gate throw (its expiry and any
 * ancestor's termination apply whether or not persisted): a terminated
 * Mission gets `mission_error` naming its recorded termination reason; a
 * suspended Mission or ancestor, or the exhausted derivation cap, gets
 * `mission_refusal` and no `mission_error`; contained or exhausted authority
 * gets neither. The release fence (#250) refuses a continuation ID-JAG
 * through this mapping too.
 */
export function refuseContinuationGate(
  ctx: KoaContextWithOIDC,
  reason: GateError["reason"],
  observed: { state: string; termination?: { reason: string } } | undefined,
): void {
  let error: string;
  switch (reason) {
    case "mission_expired":
      error = "invalid_continuation";
      break;
    case "mission_not_active":
      error = observed !== undefined && TERMINAL_STATES.has(observed.state as MissionState) ? "invalid_continuation" : "unauthorized_client";
      break;
    case "authority_contained":
    case "authority_exhausted":
      error = "invalid_target";
      break;
    default:
      error = "invalid_grant";
  }
  txError(ctx, 400, error, `continuation Mission gate refused issuance (${reason})`);
  const missionError = gateErrorToMissionError(reason, observed);
  if (missionError) {
    const response = ctx.body as Record<string, unknown>;
    const code = response.error;
    Object.assign(response, refusalMembers(missionError, TOKEN_EXCHANGE_GRANT_TYPE));
    response.error = code;
  }
}

/**
 * @spec mission#issuance-gating (#1154, #1179): refuse a Token Exchange whose
 * Mission is not active with `invalid_request`, and the base's member for that
 * Mission where a value applies: `mission_refusal` `suspended`, or
 * `mission_error` with its termination reason.
 * `observed` is the whole observed record, not only its `state`, so the
 * termination reason survives. Callers reach this only after client
 * authentication and possession, for a Mission the caller may learn about.
 */
function refuseInactiveMission(ctx: KoaContextWithOIDC, observed: MissionRecord, description: string): void {
  txError(ctx, 400, "invalid_request", description);
  const missionError = lifecycleMissionError(observed);
  if (missionError) {
    const response = ctx.body as Record<string, unknown>;
    const code = response.error;
    Object.assign(response, refusalMembers(missionError, TOKEN_EXCHANGE_GRANT_TYPE));
    response.error = code;
  }
}

/**
 * @spec expansion#verification-order step 4, child-delegation#request-processing
 * step 4 (#1326, #1179 review): whether the authenticated client is
 * `mission`'s own client, the acting agent this deployment authorizes to
 * expand it or to create a child under it. An `actor_token` is carried, never
 * used to authorize another client (#433), and possession of a token for the
 * Mission does not authorize the presenter. Both exchanges refuse any other
 * client before the idempotency lookup, and the deferred poll before
 * `redeem`; a refusal discloses the Mission's state only to this client.
 */
function isMissionClient(ctx: KoaContextWithOIDC, mission: MissionRecord | undefined): boolean {
  return mission !== undefined && (ctx.oidc.client as NonNullable<typeof ctx.oidc.client>).clientId === mission.client_id;
}

/**
 * @spec id-continuation-assertion: the continuation grant's authority is the
 * entries this delegate may carry from the audience-scoped Effective Authority
 * Set (the delegation gate, mission#delegation-constraints), narrowed by this
 * filter to the requested resources when any are named (ICA -02 5.5.3 rule 7:
 * the issued ID-JAG carries the values "that express the granted authority").
 * With no `resource`, every entry the delegate may carry. The rule-7
 * pre-check and the post-gate filter in issueCrossDomainGrant apply this same
 * function to the gate's result. An entry is for a requested resource when
 * its resource tree overlaps it, through the shared matcher, as at token
 * emission (resource-access#resource-matching, #1440).
 */
export function continuationResourceFilter(
  resources: readonly string[],
): (entries: AuthorityEntry[]) => AuthorityEntry[] {
  return (entries) =>
    resources.length === 0 ? entries : entries.filter((e) => resources.some((r) => entryOverlapsResource(e, r)));
}

/** @spec RFC 9449 Section 4.3 — the proof's clock-skew allowance, one value for every verifier (`@mission/core`). */
export { DPOP_PROOF_FUTURE_SKEW_S } from "./dpop-replay.js";

/**
 * Private JWK members: a proof key carrying any of them is not a public key.
 * `k` is a symmetric (`oct`) key's, so this also refuses a symmetric proof key.
 */
const PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "k"] as const;

/** A verified token-endpoint DPoP proof: its public key and that key's thumbprint. */
export interface VerifiedTokenEndpointProof {
  jwk: JWK;
  jkt: string;
}

/**
 * @spec RFC 9449 Section 4.3 (#1163 review): the token endpoint's own DPoP
 * proof checks, for the exchanges that verify a proof themselves rather than
 * through oidc-provider. All REQUIRED, in order: a header `jwk` that is a
 * public, asymmetric key (no private or symmetric members); a `dpop+jwt`
 * signature under it; `htu` this token endpoint and `htm` POST; an `iat`
 * inside the acceptance window ({@link DPOP_PROOF_FUTURE_SKEW_S}); and a `jti`
 * not seen within the replay window. A previously unseen `jti` alone does not
 * establish freshness. Returns the refusal's description on failure (the
 * caller answers `invalid_dpop_proof`); the `jti` is recorded only once every
 * other check has passed.
 */
export async function verifyTokenEndpointDpop(
  opts: AdapterOptions,
  proofJws: string,
): Promise<{ ok: true; proof: VerifiedTokenEndpointProof } | ({ ok: false } & TokenEndpointProofFailure)> {
  let jwk: JWK;
  let jkt: string;
  let payload: Record<string, unknown>;
  try {
    const header = decodeProtectedHeader(proofJws);
    const candidate = header.jwk as (JWK & Record<string, unknown>) | undefined;
    if (!candidate || PRIVATE_JWK_MEMBERS.some((m) => candidate[m] !== undefined)) {
      return { ok: false, description: "invalid DPoP proof" };
    }
    jwk = candidate;
    jkt = await calculateJwkThumbprint(jwk);
    ({ payload } = (await jwtVerify(proofJws, jwk, { typ: "dpop+jwt" })) as { payload: Record<string, unknown> });
  } catch {
    return { ok: false, description: "invalid DPoP proof" };
  }
  if (payload.htu !== `${opts.issuer}/token` || payload.htm !== "POST") {
    return { ok: false, description: "invalid DPoP proof" };
  }
  if (typeof payload.iat !== "number") return { ok: false, description: "DPoP proof has no iat" };
  if (!dpopProofIatAcceptableAt(payload.iat, Date.now())) {
    return { ok: false, description: "DPoP proof iat is outside the acceptance window" };
  }
  // @spec RFC 9449 Section 11.1, #1173 (D375): the jti is single-use; at the
  // cache's bound a NEW jti is refused retryably and no live entry is evicted.
  const admission =
    typeof payload.jti === "string" && payload.jti !== "" ? opts.dpopProofReplay?.admit(payload.jti) : undefined;
  if (!admission || (!admission.admitted && admission.reason === "replay")) {
    return { ok: false, description: "DPoP proof jti missing or replayed" };
  }
  if (!admission.admitted) {
    return { ok: false, description: "DPoP proof replay cache is at capacity", retryAfterS: admission.retryAfterS };
  }
  return { ok: true, proof: { jwk, jkt } };
}

/**
 * @spec mission#designation, mission-base#exchange (#2095): whether the
 * request's subject token is a designation: an access token this AS signed,
 * verified under its access-token key with its expiry left to the delegated
 * exchange, whose claims carry `may_act`. Only a designation of this AS
 * carries that claim, and the signature binds it.
 */
async function presentsDesignation(opts: AdapterOptions, params: Record<string, unknown>): Promise<boolean> {
  if (params.subject_token_type !== ACCESS_TOKEN_TOKEN_TYPE) return false;
  const subjectToken = params.subject_token;
  if (typeof subjectToken !== "string" || !subjectToken) return false;
  const verified = await verifyAccessTokenSubject(opts, subjectToken, { deferExpiry: true });
  return verified.ok && verified.claims.may_act !== undefined;
}

/**
 * Handle the RFC 8693 token-exchange grant. Client authentication
 * (private_key_jwt) has already run, so `ctx.oidc.client` is the authenticated
 * presenter. Returns by setting the response on `ctx` directly (the ID-JAG is
 * not a provider AccessToken).
 */
export async function handleTokenExchangeGrant(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const params = ctx.oidc.params as Record<string, unknown>;
  // Deployment capability controls (adapters/capabilities.ts): the exchange
  // grant is registered when any profile is on, so a request for a profile this
  // deployment disabled is refused here, before any token is read.
  const profileDisabled = (capability: ProviderCapability): boolean => {
    if (capabilityEnabled(opts, capability)) return false;
    txError(ctx, 400, "invalid_request", `this token exchange (${capability}) is not enabled on this deployment`);
    return true;
  };
  // `resource` is registered as repeatable for the ICA continuation exchange
  // alone (provider.ts); every other exchange keeps oidc-provider's
  // duplicate-parameter refusal, with its exact error.
  const singleResource = (): void => {
    if (Array.isArray(params.resource)) {
      throw new errors.InvalidRequest("'resource' parameter must not be provided twice");
    }
  };

  // @spec async-delegation — dispatch. `request_refresh_token` selects the
  // async-delegation transport (a base mission access token in; a per-delegation
  // grant with a rotated, sender-constrained refresh token out). Checked BEFORE the
  // ICA param hard-checks below, so the ICA continuation path is byte-for-byte
  // unchanged whenever the flag is absent. The familyStore lookup (NOT a gty string)
  // is the discriminator on every subsequent hop.
  // @spec mission-template#dispatch-handoff (#1158, D361): the explicit
  // handoff selector, checked FIRST: a malformed value, or one combined with
  // another exchange's selector, is refused here and never falls through to
  // that exchange (child creation included).
  const handoff = params[DISPATCH_HANDOFF_PARAM];
  if (handoff !== undefined) {
    singleResource();
    if (handoff !== "true" && handoff !== true) {
      txError(ctx, 400, "invalid_request", `${DISPATCH_HANDOFF_PARAM} must be true`);
      return;
    }
    const conflict = DISPATCH_HANDOFF_CONFLICTS.find((p) => params[p] !== undefined);
    if (conflict) {
      txError(ctx, 400, "invalid_request", `${DISPATCH_HANDOFF_PARAM} cannot be combined with ${conflict}`);
      return;
    }
    if (params.requested_token_type !== JWT_TOKEN_TYPE) {
      txError(ctx, 400, "invalid_request", `${DISPATCH_HANDOFF_PARAM} requires the jwt requested_token_type`);
      return;
    }
    if (profileDisabled("templates")) return;
    await handleDispatchHandoffExchange(opts, ctx);
    return;
  }

  // @spec continuation#transport-async (#1157, review P2): `audience` selects
  // the delegation-handle request; the async transport takes `resource`, never
  // `audience`. A request that would route to either and combines `audience`
  // with another exchange's parameter is refused here, before routing, so it
  // is never served as that exchange (no family, no reservation, no derivation
  // count). The Chain Presentation exchange, which takes `audience` itself,
  // is not one of them.
  const asyncSelected = params.request_refresh_token === "true" || params.request_refresh_token === true;
  // @spec mission-base#exchange (#2095, D1378 ruling 1): an access-token
  // exchange, by `requested_token_type` access_token, or by an access-token
  // subject with `requested_token_type` omitted (RFC 8693 makes it OPTIONAL).
  const accessTokenExchange =
    params.requested_token_type === ACCESS_TOKEN_TOKEN_TYPE ||
    (params.requested_token_type === undefined && params.subject_token_type === ACCESS_TOKEN_TOKEN_TYPE);
  const handleSelected = accessTokenExchange && params.subject_token_type !== CHAIN_TOKEN_TYPE;
  if (params.audience !== undefined && (asyncSelected || handleSelected)) {
    singleResource();
    const conflict = DELEGATION_HANDLE_CONFLICTS.find((p) => params[p] !== undefined);
    if (conflict) {
      txError(ctx, 400, "invalid_request", `audience (a delegation-handle request) cannot be combined with ${conflict}`);
      return;
    }
  }

  if (asyncSelected) {
    singleResource();
    if (profileDisabled("async-delegation")) return;
    await handleAsyncDelegationExchange(opts, provider, ctx);
    return;
  }

  // @spec expansion / child-delegation — the possession-fixed delegation exchanges
  // (#448 supersession). `requested_token_type` selects the operation and is
  // checked BEFORE the ICA hard-checks below, so the ICA continuation path is
  // byte-for-byte unchanged whenever neither value is present:
  //   - child-creation issues a child-bound RFC 7523 JWT authorization grant (jwt);
  //   - expansion defers a Mission access token (or refuses a non-widening request).
  // The subject_token possession rule (control the subject_token's OWN cnf) is
  // the one the async transport's delegation handle also follows (#1157); see
  // verifySubjectPossession.
  // @spec cross-org-delegation#projection-exchange — a Chain Presentation
  // subject_token forks BEFORE the requested_token_type forks: the chain
  // exchange also requests an access token, and the subject_token_type is the
  // discriminator RFC 8693 provides for exactly this.
  if (params.subject_token_type === CHAIN_TOKEN_TYPE) {
    singleResource();
    if (profileDisabled("cross-org")) return;
    await handleCrossOrgChainExchange(
      {
        issuer: opts.issuer,
        ...(opts.crossOrg ? { crossOrg: opts.crossOrg } : {}),
        // @spec cross-org-delegation#projection (D941): the declarations this
        // AS's kernel reads, so a projected contract resolves as a carried one.
        resourceContracts: opts.kernel.resourceContracts(),
        projectionDeclared: (type: string) => opts.kernel.projectionDeclared(type),
        tokenKey: opts.childGrantKey as CryptoKey,
        tokenKid: opts.childGrantKid as string,
        verifyDpop: (proofJws) => verifyTokenEndpointDpop(opts, proofJws),
        now: () => opts.kernel.nowDate(),
        ...(opts.scopeProjection ? { scopeProjection: opts.scopeProjection } : {}),
        standingPaymentLineage: (missionId, issuer) => {
          const mission = issuer === opts.issuer ? opts.kernel.get(missionId) : undefined;
          return mission !== undefined && standingPaymentRootOf(opts.kernel, mission) !== undefined;
        },
      },
      ctx,
    );
    return;
  }
  if (params.requested_token_type === JWT_TOKEN_TYPE) {
    singleResource();
    if (profileDisabled("child-delegation")) return;
    await handleChildCreationExchange(opts, provider, ctx);
    return;
  }
  // @spec mission-base#exchange: in the access-token exchange, each operation
  // is selected by a parameter it names or by a verified property of the
  // subject token, never by the absence of parameters.
  if (accessTokenExchange) {
    singleResource();
    // @spec continuation#transport-async (#1157, D358): `audience` selects the
    // delegation-handle request (expansion never carries it); its conflicts
    // were refused above, before routing.
    if (params.audience !== undefined) {
      // @spec mission#designation (#869, D449): where delegation is on, an
      // `audience` naming a client other than the requester is a
      // designation; the requester's own client_id stays the handle.
      const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
      if (params.audience !== client.clientId && capabilityEnabled(opts, "delegation")) {
        await handleDesignationExchange(opts, provider, ctx);
        return;
      }
      if (profileDisabled("async-delegation")) return;
      await handleDelegationHandleExchange(opts, provider, ctx);
      return;
    }
    // @spec mission-base#exchange: Expansion is selected by one of its own
    // parameters; the delegated exchange (mission#delegation, #869, D449) by
    // a subject token that verifies as a designation (it carries `may_act`,
    // which only a designation of this AS does). A request selecting both is
    // refused before anything is read or counted. A request selecting neither
    // is the narrowing exchange, served wherever the exchange grant is.
    const expansion = EXPANSION_SELECTORS.some((p) => params[p] !== undefined);
    const designation = await presentsDesignation(opts, params);
    if (expansion && designation) {
      txError(ctx, 400, "invalid_request", "the request selects more than one operation");
      return;
    }
    if (expansion) {
      if (profileDisabled("expansion")) return;
      await handleExpansionExchange(opts, provider, ctx);
      return;
    }
    if (designation) {
      if (profileDisabled("delegation")) return;
      await handleDelegatedExchange(opts, provider, ctx);
      return;
    }
    await handleNarrowingExchange(opts, provider, ctx);
    return;
  }
  // @spec mission-base#exchange: an access-token subject requesting another
  // token type than an access token, a JWT authorization grant (child
  // creation) or the issuer relationship's ID-JAG is refused.
  if (params.subject_token_type === ACCESS_TOKEN_TOKEN_TYPE && params.requested_token_type !== ID_JAG_TOKEN_TYPE) {
    singleResource();
    txError(ctx, 400, "invalid_request", "requested_token_type names a token type this exchange does not issue");
    return;
  }
  if (profileDisabled("continuation")) return;

  // @spec id-continuation-assertion — the rules run in ICA -02 5.5.3 order, so
  // a request failing several gets the code of the earliest (5.5.6): request
  // parameters, then the assertion's well-formedness and issuer trust, then the
  // current actor and its key proof, then chain state (a permanently unusable
  // hop before a limit), then freshness and replay, then authorization (target
  // and scope last). No chain-state code reaches a caller that has not authenticated as
  // the current actor and proved the cnf key, and nothing before the
  // reservation in beforeSign has a side effect.

  // Rule 1: RFC 8693 param shape.
  if (params.requested_token_type !== ID_JAG_TOKEN_TYPE) {
    throw new errors.InvalidRequest("requested_token_type MUST be the id-jag token type");
  }
  if (params.subject_token_type !== IDENTITY_CONTINUATION_TOKEN_TYPE) {
    throw new errors.InvalidRequest("unsupported subject_token_type");
  }
  const subjectToken = params.subject_token;
  const audience = params.audience;
  if (typeof subjectToken !== "string" || !subjectToken) {
    throw new errors.InvalidRequest("subject_token required");
  }
  if (typeof audience !== "string" || !audience) {
    throw new errors.InvalidRequest("audience required");
  }
  // @spec id-continuation-assertion — zero or more `resource`, an
  // order-independent set (ICA -02 5.5.3 rule 1).
  const resources: unknown[] =
    params.resource === undefined ? [] : Array.isArray(params.resource) ? params.resource : [params.resource];
  if (!resources.every((r): r is string => typeof r === "string" && r !== "")) {
    throw new errors.InvalidRequest("each resource must be a non-empty string");
  }
  // @spec id-continuation-assertion — the actor is the authenticated client, so
  // the request carries no actor_token or actor_token_type, and either one is
  // refused (ICA -02 5.5.1, 5.5.3 rule 1).
  if (params.actor_token !== undefined || params.actor_token_type !== undefined) {
    throw new errors.InvalidRequest("actor_token and actor_token_type are not permitted on a continuation exchange");
  }
  // @spec id-continuation-assertion — at most one authorization_details, a JSON
  // array of objects (ICA -02 5.5.3 rule 1; a repeated parameter is refused
  // by oidc-provider, since only `resource` may repeat on this grant). An
  // empty array requests nothing, as oidc-provider's own RAR check treats it.
  // The authorization rule evaluates it below.
  let requestedDetails: Record<string, unknown>[] | undefined;
  if (params.authorization_details !== undefined) {
    let parsed: unknown = params.authorization_details;
    if (typeof parsed === "string") {
      try {
        parsed = JSON.parse(parsed);
      } catch {
        throw new errors.InvalidRequest("authorization_details must be a JSON array");
      }
    }
    if (!Array.isArray(parsed) || !parsed.every((d) => typeof d === "object" && d !== null && !Array.isArray(d))) {
      throw new errors.InvalidRequest("authorization_details must be a JSON array of objects");
    }
    if (parsed.length > 0) requestedDetails = parsed as Record<string, unknown>[];
  }

  // Wiring guard: the grant is registered unconditionally, so a request can
  // reach here even when the continuation options were not composed.
  const store = opts.continuationStore;
  const issuers = opts.continuationAssertionIssuers;
  const replay = opts.continuationReplay;
  const resourceToAs = opts.resourceToAs;
  const subjectResolver = opts.subjectResolver;
  // Sign with an ES256 key published on the AS jwks_uri. NOTE: the goal is "the
  // ID-JAG verifies on jwks_uri"; the natural means ("the AS token key") is not
  // usable here because `issueCrossDomainGrant` hardcodes an ES256 protected
  // header while the AS token key is RS256 (topology.json). index.ts therefore
  // wires the ES256 as-txn key (already on jwks_uri) as the continuation-grant
  // signer. See the PR body.
  const signKey = opts.continuationGrantKey;
  const signKid = opts.continuationGrantKid;
  if (!store || !issuers || !replay || !resourceToAs || !subjectResolver || !signKey || !signKid) {
    throw new errors.InvalidRequest("token-exchange continuation grant is not configured");
  }
  const hopLimit = opts.continuationHopLimit ?? DEFAULT_CONTINUATION_HOP_LIMIT;

  // Rules 2-3: validate the ICA's well-formedness (signature included) and its
  // issuer. `audience` is the AS issuer identifier (NOT /token). The presenter
  // key, freshness and replay checks are left to rules 5 and 6 below, so the
  // validator applies none of them. Every typed validator error maps to
  // invalid_request with its specific message preserved (invalid_request,
  // unlike invalid_grant, is not re-rendered), so forbidden-claim reasons stay
  // visible.
  let ica: ValidatedContinuation;
  try {
    ica = await validateContinuationAssertion(subjectToken, { audience: opts.issuer, issuers, freshness: false });
  } catch (e) {
    if (e instanceof ContinuationAssertionError) {
      throw new errors.InvalidRequest(e.message);
    }
    throw e;
  }
  // @spec id-continuation-assertion — rule 3 for the referenced hop: the
  // assertion's issuer MUST be the hop's accepting RAS or an issuer trusted to
  // attest that RAS's hops (ICA -02 5.5.3 rule 3, 7.3), checked against the
  // audience recorded for the hop and the current trust configuration, before
  // any chain-state code. An unknown handle has no recorded RAS; rule 4
  // refuses it below.
  const hopAudience = store.hopAudience(ica.handle);
  const icaIssuer = issuers.find((i) => i.iss === ica.iss);
  if (hopAudience !== undefined && (!icaIssuer || !issuerAttestsFor(icaIssuer, hopAudience))) {
    throw new errors.InvalidRequest("continuation assertion issuer is not trusted for this hop's RAS");
  }

  // Rule 5: the current actor and its key proof. Client auth already ran: the
  // presenter's canonical actor identity is (AS issuer, client_id), the
  // contract the Continuation Assertion Issuer MUST mint the ICA `act` against
  // (ICA -02 5.5.2).
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  const currentActor = { iss: opts.issuer, sub: client.clientId };

  // DPoP: the presenter's key proof.
  const proofJws = ctx.get("DPoP");
  if (!proofJws) {
    txError(ctx, 400, "invalid_dpop_proof", "DPoP proof JWT required");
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
  // The DPoP key MUST be the ICA's confirmed key: an ICA is never a bearer
  // token.
  if (ica.cnf.jkt !== jkt) {
    throw new errors.InvalidRequest("presenter key does not match assertion cnf.jkt");
  }
  // @spec id-continuation-assertion — an act that is not the authenticated
  // client's canonical actor identity (raw ===, case-sensitive) is
  // invalid_request (ICA -02 5.5.6).
  if (ica.act.iss !== currentActor.iss || ica.act.sub !== currentActor.sub) {
    throw new errors.InvalidRequest("continuation assertion actor does not match the authenticated client");
  }

  // Rule 4: chain state (@spec id-continuation-assertion, ICA -02 5.5.6). An
  // unknown handle is invalid_request; invalid_continuation is reserved for an
  // issued hop that is permanently unusable: a terminal handle or anchor (incl.
  // a Mission that reached a terminal lifecycle state, via the
  // onLifecycleCommit fan-out). This description pins the STORE path (distinct
  // from the gate path).
  const found = store.lookup(ica.handle);
  if (found.status === "unknown") {
    throw new errors.InvalidRequest("unknown continuation handle");
  }
  if (found.status === "terminal") {
    txError(ctx, 400, "invalid_continuation", "terminal continuation handle");
    return;
  }
  const resolved = found.continuation;
  // A non-gating read: the counted Mission gate runs once, inside
  // issueCrossDomainGrant.
  const record = opts.kernel.get(resolved.missionId);
  if (!record) {
    txError(ctx, 400, "invalid_continuation", "continuation Mission not found");
    return;
  }
  // A Mission that ended (terminal, or past its expiry) ended the chain, even
  // where the store has not yet observed it. @spec mission#termination: the
  // OBSERVED record keeps a recorded cause: a Mission revoked, completed or
  // superseded before its `expires_at` passed still reports that reason, and
  // only a Mission whose own termination is `expired` reports expiry.
  const observed = opts.kernel.observe(record);
  if (TERMINAL_STATES.has(observed.state)) {
    refuseContinuationGate(
      ctx,
      observed.termination?.reason === "expired" ? "mission_expired" : "mission_not_active",
      observed,
    );
    return;
  }
  // Limits come after a permanently unusable hop: the chain's finite hop-count
  // limit (ICA -02 6.3; checked again where the hop is recorded) and the
  // Mission's derivation cap (enforced atomically by the gate), both
  // invalid_grant (5.5.6).
  const hopLimitReached = (): boolean => store.hopCount(resolved.anchor.anchorId) >= hopLimit;
  if (hopLimitReached()) {
    txError(ctx, 400, "invalid_grant", "continuation hop-count limit reached");
    return;
  }
  if (record.derivation_limit !== null && record.derivation_count >= record.derivation_limit) {
    refuseContinuationGate(ctx, "derivation_cap_exhausted", observed);
    return;
  }

  // Rule 6: freshness, then single use. Chain state comes first, so an expired
  // assertion over an ended chain is invalid_continuation (ICA -02 5.5.6). An
  // assertion that is stale, early or too long-lived, or whose (iss, jti) is
  // reserved, is invalid_request; the reservation itself is taken in
  // beforeSign below.
  try {
    checkContinuationFreshness(ica, { nowS: Math.floor(opts.kernel.nowDate().getTime() / 1000) });
  } catch (e) {
    if (e instanceof ContinuationAssertionError) throw new errors.InvalidRequest(e.message);
    throw e;
  }
  if (replay.seen(ica.iss, ica.jti)) {
    throw new errors.InvalidRequest("continuation assertion replay");
  }

  // Rule 7: authorization. The Mission must currently permit continuation: a
  // suspended Mission or non-active ancestor is unauthorized_client (a
  // non-counting gate read).
  try {
    opts.kernel.gateActive(resolved.missionId);
  } catch (e) {
    if (e instanceof GateError) {
      refuseContinuationGate(ctx, e.reason, opts.kernel.observedRecord(resolved.missionId));
      return;
    }
    throw e;
  }
  // invalid_target: every requested resource MUST be served by the named
  // audience, and the Mission MUST hold authority for that audience. (An empty
  // effective set is left to the gate, which refuses it by cause.)
  if (resources.some((r) => resourceToAs(r) !== audience)) {
    txError(ctx, 400, "invalid_target", "resource is not served by the requested audience");
    return;
  }
  const effective = opts.kernel.effectiveAuthoritySet(record);
  // The audience-scoped effective entries, each with the approved record
  // entry it was computed from (resolved by the delegation gate below).
  const audienceCandidates = opts.kernel.effectiveDelegationCandidates(
    record,
    (e) => resourceToAs(e.resource) === audience,
  );
  const audienceScoped = audienceCandidates.map((c) => c.entry);
  if (effective.length > 0 && audienceScoped.length === 0) {
    txError(ctx, 400, "invalid_target", "no audience-scoped authority for the target Resource AS");
    return;
  }
  // @spec id-continuation-assertion (ICA -02 5.5.5); cross-domain#cross-domain-grant
  // (#1166, D510; ID-JAG -04 Sections 3.1, 4.4.1 and 5) — the onward grant's
  // `client_id` is the current actor's registration at the target Resource AS,
  // resolved from the destination-scoped mapping for the client this exchange
  // authenticated. A missing or ambiguous mapping is invalid_target and is never
  // answered with this AS's identifier for the client.
  let destinationClientId: string;
  try {
    destinationClientId = resolveDestinationClientId(opts.crossDomainClients, client.clientId, audience);
  } catch (e) {
    if (e instanceof DestinationClientUnresolvedError) {
      txError(ctx, 400, "invalid_target", "the client has no single registration at the target Resource AS");
      return;
    }
    throw e;
  }
  // @spec id-continuation-assertion — the onward act is the presented hop's
  // lineage with the current actor on top (ICA -02 5.5.5): each hop's
  // recorded actor from the root (the Mission's client, recorded at approval)
  // to the presented hop, consecutive equal (iss, sub) merged into one entry,
  // nested per RFC 8693 with the current actor outermost. It comes from the
  // hop records alone, never from the assertion, whose act names only the
  // current actor.
  let onwardAct: ActObject | undefined;
  for (const actor of [...store.lineage(ica.handle), currentActor]) {
    onwardAct = extendChainCollapsing(actor, onwardAct);
  }
  // @spec mission#delegation-constraints — per-entry delegation constraints
  // on the delegated grant. The Mission delegation depth counts from the
  // approved agent, the Mission's client, which is the innermost entry of
  // the merged lineage: {A} is depth 0, {B, act: A} depth 1, and each
  // further merged entry adds 1. At depth 0 the grant goes to the approved
  // agent itself and nothing narrows. Otherwise an audience-scoped entry is
  // carried only if its delegation policy permits this delegate at that
  // depth (kernel.delegableEntries; no `delegation` member is non-delegable),
  // and an empty result is invalid_target. This is distinct from the ICA
  // actor-lineage depth bound (ICA -02 6.3), a tenant policy this deployment
  // does not set. The delegate is the authenticated client, its `sub_profile`
  // the one the AS asserts for it (kernel.actorProfile), as on the child and
  // carryover paths.
  // @spec resource-access#delegate-eligibility (#1275): each entry is
  // evaluated against the approved entry it was computed from and the
  // provenance retained with the Mission, never against a presented token:
  // where that entry's eligibility defers to policy, the current
  // delegation-authorization policy AND every retained list must permit.
  const missionDelegationDepth = flattenActChain(onwardAct).length - 1;
  // @spec mission#delegated-exchange (#1901, D1037): at Mission delegation
  // depth 1 or more the authenticated client acts as a delegate, and "This
  // document does not support a public client as a delegate". Refused as the
  // designated redemption refuses one, before any authority is read for it or
  // anything is counted.
  if (missionDelegationDepth > 0 && (client.clientAuthMethod === undefined || client.clientAuthMethod === "none")) {
    txError(ctx, 401, "invalid_client", "a delegate requires client authentication; a public client is not a delegate");
    return;
  }
  const delegate: DelegateCandidate = {
    sub: client.clientId,
    assertedProfile: opts.kernel.actorProfile(client.clientId),
  };
  const delegation =
    missionDelegationDepth === 0 ? undefined : { delegate, depth: missionDelegationDepth };
  const delegable = delegation
    ? opts.kernel.delegableEntries(record, audienceCandidates, delegate, missionDelegationDepth)
    : audienceScoped;
  if (effective.length > 0 && delegable.length === 0) {
    txError(
      ctx,
      400,
      "invalid_target",
      `no audience-scoped authority this delegate may carry at Mission delegation depth ${missionDelegationDepth}`,
    );
    return;
  }
  // @spec id-continuation-assertion — each requested resource MUST also be
  // one the Mission authorizes: a resource the audience serves but no
  // audience-scoped effective entry names is "not permitted by the chain
  // authorization" (ICA -02 5.5.6: invalid_target), as a token-endpoint
  // `resource` outside the Authority Set is at core issuance
  // (mission#error-mapping). Membership is the overlap pairing the kernel's
  // audience-scoped projections use, through the shared matcher, over the
  // entries this delegate may carry (#1440).
  if (effective.length > 0 && resources.some((r) => !delegable.some((e) => entryOverlapsResource(e, r)))) {
    txError(ctx, 400, "invalid_target", "requested resource is not authorized by the Mission");
    return;
  }
  // The grant's authority: the entries this delegate may carry, narrowed to
  // the requested resources (continuationResourceFilter), as the grant would
  // convey them. @spec cross-domain#conveyed-delegation (#1374): the same
  // conveyed-copy rule the mint applies after the gate (conveyedCopy), so a
  // request that keeps an omitted `delegation` is refused here, before any
  // derivation is reserved or counted, like every other requested-authority
  // refusal at this exchange.
  const resourceFilter = continuationResourceFilter(resources);
  // @spec mission#transformation-capabilities, resource-access#qualified-narrowing
  // (#1377, D1025): "Issuing an entry to an audience other than its original
  // approved audience, including audience projection to a Resource AS, counts
  // as narrowing and needs `narrowing`". An entry crosses the domain only
  // where the declared `narrowing` permits narrowing it from an approved
  // entry, changed (dropping `delegation`, narrowing resources) or not.
  // Decided here, before anything is reserved or counted, as the grant's
  // signing decides it again.
  const grantable = conveyedCopy(record, audienceCandidates, resourceFilter(delegable)).filter((e) =>
    record.authority_set.some(
      (approved) => narrowingPermits(opts.kernel.narrowingDeclaration(), e, approved) && isSubsetEntry(e, approved),
    ),
  );
  // @spec id-continuation-assertion — a requested authorization_details is
  // evaluated by type, and the requested set MUST fit the grant's authority:
  // the Mission's Effective Authority Set for this audience, as this delegate
  // may carry it, narrowed to any requested resources; else
  // invalid_authorization_details (ICA -02 5.5.3 rule 7, 5.5.6). The issued
  // ID-JAG then carries the requested subset, projected; absent, the whole
  // grant authority.
  if (requestedDetails !== undefined) {
    for (const detail of requestedDetails) {
      if (typeof detail.type !== "string" || !SUPPORTED_AUTHORIZATION_DETAILS_TYPES.has(detail.type)) {
        txError(ctx, 400, "invalid_authorization_details", `authorization details type ${String(detail.type)} is not implemented`);
        return;
      }
      // The supported set has one member, mission_resource_access, so its
      // schema check applies to every entry that reaches here.
      const schemaError = validateMissionResourceAccessSchema(detail);
      if (schemaError) {
        txError(ctx, 400, "invalid_authorization_details", schemaError);
        return;
      }
    }
    if (
      effective.length > 0 &&
      !isSubsetSetUnderIgnoringCapabilitySources(
        opts.kernel.narrowingDeclaration(),
        requestedDetails as unknown as AuthorityEntry[],
        grantable,
      )
    ) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details exceed the Mission authority for the target");
      return;
    }
  }
  // After the requested-authority check, so an unsupported request is still
  // refused as such; refused here, before anything is reserved or counted.
  if (effective.length > 0 && grantable.length === 0) {
    txError(ctx, 400, "invalid_target", "no audience-scoped authority remains that this grant may convey");
    return;
  }
  // @spec mission#scope-projection — this exchange issues an identity
  // grant, not a Mission-bound access token: a requested `scope` cannot be
  // granted, so it is refused rather than dropped.
  if (params.scope !== undefined) {
    throw new errors.InvalidScope("scope is not supported on this exchange", String(params.scope));
  }

  // Mint the continuation ID-JAG. gateDerivation runs INSIDE
  // issueCrossDomainGrant (exactly once).
  // Audience-local, deterministic sub (NOT the global mission subject).
  const localSub = subjectResolver(audience, record.subject);
  // Fresh new-hop handle, named in the ID-JAG but recorded only in beforeSign
  // below, once the Mission gate has admitted the grant: a refused request
  // leaves no orphan hop (@spec id-continuation-assertion, ICA -02 5.5.4).
  const freshHandle = newContinuationHandle();
  // Root auth envelope, carried unchanged (store shape -> ID-JAG shape).
  const env = resolved.authEnvelope;
  const authEnvelope = {
    ...(env.authTime !== undefined ? { auth_time: env.authTime } : {}),
    ...(env.acr !== undefined ? { acr: env.acr } : {}),
    ...(env.amr !== undefined ? { amr: env.amr } : {}),
  };

  let grant: string;
  try {
    ({ grant } = await issueCrossDomainGrant(opts.kernel, signKey, signKid, {
      missionId: resolved.missionId,
      targetAs: audience,
      clientId: destinationClientId,
      cnfJkt: jkt,
      resourceToAs,
      sub: localSub,
      identityContinuationHandle: freshHandle,
      act: onwardAct as ActObject,
      authEnvelope,
      ...(requestedDetails !== undefined
        ? { requestedAuthority: requestedDetails as unknown as AuthorityEntry[] }
        : {}),
      // The same narrowing (the delegation gate, then the requested
      // resources), applied again once the gate admits, so a state or policy
      // change since the rule-7 check cannot widen the grant: the policy is
      // asked again there, never answered from this pre-check.
      ...(delegation ? { delegation } : {}),
      authorityFilter: resourceFilter,
      // Everything validation and the gate admitted: reserve the ICA, then
      // record the child hop (bound to the SAME anchor/Mission, linked to the
      // prior). @spec id-continuation-assertion — the (iss, jti) reservation
      // is the atomic first-writer decision "once validation succeeds and
      // before it issues the grant", so a refused request creates none, and a
      // concurrent or repeated presentation of a reserved assertion is
      // invalid_request (ICA -02 5.5.6, 5.5.7). The Mission's counted
      // derivation is spent if the reservation is lost here, which only a
      // presentation racing past `seen` can reach.
      beforeSign: () => {
        if (hopLimitReached()) {
          throw new ContinuationRefusal("invalid_grant", "continuation hop-count limit reached");
        }
        if (!replay.recordOnce(ica.iss, ica.jti)) {
          throw new ContinuationRefusal("invalid_request", "continuation assertion replay");
        }
        store.mint({
          handle: freshHandle,
          anchorId: resolved.anchor.anchorId,
          missionId: resolved.missionId,
          actor: { iss: currentActor.iss, sub: currentActor.sub },
          cnfJkt: jkt,
          priorHandle: ica.handle,
          audience,
        });
      },
    }));
  } catch (e) {
    if (e instanceof ContinuationRefusal) {
      txError(ctx, 400, e.code, e.message);
      return;
    }
    // @spec mission-template#prohibited-classes (#813, ruling 3): a
    // standing-payment lineage is not continued across a domain.
    if (e instanceof StandingPaymentLineageError) {
      txError(ctx, 400, "invalid_grant", e.message);
      return;
    }
    // The requested authorization_details no longer fit (a state change since
    // the rule-7 check).
    if (e instanceof RequestedAuthorityExceededError) {
      txError(ctx, 400, "invalid_authorization_details", e.message);
      return;
    }
    if (e instanceof AuthorityNarrowedToEmptyError) {
      txError(ctx, 400, "invalid_target", e.message);
      return;
    }
    // A non-active / expired / contained / cap-exhausted Mission (gate path ->
    // distinct description from the store path in rule 4). The checks above
    // leave this to an empty effective set, or to a state change since they ran.
    if (e instanceof GateError) {
      refuseContinuationGate(ctx, e.reason, opts.kernel.observedRecord(resolved.missionId));
      return;
    }
    // issueCrossDomainGrant throws a bare Error when no authority-set entry maps
    // to the target audience (reachable past the rule-7 check only by a state
    // change since it ran).
    if (e instanceof Error && /audience-scoped authority/.test(e.message)) {
      txError(ctx, 400, "invalid_target", e.message);
      return;
    }
    throw e;
  }

  // RFC 8693 §2.2.1 response (token_type N_A; the ID-JAG is not a bearer
  // token). Set on ctx directly.
  const claims = decodeJwt(grant);
  const expiresIn = Math.max(0, (claims.exp as number) - Math.floor(Date.now() / 1000));
  ctx.status = 200;
  ctx.body = {
    access_token: grant,
    issued_token_type: ID_JAG_TOKEN_TYPE,
    token_type: "N_A",
    expires_in: expiresIn,
  };
  ctx.set("cache-control", "no-store");
}

/**
 * @spec async-delegation — the async-delegation continuation transport at /token.
 *
 * An acting client presents a base mission ACCESS token (RFC 8693 `subject_token`,
 * `subject_token_type` = access_token) and asks (`request_refresh_token=true`) for a
 * durable, disconnected delegation. The AS mints an initial DPoP-bound access token
 * AND a rotated, sender-constrained refresh token, both bound to a NEW per-delegation
 * `Grant` (one Grant per issuance), tracked in the DelegationFamilyStore
 * (grant_id -> mission_id).
 *
 * The per-delegation grant is load-bearing: it is NEVER the Mission's approval grant
 * (a consumed-async-RT reuse-wipe would otherwise destroy the Mission grant and break
 * child-delegation's parent_token). It also makes confinement STRUCTURAL — the grant's
 * `rar` IS the confined subset, so every refreshed access token re-projects exactly
 * that subset (features.richAuthorizationRequests.rarForRefreshTokenResponse reads the
 * grant's rar) and is audienced to the target (the refresh token carries resource =
 * target). Refresh redemption is ordinary native `grant_type=refresh_token`; there is
 * no custom refresh handler.
 *
 * The Mission gate is spent EXACTLY ONCE here (gateDerivation, step 5). The initial
 * access-token save fires extraTokenClaims, whose family fallback re-gates with
 * gateActive (no increment); every later refresh does likewise. So derivation_count
 * stays 1 across N refreshes.
 *
 * @spec continuation#transport-async — retry safety (#485): the exchange REQUIRES
 * `creation_request_id` (the COMMON idempotency primitives adopted from
 * expansion#creation-idempotency; family delivery/recovery defined by the
 * continuation profile itself). The reservation is acquired BEFORE any side
 * effect, the family-created transition commits atomically with the single
 * gateDerivation, and a revalidated retry recovers the operation
 * ({@link recoverAsyncDelegation}) — never a second delegation family, never a
 * second derivation count, and never a sibling refresh token once the initial
 * one is consumed (consumption proves delivery).
 */
/**
 * @spec mission#self-exchange rule 2 (#825 PR 2c, D353) — the authority a
 * verified Mission access token itself carries, or `undefined` when it cannot
 * be read in full: a missing or empty `authorization_details`, or an entry
 * without its type, resource and string actions. A caller refuses the
 * exchange on `undefined`; it never substitutes the Mission's authority.
 */
export function presentedTokenAuthority(claims: Record<string, unknown>): AuthorityEntry[] | undefined {
  const raw = claims.authorization_details;
  const wellFormed = (e: unknown): boolean => {
    if (typeof e !== "object" || e === null || Array.isArray(e)) return false;
    const entry = e as Record<string, unknown>;
    return (
      typeof entry.type === "string" &&
      typeof entry.resource === "string" &&
      Array.isArray(entry.actions) &&
      entry.actions.every((a) => typeof a === "string")
    );
  };
  if (!Array.isArray(raw) || raw.length === 0 || !raw.every(wellFormed)) return undefined;
  return raw as AuthorityEntry[];
}

export async function handleAsyncDelegationExchange(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const { kernel } = opts;
  const params = ctx.oidc.params as Record<string, unknown>;

  // Wiring guard: the family store + resource->AS map must be composed.
  const familyStore = opts.familyStore;
  const resourceToAs = opts.resourceToAs;
  if (!familyStore || !resourceToAs) {
    throw new errors.InvalidRequest("async-delegation transport is not configured");
  }
  // @spec continuation#transport-async, mission#rs-enforcement — this
  // transport continues the base token's own client and cannot represent a
  // delegate: an `actor_token` is refused, for every target, before any side
  // effect, rather than silently dropped.
  if (params.actor_token !== undefined) {
    txError(ctx, 400, "invalid_request", "actor_token is not supported on this exchange");
    return;
  }

  // Step 1: the authenticated acting client (client auth ran before this handler) +
  // the DPoP-derived presenter jkt (reuse the ICA handler's DPoP block). The new
  // access + refresh tokens are sender-constrained to THIS key; a disconnected client
  // presents a fresh DPoP proof per refresh, matching the refresh token's jkt.
  // @spec RFC 9449 Section 4.3 (#1157 review P1): the proof proving the
  // delegation handle's key is complete and fresh, through the shared
  // token-endpoint verifier (iat window and jti replay included).
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  const proofJws = ctx.get("DPoP");
  if (!proofJws) {
    txError(ctx, 400, "invalid_dpop_proof", "DPoP proof JWT required");
    return;
  }
  const verifiedProof = await verifyTokenEndpointDpop(opts, proofJws);
  if (!verifiedProof.ok) {
    refuseTokenEndpointProof(ctx, verifiedProof);
    return;
  }
  const { jkt } = verifiedProof.proof;

  // Step 2: resolve the Mission from the base mission access token (mirror the
  // /transaction handler's resolution: verify on the AS jwks, read mission.id).
  // @spec continuation#transport-async, RFC 8693 Section 2.2.2 (#1178, D415):
  // the transport assigns no code of its own, so a subject_token that is
  // invalid or unacceptable (unverifiable, without a Mission, issued or
  // audienced to another client, bound to another key, or carrying no readable
  // authority) is invalid_request.
  if (params.subject_token_type !== ACCESS_TOKEN_TOKEN_TYPE) {
    throw new errors.InvalidRequest("subject_token_type MUST be the access_token token type");
  }
  const subjectToken = params.subject_token;
  if (typeof subjectToken !== "string" || !subjectToken) {
    throw new errors.InvalidRequest("subject_token (base mission access token) required");
  }
  // A Mission access token of this AS (#831): the handle is one.
  const verifiedBase = await verifyAccessTokenSubject(opts, subjectToken);
  if (!verifiedBase.ok) {
    txError(ctx, 400, "invalid_request", verifiedBase.description);
    return;
  }
  const baseClaims = verifiedBase.claims;
  const missionRef = baseClaims.mission as { id?: string } | undefined;
  const missionId = missionRef?.id;
  if (typeof missionId !== "string") {
    txError(ctx, 400, "invalid_request", "subject_token is missing the mission claim");
    return;
  }
  // @spec continuation#transport-async, mission#rs-enforcement — a
  // subject_token already carrying `act` holds actor context this transport
  // cannot carry forward: refused, never stripped.
  if (baseClaims.act !== undefined) {
    txError(ctx, 400, "invalid_request", "subject_token actor context (act) is not supported on this exchange");
    return;
  }
  // @spec async-delegation: the delegation handle (the base access token) is
  // bound to the acting client. Require the base token's client_id to equal the
  // authenticated acting client, so an authenticated client cannot present a base
  // token issued to a DIFFERENT client and continue that Mission.
  if (baseClaims.client_id !== client.clientId) {
    txError(ctx, 400, "invalid_request", "subject_token was not issued to the acting client");
    return;
  }
  // @spec draft-zhu-oauth-async-delegation-05 Section 4.3,
  // continuation#transport-async (#1157, D358): the subject_token is a
  // delegation handle: its audience identifies the authenticated acting
  // client (a single-valued `aud` equal to its client_id; a resource-audienced
  // access token is refused), and the exchange enforces its sender constraint
  // by possession of the handle's OWN confirmation key. Client authentication
  // never satisfies a constraint bound to another key. Both run before the
  // idempotency lookup, so a retry recovers a recorded family only through a
  // handle it can present. The token's own `aud` claim is checked here, not
  // the request's `audience` parameter, so the refusal is an unacceptable
  // subject_token, never invalid_target.
  if (baseClaims.aud !== client.clientId) {
    txError(ctx, 400, "invalid_request", "subject_token is not a delegation handle audienced to the acting client");
    return;
  }
  // A handle without `cnf.jkt` never matches a DPoP key thumbprint, so this
  // one comparison refuses both an unconstrained token and a wrong key.
  if ((baseClaims.cnf as { jkt?: unknown } | undefined)?.jkt !== jkt) {
    txError(ctx, 400, "invalid_request", "possession proof does not match the subject_token confirmation key (cnf.jkt)");
    return;
  }
  const record = kernel.get(missionId);
  if (!record) {
    txError(ctx, 400, "invalid_request", "subject_token mission not found");
    return;
  }
  // @spec mission#self-exchange rule 1 (#825 PR 2c, D353) — a no-actor
  // exchange is refused unless the authenticated client is the Mission's
  // approved agent, the Mission Record's own client_id, not merely the client
  // the base token names.
  if (record.client_id !== client.clientId) {
    txError(ctx, 400, "invalid_request", "a no-actor exchange is open only to the Mission's approved agent");
    return;
  }
  // @spec mission#self-exchange rule 2 (#825 PR 2c, D312, D353) — the presented
  // token's own authority bounds the family. Read here, before the idempotency
  // lookup, so a retry recovers a recorded family only within it.
  const presentedAuthority = presentedTokenAuthority(baseClaims);
  if (!presentedAuthority) {
    txError(ctx, 400, "invalid_request", "subject_token carries no readable authorization_details");
    return;
  }

  // @spec continuation#transport-async — REQUIRED creation_request_id on the
  // delegation-family-creating exchange, adopting expansion#creation-idempotency
  // by reference (missing -> invalid_request).
  const creationRequestId = readCreationRequestId(params);

  // The fingerprint inputs are parsed BEFORE the idempotency lookup: the target
  // and the requested confined subset (SHAPE only here; the subset-of-effective
  // check stays a live-state gate below).
  const resource = params.resource;
  if (typeof resource !== "string" || !resource) {
    throw new errors.InvalidRequest("resource (the delegation target) required");
  }
  const target = resource;
  let requestedSubset: AuthorityEntry[] | undefined;
  const requestedRaw = params.authorization_details;
  if (requestedRaw !== undefined) {
    let requested: unknown = requestedRaw;
    if (typeof requestedRaw === "string") {
      try {
        requested = JSON.parse(requestedRaw);
      } catch {
        throw new errors.InvalidRequest("authorization_details must be a JSON array");
      }
    }
    if (!Array.isArray(requested)) {
      throw new errors.InvalidRequest("authorization_details must be a JSON array");
    }
    // @spec resource-access#entry-validation (#1278, D457): the confinement
    // below projects each requested entry, rebuilding it without `locations`,
    // so an entry of this type carrying it is refused before the idempotency
    // lookup and before any family opens.
    const refusedMember = refusedMemberInRequest(requested);
    if (refusedMember) {
      txError(ctx, 400, "invalid_authorization_details", refusedMember);
      return;
    }
    // @spec resource-access#matching-allowed-delegates (#1373): confinement
    // rebuilds each delegate matcher from `sub` and `sub_profile`, so a
    // requested matcher carrying another member is refused at the same point.
    const malformedMatcher = malformedMatcherInRequest(requested);
    if (malformedMatcher) {
      txError(ctx, 400, "invalid_authorization_details", malformedMatcher);
      return;
    }
    requestedSubset = requested as AuthorityEntry[];
  }

  // @spec continuation#transport-async — the async-delegation operation
  // fingerprint: the RESOLVED base Mission (never the raw subject_token), the
  // acting client's cnf (the handle's own key, whose possession was proved
  // above), the requested confined subset, the target, and the selecting
  // request_refresh_token parameter.
  const fingerprint = creationFingerprint({
    op: "async-delegation",
    iss: opts.issuer,
    client: client.clientId,
    source: record.id,
    cnf: { jkt },
    ...(requestedSubset ? { proposal: requestedSubset } : {}),
    resource: target,
    request_refresh_token: true,
    scope: normalizedScope(params.scope),
  });
  const idem = opts.creationIdempotency;
  if (!idem) {
    throw new errors.InvalidRequest("creation idempotency is not configured");
  }

  // @spec expansion#creation-revalidation (adopted) — the lookup runs AFTER
  // client authentication and possession (the acting-key re-binding) but BEFORE
  // the Mission lifecycle gate and the derivation gate below: the retry worth
  // recovering is exactly the one whose first attempt consumed the single
  // family derivation (or whose Mission changed state) when it succeeded.
  const existing = idem.find(client.clientId, creationRequestId);
  if (existing) {
    await recoverAsyncDelegation(opts, provider, ctx, existing, fingerprint, jkt, presentedAuthority);
    return;
  }

  // Step 3: require the Mission ACTIVE, an intra-domain target, and a confined subset.
  const active = kernel.applyExpiry(record);
  if (active.state !== "active") {
    // @spec mission#issuance-gating (#1154, #1179): a Token Exchange refuses a
    // Mission that is not active with invalid_request. The caller is the
    // Mission's approved agent holding its handle, so it gets mission_error.
    refuseInactiveMission(ctx, active, `mission ${missionId} is ${active.state}`);
    return;
  }
  // Intra-domain only: the target MUST be served by this issuer. A cross-domain
  // target is the ICA/cross-domain flow's job, not async-delegation.
  if (resourceToAs(target) !== opts.issuer) {
    txError(ctx, 400, "invalid_target", "target resource is not served by this issuer (async-delegation is intra-domain)");
    return;
  }
  // Confine the requested authorization_details to a subset of the ACTIVE Authority
  // Set and of the presented token's own authority. Absent -> the presented
  // token's authority as the active set narrows it (the Mission is the ceiling).
  // Containment: the ceiling (and the absent-case default) is the EFFECTIVE set,
  // so a contained capability cannot ride an async-delegation family.
  // @spec issuance-grant#effective-set-projection (#617 review 1) — resolved
  // through the authority source, and BEFORE the idempotency reservation of
  // step 4: a TRANSIENT source failure here refuses 503 having consumed
  // nothing (no reservation, no family, no derivation count), so the same
  // creation_request_id is redeemable on retry.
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
  // @spec mission#self-exchange rule 2, runtime#input-authority (#825 PR 2c,
  // D312) — this is a no-actor exchange of the agent's own token, so the family
  // is bounded by the presented token's own authority (read above) as well as
  // the Mission's: a down-scoped token never opens a family broader than itself.
  // @spec resource-access#qualified-narrowing (#1377, D1025): only the
  // effective entries issuance may carry, whatever source supplied them; an
  // entry the projection modified is carried only where the declared
  // `narrowing` permits it, and an unchanged one as it stands.
  const narrowing = opts.kernel.narrowingDeclaration();
  effective = carriedUnder(narrowing, effective, active.authority_set);
  let confinedSubset: AuthorityEntry[];
  if (requestedSubset === undefined) {
    confinedSubset = projectThroughEffectiveUnder(narrowing, presentedAuthority, effective);
  } else {
    // @spec resource-access#qualified-narrowing (#1377, D1025): a requested
    // entry is within the presented and the Mission authority under the
    // declared `narrowing`: by the subset rule where it is permitted for the
    // pair, and only by equality otherwise.
    if (!isSubsetSetUnderIgnoringCapabilitySources(narrowing, requestedSubset, presentedAuthority)) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details exceed the presented token's authority");
      return;
    }
    if (!isSubsetSetUnderIgnoringCapabilitySources(narrowing, requestedSubset, effective)) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details exceed the Mission authority");
      return;
    }
    confinedSubset = projectThroughEffectiveUnder(narrowing, requestedSubset, effective);
    // @spec mission#subset, mission#error-mapping (#1513; #1508, D625): every
    // requested entry is issued whole, or the request is refused.
    if (!issuedWhole(requestedSubset, effective)) {
      txError(ctx, 400, "invalid_authorization_details", "requested authorization_details cannot be issued whole");
      return;
    }
  }
  if (confinedSubset.length === 0) {
    txError(ctx, 400, "invalid_authorization_details", "confined authorization_details must be non-empty");
    return;
  }
  // @spec mission#token-response, mission#error-mapping (#1503 finding 7,
  // D733 ruling 1): the family's tokens carry only the entries whose original
  // approved audience includes its target. Decided here, before the
  // reservation, the family grant and the single derivation count, so a
  // refusal has no side effect; the scope projection below and delivery
  // decide over the same entries.
  const forTarget = audienceProjection(
    audienceReferences(active.authority_set, active.approved_audiences),
    [target],
    confinedSubset,
    requestedSubset !== undefined,
  );
  if (forTarget.refusal !== undefined) {
    txError(ctx, 400, "invalid_target", forTarget.refusal);
    return;
  }
  const targetSubset = forTarget.issued;
  // @spec mission#scope-projection — the family's access tokens are projected
  // at save() like every Mission-bound mint; refusing HERE, before the
  // reservation, the family grant and the single derivation count, keeps the
  // refusal free of side effects. save() decides with the same function over
  // the same inputs for a fresh family grant, so the two cannot disagree.
  // The family token carries no `act` (an actor_token was refused above), so
  // the delegated-routing rule does not apply; its requested `scope` does.
  const requestedScope = splitScope(params.scope);
  if (requestedScope.oidc.length) {
    txError(ctx, 400, "invalid_scope", `requested scope value ${requestedScope.oidc[0]} cannot be granted on this grant`);
    return;
  }
  const projection = projectScope({
    mapping: opts.scopeProjection,
    audiences: [target],
    entries: targetSubset,
    projectionDeclared: (type) => opts.kernel.projectionDeclared(type),
    ...(requestedScope.resource.length
      ? { requested: { values: requestedScope.resource, explicit: true } }
      : {}),
  });
  if (projection.outcome === "refuse") {
    txError(ctx, 400, projection.error, projection.reason);
    return;
  }

  // Step 4 (RESERVED): acquire the durable (client, creation_request_id)
  // reservation BEFORE any side effect. The datastore uniqueness constraint is
  // the concurrency funnel: a concurrent duplicate loses the INSERT and
  // re-reads the winner (retryable in-progress, a family-created resume, or
  // the stored response) — it never creates a second family.
  const reservation: CreationReservation = {
    clientId: client.clientId,
    creationRequestId,
    op: "async-delegation",
    fingerprint,
    cnfJkt: jkt,
    sourceMissionId: record.id,
  };
  try {
    idem.reserve(reservation);
  } catch (e) {
    if (e instanceof UniqueViolationError) {
      const winner = idem.find(client.clientId, creationRequestId);
      if (winner) {
        await recoverAsyncDelegation(opts, provider, ctx, winner, fingerprint, jkt, presentedAuthority);
        return;
      }
    }
    throw e;
  }

  // Step 5 (FAMILY-CREATED): create the per-delegation Grant (its rar IS the
  // confined subset — structural confinement; it holds no resource scope:
  // every family token's `scope` is the scope projection's), record the
  // family so extraTokenClaims/rotate/ttl recognise it, then record the family
  // identity on the reservation ATOMICALLY with the single gateDerivation (one
  // kernel-db transaction). Every later hop (initial mint + refreshes +
  // resumed delivery) re-gates with gateActive only, so it never recounts.
  // Crash windows: before this transaction, only the reservation exists (a
  // retry sees a retryable in-progress result until the tombstone expires; the
  // token-less grant is inert); after it, a retry finds family-created and
  // RESUMES delivery of the recorded family. A GateError rolls the count and
  // the family-created transition back together, invalidates the provisional
  // family, and records a failed tombstone (the refusal replays).
  const grant = new provider.Grant({ accountId: record.subject.sub, clientId: client.clientId });
  // @spec mission#token-response (D733 ruling 1): the family's structural
  // subset is the entries approved for its target, so a resumed delivery and
  // every refresh start from them too.
  for (const entry of targetSubset) {
    (grant as unknown as { addRar: (d: unknown) => void }).addRar(entry);
  }
  const grantId = await grant.save();
  familyStore.record({ grantId, missionId: record.id });
  // @spec issuance-grant#effective-set-projection (#617 review 3) — the DURABLE
  // Mission-bound discriminator, alongside the family row. The family row is
  // invalidated on a terminal Mission (and on the GateError rollback below);
  // this index is append-only, so a later hook that cannot resolve the Mission
  // still knows the grant was Mission-bound and fails CLOSED instead of
  // reissuing its stale authority with no `mission` claim.
  kernel.missionBoundGrants.record({ grantId, missionId: record.id, kind: "delegation-family" });
  try {
    idem.advanceReserved(client.clientId, creationRequestId, { grant_id: grantId, target }, () => {
      kernel.gateDerivation(record.id);
    });
  } catch (e) {
    if (e instanceof GateError) {
      familyStore.invalidate(grantId);
      await (grant as unknown as { destroy: () => Promise<void> }).destroy();
      // @spec mission#issuance-gating (#1154), mission-base#gating (#2095): a
      // lifecycle refusal on this exchange is invalid_request, and so is the
      // derivation cap: refusalMembers sets the Token Exchange code with
      // mission_refusal derivations_exhausted.
      const lifecycle = e.reason === "mission_not_active" || e.reason === "mission_expired";
      // @spec mission#issuance-gating (#1179): the Mission member rides the
      // stored failure as well, so a replay to the same client and key repeats it.
      const missionError = gateErrorToMissionError(e.reason, kernel.observedRecord(record.id));
      const body = {
        error: lifecycle ? "invalid_request" : "invalid_grant",
        error_description: e.message,
        ...(missionError ? refusalMembers(missionError, TOKEN_EXCHANGE_GRANT_TYPE) : {}),
      };
      idem.failReserved(client.clientId, creationRequestId, { status: 400, body });
      ctx.status = 400;
      ctx.body = body;
      ctx.set("cache-control", "no-store");
      return;
    }
    throw e;
  }

  // Steps 6-8 (COMPLETED = delivery): mint the family's initial access +
  // refresh tokens and complete the operation with the stored response.
  await deliverAsyncDelegationFamily(opts, provider, ctx, {
    mission: active,
    grantId,
    target,
    tokenRar: targetSubset,
    refreshRar: targetSubset,
    jkt,
    creationRequestId,
  });
}

/** The async-delegation response body stored as the delivery artifact. */
interface AsyncDelegationResponseBody {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token: string;
  /** @spec mission#scope-projection — present only when the projection emitted one. */
  scope?: string;
  authorization_details: AuthorityEntry[];
}

/** The inputs of one async-delegation family delivery (initial or resumed). */
interface AsyncFamilyDelivery {
  /** The ACTIVE base Mission record (accountId + absolute-lifetime clamp). */
  mission: MissionRecord;
  grantId: string;
  target: string;
  /** The authorization the initial access token carries. */
  tokenRar: AuthorityEntry[];
  /** The family's structural subset, carried on the refresh token across rotations. */
  refreshRar: AuthorityEntry[];
  /** The confirmed key the family is sender-constrained to. */
  jkt: string;
  creationRequestId: string;
}

/**
 * @spec continuation#transport-async — DELIVER one async-delegation family:
 * mint the family's initial access token (TTL clamped to the Mission
 * expires_at; save() fires extraTokenClaims -> family fallback -> gateActive,
 * no derivation recount) and its initial refresh token (resource = target
 * keeps every refreshed access token audienced to the target; the jkt MUST be
 * set MANUALLY — setRefreshTokenBindings no-ops for private_key_jwt), then
 * mark the operation COMPLETED with the response as the stored delivery
 * artifact. Shared by the first presentation and by the family-created RESUME
 * path of {@link recoverAsyncDelegation}.
 */
async function deliverAsyncDelegationFamily(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  d: AsyncFamilyDelivery,
): Promise<void> {
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  const ttlClamp = Math.max(1, Math.floor((Date.parse(d.mission.expires_at) - Date.now()) / 1000));
  const info = resourceServerInfoFor(d.target, Math.min(opts.accessTokenTTL ?? 300, ttlClamp));
  const at = new provider.AccessToken({
    accountId: d.mission.subject.sub,
    client,
    grantId: d.grantId,
    gty: TOKEN_EXCHANGE_GRANT_TYPE,
    rar: d.tokenRar,
    scope: SCOPE_DECIDED_AT_SAVE,
  });
  at.resourceServer = newResourceServer(provider, d.target, info);
  at.jkt = d.jkt; // sender-constrain to the confirmed key (tokenType -> DPoP)
  ctx.oidc.entity("AccessToken", at);
  const accessToken = await at.save();
  const RefreshTokenCtor = (provider as unknown as {
    RefreshToken: new (props: Record<string, unknown>) => { jkt?: string; save(): Promise<string> };
  }).RefreshToken;
  const rt = new RefreshTokenCtor({
    accountId: d.mission.subject.sub,
    client,
    grantId: d.grantId,
    gty: TOKEN_EXCHANGE_GRANT_TYPE,
    // @spec mission#scope-projection — the family records the scope the
    // initial access token was granted, so a refresh naming a subset is
    // checked against it and one naming nothing inherits it.
    ...((at as { scope?: string }).scope ? { scope: (at as { scope?: string }).scope } : {}),
    rar: d.refreshRar,
    resource: d.target,
  });
  rt.jkt = d.jkt;
  const refreshTokenValue = await rt.save();
  // RFC 8693-shaped success (200, no-store). The refreshed access tokens are
  // obtained via ordinary native grant_type=refresh_token (no custom handler).
  const responseBody: AsyncDelegationResponseBody = {
    access_token: accessToken,
    token_type: "DPoP",
    expires_in: (at as unknown as { expiration: number }).expiration,
    refresh_token: refreshTokenValue,
    // @spec mission#scope-projection — the projected value save() decided.
    ...((at as { scope?: string }).scope ? { scope: (at as { scope?: string }).scope as string } : {}),
    authorization_details: d.tokenRar,
  };
  opts.creationIdempotency?.completeDelivered(client.clientId, d.creationRequestId, d.mission.id, {
    grant_id: d.grantId,
    target: d.target,
    body: responseBody,
  });
  ctx.status = 200;
  ctx.body = responseBody;
  ctx.set("cache-control", "no-store");
}

/**
 * @spec continuation#transport-async (containment conformance), issuance-
 * grant#effective-set-projection (#589) — project a family grant's
 * issuance-time rar through the Mission's CURRENT effective set for a
 * RESUMED delivery, via the shared {@link projectRarThroughMission}
 * primitive (also used by provider.ts's code/refresh rar projection): NEVER
 * bypassed on an absent containment record, since the primitive itself
 * yields the unchanged set (a computed no-op) when nothing currently
 * narrows the Mission. The caller below (recoverAsyncDelegation) reports a
 * full collapse as `invalid_grant`, matching provider.ts's throw for the
 * same condition on the ordinary refresh path.
 */
function projectRarThroughEffective(
  opts: AdapterOptions,
  record: MissionRecord,
  rar: AuthorityEntry[],
): AuthorityEntry[] {
  return projectRarThroughMission(authoritySource(opts), record, rar, opts.kernel.narrowingDeclaration()).projected;
}

/**
 * @spec issuance-grant#effective-set-projection (#617 review 1) — the
 * Effective Authority Set resolution seam for this adapter's own projections:
 * the injected source, else the local kernel. Read per call (never captured at
 * build time) so provider.ts and this file always agree on the source.
 */
export function authoritySource(opts: AdapterOptions): EffectiveAuthoritySource {
  return opts.authoritySource ?? opts.kernel;
}

/**
 * @spec continuation#transport-async — recover a repeated async-delegation
 * exchange. Fingerprint match + proof of the RECORDED confirmation key are
 * REQUIRED (a matching identifier never bypasses possession); recovery is
 * DELIVERY of the single recorded family, never a second family and never a
 * second derivation count:
 *  - failed         -> the recorded refusal is replayed verbatim;
 *  - reserved       -> retryable in-progress (no family exists yet);
 *  - family-created -> RESUME delivery: the recorded family's initial tokens
 *                      are issued and the operation completes (the crash
 *                      window between the family-created transition and the
 *                      response);
 *  - completed      -> the stored response is returned while the initial
 *                      refresh token is unissued or unconsumed. Consumption
 *                      PROVES delivery (the client held the response and
 *                      rotated on it), so once it is consumed — or gone:
 *                      expired, or wiped by reuse detection — creation
 *                      recovery is REFUSED and the caller continues on the
 *                      family's current refresh token. A rotating
 *                      refresh-token family is a single lineage; recovery
 *                      never mints an independent sibling refresh token into
 *                      it.
 */
async function recoverAsyncDelegation(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  op: CreationOperation,
  fingerprint: string,
  presenterJkt: string,
  presentedAuthority: readonly AuthorityEntry[],
): Promise<void> {
  if (op.op !== "async-delegation" || op.fingerprint !== fingerprint) {
    txError(
      ctx,
      400,
      "invalid_request",
      "creation_request_id was already used for a different creation request",
    );
    return;
  }
  if (presenterJkt !== op.cnfJkt) {
    txError(ctx, 400, "invalid_grant", "possession proof does not match the recorded confirmation key");
    return;
  }
  if (op.state === "failed") {
    ctx.status = op.failure?.status ?? 400;
    ctx.body = op.failure?.body ?? { error: "invalid_request" };
    ctx.set("cache-control", "no-store");
    return;
  }
  const stored = op.delivery as
    | { grant_id?: string; target?: string; body?: AsyncDelegationResponseBody }
    | undefined;
  const grantId = typeof stored?.grant_id === "string" ? stored.grant_id : undefined;
  const target = typeof stored?.target === "string" ? stored.target : undefined;
  if (op.state === "reserved" && !grantId) {
    // RESERVED (no family yet): a concurrent first presentation holds the
    // reservation, or the first attempt crashed before the family-created
    // transition (nothing was created or counted; the tombstone frees the
    // identifier at the retry horizon).
    txError(ctx, 400, "invalid_request", "creation is in progress; retry with the same creation_request_id");
    return;
  }
  // family-created or completed: the recorded family must still be live.
  const missionId = op.missionId ?? op.sourceMissionId;
  const record = opts.kernel.get(missionId);
  if (!record) {
    txError(ctx, 400, "invalid_grant", "recorded mission not found");
    return;
  }
  const active = opts.kernel.applyExpiry(record);
  if (active.state !== "active") {
    refuseInactiveMission(ctx, active, `recorded mission is ${active.state}`);
    return;
  }
  if (!grantId || !target || !opts.familyStore?.resolve(grantId)) {
    txError(ctx, 400, "invalid_grant", "recorded delegation family not found");
    return;
  }
  // The family's recorded authority: the grant's rar, the structural subset it
  // was created with, or for a completed delivery whose grant is gone, the
  // authority its stored response carried.
  const GrantModel = (provider as unknown as {
    Grant: { find: (id: string) => Promise<{ rar?: unknown } | undefined> };
  }).Grant;
  const grant = await GrantModel.find(grantId);
  const grantRar = Array.isArray(grant?.rar) ? (grant.rar as AuthorityEntry[]) : undefined;
  // @spec mission#self-exchange rule 2 (#825 PR 2c, D353) — a retry recovers
  // the recorded family only within the token it presents: a narrower
  // replacement token never retrieves, or resumes, a broader family. An
  // equivalent (or broader) replacement token still recovers.
  const recordedAuthority = grantRar ?? (stored?.body?.authorization_details as AuthorityEntry[] | undefined);
  if (recordedAuthority && !isSubsetSetIgnoringCapabilitySources(recordedAuthority, [...presentedAuthority])) {
    txError(ctx, 400, "invalid_authorization_details", "the recorded delegation exceeds the presented token's authority");
    return;
  }
  if (op.state === "reserved") {
    // FAMILY-CREATED: the family and its single derivation count exist but the
    // response was never delivered (no token was ever issued). RESUME delivery
    // of the RECORDED family: issue its initial tokens and complete — never a
    // second family, never a second gateDerivation. The grant's rar is the
    // authoritative structural subset; it is projected through the CURRENT
    // effective set so a capability contained since creation cannot ride the
    // resumed delivery. A grant already destroyed fails closed.
    if (!grantRar) {
      txError(ctx, 400, "invalid_grant", "recorded delegation family no longer exists");
      return;
    }
    let projected: AuthorityEntry[];
    try {
      projected = projectRarThroughEffective(opts, active, grantRar);
    } catch (e) {
      // @spec issuance-grant#effective-set-projection (#617 review 1) — a
      // TRANSIENT source failure on the resumed-delivery path refuses 503
      // without failing the recorded operation: the reservation stays
      // recoverable, so the client retries the same creation_request_id.
      if (e instanceof SourceUnavailableError) {
        txError(ctx, 503, "temporarily_unavailable", e.message);
        return;
      }
      throw e;
    }
    if (projected.length === 0) {
      txError(ctx, 400, "invalid_grant", "the recorded delegation's authority is fully contained");
      return;
    }
    await deliverAsyncDelegationFamily(opts, provider, ctx, {
      mission: active,
      grantId,
      target,
      tokenRar: projected,
      refreshRar: grantRar,
      jkt: op.cnfJkt,
      creationRequestId: op.creationRequestId,
    });
    return;
  }
  // COMPLETED: the stored response is returned while the initial refresh token
  // is unissued or unconsumed (find() excludes an expired token).
  const storedBody = stored?.body;
  if (storedBody?.refresh_token) {
    const RefreshTokenModel = (provider as unknown as {
      RefreshToken: { find: (v: string) => Promise<{ consumed?: number } | undefined> };
    }).RefreshToken;
    const rt = await RefreshTokenModel.find(storedBody.refresh_token);
    if (rt && !rt.consumed) {
      ctx.status = 200;
      ctx.body = storedBody;
      ctx.set("cache-control", "no-store");
      return;
    }
  }
  // Consumption of the initial refresh token PROVES delivery: the client held
  // the response and rotated on it. The rotating family is a single lineage —
  // recovery MUST NOT mint an independent sibling refresh token into it, so
  // creation recovery is refused and the caller continues on its current
  // refresh token.
  txError(
    ctx,
    400,
    "invalid_grant",
    "the delegation was already delivered; continue with the family's current refresh token",
  );
}

// ===========================================================================
// @spec expansion / child-delegation — the possession-fixed delegation exchanges.
//
// Abstract requirement (binding-independent): to expand a predecessor Mission or
// create a child Mission, the requester MUST prove possession of the
// predecessor/parent's authority via a SENDER-CONSTRAINED proof; a reusable bearer
// refresh credential MUST NOT be the carrier (#448). The AS binding of that
// requirement is an RFC 8693 token exchange whose `subject_token` is the
// predecessor/parent's Mission-bound ACCESS token; possession is control of that
// token's OWN confirmation key (RFC 9449 DPoP jkt). The predecessor/parent is
// resolved FROM `subject_token` (the token is the selector, not a `predecessor`/
// `parent` param).
// ===========================================================================

/** A resolved, possession-verified subject Mission (verification order steps 1-3). */
export interface ResolvedSubject {
  record: MissionRecord;
  /** The verified presenter jkt (== the subject_token's own cnf.jkt). */
  jkt: string;
  /** The presenter DPoP public key (for verifying a carried actor_token). */
  dpopJwk: JWK;
  claims: Record<string, unknown>;
}

/**
 * @spec expansion / child-delegation — AS verification order steps 1-3, shared by
 * BOTH exchanges. (1) require an access-token `subject_token` and REJECT a refresh
 * token; verify the token on the AS jwks. (2) resolve the Mission FROM it. (3)
 * verify POSSESSION: the presenter's DPoP proof key MUST equal the subject_token's
 * OWN cnf.jkt. This is the inverse of {@link handleAsyncDelegationExchange}, which
 * deliberately re-binds to the acting client's key. The DPoP `jti` is single-use
 * per RFC 9449, enforced by the shared bounded-TTL replay cache
 * (through {@link verifyTokenEndpointDpop}) like every other DPoP check here.
 * Returns null after setting the ctx error body; the caller returns immediately.
 */
export interface SubjectPossessionOptions {
  /**
   * The caller's code for a `subject_token` that is invalid or unacceptable:
   * one that fails verification, carries no `mission` claim, is not
   * sender-constrained or is bound to a key this exchange cannot verify, is
   * bound to a key other than the proof's, or names an unknown Mission. A
   * missing, malformed or unverifiable DPoP proof is `invalid_dpop_proof`
   * whatever the contract. @spec RFC 8693 Section 2.2.2 (#1178, D415): the
   * generic exchanges (Expansion, Child Delegation, the delegation handle) use
   * `invalid_request`, as expansion#request-binding and
   * child-delegation#child-creation state for an unconstrained token (#1210).
   * @spec mission-template#dispatch-handoff: the Dispatch Handoff refuses its
   * steps 1 and 2 with `invalid_grant`.
   */
  subjectError: "invalid_request" | "invalid_grant";
  /**
   * The rest of the caller's step-1 parsing (its required parameters), run
   * once the `subject_token` parameters are parsed and before the token is
   * verified or possession proven, so a step-1 failure is refused first
   * (@spec expansion#verification-order, child-delegation#request-processing).
   * It throws an OAuth error to refuse.
   */
  afterParse?: () => void;
}

/** The RFC 9068 access-token type this AS mints (oidc-provider's JWT format). */
const ACCESS_TOKEN_JWT_TYP = "at+jwt";

/**
 * @spec #831 (role binding): verify `token` as a Mission access token of this
 * AS, the only credential a Token Exchange subject resolved here may be. It
 * verifies under the access-token signing key alone (`accessTokenJwks`, not
 * every AS role's key in `publicJwks`) and must be typed `at+jwt`, so no other
 * credential this AS signs under the same issuer passes: a transaction token
 * above all, which carries a `mission` claim and a `cnf` of its own. The two
 * checks are independent: a credential under another role's key is refused
 * for its key whatever its type, and one under the access-token key is refused
 * for any other type. Any other failure keeps the generic description.
 */
export async function verifyAccessTokenSubject(
  opts: AdapterOptions,
  token: string,
  options: {
    /**
     * @spec mission-base#exchange (#2095): leave the token's own expiry to the
     * caller, which checks it after issuance gating, so an ended Mission's
     * refusal takes precedence over the token's expiry. Every other check runs.
     */
    deferExpiry?: boolean;
  } = {},
): Promise<{ ok: true; claims: Record<string, unknown> } | { ok: false; description: string }> {
  try {
    const { payload } = await jwtVerify(token, createLocalJWKSet(opts.accessTokenJwks as never), {
      issuer: opts.issuer,
      typ: ACCESS_TOKEN_JWT_TYP,
      ...(options.deferExpiry ? { clockTolerance: Number.POSITIVE_INFINITY } : {}),
    });
    return { ok: true, claims: payload as Record<string, unknown> };
  } catch (e) {
    if (e instanceof joseErrors.JWKSNoMatchingKey) {
      return { ok: false, description: "subject_token is not signed by this AS's access-token key" };
    }
    if (e instanceof joseErrors.JWTClaimValidationFailed && e.claim === "typ") {
      return { ok: false, description: `subject_token is not an access token (typ ${ACCESS_TOKEN_JWT_TYP})` };
    }
    return { ok: false, description: "subject_token verification failed" };
  }
}

export async function verifySubjectPossession(
  opts: AdapterOptions,
  ctx: KoaContextWithOIDC,
  options: SubjectPossessionOptions,
): Promise<ResolvedSubject | null> {
  const { subjectError } = options;
  const params = ctx.oidc.params as Record<string, unknown>;
  // Step 1: subject_token type. A refresh token MUST NOT be the carrier (#448).
  if (params.subject_token_type === REFRESH_TOKEN_TOKEN_TYPE) {
    txError(
      ctx,
      400,
      "invalid_request",
      "a refresh token MUST NOT be accepted as subject_token; present the Mission access token",
    );
    return null;
  }
  if (params.subject_token_type !== ACCESS_TOKEN_TOKEN_TYPE) {
    txError(ctx, 400, "invalid_request", "subject_token_type MUST be the access_token token type");
    return null;
  }
  const subjectToken = params.subject_token;
  if (typeof subjectToken !== "string" || !subjectToken) {
    txError(ctx, 400, "invalid_request", "subject_token (the Mission access token) required");
    return null;
  }
  options.afterParse?.();
  // Step 1: verify subject_token as a Mission access token of this AS (#831).
  const subject = await verifyAccessTokenSubject(opts, subjectToken);
  if (!subject.ok) {
    txError(ctx, 400, subjectError, subject.description);
    return null;
  }
  const claims = subject.claims;
  // Step 2: the Mission is selected BY subject_token (replaces predecessor_token/parent_token).
  const missionRef = claims.mission as { id?: string } | undefined;
  const missionId = missionRef?.id;
  if (typeof missionId !== "string") {
    txError(ctx, 400, subjectError, "subject_token is missing the mission claim");
    return null;
  }
  const cnf = claims.cnf;
  const cnfJkt = (cnf as { jkt?: unknown } | undefined)?.jkt;
  if (typeof cnfJkt !== "string" || !cnfJkt) {
    // @spec expansion#request-binding, child-delegation#child-creation (#1210):
    // a token bound by another mechanism (an mTLS `x5t#S256`) is
    // sender-constrained, by a key this exchange does not verify: a possession
    // failure, never "not sender-constrained".
    if (cnf !== null && typeof cnf === "object" && Object.keys(cnf).length > 0) {
      txError(ctx, 400, subjectError, "subject_token's sender constraint is not a DPoP key this exchange can verify");
      return null;
    }
    txError(ctx, 400, subjectError, "subject_token is not sender-constrained (no cnf)");
    return null;
  }
  // Step 3: POSSESSION. The presenter controls the subject_token's OWN cnf key,
  // under a complete, fresh proof (@spec RFC 9449 Section 4.3, #1163 review).
  const proofJws = ctx.get("DPoP");
  if (!proofJws) {
    txError(ctx, 400, "invalid_dpop_proof", "DPoP proof JWT required");
    return null;
  }
  const verified = await verifyTokenEndpointDpop(opts, proofJws);
  if (!verified.ok) {
    refuseTokenEndpointProof(ctx, verified);
    return null;
  }
  const { jkt, jwk: dpopJwk } = verified.proof;
  // A valid proof under another key: the subject_token is not the
  // presenter's, so the token is unacceptable; the proof itself is not invalid.
  if (jkt !== cnfJkt) {
    txError(ctx, 400, subjectError, "possession proof does not match the subject_token confirmation key");
    return null;
  }
  const record = opts.kernel.get(missionId);
  if (!record) {
    txError(ctx, 400, subjectError, "subject_token mission not found");
    return null;
  }
  return { record, jkt, dpopJwk, claims };
}

/**
 * @spec expansion / child-delegation — AS verification order step 4: identify the
 * acting agent. The acting agent is the authenticated client (client auth ran
 * before this handler). Phase 1 CARRIES `actor_token`; it does NOT restructure the
 * act chain (that is #433, out of scope). When an actor_token is present it MUST be
 * sender-constrained to the presenter key (cnf.jkt === jkt). `actorError` is
 * the caller's code for an `actor_token` that fails verification or is not
 * sender-constrained to the presenter: `invalid_request` on both callers
 * (@spec RFC 8693 Section 2.2.2, #1178, D415). Returns the acting agent, or
 * null after setting the error body.
 */
async function carryActingAgent(
  opts: AdapterOptions,
  ctx: KoaContextWithOIDC,
  dpopJwk: JWK,
  jkt: string,
  actorError: "invalid_request" | "invalid_grant",
): Promise<{ iss: string; sub: string; actorTokenSubject?: { iss: string; sub: string } } | null> {
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  const acting = { iss: opts.issuer, sub: client.clientId };
  const actorTokenRaw = (ctx.oidc.params as Record<string, unknown>).actor_token;
  if (actorTokenRaw === undefined) return acting; // client auth identifies the actor
  if (typeof actorTokenRaw !== "string" || !actorTokenRaw) {
    txError(ctx, 400, "invalid_request", "actor_token must be a JWT");
    return null;
  }
  let actorTokenSubject: { iss: string; sub: string } | undefined;
  try {
    const { payload } = await jwtVerify(actorTokenRaw, dpopJwk, { algorithms: ["ES256"] });
    if ((payload.cnf as { jkt?: unknown } | undefined)?.jkt !== jkt) {
      txError(ctx, 400, actorError, "actor_token is not sender-constrained to the presenter key");
      return null;
    }
    if (typeof payload.iss === "string" && typeof payload.sub === "string") {
      actorTokenSubject = { iss: payload.iss, sub: payload.sub };
    }
  } catch {
    txError(ctx, 400, actorError, "actor_token verification failed");
    return null;
  }
  // Carried, not restructured (#433): the acting agent stays the client. The
  // verified actor_token's subject is reported for the creation fingerprint
  // (@spec expansion#creation-fingerprint `actor`, #1177).
  return actorTokenSubject ? { ...acting, actorTokenSubject } : acting;
}

/** Seconds until an ISO instant, floored at 1 (absolute-lifetime clamp). */
function secondsUntil(iso: string): number {
  return Math.max(1, Math.floor((Date.parse(iso) - Date.now()) / 1000));
}

/**
 * Mint a DPoP-bound, resource-bound Mission access token for `mission`, single-
 * gated through `extraTokenClaims`. The token is bound to the mission's OWN
 * approval grant (created + bound lazily), so `findByGrant` resolves the Mission
 * inside the hook and the `mission` claim is attached + the derivation gated
 * EXACTLY ONCE (never hand-set, never double-gated). Because oidc-provider requires
 * the AccessToken and its Grant to name the same client, the acting client MUST be
 * the mission's own client_id (a Mission derivation is performed by the Mission's
 * own agent); a mismatch refuses. `tokenRar` is the authorization the token
 * carries (the successor's full effective set at every call site). Sets the
 * RFC 8693-shaped success body on ctx. Every caller delivers the first token
 * under the successor `mission` (a deferred expansion's completion, a ceiling
 * drawdown, or the recovery of either), so the body carries the first-issuance
 * confirmations.
 */
async function mintMissionAccessToken(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  mission: MissionRecord,
  tokenRar: AuthorityEntry[],
  jkt: string,
): Promise<boolean> {
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  if (client.clientId !== mission.client_id) {
    txError(ctx, 400, "invalid_grant", "acting client is not the mission client");
    return false;
  }
  const effective = opts.kernel.issuableAuthoritySet(mission);
  const resource = tokenRar[0]?.resource ?? effective[0]?.resource ?? opts.issuer;
  let grantId: string;
  if (mission.grant_id) {
    grantId = mission.grant_id;
  } else {
    const grant = new provider.Grant({ accountId: mission.subject.sub, clientId: mission.client_id });
    for (const entry of effective) (grant as unknown as { addRar: (d: unknown) => void }).addRar(entry);
    grantId = opts.kernel.bindFirstGrant(mission.id, await grant.save());
  }
  const info = resourceServerInfoFor(resource, opts.accessTokenTTL ?? 300);
  info.accessTokenTTL = Math.min(info.accessTokenTTL, secondsUntil(mission.expires_at));
  // @spec mission#token-response (#1503 finding 7, D733 ruling 1): only the
  // entries approved for the token's audience.
  const carried = audienceCarriedEntries(mission, [resource], tokenRar);
  const at = new provider.AccessToken({
    accountId: mission.subject.sub,
    client,
    grantId,
    gty: TOKEN_EXCHANGE_GRANT_TYPE,
    rar: carried,
    scope: SCOPE_DECIDED_AT_SAVE,
  });
  at.resourceServer = newResourceServer(provider, resource, info);
  at.jkt = jkt; // sender-constrain to the possession key (tokenType -> DPoP)
  ctx.oidc.entity("AccessToken", at);
  const jwt = await at.save();
  ctx.status = 200;
  ctx.body = {
    access_token: jwt,
    token_type: "DPoP",
    expires_in: (at as unknown as { expiration: number }).expiration,
    // @spec mission#scope-projection — the projected value save() decided.
    ...((at as { scope?: string }).scope ? { scope: (at as { scope?: string }).scope } : {}),
    // @spec mission#grant-binding, expansion#successor-expiry — expansion
    // COMPLETES a Mission creation, so the completing body carries the
    // successor's identifier and its committed effective expiry, verbatim from
    // the record. `expires_in` describes this access token; `mission_expires_at`
    // describes the Mission, which may be shorter than the requested ceiling.
    mission_id: mission.id,
    mission_expires_at: mission.expires_at,
    authorization_details: carried,
    // @spec mission-intent#confirming, mission-approval-ceremony#confirming (#2095).
    ...firstIssuanceConfirmations(mission),
  };
  ctx.set("cache-control", "no-store");
  return true;
}

/**
 * @spec child-delegation#child-creation — the CHILD-CREATION exchange (request
 * side migrated from PAR + refresh-token `parent_token` to this RFC 8693 exchange).
 * The parent is resolved FROM `subject_token` (its Mission-bound ACCESS token);
 * possession is control of that token's cnf key. Child-creation stays a
 * NON-derivation subset creation (it creates a NEW Mission, not a token within the
 * parent's derivation counter): createChildMission uses the active-state check, NOT
 * gateDerivation, so it MUST NOT consume the parent's cap. The RESPONSE is already
 * RFC 8693-shaped and the two-grant flow is KEPT: a child-bound RFC 7523 JWT
 * authorization grant is returned, redeemable only by the named child actor AS
 * ITSELF (handleChildJwtBearerGrant), so conveying it through the parent is safe.
 */
/**
 * @spec mission#authority-proposal — parse and validate the OPTIONAL authority
 * proposal riding the standard `authorization_details` parameter of a
 * possession-fixed delegation exchange (child creation / expansion), the same
 * carriage the core fixes for PAR. Returns undefined when absent. The D60
 * intake rules apply (advertised type + published schema ->
 * invalid_authorization_details; resource containment / parse failures ->
 * invalid_request), mapped onto the exchange's error surface.
 */
/**
 * @spec expansion#submission (child-delegation cites it) — read the
 * REQUIRED `creation_request_id`: the client-generated identifier of ONE
 * Mission-creation operation across all completion modes. Missing or malformed
 * -> invalid_request. Syntax: bounded ASCII (max 255 octets); opaque to the AS
 * beyond equality.
 */
function readCreationRequestId(params: Record<string, unknown>): string {
  const v = params.creation_request_id;
  if (v === undefined) {
    throw new errors.InvalidRequest("creation_request_id required");
  }
  if (!isValidCreationRequestId(v)) {
    throw new errors.InvalidRequest(
      "creation_request_id must be a visible-ASCII string of at most 255 octets",
    );
  }
  return v;
}

/**
 * @spec child-delegation#child-creation (#1210): an exchange carrying both
 * `child_actor` and Expansion's `predecessor` cross-check is refused with
 * `invalid_request`, since a child creation and an expansion do not combine.
 */
function refuseChildActorWithPredecessor(params: Record<string, unknown>): void {
  if (params.child_actor !== undefined && params.predecessor !== undefined) {
    throw new errors.InvalidRequest("child_actor and predecessor do not combine: a child creation is not an expansion");
  }
}

function readProposalParam(
  opts: AdapterOptions,
  params: Record<string, unknown>,
  intent: MissionIntent,
): AuthorityEntry[] | undefined {
  const raw = params.authorization_details;
  if (raw === undefined) return undefined;
  if (typeof raw !== "string" || !raw) {
    throw new errors.InvalidRequest("authorization_details must be a JSON array");
  }
  try {
    const proposal = opts.kernel.validateProposal(raw, intent.target_resources);
    return proposal.length ? proposal : undefined;
  } catch (e) {
    if (e instanceof IntentError) {
      throw e.code === "invalid_request"
        ? new errors.InvalidRequest(e.message)
        : new InvalidAuthorizationDetails(e.message);
    }
    throw e;
  }
}

/**
 * @spec child-delegation#carryover-commit — IDEMPOTENT retrieval of a committed
 * replacement result through the CHILD-CREATION COMPLETION surface, to the
 * authenticated and authorized child actor. No new endpoint and no new metadata
 * member: the existing child-creation exchange carries it on
 * `carryover_replacement`, with no `subject_token` (the replacement's actor
 * holds no parent credential).
 *
 * AUTHORIZATION is the replacement record's own `client_id`: the authenticated
 * client MUST be the replacement's child actor, and MUST prove possession of
 * its own DPoP key. The deterministic child-specific `approval_event_id` is a
 * correlation and idempotency key, NEVER a bearer credential and never
 * retrieval authorization; a stable approval-event lookup is neither an
 * authenticated result nor an authorization.
 *
 * Retrieval repeats no approval and creates no duplicate replacement. It
 * returns the retained authenticated Carryover Evidence and the child-bound
 * grant, minting a fresh grant only under the ordinary current lifecycle and
 * authorization checks.
 */
async function retrieveCarryoverResult(
  opts: AdapterOptions,
  ctx: KoaContextWithOIDC,
  replacementId: string,
): Promise<void> {
  const store = opts.expansionDeferrals?.carryover;
  if (!store) {
    ctx.status = 501;
    ctx.body = { error: "child_delegation_unsupported" };
    return;
  }
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  // Possession of the retriever's OWN key, over this token endpoint.
  const proofJws = ctx.get("DPoP");
  if (!proofJws) {
    txError(ctx, 400, "invalid_dpop_proof", "DPoP proof JWT required");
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
  let retrieved: ReturnType<typeof store.retrieve>;
  try {
    retrieved = store.retrieve({ replacementId, actor: { sub: client.clientId } });
  } catch (e) {
    if (e instanceof CarryoverRetrievalError) {
      txError(
        ctx,
        400,
        e.code === "unauthorized" ? "invalid_grant" : "invalid_request",
        e.message,
      );
      return;
    }
    throw e;
  }
  // Ordinary current lifecycle check before any credential is minted. The
  // retriever is the replacement's own child actor, so it gets mission_error.
  const replacement = opts.kernel.applyExpiry(retrieved.replacement);
  if (replacement.state !== "active") {
    refuseInactiveMission(ctx, replacement, `replacement mission is ${replacement.state}`);
    return;
  }
  if (!opts.childGrantKey || !opts.childGrantKid || !opts.childGrantAlg) {
    ctx.status = 501;
    ctx.body = { error: "child_delegation_unsupported" };
    return;
  }
  const { assertion } = await mintChildGrant(
    opts.kernel,
    { key: opts.childGrantKey, kid: opts.childGrantKid, alg: opts.childGrantAlg },
    { child: retrieved.replacement, tokenEndpoint: `${opts.issuer}/token` },
  );
  ctx.status = 200;
  ctx.set("cache-control", "no-store");
  ctx.body = {
    access_token: assertion,
    issued_token_type: JWT_TOKEN_TYPE,
    token_type: "N_A",
    mission_id: retrieved.replacement.id,
    mission_expires_at: retrieved.replacement.expires_at,
    // @spec mission-intent#confirming, mission-approval-ceremony#confirming
    // (#2095): the replacement's own Intent and Subject.
    ...firstIssuanceConfirmations(retrieved.replacement),
    parent: retrieved.replacement.parent,
    // @spec child-delegation#carryover-records — bare same-issuer correlation.
    related_to: retrieved.replacement.related_to,
    // @spec child-delegation#carryover-evidence — the authenticated result: the
    // retained, signed batch map, not a lookup key.
    carryover_manifest_hash: retrieved.result.manifest_hash,
    carryover_evidence: retrieved.result.evidence_jws,
    // The confirmation key this retrieval was authorized under (audit only).
    cnf: { jkt },
  };
}

export async function handleChildCreationExchange(
  opts: AdapterOptions,
  _provider: Provider,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const params = ctx.oidc.params as Record<string, unknown>;
  // @spec mission#scope-projection — child creation issues the child's
  // authorization grant, not an access token: a requested `scope` belongs on
  // the child's own jwt-bearer redemption, so it is refused here.
  if (params.scope !== undefined) {
    throw new errors.InvalidScope("scope is not supported on this exchange", String(params.scope));
  }
  // @spec child-delegation#carryover-commit — the carryover result retrieval
  // mode: a `carryover_replacement`, no `subject_token`. It creates nothing.
  const carryoverReplacement = params.carryover_replacement;
  if (typeof carryoverReplacement === "string" && carryoverReplacement) {
    await retrieveCarryoverResult(opts, ctx, carryoverReplacement);
    return;
  }
  // Steps 1-3: possession, the parent selected by subject_token. Step 1 also
  // requires creation_request_id (@spec child-delegation#creation-request-id,
  // REQUIRED in every completion mode) and refuses an expansion's parameter,
  // before possession (@spec child-delegation#request-processing, #1210).
  // @spec child-delegation#request-processing, RFC 8693 Section 2.2.2 (#1178,
  // D415): an invalid or unacceptable subject_token or actor_token is
  // invalid_request; the parent cross-check below keeps its invalid_grant.
  let creationRequestId = "";
  const resolved = await verifySubjectPossession(opts, ctx, {
    subjectError: "invalid_request",
    afterParse: () => {
      refuseChildActorWithPredecessor(params);
      creationRequestId = readCreationRequestId(params);
    },
  });
  if (!resolved) return;
  const parent = resolved.record;
  // Step 4: acting agent (the authenticated parent client; carry actor_token).
  const acting = await carryActingAgent(opts, ctx, resolved.dpopJwk, resolved.jkt, "invalid_request");
  if (!acting) return;
  // @spec child-delegation#request-processing step 4 (#1326): only the
  // parent's own client may create a child under it, whatever token and key it
  // holds. Refused before the idempotency lookup, so another client's retained
  // operation is never recovered, and with no Mission state disclosed.
  if (!isMissionClient(ctx, parent)) {
    txError(ctx, 400, "invalid_request", "the acting client is not authorized to create a child under this parent");
    return;
  }
  // @spec child-delegation#attenuation (#825, D353): the presented token's own
  // authority bounds the child. Read here, before the idempotency lookup, so a
  // retry recovers a recorded child only within it.
  const presentedAuthority = presentedTokenAuthority(resolved.claims);
  if (!presentedAuthority) {
    txError(ctx, 400, "invalid_request", "subject_token carries no readable authorization_details");
    return;
  }

  // Non-authoritative `parent` cross-check (audit only): subject_token is the
  // selector, but a supplied `parent` that disagrees is refused (parent_mismatch).
  const parentParam = params.parent;
  if (typeof parentParam === "string" && parentParam && parentParam !== parent.id) {
    ctx.status = 400;
    ctx.body = { error: "invalid_grant", mission_denial_reason: "parent_mismatch" };
    ctx.set("cache-control", "no-store");
    return;
  }

  // The child Submission envelope + child actor (untrusted request input;
  // parsed + validated here). @spec mission#submission-via-par — this carrier
  // adopts the envelope: `mission_intent` carries {intent, evidence?}; the
  // bare-Intent shape and any invalid evidence entry are refused here.
  const missionIntentRaw = params.mission_intent;
  if (typeof missionIntentRaw !== "string" || !missionIntentRaw) {
    throw new errors.InvalidRequest("mission_intent (the child intent submission) required");
  }
  let submission: MissionIntentSubmission;
  try {
    submission = opts.kernel.validateSubmission(missionIntentRaw);
  } catch (e) {
    if (e instanceof IntentError) throw intentErrorToOidc(e);
    throw new errors.InvalidRequest(e instanceof Error ? e.message : "invalid mission_intent");
  }
  const intent = submission.intent;
  // @spec mission#authority-proposal — the child's concrete authority proposal
  // rides the standard authorization_details parameter of this exchange (the
  // child Intent carries no authority members).
  const proposedAuthority = readProposalParam(opts, params, intent);
  const childActorRaw = params.child_actor;
  if (typeof childActorRaw !== "string" || !childActorRaw) {
    throw new errors.InvalidRequest("child_actor required");
  }
  let childActor: { sub: string; iss?: string; sub_profile?: string };
  try {
    const parsed = JSON.parse(childActorRaw) as unknown;
    if (parsed === null || typeof parsed !== "object" || typeof (parsed as { sub?: unknown }).sub !== "string") {
      throw new Error("shape");
    }
    childActor = parsed as { sub: string; iss?: string; sub_profile?: string };
  } catch {
    throw new errors.InvalidRequest("child_actor must be a JSON object with a string sub");
  }

  // @spec expansion#creation-fingerprint (child-delegation members) — the typed
  // operation fingerprint over the PARSED, VERIFIED inputs (never the raw
  // subject_token, DPoP proof, or client-auth assertion; never
  // creation_request_id itself).
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  const fingerprint = creationFingerprint({
    op: "child-creation",
    iss: opts.issuer,
    client: client.clientId,
    source: parent.id,
    cnf: { jkt: resolved.jkt },
    // @spec expansion#creation-fingerprint (#1177): `actor` is the verified
    // actor_token's iss and sub, absent where client authentication alone
    // identifies the acting agent.
    ...(acting.actorTokenSubject ? { actor: acting.actorTokenSubject } : {}),
    intent,
    ...(proposedAuthority ? { proposal: proposedAuthority } : {}),
    // @spec mission#intent-submission-evidence — presented evidence is part of
    // the creation fingerprint: same creation_request_id + different evidence
    // is a mismatch, never a silent replay. @spec request-provenance#replay
    // (#939 slice 3a): the entries exactly as presented, a
    // mission-request-provenance assertion's string included, so only an
    // exact retry recovers the recorded outcome without verifying again.
    ...(submission.evidence ? { evidence: submission.evidence } : {}),
    child_actor: childActor,
    requested_token_type: JWT_TOKEN_TYPE,
    ...(typeof parentParam === "string" && parentParam ? { cross_check: parentParam } : {}),
  });
  const reservation: CreationReservation = {
    clientId: client.clientId,
    creationRequestId,
    op: "child-creation",
    fingerprint,
    cnfJkt: resolved.jkt,
    sourceMissionId: parent.id,
  };
  const idem = opts.creationIdempotency;
  if (!idem) {
    throw new errors.InvalidRequest("creation idempotency is not configured");
  }

  // @spec expansion#creation-revalidation — the idempotency lookup runs AFTER
  // client authentication and possession verification but BEFORE the parent
  // lifecycle gate (inside createChildMission): the recoverable retry is exactly
  // the one whose source Mission changed state when the first attempt succeeded.
  const existing = idem.find(client.clientId, creationRequestId);
  if (existing) {
    await recoverChildCreation(opts, ctx, existing, fingerprint, resolved.jkt, presentedAuthority);
    return;
  }

  // @spec request-provenance#replay (#939 slice 3a, D1119 Q1, D1315 ruling 4):
  // the admission scope of this exchange. A type that reserves while
  // verifying (a mission-request-provenance (iss, jti) pair) holds it here.
  // The submission is accepted when the child is created: the scope commits
  // inside the creation's transaction, as its last step, under this
  // operation's reference. Every other outcome, a refusal or an exception,
  // releases it in the `finally`; a committed scope releases nothing.
  const acceptanceRef = creationAcceptanceRef("child-creation", client.clientId, creationRequestId);
  const admission = new SubmissionAdmission();
  try {
    // @spec mission#intent-submission-evidence — STAGE-2 evidence verification
    // runs AFTER the completed-operation recovery lookup above (an artifact
    // that expired after the first attempt completed MUST NOT break recovery)
    // and BEFORE creation/derivation. Presenter conjunction: the AUTHENTICATED
    // client + the possession key of THIS exchange; required types are resolved
    // from policy (global + client registration) before derivation.
    let submissionEvidence: Awaited<ReturnType<typeof opts.kernel.verifySubmissionEvidence>>;
    try {
      submissionEvidence = await opts.kernel.verifySubmissionEvidence({
        intent,
        ...(submission.evidence ? { evidence: submission.evidence } : {}),
        presenter: { clientId: client.clientId, cnf: { jkt: resolved.jkt } },
        required: requiredEvidenceTypesFor(opts, client),
        requestContext: { carrier: "token-exchange:child-creation" },
        admission,
      });
    } catch (e) {
      if (e instanceof IntentError) throw intentErrorToOidc(e);
      throw e;
    }

    // Steps 5-6: SYNCHRONOUS, NON-derivation subset creation, ATOMIC with the
    // idempotency reservation (one kernel-db transaction: reserved -> insertRecord
    // -> completed; the datastore uniqueness constraint — never read-before-insert
    // — serializes concurrent duplicates). Denials map through the shared
    // childErrorCode + mission_denial_reason (set on ctx directly so err_out
    // does not strip the reason) and are recorded as a `failed` operation so a
    // retry replays the refusal.
    let child: MissionRecord;
    try {
      child = idem.createCompleted(reservation, () => {
        const created = createChildMission(opts.kernel, {
          parentId: parent.id,
          intent,
          ...(proposedAuthority ? { proposedAuthority } : {}),
          ...(submissionEvidence?.length ? { submissionEvidence } : {}),
          childActor,
          presentedAuthority,
        });
        // @spec request-provenance#replay (#939 slice 3a): the exchange
        // succeeds, so the submission is accepted: commit, last, inside the
        // creation's transaction. A commit that fails rolls the creation
        // back, and the `finally` releases every reservation.
        admission.commit(acceptanceRef);
        return { missionId: created.child.id, value: created.child };
      });
    } catch (e) {
      if (e instanceof IntentError) {
        // createCompleted rolled the reservation and record back together. Keep
        // one serialized, definitive failure for BOTH this response and replay.
        const mapped = intentErrorToOidc(e) as Error & { statusCode?: number; error?: string; error_description?: string };
        const status = mapped.statusCode ?? 400;
        const body = { error: mapped.error ?? e.code, error_description: mapped.error_description ?? e.message };
        idem.recordFailure(reservation, { status, body });
        ctx.status = status;
        ctx.body = body;
        ctx.set("cache-control", "no-store");
        return;
      }
      if (e instanceof UniqueViolationError) {
        // A concurrent duplicate won the reservation: recover its outcome.
        const winner = idem.find(client.clientId, creationRequestId);
        if (winner) {
          await recoverChildCreation(opts, ctx, winner, fingerprint, resolved.jkt, presentedAuthority);
          return;
        }
        throw e;
      }
      if (e instanceof ChildDelegationError) {
        const code = childErrorCode(e.reason);
        const status = code === "access_denied" ? 403 : 400;
        const body = { error: code, mission_denial_reason: e.reason };
        idem.recordFailure(reservation, { status, body });
        ctx.status = status;
        ctx.body = body;
        ctx.set("cache-control", "no-store");
        return;
      }
      throw e;
    }

    if (!opts.childGrantKey || !opts.childGrantKid || !opts.childGrantAlg) {
      ctx.status = 501;
      ctx.body = { error: "child_delegation_unsupported" };
      return;
    }
    // Credential generation AFTER the atomic creation commit: a crash between the
    // commit and the response is recovered by the retry finding the completed
    // operation and resuming DELIVERY (recovery = delivery, never re-creation).
    const { assertion } = await mintChildGrant(
      opts.kernel,
      { key: opts.childGrantKey, kid: opts.childGrantKid, alg: opts.childGrantAlg },
      { child, tokenEndpoint: `${opts.issuer}/token` },
    );
    idem.recordDelivery(client.clientId, creationRequestId, {
      mode: "synchronous",
      assertion,
      exp: decodeJwt(assertion).exp as number,
    });
    // @spec RFC 8693 §2.2.1 — the (unchanged) child response: a grant reference, not
    // a token; token_type N_A because bearer semantics do not apply to an unredeemed grant.
    ctx.status = 200;
    ctx.set("cache-control", "no-store");
    ctx.body = {
      access_token: assertion,
      issued_token_type: JWT_TOKEN_TYPE,
      token_type: "N_A",
      mission_id: child.id,
      // @spec child-delegation#grant-type, mission#grant-binding — REQUIRED on
      // this response shape: the child's COMMITTED effective expiry, verbatim
      // from the record (the recovery body returns the same stored value, since
      // recovery is delivery and never re-creation).
      mission_expires_at: child.expires_at,
      // @spec mission-intent#confirming, mission-approval-ceremony#confirming
      // (#2095): the child's own Intent and Subject, never the parent's.
      ...firstIssuanceConfirmations(child),
      parent: child.parent,
    };
  } finally {
    admission.release();
  }
}

/**
 * @spec child-delegation#creation-request-id — recover a repeated child
 * creation. A matching identifier NEVER bypasses verification: the fingerprint
 * MUST match (the fingerprint binds the resolved source Mission, the acting
 * actor, and every semantic input, so any divergence refuses), and the
 * presenter MUST prove the RECORDED sender-constraint identity (no key-rotation
 * recovery path is defined). Recovery is DELIVERY, never re-creation:
 *  - reserved  -> retryable in-progress (a concurrent attempt holds the
 *                 reservation; the client retries with the SAME identifier);
 *  - failed    -> the recorded refusal is replayed verbatim;
 *  - completed -> the stored child grant is returned while it is still valid;
 *                 once expired (it is deliberately short-lived), a FRESH child
 *                 grant is minted for the SAME child, provided the child
 *                 remains active. The fresh mint is an ordinary issuance event:
 *                 creation accounting is NOT repeated (no fan-out increment, no
 *                 second lifecycle event, no second Child Evidence).
 * A completed child is delivered only when the presented token authorizes
 * its creation (@spec child-delegation#attenuation, #825, D353, #1192
 * review): its authority bounds the child and its `children` controls admit
 * the child actor, depth and count, the recorded child counted once. The
 * fingerprint does not bind the token, so a narrower token presenting the same
 * request would otherwise recover a broader child.
 */
async function recoverChildCreation(
  opts: AdapterOptions,
  ctx: KoaContextWithOIDC,
  op: CreationOperation,
  fingerprint: string,
  presenterJkt: string,
  presentedAuthority: readonly AuthorityEntry[],
): Promise<void> {
  if (op.op !== "child-creation" || op.fingerprint !== fingerprint) {
    txError(
      ctx,
      400,
      "invalid_request",
      "creation_request_id was already used for a different creation request",
    );
    return;
  }
  if (presenterJkt !== op.cnfJkt) {
    txError(ctx, 400, "invalid_grant", "possession proof does not match the recorded confirmation key");
    return;
  }
  if (op.state === "reserved") {
    txError(ctx, 400, "invalid_request", "creation is in progress; retry with the same creation_request_id");
    return;
  }
  if (op.state === "failed") {
    ctx.status = op.failure?.status ?? 400;
    ctx.body = op.failure?.body ?? { error: "invalid_request" };
    ctx.set("cache-control", "no-store");
    return;
  }
  const child = op.missionId ? opts.kernel.get(op.missionId) : undefined;
  if (!child) {
    txError(ctx, 400, "invalid_grant", "recorded child mission not found");
    return;
  }
  const observed = opts.kernel.applyExpiry(child);
  if (observed.state !== "active") {
    // @spec mission#issuance-gating (#1179): the lifecycle refusal stays first,
    // but the child's state is disclosed only to the parent's own client, and
    // only when the presented token's authority, actor and depth admit the
    // recorded child. The fingerprint does not bind the token, so a narrower
    // token from the same client and key reaches this check. The fan-out count
    // is not a disclosure test: it counts live siblings, which no longer
    // describe a terminal child.
    const parentRecord = child.parent ? opts.kernel.get(child.parent.id) : undefined;
    const parentClient = isMissionClient(ctx, parentRecord);
    if (
      !parentClient ||
      presentedTokenChildRefusal(
        opts.kernel,
        child.authority_set,
        child.client_id,
        child.parent?.depth ?? 1,
        presentedAuthority,
        parentRecord,
      )
    ) {
      txError(ctx, 400, "invalid_request", "recorded child mission is not active");
    } else {
      refuseInactiveMission(ctx, observed, `recorded child mission is ${observed.state}`);
    }
    return;
  }
  const recordedParent = child.parent ? opts.kernel.get(child.parent.id) : undefined;
  // @spec child-delegation#fanout, child-delegation#creation-idempotency
  // (#1304, D486): the presented token's lists still restrict the recorded
  // child, an absent one deferring only under a parent entry whose retained
  // origin is `policy`. The child-creation policy is not asked again: it
  // gates the creation and carryover commits, and recovery delivers a
  // committed creation, so a later policy change refuses new creations
  // without retroactively denying this one.
  const refusal =
    presentedTokenChildRefusal(
      opts.kernel,
      child.authority_set,
      child.client_id,
      child.parent?.depth ?? 1,
      presentedAuthority,
      recordedParent,
    ) ??
    (recordedParent
      ? presentedTokenFanoutRefusal(opts.kernel, recordedParent, child.authority_set, presentedAuthority, true)
      : undefined);
  if (refusal) {
    const code = childErrorCode(refusal.reason);
    ctx.status = code === "access_denied" ? 403 : 400;
    ctx.body = { error: code, error_description: `the presented token does not authorize the recorded child: ${refusal.message}`, mission_denial_reason: refusal.reason };
    ctx.set("cache-control", "no-store");
    return;
  }
  const stored = op.delivery as { assertion?: string; exp?: number } | undefined;
  const nowS = Math.floor(opts.kernel.nowDate().getTime() / 1000);
  let assertion: string;
  if (stored?.assertion && typeof stored.exp === "number" && stored.exp > nowS) {
    assertion = stored.assertion;
  } else {
    if (!opts.childGrantKey || !opts.childGrantKid || !opts.childGrantAlg) {
      ctx.status = 501;
      ctx.body = { error: "child_delegation_unsupported" };
      return;
    }
    ({ assertion } = await mintChildGrant(
      opts.kernel,
      { key: opts.childGrantKey, kid: opts.childGrantKid, alg: opts.childGrantAlg },
      { child, tokenEndpoint: `${opts.issuer}/token` },
    ));
    opts.creationIdempotency?.recordDelivery(op.clientId, op.creationRequestId, {
      mode: "synchronous",
      assertion,
      exp: decodeJwt(assertion).exp as number,
    });
  }
  ctx.status = 200;
  ctx.set("cache-control", "no-store");
  ctx.body = {
    access_token: assertion,
    issued_token_type: JWT_TOKEN_TYPE,
    token_type: "N_A",
    mission_id: child.id,
    // @spec child-delegation#grant-type, mission#grant-binding — REQUIRED on
    // this response shape: the child's COMMITTED effective expiry, verbatim
    // from the record (the recovery body returns the same stored value, since
    // recovery is delivery and never re-creation).
    mission_expires_at: child.expires_at,
    // The creation response's confirmations, as that response carried them.
    ...firstIssuanceConfirmations(child),
    parent: child.parent,
  };
}

/**
 * @spec expansion — the EXPANSION exchange (a real back-channel wire path; expansion
 * previously had none). The predecessor is resolved FROM `subject_token`; possession
 * is control of that token's cnf key. Expansion ALWAYS widens and ALWAYS requires a
 * fresh approval; TWO completion modes:
 *   - DEFERRED via the DTR substrate ({@link ExpansionDeferralStore}): the fresh
 *     approval is asynchronous;
 *   - INTERACTIVE (the deployment's existing front-channel approval) is RETAINED as
 *     an alternative and is untouched here.
 * A NON-WIDENING request (the derived requested authority is a subset of the
 * predecessor's own effective Authority Set) is REFUSED — nothing to expand;
 * ordinary token derivation already serves it. There is no synchronous exchange
 * completion: an expansion response must never ambiguously be a non-successor (#486).
 * The deferred grant's poll ({@link pollDeferredExpansion}) completes a
 * deferred expansion.
 */
export async function handleExpansionExchange(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
): Promise<void> {
  const params = ctx.oidc.params as Record<string, unknown>;

  // @spec expansion#completion-modes (#1177): the client polls a deferred
  // expansion with the deferred token response's deferred grant type, so a
  // token exchange carrying a deferral_code is refused.
  if (params.deferral_code !== undefined) {
    throw new errors.InvalidRequest(`a deferred expansion is polled with the ${DEFERRED_GRANT_TYPE} grant type`);
  }
  // @spec mission#scope-projection — the successor's token is issued on the
  // deferral_code poll, which is where a requested `scope` narrows it; on the
  // initiation it is refused rather than dropped.
  if (params.scope !== undefined) {
    throw new errors.InvalidRequest("scope is accepted on the deferral_code poll that issues the token");
  }

  // Steps 1-3: possession, the predecessor selected by subject_token. Step 1
  // also requires creation_request_id before possession (@spec
  // expansion#verification-order, #1210): REQUIRED on every expansion
  // initiation, in every completion mode, since initiation is mode-agnostic
  // (the client cannot know in advance whether the request defers or goes
  // interactive; missing -> invalid_request).
  // @spec expansion#verification-order, RFC 8693 Section 2.2.2 (#1178, D415):
  // an invalid or unacceptable subject_token or actor_token is
  // invalid_request; the predecessor cross-check below keeps its invalid_grant.
  let creationRequestId = "";
  const resolved = await verifySubjectPossession(opts, ctx, {
    subjectError: "invalid_request",
    afterParse: () => {
      // @spec expansion#submission (#1177): requested_token_type selects the
      // operation, and an expansion exchange carries no child_actor, with or
      // without a `predecessor` cross-check.
      if (params.child_actor !== undefined) {
        throw new errors.InvalidRequest(
          "child_actor is not accepted on an expansion exchange: requested_token_type access_token selects expansion",
        );
      }
      creationRequestId = readCreationRequestId(params);
    },
  });
  if (!resolved) return;
  // Step 4: acting agent.
  const acting = await carryActingAgent(opts, ctx, resolved.dpopJwk, resolved.jkt, "invalid_request");
  if (!acting) return;
  // @spec expansion#verification-order step 4 (#1326): only the predecessor's
  // own client may request its expansion, whatever token and key it holds.
  // Refused before the idempotency lookup, so another client's retained
  // operation is never recovered, and with no Mission state disclosed.
  if (!isMissionClient(ctx, resolved.record)) {
    txError(ctx, 400, "invalid_request", "the acting client is not authorized to request expansion of this predecessor");
    return;
  }
  // @spec expansion#policy-probing (#1177): every request the authorized
  // client presents for this predecessor counts toward the bound, whatever it
  // would answer (a recovery and a refusal included). Beyond it the request
  // is refused like Deferred Mission Approval's queue bound, with HTTP 429 as
  // the MAS answers its own rate limit.
  const admitted = opts.expansionRateLimiter?.admit(
    resolved.record.id,
    (ctx.oidc.client as NonNullable<typeof ctx.oidc.client>).clientId,
  );
  if (admitted && !admitted.ok) {
    txError(ctx, 429, "temporarily_unavailable", "expansion requests for this predecessor exceed the rate limit");
    ctx.set("Retry-After", String(admitted.retryAfterS));
    return;
  }

  // @spec expansion#request-binding — the non-authoritative `predecessor`
  // cross-check (audit only; subject_token is the selector, mirroring the
  // child path's `parent`): a supplied value that does not name the resolved
  // Mission is refused. Per the profile this is NOT a denial reason (no
  // mission_denial_reason): it fails with invalid_grant directly.
  const predecessorParam = params.predecessor;
  if (
    typeof predecessorParam === "string" &&
    predecessorParam &&
    predecessorParam !== resolved.record.id
  ) {
    txError(
      ctx,
      400,
      "invalid_grant",
      "predecessor cross-check does not match the subject_token-resolved mission",
    );
    return;
  }

  // The widened Submission envelope (the fresh-approval basis).
  // @spec mission#submission-via-par — this carrier adopts the envelope:
  // `mission_intent` carries {intent, evidence?}; the bare-Intent shape and
  // any invalid evidence entry are refused here.
  const missionIntentRaw = params.mission_intent;
  if (typeof missionIntentRaw !== "string" || !missionIntentRaw) {
    throw new errors.InvalidRequest("mission_intent (the widened intent submission) required for expansion");
  }
  let submission: MissionIntentSubmission;
  try {
    // @spec metering#bounds (#813, ruling 2): the successor of a
    // standing-payment instance keeps its `max_budget`, so this intake admits
    // the member exactly there.
    submission = opts.kernel.validateSubmission(
      missionIntentRaw,
      undefined,
      standingPaymentRootOf(opts.kernel, resolved.record) ? { admitMaxBudget: true } : {},
    );
    // @spec metering#capacity-across-missions (#813, D877): and it keeps it
    // exactly, refused here, before a deferral asks an Approver to approve a
    // successor its creation would refuse (the creation checks again).
    assertSuccessorMaxBudget(opts.kernel, resolved.record, submission.intent);
  } catch (e) {
    if (e instanceof IntentError) throw intentErrorToOidc(e);
    throw new errors.InvalidRequest(e instanceof Error ? e.message : "invalid mission_intent");
  }
  const intent = submission.intent;
  // @spec mission#authority-proposal — the widened request's concrete authority
  // proposal rides the standard authorization_details parameter of this
  // exchange (the widened Intent carries no authority members).
  const proposedAuthority = readProposalParam(opts, params, intent);

  // @spec expansion#creation-fingerprint — the typed operation fingerprint over
  // the PARSED, VERIFIED inputs.
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  const fingerprint = creationFingerprint({
    op: "expansion",
    iss: opts.issuer,
    client: client.clientId,
    source: resolved.record.id,
    cnf: { jkt: resolved.jkt },
    // @spec expansion#creation-fingerprint (#1177): `actor` is the verified
    // actor_token's iss and sub, absent where client authentication alone
    // identifies the acting agent.
    ...(acting.actorTokenSubject ? { actor: acting.actorTokenSubject } : {}),
    intent,
    ...(proposedAuthority ? { proposal: proposedAuthority } : {}),
    // @spec mission#intent-submission-evidence, request-provenance#replay —
    // presented evidence, exactly as presented, is part of the creation
    // fingerprint (see the child-creation exchange above).
    ...(submission.evidence ? { evidence: submission.evidence } : {}),
    requested_token_type: ACCESS_TOKEN_TOKEN_TYPE,
    ...(typeof predecessorParam === "string" && predecessorParam
      ? { cross_check: predecessorParam }
      : {}),
  });
  const idem = opts.creationIdempotency;
  if (!idem) {
    throw new errors.InvalidRequest("creation idempotency is not configured");
  }

  // @spec expansion#creation-revalidation — the idempotency lookup runs AFTER
  // client authentication and possession verification but BEFORE the
  // predecessor lifecycle gate below: the recoverable retry is exactly the one
  // whose predecessor was terminated `superseded` when the first attempt succeeded;
  // re-running "predecessor must be active" first would reject it.
  const existing = idem.find(client.clientId, creationRequestId);
  if (existing) {
    await recoverExpansion(opts, provider, ctx, existing, fingerprint, resolved.jkt);
    return;
  }

  // @spec request-provenance#replay (#939 slice 3a, D1119 Q1, D1315 ruling 4):
  // the admission scope of this exchange. A type that reserves while
  // verifying holds it here. The submission is accepted when the exchange
  // succeeds (a ceiling drawdown's successor is created: the scope commits
  // inside its creation's transaction) or returns a pending continuation (the
  // deferral is opened and its operation reserved: the scope commits before
  // the continuation is answered). The deferral keeps the reference, so its
  // activation relies on the acceptance records. Every other outcome, a
  // refusal or an exception, releases the scope in the `finally`.
  const acceptanceRef = creationAcceptanceRef("expansion", client.clientId, creationRequestId);
  const admission = new SubmissionAdmission();
  try {
    // @spec mission#intent-submission-evidence — STAGE-2 evidence verification
    // runs AFTER the recovery lookup above (recovery of a completed or pending
    // operation never re-verifies evidence freshness) and BEFORE the lifecycle
    // gate and derivation. The verified facts persist across a deferred window
    // (store.open below) and land on the successor at redemption.
    let submissionEvidence: Awaited<ReturnType<typeof opts.kernel.verifySubmissionEvidence>>;
    try {
      submissionEvidence = await opts.kernel.verifySubmissionEvidence({
        intent,
        ...(submission.evidence ? { evidence: submission.evidence } : {}),
        presenter: { clientId: client.clientId, cnf: { jkt: resolved.jkt } },
        required: requiredEvidenceTypesFor(opts, client),
        requestContext: { carrier: "token-exchange:expansion" },
        admission,
      });
    } catch (e) {
      if (e instanceof IntentError) throw intentErrorToOidc(e);
      throw e;
    }

    // The predecessor MUST be active at request time.
    const active = opts.kernel.applyExpiry(resolved.record);
    if (active.state !== "active") {
      // @spec expansion#predecessor-active (#1154, #1179): invalid_request on the
      // expansion exchange. Possession alone does not authorize the presenter
      // (step 4), so the predecessor's state and mission_error go only to its
      // own client.
      if (isMissionClient(ctx, active)) {
        refuseInactiveMission(ctx, active, `predecessor mission is ${active.state}`);
        // @spec expansion#predecessor-active (#1177): with the reconciliation
        // status the attribution rule selects.
        (ctx.body as Record<string, unknown>).mission_expansion_status = reconciliationStatusFor(active);
      } else {
        txError(ctx, 400, "invalid_request", "predecessor mission is not active");
      }
      return;
    }

    // Step 7: widening check. @spec expansion#verification-order — a NON-WIDENING
    // request (the derived requested authority is a subset of the predecessor's
    // own effective Authority Set) is REFUSED: there is nothing to expand, and
    // ordinary token derivation already serves it (an expansion response must
    // never ambiguously be a non-successor; #486). Nothing is created or
    // reserved and the predecessor is untouched. Set on ctx directly (err_out
    // would strip mission_denial_reason).
    // @spec resource-access#resource-contract (#249, D875): where a consented
    // ceiling adjudicates first, every drawdown check below decides on the
    // drawdown's preserved set, carrying the ceiling's reference, never one
    // assembled afresh. Only a predecessor without one decides on the assembled
    // derivation; the fresh-approval fallback assembles at its own decision.
    // @spec expansion#denial-reasons, resource-access#resource-contract (#1827,
    // D949): an Intent the AS can parse but cannot derive a valid Authority Set
    // from is refused `invalid_authorization_details` where a proposal
    // accompanies it, otherwise `invalid_request`, before anything is opened or
    // reserved. A required reference with no current version is one such case:
    // no new approval references a version that is not current.
    const refuseUnderivable = (e: IntentError): void =>
      txError(ctx, 400, proposedAuthority?.length ? "invalid_authorization_details" : "invalid_request", e.message);
    let requested: AuthorityEntry[];
    try {
      requested =
        opts.progressive && active.authority_ceiling
          ? drawdownRequested(opts.kernel, intent, proposedAuthority, active.authority_ceiling)
          : opts.kernel.derive(intent, proposedAuthority);
    } catch (e) {
      if (e instanceof IntentError) {
        refuseUnderivable(e);
        return;
      }
      throw e;
    }
    const effective = opts.kernel.issuableAuthoritySet(active);
    if (isSubsetSetIgnoringCapabilitySources(requested, effective)) {
      ctx.status = 400;
      ctx.body = { error: "invalid_request", mission_denial_reason: "nothing_to_expand" };
      ctx.set("cache-control", "no-store");
      return;
    }

    // @spec progressive#in-ceiling-expansion: where the deployment selects
    // Progressive authorization and the predecessor carries a consented ceiling,
    // the ceiling adjudicates first. A drawdown its policy authorizes completes
    // here; any other request, out-of-ceiling ones included, falls back to the
    // fresh approval below, unless the deployment refuses beyond-ceiling ones.
    // @spec progressive#ceiling-review (#1017): why a drawdown request fell
    // back, recorded on the deferral for the chain's review disclosure.
    let drawdownFallback: string | undefined;
    // @spec discovery#adjudication (#1469 stage 1): the encounter a fallback decides.
    let encounter: EncounterFacts | undefined;
    if (opts.progressive && active.authority_ceiling) {
      // @spec discovery#resource-identity: the agent's encounter hints, validated
      // for shape and kept as its claim, never identity.
      const hint = encounterHint(
        (ctx.oidc.params as Record<string, unknown>).encountered_resource,
        (ctx.oidc.params as Record<string, unknown>).resource_declaration_digest,
        requested,
      );
      if (typeof hint === "string") {
        txError(ctx, 400, "invalid_request", hint);
        return;
      }
      const outcome = await completeCeilingDrawdown(opts, provider, ctx, {
        predecessorId: active.id,
        requested,
        intent,
        ...(proposedAuthority ? { proposedAuthority } : {}),
        ...(submissionEvidence?.length ? { submissionEvidence } : {}),
        creationRequestId,
        fingerprint,
        jkt: resolved.jkt,
        admission,
        acceptanceRef,
      });
      if (outcome === true) return;
      if (outcome && typeof outcome === "object") {
        drawdownFallback = outcome.reason;
        if (outcome.encountered) {
          // @spec discovery#adjudication (#1469 stage 3): the session the harness
          // reports on is named by the subject token's Mission and the
          // authenticated client, never by a request member.
          const facts = await encounterFacts(opts.progressive, outcome.encountered, requested, hint, {
            missionId: active.id,
            clientId: (ctx.oidc.client as NonNullable<typeof ctx.oidc.client>).clientId,
            now: () => opts.kernel.nowDate(),
          });
          if (typeof facts === "string") {
            txError(ctx, 400, "invalid_request", facts);
            return;
          }
          // @spec discovery#adjudication, discovery#resource-identity (#1469 stage
          // 2): an encounter whose identity cannot be established, where the
          // deployment does not escalate it, is refused before any deferral or
          // reservation exists. The refusal is uniform: the draft defines no
          // diagnostic for it, and the response names no pinning step.
          if (refusesEncounter(opts.progressive, facts)) {
            txError(ctx, 400, "invalid_request", "the encounter is refused");
            return;
          }
          encounter = facts;
        }
      }
    }

    // @spec expansion#completion-modes (#1177): the deferred response goes only
    // to an exchange whose completion_mode includes `deferred`. This AS offers
    // no interactive completion, so any other exchange is refused before a
    // deferral is opened or an operation is reserved.
    if (!requestsDeferral(params.completion_mode)) {
      txError(ctx, 400, "invalid_request", "this expansion needs asynchronous approval: include deferred in completion_mode");
      return;
    }

    // Widening: a FRESH approval is required. Complete via the DTR deferred path.
    const store = opts.expansionDeferrals;
    if (!store) {
      throw new errors.InvalidRequest("deferred expansion approval is not configured");
    }
    // @spec resource-access#resource-contract (#1827, D949): the fresh approval
    // assembles the successor's references from configuration
    // (successorAuthority), so a request it cannot assemble opens no deferral
    // that could never be approved. The decision assembles again, so a
    // configuration change during the deferred window is still refused there.
    try {
      successorAuthority(opts.kernel, intent, proposedAuthority?.length ? proposedAuthority : undefined, active);
    } catch (e) {
      if (e instanceof IntentError) {
        refuseUnderivable(e);
        return;
      }
      throw e;
    }
    let pending: ReturnType<typeof store.open>;
    try {
      pending = store.open({
        predecessorId: active.id,
        intent,
        ...(proposedAuthority ? { proposedAuthority } : {}),
        // Facts verified at INITIATION persist across the deferred window and
        // land on the successor at redemption.
        ...(submissionEvidence?.length ? { submissionEvidence } : {}),
        // @spec request-provenance#replay (#939 slice 3a): the entries as
        // presented and the reference this exchange accepts them under, so
        // the activation relies on their acceptance records.
        ...(submission.evidence ? { evidence: submission.evidence } : {}),
        acceptanceRef,
        clientId: acting.sub,
        jkt: resolved.jkt,
        creationRequestId,
        ...(drawdownFallback ? { drawdownFallback } : {}),
        ...(encounter ? { encounter } : {}),
      });
    } catch (e) {
      if (e instanceof ExpansionDeferralError) {
        // @spec child-delegation#carryover — the plan-cap refusal is PRE-DECISION
        // and happens BEFORE approval, so the approval event never names a plan
        // the kernel cannot commit in one transaction. It carries its own
        // machine-readable reason, distinct from a predecessor-state refusal.
        if (e.code === "carryover_plan_too_large") {
          ctx.status = 400;
          ctx.body = { error: "invalid_request", mission_denial_reason: e.code };
          ctx.set("cache-control", "no-store");
          return;
        }
        // @spec mission#approval-idempotency (#1915, D1056): a live deferral
        // already holds this creation_request_id for a different request.
        if (e.code === "creation_request_mismatch") {
          txError(ctx, 400, "invalid_request", e.message);
          return;
        }
        txError(ctx, 400, "invalid_grant", e.message);
        return;
      }
      throw e;
    }
    // @spec expansion#creation-idempotency — reserve the operation at deferred
    // INITIATION (state `reserved`; the deferral handle is the recorded delivery
    // continuation). A repetition of the same (client, creation_request_id)
    // returns the SAME deferral, never a second ceremony. A concurrent duplicate
    // serializes on the uniqueness constraint and recovers the winner.
    try {
      idem.reserve({
        clientId: client.clientId,
        creationRequestId,
        op: "expansion",
        fingerprint,
        cnfJkt: resolved.jkt,
        sourceMissionId: active.id,
        delivery: { mode: "deferred", deferral_code: pending.deferral_code },
        // @spec mission#approval-idempotency (#1915, D1056): the key stays bound
        // to the deferral while it is pending, whatever the horizon.
        pendingUntil: pending.pendingUntil,
      });
    } catch (e) {
      if (e instanceof UniqueViolationError) {
        const winner = idem.find(client.clientId, creationRequestId);
        if (winner) {
          await recoverExpansion(opts, provider, ctx, winner, fingerprint, resolved.jkt);
          return;
        }
      }
      throw e;
    }
    // @spec request-provenance#replay (#939 slice 3a, D1315 ruling 4): the
    // exchange returns a pending continuation, so the submission is accepted:
    // commit once the deferral is opened and this operation reserved, so a
    // retry recovers through the reserved operation. A commit that fails
    // releases every reservation and answers 500; the deferral then finds no
    // acceptance record at activation and is refused.
    admission.commit(acceptanceRef);
    // Step 6 (deferred): the DTR initiation body (HTTP 400 authorization_pending). Set
    // on ctx directly (err_out would strip deferral_code/expires_in/interval).
    ctx.status = 400;
    ctx.body = {
      error: pending.error,
      deferral_code: pending.deferral_code,
      expires_in: pending.expires_in,
      interval: pending.interval,
    };
    ctx.set("cache-control", "no-store");
  } finally {
    admission.release();
  }
}

/**
 * @spec expansion#completion-modes — poll/complete a deferred expansion on the
 * deferred token response's deferred grant (#1177), which routes an
 * expansion deferral code here. Re-establishes KEY possession at completion
 * (the poller's DPoP key MUST equal the key recorded at request time; @spec
 * deferred-window check (b) re-verifies the KEY, never the expired
 * subject_token) and requires the poller to be the acting client that opened
 * the deferral. The checks run in the order AROP's (#1355) do, so no refusal
 * tells a code apart (DTR -00 Sections 5.5.1, 5.6 and 10.1, #1357): the DPoP
 * proof is validated first, alike for every code; then a code issued to
 * another client, or a deferral whose recorded client is not the
 * predecessor's, is answered as an unknown one whatever key the proof uses;
 * only then does a proof under another key get invalid_dpop_proof. redeem()
 * runs deferred-window check (a)
 * (predecessor STATE + restriction since adjudication) and CREATES the successor on
 * approval; this handler mints the successor's first token and supersedes the
 * predecessor on that first redemption.
 */
export async function pollDeferredExpansion(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  deferralCode: string,
): Promise<void> {
  const store = opts.expansionDeferrals;
  if (!store) {
    throw new errors.InvalidRequest("deferred expansion approval is not configured");
  }
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  // The proof first, alike for every code (#1357): a missing or invalid proof
  // is refused before the code is looked up, so the refusal says nothing
  // about it. @spec RFC 9449 Section 4.3 (#1173): a complete, fresh proof,
  // through the shared token-endpoint verifier (iat window and jti replay
  // included).
  const proofJws = ctx.get("DPoP");
  if (!proofJws) {
    txError(ctx, 400, "invalid_dpop_proof", "DPoP proof JWT required");
    return;
  }
  const verified = await verifyTokenEndpointDpop(opts, proofJws);
  if (!verified.ok) {
    refuseTokenEndpointProof(ctx, verified);
    return;
  }
  const recordedClient = store.recordedClientId(deferralCode);
  if (recordedClient !== undefined && recordedClient !== client.clientId) {
    throw new errors.InvalidGrant("unknown or already-redeemed deferral_code");
  }
  // @spec expansion#verification-order step 4 (#1326): the poll runs no
  // initiation check, and deferrals persist, so a deferral another client
  // opened (before the initiation check existed) is refused here, before
  // redeem creates a successor or supersedes the predecessor. Decided from the
  // recorded predecessor, never the subject_token, which the poll does not
  // carry and which may have expired. Answered as an unknown code and before
  // the key binding (#1357), so the refusal discloses nothing.
  const recordedPredecessorId = store.recordedPredecessorId(deferralCode);
  const recordedPredecessor = recordedPredecessorId !== undefined ? opts.kernel.get(recordedPredecessorId) : undefined;
  if (recordedPredecessor !== undefined && !isMissionClient(ctx, recordedPredecessor)) {
    throw new errors.InvalidGrant("unknown or already-redeemed deferral_code");
  }
  // KEY possession at completion (only the KEY, never the expired subject_token).
  const { jkt } = verified.proof;
  const recordedJkt = store.recordedJkt(deferralCode);
  if (recordedJkt !== undefined && recordedJkt !== jkt) {
    refuseTokenEndpointProof(ctx, { description: "DPoP proof key is not the key bound to this deferral_code" });
    return;
  }

  // @spec request-provenance#replay (#939 slice 3a, D1119 Q1, D1315): the
  // activation is a later step of the accepted widening submission. Where
  // this redemption would create the successor, an evidence entry of a type
  // that relies on its acceptance record (mission-request-provenance) is
  // resumed from it, under the reference the exchange accepted it under and
  // the presenter this poll established (the recorded client and key,
  // checked above), verifying nothing again; every other entry keeps the
  // fact verified at initiation. No matching record refuses the deferral
  // `access_denied`, with no successor, as every later poll repeats.
  let activation: { submissionEvidence?: IntentSubmissionEvidenceFact[] } | undefined;
  const pendingActivation = store.pendingActivation(deferralCode);
  if (pendingActivation) {
    try {
      const resumed = await opts.kernel.resumeSubmissionEvidence({
        intent: pendingActivation.intent,
        ...(pendingActivation.evidence ? { evidence: pendingActivation.evidence } : {}),
        ...(pendingActivation.recorded ? { recorded: pendingActivation.recorded } : {}),
        presenter: { clientId: client.clientId, cnf: { jkt } },
        ...(pendingActivation.acceptanceRef ? { accepted: { ref: pendingActivation.acceptanceRef } } : {}),
      });
      activation = resumed?.length ? { submissionEvidence: resumed } : undefined;
    } catch (e) {
      if (!(e instanceof IntentError)) throw e;
      store.refuseActivation(deferralCode);
      txError(ctx, 400, "access_denied", `the deferred expansion was refused at completion: ${e.message}`);
      return;
    }
  }

  let r: ReturnType<typeof store.redeem>;
  try {
    r = store.redeem(deferralCode, activation);
  } catch (e) {
    // @spec child-delegation#carryover-commit — the approval authenticated a
    // Carryover Manifest this deployment can no longer execute. That is a
    // DEPLOYMENT fault, never a Decision about this request, so it must not
    // reach the client as `access_denied` (the kernel's own precedent for a
    // misconfigured Authorization Server). Completion refused, nothing
    // cascaded, and the deferral stays approved and unredeemed: restoring the
    // switch completes the approved plan intact.
    if (e instanceof ExpansionDeferralError && e.code === "carryover_disabled") {
      txError(ctx, 500, "server_error", e.message);
      return;
    }
    throw e;
  }
  if ("error" in r) {
    switch (r.error) {
      case "authorization_pending":
        throw new errors.AuthorizationPending();
      case "slow_down":
        throw new errors.SlowDown();
      case "expired_token":
        throw new errors.ExpiredToken();
      case "access_denied":
        // @spec expansion#reconciliation (#1177): a completion refused by a
        // reconciliation check answers access_denied with its status.
        if ("status" in r && r.status) {
          txError(ctx, 400, "access_denied", "the deferred expansion was refused at completion");
          (ctx.body as Record<string, unknown>).mission_expansion_status = r.status;
          return;
        }
        throw new errors.AccessDenied();
      default:
        throw new errors.InvalidGrant("unknown or already-redeemed deferral_code");
    }
  }
  // redeem() committed successor creation AND predecessor supersession as one
  // expiry-aware transaction (@spec expansion#superseded-state); the token is
  // delivered only because that commit succeeded.
  // Mint the successor's first token, bound to the possession key. The
  // supersession's durable subscriber deliveries are awaited by the
  // request-path drain (@spec control-plane#fanout) before the response flushes.
  const minted = await mintMissionAccessToken(
    opts,
    provider,
    ctx,
    r.successor,
    opts.kernel.issuableAuthoritySet(r.successor),
    jkt,
  );
  if (minted && r.carryover) {
    // @spec child-delegation#carryover-evidence — the completion response
    // carries the AUTHENTICATED result: the committed manifest commitment and
    // the retained, signed batch map. The map, not `related_to`, is the
    // normative record of replacement, and a consumer that received a cascade
    // before a creation event resynchronizes through it.
    const body = ctx.body as Record<string, unknown>;
    body.carryover_manifest_hash = r.carryover.manifestHash;
    body.carryover_evidence = r.carryover.evidenceJws;
    body.carryover_replacements = r.carryover.replacements.map((m) => ({
      mission_id: m.id,
      related_to: m.related_to,
      client_id: m.client_id,
      expires_at: m.expires_at,
    }));
  }
  if (minted) {
    // @spec expansion#creation-idempotency — attach the delivery artifact to the
    // completed operation (redeem() already marked it completed atomically with
    // successor creation): an initiation retry returns this token while it is
    // valid, and re-mints for the SAME successor once it expires.
    if (r.creationRequestId) {
      const body = ctx.body as { access_token?: string; expires_in?: number };
      if (typeof body?.access_token === "string") {
        const nowS = Math.floor(opts.kernel.nowDate().getTime() / 1000);
        opts.creationIdempotency?.recordDelivery(client.clientId, r.creationRequestId, {
          mode: "deferred",
          access_token: body.access_token,
          exp: nowS + (typeof body.expires_in === "number" ? body.expires_in : 0),
        });
      }
    }
  }
}

/**
 * @spec progressive#in-ceiling-expansion, expansion#creation-idempotency: the
 * policy-adjudicated in-ceiling drawdown. Returns false when the request falls
 * back to a fresh human approval; otherwise it has answered the exchange.
 *
 * Nothing awaits between the reservation lookup and the commit, so a
 * concurrent identical request either finds the committed reservation or
 * loses the key's uniqueness constraint to it, and recovers the one result.
 * The `(client, creation_request_id)` reservation, the successor's
 * activation and the predecessor's supersession commit in one transaction
 * before the token is minted; a lost response is recovered through
 * {@link recoverExpansion}, which never creates again.
 */
async function completeCeilingDrawdown(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  d: {
    predecessorId: string;
    requested: AuthorityEntry[];
    intent: MissionIntent;
    proposedAuthority?: AuthorityEntry[];
    submissionEvidence?: IntentSubmissionEvidenceFact[];
    creationRequestId: string;
    fingerprint: string;
    jkt: string;
    /** @spec request-provenance#replay (#939 slice 3a): the exchange's admission scope, committed when the successor is created. */
    admission: SubmissionAdmission;
    acceptanceRef: string;
  },
): Promise<boolean | { reason: string; encountered?: string[] }> {
  const progressive = opts.progressive;
  const idem = opts.creationIdempotency;
  const client = ctx.oidc.client as NonNullable<typeof ctx.oidc.client>;
  const predecessor = opts.kernel.get(d.predecessorId);
  if (!progressive || !idem || !predecessor) return false;
  const raced = idem.find(client.clientId, d.creationRequestId);
  if (raced) {
    await recoverExpansion(opts, provider, ctx, raced, d.fingerprint, d.jkt);
    return true;
  }
  // @spec progressive#in-ceiling-expansion, mission-template#prohibited-classes
  // (#1710): the deployment's one cross-domain decision, the published
  // classification's statement or the resource-to-AS map (without a map no
  // resource is known to be local: fail closed), so the drawdown and the
  // Dispatch prohibited-class mapping never diverge.
  const isCrossDomain = deploymentCrossDomain(opts.approvalFloor, opts.issuer, opts.resourceToAs);
  const adjudication = adjudicateDrawdown(opts.kernel, progressive, {
    predecessor,
    requested: d.requested,
    isCrossDomain,
  });
  if (adjudication.outcome === "out_of_ceiling") {
    // @spec progressive#ceiling-test (#1413): never adjudicated by policy; by
    // default it falls back to the fresh approval below, whose response carries
    // no denial reason (#1415).
    if (progressive.beyondCeiling !== "refuse") return { reason: "beyond_ceiling" };
    // The deployment's policy refuses it instead. `out_of_ceiling` is a MAY on
    // that refusal, which this reference carries. Set on ctx directly: err_out
    // would strip mission_denial_reason.
    // @spec progressive#ceiling-review (#1017): recorded for the review disclosure.
    opts.expansionDeferrals?.recordOutOfCeilingRefusal(predecessor.id);
    ctx.status = 400;
    ctx.body = { error: "invalid_request", mission_denial_reason: "out_of_ceiling" };
    ctx.set("cache-control", "no-store");
    return true;
  }
  if (adjudication.outcome === "fresh_approval") {
    return {
      reason: adjudication.reason,
      ...(adjudication.encountered ? { encountered: adjudication.encountered } : {}),
    };
  }
  const reservation: CreationReservation = {
    clientId: client.clientId,
    creationRequestId: d.creationRequestId,
    op: "expansion",
    fingerprint: d.fingerprint,
    cnfJkt: d.jkt,
    sourceMissionId: predecessor.id,
  };
  let successor: MissionRecord;
  try {
    successor = idem.createCompleted(reservation, () => {
      const created = createCeilingDrawdownInCallerTx(opts.kernel, {
        predecessorId: predecessor.id,
        intent: d.intent,
        ...(d.proposedAuthority ? { proposedAuthority: d.proposedAuthority } : {}),
        ...(d.submissionEvidence?.length ? { submissionEvidence: d.submissionEvidence } : {}),
        activationActor: { iss: opts.issuer, sub: client.clientId },
        policy: { ref: adjudication.ref, snapshot: adjudication.snapshot },
        restrictionsAtAdjudication: {
          containment: predecessor.containment?.containment_version ?? 0,
          discharge: predecessor.discharged?.length ?? 0,
        },
        governance: { options: progressive, isCrossDomain },
      });
      // @spec request-provenance#replay (#939 slice 3a): the exchange
      // succeeds, so the submission is accepted: commit, last, inside the
      // successor's creation transaction.
      d.admission.commit(d.acceptanceRef);
      return { missionId: created.id, value: created };
    });
  } catch (e) {
    if (e instanceof UniqueViolationError) {
      const winner = idem.find(client.clientId, d.creationRequestId);
      if (winner) {
        await recoverExpansion(opts, provider, ctx, winner, d.fingerprint, d.jkt);
        return true;
      }
    }
    if (e instanceof DrawdownRefusal) {
      // @spec approval-governance#recency-high-risk, approval-governance#atomic-commitment
      // (#1470 slice 2, D626): where drawdowns are recorded, a drawdown the
      // commit-time decision or the eligibility gate over the whole successor
      // does not admit rolled back with nothing written; it falls back to a
      // fresh human approval, never to an unrecorded activation.
      if (e.code === "governance_refused" && e.reason) return { reason: e.reason };
      // @spec progressive#in-ceiling-expansion (Derivation limits): refused as
      // Derivation Limits refuses a derivation; nothing was created.
      if (e.code === "derivations_exhausted") throw new MissionGrantError(e.message, "derivations_exhausted");
      // @spec expansion#reconciliation: the compare-and-set at activation
      // failed on the predecessor's state, so the token-exchange completion
      // answers invalid_request with the reconciliation status, to the
      // Mission's own client, as the request-time check does.
      const observed = opts.kernel.get(d.predecessorId);
      if (e.code === "predecessor_not_active" && observed && isMissionClient(ctx, observed)) {
        const current = opts.kernel.applyExpiry(observed);
        refuseInactiveMission(ctx, current, `predecessor mission is ${current.state}`);
        (ctx.body as Record<string, unknown>).mission_expansion_status = reconciliationStatusFor(current);
        return true;
      }
      txError(ctx, 400, "invalid_request", e.message);
      // @spec expansion#reconciliation check 3: authority restricted since adjudication.
      if (e.code === "authority_restricted_since_approval" && observed && isMissionClient(ctx, observed)) {
        (ctx.body as Record<string, unknown>).mission_expansion_status = e.code;
      }
      return true;
    }
    if (e instanceof IntentError) throw intentErrorToOidc(e);
    throw e;
  }
  opts.kernel.publishPendingCommits();
  const minted = await mintMissionAccessToken(
    opts,
    provider,
    ctx,
    successor,
    opts.kernel.issuableAuthoritySet(successor),
    d.jkt,
  );
  if (minted) {
    const body = ctx.body as { access_token?: string; expires_in?: number };
    if (typeof body?.access_token === "string") {
      const nowS = Math.floor(opts.kernel.nowDate().getTime() / 1000);
      idem.recordDelivery(client.clientId, d.creationRequestId, {
        mode: "ceiling_drawdown",
        access_token: body.access_token,
        exp: nowS + (typeof body.expires_in === "number" ? body.expires_in : 0),
      });
    }
  }
  return true;
}

/**
 * @spec expansion#creation-idempotency — recover a repeated expansion
 * initiation. Same contract as {@link recoverChildCreation}: fingerprint match
 * + proof of the RECORDED confirmation key are REQUIRED (a matching identifier
 * never bypasses possession); recovery is DELIVERY, never re-creation.
 *  - reserved  -> the SAME deferral continuation body is returned (the pending
 *                 approval ceremony is the delivery artifact);
 *  - failed    -> the recorded refusal is replayed;
 *  - completed -> the stored successor token is returned while valid; once
 *                 expired, a FRESH Mission access token is minted for the SAME
 *                 successor (ordinary issuance accounting via extraTokenClaims;
 *                 no second creation, no second lifecycle event).
 * This path is reached by the retry whose predecessor was terminated `superseded`
 * when the first attempt succeeded (the lookup-order rule).
 */
async function recoverExpansion(
  opts: AdapterOptions,
  provider: Provider,
  ctx: KoaContextWithOIDC,
  op: CreationOperation,
  fingerprint: string,
  presenterJkt: string,
): Promise<void> {
  if (op.op !== "expansion" || op.fingerprint !== fingerprint) {
    txError(
      ctx,
      400,
      "invalid_request",
      "creation_request_id was already used for a different creation request",
    );
    return;
  }
  if (presenterJkt !== op.cnfJkt) {
    txError(ctx, 400, "invalid_grant", "possession proof does not match the recorded confirmation key");
    return;
  }
  // @spec expansion#creation-revalidation (#1177): an operation recorded in
  // the deferred mode is recovered only for a retry that opts in again.
  if (
    op.delivery?.mode === "deferred" &&
    !requestsDeferral((ctx.oidc.params as Record<string, unknown>).completion_mode)
  ) {
    txError(ctx, 400, "invalid_request", "a retry of a deferred expansion must include deferred in completion_mode");
    return;
  }
  if (op.state === "failed") {
    ctx.status = op.failure?.status ?? 400;
    ctx.body = op.failure?.body ?? { error: "invalid_request" };
    ctx.set("cache-control", "no-store");
    return;
  }
  if (op.state === "reserved") {
    const code = typeof op.delivery?.deferral_code === "string" ? op.delivery.deferral_code : undefined;
    if (!code) {
      txError(ctx, 400, "invalid_request", "creation is in progress; retry with the same creation_request_id");
      return;
    }
    ctx.status = 400;
    ctx.body = {
      error: "authorization_pending",
      deferral_code: code,
      expires_in: DEFERRAL_EXPIRES_IN,
      interval: DEFERRAL_INTERVAL,
    };
    ctx.set("cache-control", "no-store");
    return;
  }
  // completed: deliver for the ALREADY-CREATED successor.
  const successor = op.missionId ? opts.kernel.get(op.missionId) : undefined;
  if (!successor) {
    txError(ctx, 400, "invalid_grant", "recorded successor mission not found");
    return;
  }
  // The successor's own state and mission_error, never the predecessor's, and
  // only to its own client (the predecessor's, which it inherits).
  const observed = opts.kernel.applyExpiry(successor);
  if (observed.state !== "active") {
    if (isMissionClient(ctx, successor)) {
      refuseInactiveMission(ctx, observed, `recorded successor mission is ${observed.state}`);
    } else {
      txError(ctx, 400, "invalid_request", "recorded successor mission is not active");
    }
    return;
  }
  const stored = op.delivery as { access_token?: string; exp?: number } | undefined;
  const nowS = Math.floor(opts.kernel.nowDate().getTime() / 1000);
  if (stored?.access_token && typeof stored.exp === "number" && stored.exp > nowS) {
    ctx.status = 200;
    ctx.body = {
      access_token: stored.access_token,
      token_type: "DPoP",
      expires_in: stored.exp - nowS,
      // @spec mission#scope-projection — a replay returns the stored token's
      // own projected `scope` (the claim save() wrote), never a fixed value.
      ...(typeof decodeJwt(stored.access_token).scope === "string"
        ? { scope: decodeJwt(stored.access_token).scope as string }
        : {}),
      // @spec mission#grant-binding — a creation replay returns the COMMITTED
      // effective value unchanged: read back off the successor record, never
      // recomputed for this response.
      mission_id: successor.id,
      mission_expires_at: successor.expires_at,
      authorization_details: opts.kernel.issuableAuthoritySet(successor),
      // The first delivery's confirmations, as that response carried them.
      ...firstIssuanceConfirmations(successor),
    };
    ctx.set("cache-control", "no-store");
    return;
  }
  const minted = await mintMissionAccessToken(
    opts,
    provider,
    ctx,
    successor,
    opts.kernel.issuableAuthoritySet(successor),
    presenterJkt,
  );
  if (minted) {
    const body = ctx.body as { access_token?: string; expires_in?: number };
    if (typeof body?.access_token === "string") {
      opts.creationIdempotency?.recordDelivery(op.clientId, op.creationRequestId, {
        mode: "deferred",
        access_token: body.access_token,
        exp: nowS + (typeof body.expires_in === "number" ? body.expires_in : 0),
      });
    }
  }
}

/**
 * DTR -00 Section 7.2 (#1177): an expansion deferral code is cancelled at the
 * RFC 7009 revocation endpoint, as a Mission approval's is. The endpoint
 * answers 200 whatever the token, so a code that is unknown, another
 * client's, or already finished is left unchanged.
 */
export function cancelExpansionDeferralOnRevocation(store: ExpansionDeferralStore) {
  return async (ctx: KoaContextWithOIDC, next: () => Promise<void>): Promise<void> => {
    await next();
    if (ctx.oidc?.route !== "revocation" || ctx.status !== 200) return;
    const token = (ctx.oidc.params as Record<string, unknown> | undefined)?.token;
    const clientId = ctx.oidc.client?.clientId;
    if (typeof token === "string" && token.startsWith(EXPANSION_DEFERRAL_PREFIX) && clientId) {
      store.cancel(token, clientId);
    }
  };
}
